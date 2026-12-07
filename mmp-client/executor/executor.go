// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package executor wires the executor together (LLD Client 5): startup (5.1), the IPC ops of Common 11 and the
// signed STATUS (5.8). Slice 4 adds the minimum health and inventory collectors (package collect), no isolation self-test beyond the runner's checks
// (slice 3) and no egress proxy (slice 5).
package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"mmp/common/version"
	"os"
	"path/filepath"
	"strconv"

	"mmp/client/executor/collect"
	"mmp/client/executor/install"
	"mmp/client/executor/ipcsrv"
	"mmp/client/executor/jobs"
	"mmp/client/executor/outbox"
	"mmp/client/executor/sign"
	"mmp/client/executor/store"
	"mmp/client/logs"
	"mmp/client/platform"
	"mmp/client/run"
	"mmp/client/trust"
	"mmp/client/update"
	"mmp/common/canon"
	"mmp/common/ipc"
	"mmp/common/payload"
	"sync"
	"sync/atomic"
	"time"
)

// Version is the client version reported in STATUS: the product version (N300), set by the package build with
// -ldflags "-X mmp/common/version.Product=…". SecurityVersion is compared with
// POLICY.min_client_security_version (Common 5.4, 8.1); also set by the build.
var (
	Version         = version.Product // N300: one product version, set with -X mmp/common/version.Product
	SecurityVersion = "1"
)

// Broken is set to "1" only by a deliberately broken lab build (packaging/build.sh --broken): such an executor stops
// at once, so it never confirms an update and the watchdog has to roll it back (LLD Client 8.9 step 6). LAB ONLY.
var Broken = ""

// SecurityLevel is SecurityVersion as a number.
func SecurityLevel() int64 { n, _ := strconv.ParseInt(SecurityVersion, 10, 64); return n }

// Executor is a running executor.
type Executor struct {
	Store   *store.Store
	Key     *sign.Key
	Trust   *trust.File
	Install *install.Installer
	Jobs    *jobs.Engine
	Collect *collect.Collector
	Log     *log.Logger
	Now     func() int64
	Boot    func() payload.Boot
	// NoCollectors leaves the health and inventory collectors off (tests that count outbox items).
	NoCollectors bool
	// Dir is the state directory; Update the OS side of client.update (nil: no self-update on this client).
	Dir    string
	Update update.System
	// WatchdogSelf, when set (Linux), is this executor's binary: a confirmed update replaces the watchdog copy with
	// it, so the watchdog that later timer runs start is one that disarms (N391; a copy left by 0.14 or earlier
	// never stops the timer).
	WatchdogSelf string
	// AgentArtifactDir is where the agent downloads artifacts (Windows: <data>\agent\artifacts). provide_artifact
	// takes only <AgentArtifactDir>\<job_id>.bin, a regular file (security review finding #1); "" refuses it.
	AgentArtifactDir string
	// EgressControl is mmp-egress's control socket (Linux); "" leaves the egress rules alone.
	EgressControl string
	// AgentSID is the MMPAgent service SID (Windows): the agent's CNG TLS keys are made usable by it (N173).
	AgentSID string

	agentKeyMu sync.Mutex
	agentKey   string // base64url SPKI of the agent's current TLS key, from its last status call (N149)

	egressRetry atomic.Bool // a retry of a failed egress rules push is pending
	egressMu    sync.Mutex  // serializes PushEgressRules (read and send)
}

// egressRetryEvery is the interval of the retries of a failed egress rules push, egressRetryMax their number (an
// hour; the next object install or task registration pushes again anyway).
var (
	egressRetryEvery = 10 * time.Second
	egressRetryMax   = 360
)

// applied runs after an object install committed (slice 9a): SETTINGS reschedule the collectors, and so do a
// BASELINE and a DEVICE_RECORD (the SETTINGS in force are judged under them, store.ValidSettings); a CATALOG,
// CONFIG_ITEM, POLICY or REVOCATION may change the active egress_rules item, which goes to mmp-egress.
func (x *Executor) applied(typ string) {
	switch typ {
	case "SETTINGS", "BASELINE", "DEVICE_RECORD":
		x.Collect.Reload()
		if typ != "SETTINGS" {
			return
		}
	case "CATALOG", "CONFIG_ITEM", "POLICY", "REVOCATION":
	default:
		return
	}
	x.pushEgress()
}

// pushEgress sends the egress rules to mmp-egress; when that fails it retries every egressRetryEvery until it
// succeeds, so revoked rules don't stay in force in a running mmp-egress (new registrations push first and fail
// closed on their own).
func (x *Executor) pushEgress() {
	if x.EgressControl == "" {
		return
	}
	// The retry flag changes only under egressMu, with the push: a push that fails while a retry loop is pending
	// leaves the work to that loop, whose next attempt comes after it and reads the newer state.
	x.egressMu.Lock()
	defer x.egressMu.Unlock()
	err := x.pushEgressLocked(x.EgressControl)
	if err == nil {
		return
	}
	x.Log.Printf("egress rules: %v (retrying every %s)", err, egressRetryEvery)
	if !x.egressRetry.CompareAndSwap(false, true) {
		return
	}
	ctl, every, left := x.EgressControl, egressRetryEvery, egressRetryMax
	var retry func()
	retry = func() {
		x.egressMu.Lock()
		defer x.egressMu.Unlock()
		if err := x.pushEgressLocked(ctl); err != nil {
			if left--; left > 0 {
				time.AfterFunc(every, retry)
				return
			}
			x.Log.Printf("egress rules: still not pushed after %d retries: %v", egressRetryMax, err)
		} else {
			x.Log.Printf("egress rules: pushed after a retry")
		}
		x.egressRetry.Store(false)
	}
	time.AfterFunc(every, retry)
}

// New opens the state and the key and builds the parts (5.1 steps 1–3).
func New(stateDir, keyPath string, tf *trust.File, runner run.Runner, logger *log.Logger) (*Executor, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	key, err := sign.LoadOrCreate(keyPath, tf.InstallationID)
	if err != nil {
		return nil, err
	}
	return NewWithKey(stateDir, key, tf, runner, logger)
}

// NewWithKey is New with an executor key loaded by the caller (Windows: es256 in the TPM, LLD Client 2.2).
func NewWithKey(stateDir string, key *sign.Key, tf *trust.File, runner run.Runner, logger *log.Logger) (*Executor, error) {
	st, err := store.Open(stateDir)
	if err != nil {
		return nil, err
	}
	_, osVersion := platform.OSRelease()
	x := &Executor{Store: st, Key: key, Trust: tf, Log: logger, Now: platform.Now, Boot: stableBoot(st.DB, platform.Boot), Dir: stateDir}
	x.Install = &install.Installer{Store: st, InstallationID: tf.InstallationID, TrustRoots: tf.TrustRootKeyIDs,
		ExecutorKey: key.Public(), Now: func() int64 { return x.Now() }}
	x.Jobs = &jobs.Engine{Store: st, Key: key, Runner: runner, InstallationID: tf.InstallationID, OSVersion: osVersion,
		ClientSecurityVersion: SecurityLevel(), Now: func() int64 { return x.Now() }, Boot: func() payload.Boot { return x.Boot() }, Log: logger,
		UpdateFailed: func() bool { return update.Failed(stateDir) }}
	x.Install.OnRevoked = x.Jobs.RefuseRevoked
	x.Install.OnApplied = x.applied
	x.Collect = &collect.Collector{Store: st, Key: key, Now: func() int64 { return x.Now() }, Boot: func() payload.Boot { return x.Boot() }, Log: logger,
		LogReader: logs.Default()}
	x.Jobs.AfterBuiltin = func(action string) {
		if action == "wua.install" {
			x.Collect.InventoryNow()
		}
	}
	return x, nil
}

// Start recovers the journal (5.1 step 4) and starts the scheduler; the IPC server is the caller's.
func (x *Executor) Start(ctx context.Context) error {
	// Contracting migrations only while no update waits for confirmation (5.7, R137).
	if s, _ := update.Load(x.Dir); s == nil || s.Final() {
		if err := x.Store.Contract(); err != nil {
			return err
		}
	}
	if err := x.Jobs.Recover(ctx); err != nil {
		return err
	}
	go x.Jobs.Run(ctx)
	if x.EgressControl != "" { // mmp-egress may start after us: Fetch pushes again before each registration
		if err := x.PushEgressRules(x.EgressControl); err != nil {
			x.Log.Printf("egress rules at start: %v", err)
		}
	}
	if !x.NoCollectors {
		go x.Collect.Run(ctx) // after recovery: R165's new-boot collection (5.1 step 7)
	}
	return nil
}

// Handle answers one IPC op (Common 11).
func (x *Executor) Handle(ctx context.Context, op string, body json.RawMessage) (any, error) {
	switch op {
	case ipc.OpInstallObject:
		var req ipc.InstallObjectReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		resp, err := x.Install.Install(ctx, req.Envelope)
		if resp == nil {
			return nil, err
		}
		if err != nil {
			x.Log.Printf("install_object refused: %v", err)
		}
		x.Jobs.Wake()
		return resp, nil
	case ipc.OpSubmitJob:
		var req ipc.SubmitJobReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return x.Jobs.Submit(ctx, &req)
	case ipc.OpGetHeldObjects:
		var req ipc.GetHeldObjectsReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return store.HeldObjects(x.Store.DB, req.Cursor, req.MaxBytes)
	case ipc.OpGetOutbox:
		var req ipc.GetOutboxReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return outbox.Get(x.Store.DB, req.SinceSeq, req.MaxItems, req.MaxBytes, x.Now())
	case ipc.OpAckOutbox:
		var req ipc.AckOutboxReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		resp := &ipc.AckOutboxResp{}
		err := x.Store.Tx(ctx, func(tx *sql.Tx) error {
			var err error
			resp.Deleted, err = outbox.Ack(tx, req.IDs)
			return err
		})
		return resp, err
	case ipc.OpRejectOutbox:
		var req ipc.RejectOutboxReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		resp := &ipc.RejectOutboxResp{}
		err := x.Store.Tx(ctx, func(tx *sql.Tx) error {
			var err error
			if resp.DeadLettered, err = outbox.Reject(tx, req.IDs, req.Error, x.Now()); err != nil {
				return err
			}
			var dead int64
			tx.QueryRow("SELECT COUNT(*) FROM outbox WHERE state = 'dead'").Scan(&dead)
			return store.SetWarning(tx, "W_OUTBOX_REJECTED", dead > 0)
		})
		return resp, err
	case ipc.OpStatus:
		// The agent's status call is the IPC round trip that confirms an update to this version (8.9 step 6).
		x.confirmUpdate()
		var req ipc.StatusReq
		if len(body) > 0 && decode(body, &req) == nil && req.AgentKey != "" {
			x.agentKeyMu.Lock()
			x.agentKey = req.AgentKey
			x.agentKeyMu.Unlock()
		}
		return x.Status(ctx)
	case ipc.OpAgentKeyCreate: // N173: Windows only
		return x.agentKeyCreate(ctx)
	case ipc.OpAgentKeyDelete:
		var req ipc.AgentKeyDeleteReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return struct{}{}, x.agentKeyDelete(ctx, req.Name)
	case ipc.OpAuthorizeArtifact:
		var req ipc.AuthorizeArtifactReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return x.AuthorizeArtifact(&req)
	case ipc.OpProvideArtifact:
		var req ipc.ProvideArtifactReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		resp, err := x.ProvideArtifact(&req)
		if err == nil && resp.Accepted {
			x.Jobs.Wake()
		}
		return resp, err
	case ipc.OpVersions:
		return x.Versions()
	case ipc.OpExecutorKey: // enrollment (LLD Client 3): before any DEVICE_RECORD
		return x.Key.Public(), nil
	case ipc.OpEnrollProof: // enrollment (Common 10.1, review finding #3)
		var req ipc.EnrollProofReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		return x.EnrollProof(&req)
	case ipc.OpCancelJob:
		var req ipc.CancelJobReq
		if err := decode(body, &req); err != nil {
			return nil, err
		}
		resp, err := x.Jobs.Cancel(ctx, req.Envelope)
		var cr *jobs.CancelRefused
		if errors.As(err, &cr) {
			x.Log.Printf("cancel_job refused: %v", err)
			return nil, &ipcsrv.OpError{Code: string(cr.Code)}
		}
		return resp, err
	}
	return nil, &ipcsrv.OpError{Code: "E_UNKNOWN_OP"}
}

func decode(b json.RawMessage, out any) error {
	if err := canon.Decode(b, out); err != nil {
		return &ipcsrv.OpError{Code: "E_SCHEMA"}
	}
	return nil
}

// Versions is the versions op.
func (x *Executor) Versions() (*ipc.VersionsResp, error) {
	h, err := store.Held(x.Store.DB)
	if err != nil {
		return nil, err
	}
	resp := &ipc.VersionsResp{Held: h, ServerTLSCAs: []payload.TLSCA{}}
	if p, err := store.Policy(x.Store.DB); err != nil {
		return nil, err
	} else if p != nil {
		resp.ServerTLSCAs = p.ServerTLSCAs
	}
	_, gen, after, err := install.Missing(x.Store.DB)
	resp.CatalogPending, resp.CatalogAfter = gen, after
	return resp, err
}

// IPCRejected records W_IPC_REJECTED.
func (x *Executor) IPCRejected() {
	x.Store.Tx(context.Background(), func(tx *sql.Tx) error { return store.SetWarning(tx, "W_IPC_REJECTED", true) })
}

// Status builds and signs a fresh STATUS (5.8, Common 5.13); it isn't stored in the outbox.
func (x *Executor) Status(ctx context.Context) (json.RawMessage, error) {
	var env []byte
	err := x.Store.Tx(ctx, func(tx *sql.Tx) error {
		dev, err := store.Meta(tx, "device_id")
		if err != nil {
			return err
		}
		if dev == "" {
			return &ipcsrv.OpError{Code: "E_DEVICE"} // no DEVICE_RECORD yet: nothing to report as whom
		}
		seq, err := store.NextSeq(tx, "seq_status")
		if err != nil {
			return err
		}
		held, err := store.Held(tx)
		if err != nil {
			return err
		}
		ids, count, err := jobs.Queued(tx, 1000)
		if err != nil {
			return err
		}
		items, bytes, rejected, err := outbox.Stats(tx)
		if err != nil {
			return err
		}
		droppedLogs, _ := store.MetaInt(tx, "logs_dropped_total")
		hw, _ := store.MetaInt(tx, "time_high_water")
		warnings, err := store.Warnings(tx)
		if err != nil {
			return err
		}
		now := x.Now()
		pol, _ := store.Policy(tx)
		if pol != nil && now < hw-pol.Time.ToleranceS {
			warnings = append(warnings, "W_CLOCK_ROLLBACK")
		}
		if update.Failed(x.Dir) {
			warnings = append(warnings, "W_UPDATE_FAILED") // D10, LLD Client 8.9 step 6
		}
		ok, reasons := x.Jobs.Runner.Available()
		var isoReasons []string
		if !ok {
			warnings = append(warnings, "W_ISOLATION_UNAVAILABLE")
			isoReasons = reasons
		}
		missing, _, _, err := install.Missing(tx)
		if err != nil {
			return err
		}
		intake, err := store.IntakeRejected(tx, now)
		if err != nil {
			return err
		}
		s := payload.Status{DeviceID: dev, Seq: seq, ClientVersion: Version, IntakeRejected: intake,
			ExecutorKey:  payload.StatusKey{KeyID: x.Key.Public().KeyID, Alg: x.Key.Public().Alg},
			Outbox:       payload.OutboxStats{Items: items, Bytes: bytes, Rejected: rejected, DroppedLogs: droppedLogs},
			QueuedJobs:   payload.QueuedJobs{Count: count, IDs: ids, Truncated: count > int64(len(ids))},
			ExecutorTime: now, TimeSync: platform.TimeSync(), Held: held, TimeHighWater: hw, IsolationOK: ok,
			Boot: x.Boot(), Warnings: dedupe(warnings), IsolationReasons: isoReasons, CatalogMissing: missing,
			KeyStorage: x.keyStorage(tx), // N149/N173: from the executor's own record of the agent keys it created
		}
		env, err = x.Key.Sign("STATUS", s)
		return err
	})
	if err != nil {
		var oe *ipcsrv.OpError
		if errors.As(err, &oe) {
			return nil, err
		}
		return nil, err
	}
	return env, nil
}

func dedupe(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, w := range in {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// RebootSettings is the held SETTINGS.reboot (nil when none is held; system.reboot, N223).
func (x *Executor) RebootSettings() *payload.RebootSettings {
	s, err := store.ValidSettings(x.Store.DB)
	if err != nil || s == nil {
		return nil
	}
	return s.Reboot
}

// RequiredServices are SETTINGS.reboot.required_services, or the MMP services when SETTINGS don't name any.
func (x *Executor) RequiredServices(def []string) []string {
	if r := x.RebootSettings(); r != nil && len(r.RequiredServices) > 0 {
		return r.RequiredServices
	}
	return def
}

// UpdateSource is SETTINGS.update_source ("respect" when none is held; N188).
func (x *Executor) UpdateSource() string {
	if s, err := store.ValidSettings(x.Store.DB); err == nil && s != nil && s.UpdateSource != "" {
		return s.UpdateSource
	}
	return "respect"
}

// keyStorage is STATUS.key_storage (Common 5.13, N149): tpm only when the agent's current TLS key (the public key it
// gave in its last status call) is one this executor created in the TPM (agent_keys, N173); software otherwise, also
// for the 0600 key file of Linux agents and of Windows agents not renewed since slice 12.
func (x *Executor) keyStorage(q store.Q) string {
	x.agentKeyMu.Lock()
	k := x.agentKey
	x.agentKeyMu.Unlock()
	if k == "" {
		return "software"
	}
	var s string
	if err := q.QueryRow("SELECT storage FROM agent_keys WHERE spki = ?", k).Scan(&s); err != nil || s != "tpm" {
		return "software"
	}
	return "tpm"
}
