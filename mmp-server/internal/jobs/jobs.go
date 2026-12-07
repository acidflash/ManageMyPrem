// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package jobs creates and signs jobs (LLD Server 7.2) and moves them through the state machine of 7.1. Slice 1
// reaches ready → delivered → queued → finished/failed (and the other final RESULT states), expired before
// delivery, and lost (R237). Slice 2b adds approval mode: jobs that need an approval wait in awaiting_approval
// (single jobs, or batches sealed with a Merkle root, 7.3) until package approvals moves them to ready, and lapse
// when nobody approves them in time. Slice 10 adds standing mode: a job under an active standing approval (7.6) is
// ready at once; its quota is checked against the jobs already created for the device and UTC day. Cancellation
// comes later.
package jobs

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mmp/common/authz"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/merkle"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/standing"
	"mmp/common/window"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/keys"
	"mmp/server/internal/standingstore"
)

// Final states of a job (7.1, HLD R234).
var terminal = map[string]bool{"finished": true, "failed": true, "interrupted": true, "refused": true, "expired": true,
	"cancelled": true, "lost": true, "rejected": true, "lapsed": true, "unknown": true}

func rank(state string) int {
	switch state {
	case "draft", "awaiting_approval":
		return 0
	case "ready":
		return 1
	case "delivered":
		return 2
	case "queued", "cancel_pending":
		return 3
	}
	return 4
}

// Terminal reports whether a job state is final.
func Terminal(state string) bool { return terminal[state] }

// Request is a job creation request (one device; CreateBatch for several).
type Request struct {
	DeviceID   string
	TaskDigest string
	Params     map[string]any
	NotBefore  int64 // 0 = now
	ValidityS  int64 // not_after − not_before; 0 = 3600
	CreatedBy  string
	Origin     string // user / schedule / rollout / ai; default user
	OriginRef  string // default: a new request ID
	// OutsideWindow asks for the "outside window" option (D25): approval mode, and the approval must carry
	// outside_window true.
	OutsideWindow bool
	// StandingID runs the job under that active standing approval (mode standing, 7.6).
	StandingID string
	// AfterJob makes the executor start this job only after that one finished on the device (N232).
	AfterJob *payload.AfterJob
	// Label is optional display text (at most MaxLabel characters, one line). It is stored next to the job and the
	// batch and is in no signed object: the device and mmp-approve never see it.
	Label string
}

// MaxLabel is the longest job or batch label, in characters.
const MaxLabel = 120

// CleanLabel trims a label and refuses one that is too long or holds control characters.
func CleanLabel(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxLabel {
		return "", fmt.Errorf("jobs: a label has at most %d characters", MaxLabel)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return "", errors.New("jobs: a label is one line of plain text")
		}
	}
	return s, nil
}

func nullLabel(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// Creator creates jobs.
type Creator struct {
	DB             *sql.DB
	Signer         keys.Signer
	InstallationID string
	Now            func() time.Time
}

// RefusedError is a pre-check refusal (7.2 step 2): the server doesn't create a job the executor would refuse.
type RefusedError struct {
	Code refusal.Code
	Err  error
}

func (e *RefusedError) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }

func (c *Creator) defaults(r *Request, now int64) {
	if r.NotBefore == 0 {
		r.NotBefore = now
	}
	if r.ValidityS == 0 {
		r.ValidityS = 3600
	}
	if r.Origin == "" {
		r.Origin = "user"
	}
	if r.OriginRef == "" {
		r.OriginRef = "request:" + ids.NewUUIDv7()
	}
	if r.Params == nil {
		r.Params = map[string]any{}
	}
}

type built struct {
	heldFor  string // N222: not delivered until the engine releases it (no longer set since N234; old rows only)
	follows  string // N232: the job ID of the first job this follow-up names in after_job
	job      payload.Job
	raw      []byte
	digest   string
	timeoutS int64
	risk     risk.Level
	mode     string
}

// build signs one job and pre-checks it with the executor's pipeline (7.2 steps 2-4). mode "" picks it from the
// need (7.2 step 3): approval when the task needs one on this device or the outside-window option is asked for,
// else none.
func (c *Creator) build(ctx context.Context, r Request, mode, batchID string, now int64) (*built, error) {
	st, task, err := State(ctx, c.DB, c.InstallationID, r.DeviceID)
	if err != nil {
		return nil, err
	}
	td, ok := task(r.TaskDigest)
	if !ok {
		return nil, &RefusedError{refusal.TaskUnknown, errors.New("task digest not imported")}
	}
	var tp payload.Task
	if err := db.PayloadOf(td.Envelope, &tp); err != nil {
		return nil, err
	}
	var standingEnv []byte
	if r.StandingID != "" {
		if r.OutsideWindow || batchID != "" {
			return nil, &RefusedError{refusal.StandingNoMatch, errors.New("a standing-mode job is never outside its windows nor in a batch (D25)")}
		}
		sr, err := standingstore.Active(ctx, c.DB, r.StandingID)
		if err != nil {
			var re *standingstore.RefusedError
			if errors.As(err, &re) {
				return nil, &RefusedError{re.Code, re.Err}
			}
			return nil, err
		}
		used, err := standingstore.Used(ctx, c.DB, r.StandingID, r.DeviceID, r.NotBefore)
		if err != nil {
			return nil, err
		}
		if used >= sr.SA.MaxJobsPerDevicePerDay {
			return nil, &RefusedError{refusal.StandingQuota, fmt.Errorf("%d of %d jobs already created for this device on %s", used,
				sr.SA.MaxJobsPerDevicePerDay, standing.Day(r.NotBefore))}
		}
		mode, standingEnv = "standing", sr.Envelope
		st.StandingRevoked = func(id string) bool {
			var n int
			c.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE kind = 'standing_id' AND ref = ?", id).Scan(&n)
			return n > 0
		}
	}
	eff, need, code, err := authz.Need(st, r.TaskDigest)
	if mode == "" {
		if code != refusal.OK {
			return nil, &RefusedError{code, err}
		}
		mode = "none"
		if need == "approval" || r.OutsideWindow {
			mode = "approval"
		}
	}
	// N297: a change/privileged job that must start in a maintenance window. A user's job (GUI, admin API,
	// mmp-admin) gets a validity that reaches the next window (window.Plan, within max_validity_s and, for approval
	// mode, approval_max_age_s, D31); every job must fit when created (E_NO_WINDOW), so none is created that its
	// executor would refuse with E_START_MARGIN. Rollouts and schedules plan their own windows.
	if code == refusal.OK {
		spec, err := windowSpec(ctx, c.DB, st, &tp, eff, r.OutsideWindow)
		if err != nil {
			return nil, err
		}
		if spec.Applies {
			if r.Origin == "user" {
				latest := now + spec.Limits.MaxAdvanceS
				if max := st.Policy.ApprovalRules.ApprovalMaxAgeS; mode == "approval" && max > 0 {
					latest = min(latest, now+max)
				}
				nb, na, err := window.Plan(spec.Windows, r.NotBefore, r.ValidityS, spec.Margin, spec.Limits.MaxValidity(string(eff)), latest)
				if err != nil {
					return nil, &RefusedError{refusal.NoWindow, fmt.Errorf("no maintenance window of device %s with %d s start margin opens by %s (max_advance_s%s): %v",
						r.DeviceID, spec.Margin, time.Unix(latest, 0).UTC().Format("2006-01-02 15:04 UTC"), map[bool]string{true: ", approval_max_age_s", false: ""}[mode == "approval"], err)}
				}
				r.NotBefore, r.ValidityS = nb, na-nb
			}
			ws := WindowStatus{JobID: "(new)", DeviceID: r.DeviceID}
			spec.status(&ws, now, r.NotBefore, r.NotBefore+r.ValidityS)
			if !ws.Fits {
				return nil, NoWindowError(&ws)
			}
		}
	}
	job := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: r.DeviceID, TaskDigest: r.TaskDigest, Params: r.Params,
		IssuedAt: now, NotBefore: r.NotBefore, NotAfter: r.NotBefore + r.ValidityS, PolicyVersion: st.Policy.PolicyVersion,
		Authorization: payload.Authorization{Mode: mode, BatchID: batchID, StandingID: r.StandingID}, AfterJob: r.AfterJob}
	if mode == "approval" {
		// D31: approval-mode jobs aren't created further ahead than an approval can live.
		if max := st.Policy.ApprovalRules.ApprovalMaxAgeS; max > 0 && job.NotBefore > now+max {
			return nil, &RefusedError{refusal.ApprovalExpired, errors.New("not_before beyond approval_max_age_s: plan it with a standing approval")}
		}
	}
	env, err := envelope.New("JOB", 1, c.InstallationID, job)
	if err != nil {
		return nil, err
	}
	if err := c.Signer.SignEnvelope(env); err != nil {
		return nil, err
	}
	raw, err := env.JSON()
	if err != nil {
		return nil, err
	}
	// 7.2 step 2: the executor's own pipeline, against the server's view of the device; approvals don't exist yet.
	d, code, err := authz.AuthorizeJob(authz.Intake, raw, authz.Auth{Deferred: true, Standing: standingEnv}, st, now)
	if code != refusal.OK {
		return nil, &RefusedError{code, err}
	}
	return &built{job: job, raw: raw, digest: d.JobDigest, timeoutS: tp.TimeoutS, risk: d.Risk, mode: mode}, nil
}

func (c *Creator) insert(ctx context.Context, tx *sql.Tx, b *built, r Request, state string) error {
	params, _ := canon.Marshal(r.Params)
	var batch sql.NullString
	if b.job.Authorization.BatchID != "" {
		batch = sql.NullString{String: b.job.Authorization.BatchID, Valid: true}
	}
	held := sql.NullString{String: b.heldFor, Valid: b.heldFor != ""}
	sid := sql.NullString{String: b.job.Authorization.StandingID, Valid: b.job.Authorization.StandingID != ""}
	_, err := tx.ExecContext(ctx, `INSERT INTO jobs (job_id, device_id, task_digest, params, mode, batch_id, standing_id, not_before, not_after,
		timeout_s, state, digest, envelope, origin, origin_ref, created_by, created_at, outside_window, held_for_job, label)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(6), ?, ?, ?)`,
		b.job.JobID, b.job.DeviceID, b.job.TaskDigest, string(params), b.mode, batch, sid, b.job.NotBefore, b.job.NotAfter, b.timeoutS,
		state, b.digest, b.raw, r.Origin, r.OriginRef, r.CreatedBy, r.OutsideWindow, held, nullLabel(r.Label))
	if err != nil {
		return err
	}
	data := map[string]any{"device_id": b.job.DeviceID,
		"task_digest": b.job.TaskDigest, "digest": b.digest, "state": state, "mode": b.mode, "risk": string(b.risk),
		"batch_id": b.job.Authorization.BatchID, "standing_id": b.job.Authorization.StandingID, "outside_window": r.OutsideWindow,
		"held_for_job": b.heldFor}
	if r.Label != "" {
		data["label"] = r.Label // display text only, in no signed object
	}
	if err := audit.Append(ctx, tx, r.CreatedBy, "job.create", b.job.JobID, data); err != nil {
		return err
	}
	if state == "ready" {
		return db.Change(ctx, tx, b.job.DeviceID, "job")
	}
	return nil
}

// Create builds, signs, pre-checks and stores one job: ready in mode none, awaiting_approval in mode approval
// (7.1, 7.2). It returns the job ID, its digest and its state.
func (c *Creator) Create(ctx context.Context, r Request) (string, string, error) {
	id, digest, _, err := c.CreateWithState(ctx, r)
	return id, digest, err
}

// CreateWithState is Create, also returning the state the job was stored in.
func (c *Creator) CreateWithState(ctx context.Context, r Request) (string, string, string, error) {
	var id, digest, state string
	err := db.Tx(ctx, c.DB, func(tx *sql.Tx) error {
		var err error
		id, digest, state, err = c.CreateTx(ctx, tx, r)
		return err
	})
	return id, digest, state, err
}

// CreateTx is CreateWithState in the caller's transaction (the rollout engine, 9.2).
func (c *Creator) CreateTx(ctx context.Context, tx *sql.Tx, r Request) (string, string, string, error) {
	// slice 2b: the admin API checks rbac.Allowed (8.2) before it calls this; mmp-admin is the local administrator.
	now := c.Now().Unix()
	c.defaults(&r, now)
	b, err := c.build(ctx, r, "", "", now)
	if err != nil {
		return "", "", "", err
	}
	state := "ready"
	if b.mode == "approval" {
		state = "awaiting_approval"
	}
	if err := c.insert(ctx, tx, b, r, state); err != nil {
		return "", "", "", err
	}
	return b.job.JobID, b.digest, state, nil
}

// BatchRequest creates one approval-mode job per device for the same task and parameters (7.3).
type BatchRequest struct {
	Request
	DeviceIDs []string
	// Plan, when set, gives each device's not_before and validity (the rollout engine's window planning, D25).
	Plan func(deviceID string) (notBefore, validityS int64, err error)
	// Skip, when set, is asked about a device whose job can't be built or planned; true leaves the device out of the
	// batch (the rollout engine marks it bad), false fails the batch.
	Skip func(deviceID string, err error) bool
	// Then, when set, adds a second job per device to the same batch (N222: a system.reboot after a wua.install). It
	// is approved with the batch and names the first job in its signed after_job (N232): the executor starts it only
	// after the first one finished there (a wua.install with outcome ok), and refuses it with E_AFTER_JOB otherwise.
	Then *FollowUp
}

// FollowUp is the second job of each device in a batch (N222).
type FollowUp struct {
	TaskDigest string
	Params     map[string]any
	// OriginRef is the second job's origin_ref: one job per device and origin_ref (uq_origin).
	OriginRef string
	// Validity gives the second job's not_after − not_before from the first one's: it starts only after the first
	// one finished. Nil: the same validity.
	Validity func(deviceID string, first int64) int64
}

// Batch is a sealed batch.
type Batch struct {
	ID, Root string
	Count    int
	JobIDs   []string          // in leaf order
	Devices  map[string]string // device ID → job ID
	Then     map[string]string // device ID → follow-up job ID (N222)
}

// CreateBatch builds the jobs, seals the batch with merkle.Build (leaves ordered by job_id, D14), stores the batch,
// its jobs (awaiting_approval) and one proof per job, all in one transaction. At most 10,000 jobs (Common 13).
func (c *Creator) CreateBatch(ctx context.Context, r BatchRequest) (*Batch, error) {
	var out *Batch
	err := db.Tx(ctx, c.DB, func(tx *sql.Tx) error {
		var err error
		out, err = c.CreateBatchTx(ctx, tx, r)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ErrEmptyBatch: every device of a batch was skipped.
var ErrEmptyBatch = errors.New("jobs: no device left in the batch")

// CreateBatchTx is CreateBatch in the caller's transaction. Origin and OriginRef are kept when set (a rollout ring:
// rollout, rollout:<id>:ring:<n>), otherwise user and batch:<batch_id>.
func (c *Creator) CreateBatchTx(ctx context.Context, tx *sql.Tx, r BatchRequest) (*Batch, error) {
	if len(r.DeviceIDs) == 0 || len(r.DeviceIDs) > merkle.MaxLeaves {
		return nil, fmt.Errorf("jobs: a batch has 1 to %d devices", merkle.MaxLeaves)
	}
	now := c.Now().Unix()
	batchID := ids.NewUUIDv7()
	if r.Origin == "" {
		r.Origin, r.OriginRef = "user", "batch:"+batchID
	}
	c.defaults(&r.Request, now)
	var bs []*built
	var rqs []Request
	var leaves []merkle.Job
	for _, dev := range r.DeviceIDs {
		rq := r.Request
		rq.DeviceID = dev
		var err error
		if r.Plan != nil {
			rq.NotBefore, rq.ValidityS, err = r.Plan(dev)
		}
		var b, b2 *built
		if err == nil {
			b, err = c.build(ctx, rq, "approval", batchID, now)
		}
		rq2 := rq
		if err == nil && r.Then != nil {
			rq2.TaskDigest, rq2.Params, rq2.OriginRef = r.Then.TaskDigest, r.Then.Params, r.Then.OriginRef
			if r.Then.Validity != nil {
				rq2.ValidityS = r.Then.Validity(dev, rq.ValidityS)
			}
			if rq2.Params == nil {
				rq2.Params = map[string]any{}
			}
			// N232/N234: the order is in the signed job: the executor starts it only after the first job finished
			// there. It is delivered with the batch; the server no longer holds it.
			rq2.AfterJob = &payload.AfterJob{JobID: b.job.JobID, JobDigest: b.digest}
			if b2, err = c.build(ctx, rq2, "approval", batchID, now); err == nil {
				b2.follows = b.job.JobID
			}
		}
		if err != nil {
			if r.Skip != nil && r.Skip(dev, err) {
				continue
			}
			return nil, fmt.Errorf("device %s: %w", dev, err)
		}
		bs = append(bs, b)
		rqs = append(rqs, rq)
		leaves = append(leaves, merkle.Job{ID: b.job.JobID, Digest: b.digest})
		if b2 != nil {
			bs = append(bs, b2)
			rqs = append(rqs, rq2)
			leaves = append(leaves, merkle.Job{ID: b2.job.JobID, Digest: b2.digest})
		}
	}
	if len(bs) == 0 {
		return nil, ErrEmptyBatch
	}
	if len(leaves) > merkle.MaxLeaves {
		return nil, fmt.Errorf("jobs: a batch has at most %d jobs", merkle.MaxLeaves)
	}
	mb, err := merkle.Build(leaves)
	if err != nil {
		return nil, err
	}
	params, _ := canon.Marshal(r.Params)
	ph := sha256.Sum256(params)
	out := &Batch{ID: batchID, Root: mb.Root, Count: len(bs), JobIDs: mb.Order, Devices: map[string]string{}, Then: map[string]string{}}
	if _, err := tx.ExecContext(ctx, `INSERT INTO batches (batch_id, task_digest, params_hash, count, root, state, requested_by,
		outside_window, created_at, label) VALUES (?, ?, ?, ?, ?, 'awaiting_approval', ?, ?, NOW(6), ?)`, batchID, r.TaskDigest,
		ids.FormatDigest(ph[:]), len(bs), mb.Root, r.CreatedBy, r.OutsideWindow, nullLabel(r.Label)); err != nil {
		return nil, err
	}
	for i, b := range bs {
		if err := c.insert(ctx, tx, b, rqs[i], "awaiting_approval"); err != nil {
			return nil, err
		}
		if b.follows != "" {
			out.Then[b.job.DeviceID] = b.job.JobID
		} else {
			out.Devices[b.job.DeviceID] = b.job.JobID
		}
	}
	for i, id := range mb.Order {
		pb, _ := json.Marshal(mb.ProofFor(i))
		if _, err := tx.ExecContext(ctx, "INSERT INTO batch_proofs (job_id, batch_id, idx, proof) VALUES (?, ?, ?, ?)", id, batchID, i, string(pb)); err != nil {
			return nil, err
		}
	}
	bdata := map[string]any{"root": mb.Root, "count": len(bs), "task_digest": r.TaskDigest, "origin_ref": r.OriginRef}
	if r.Label != "" {
		bdata["label"] = r.Label
	}
	if err := audit.Append(ctx, tx, r.CreatedBy, "batch.create", batchID, bdata); err != nil {
		return nil, err
	}
	return out, nil
}

// State is the server's view of a device as authz.State (7.2): current policy and baseline, the device's classes and
// signed OS family, the latest catalog's active set; no journal; isolation is the executor's to decide.
func State(ctx context.Context, q db.Querier, installation, deviceID string) (authz.State, func(string) (authz.TaskEntry, bool), error) {
	var st authz.State
	dev, err := db.GetDevice(ctx, q, deviceID)
	if err != nil {
		return st, nil, err
	}
	if dev.State != "active" || dev.RecordVersion == 0 {
		return st, nil, &RefusedError{refusal.Device, fmt.Errorf("device %s is %s (record version %d)", deviceID, dev.State, dev.RecordVersion)}
	}
	pol, err := db.CurrentPolicy(ctx, q)
	if err != nil || pol == nil {
		return st, nil, fmt.Errorf("jobs: no policy: %v", err)
	}
	bl, err := db.CurrentBaseline(ctx, q)
	if err != nil {
		return st, nil, err
	}
	gen, _, err := db.Latest(ctx, q, "CATALOG")
	if err != nil {
		return st, nil, err
	}
	task := func(digest string) (authz.TaskEntry, bool) {
		var env []byte
		var active, revoked int
		err := q.QueryRowContext(ctx, `SELECT i.envelope,
			(SELECT COUNT(*) FROM catalog_active a WHERE a.generation = ? AND a.digest = i.digest),
			(SELECT COUNT(*) FROM revoked r WHERE (r.kind = 'task_digest' AND r.ref = i.digest) OR (r.kind = 'task_id' AND r.ref = i.item_id))
			FROM catalog_items i WHERE i.digest = ? AND i.kind = 'TASK'`, gen, digest).Scan(&env, &active, &revoked)
		if err != nil {
			return authz.TaskEntry{}, false
		}
		return authz.TaskEntry{Envelope: env, Active: active > 0, Revoked: revoked > 0}, true
	}
	st = authz.State{InstallationID: installation, DeviceID: dev.ID, OSFamily: dev.OSFamily, Classes: dev.Classes,
		Policy: pol, Baseline: bl, Task: task,
		Journal:     func(string) (authz.JournalEntry, bool) { return authz.JournalEntry{}, false },
		RiskHistory: func(string) risk.Level { return "" },
		// The device's clock, client security version and isolation are the executor's to check.
		ClientSecurityVersion: pol.MinClientSecurityVersion,
		CanRun:                func(*payload.Task) (refusal.Code, error) { return refusal.OK, nil },
	}
	return st, task, nil
}

// ParseParams turns name=value arguments into typed parameters by the task's specs (5.4.1): int, bool, string, and
// string_list as comma-separated items.
func ParseParams(specs map[string]payload.ParamSpec, kv []string) (map[string]any, error) {
	out := map[string]any{}
	for _, a := range kv {
		k, v, ok := strings.Cut(a, "=")
		spec, known := specs[k]
		if !ok || !known {
			return nil, fmt.Errorf("parameter %q: unknown or not name=value", a)
		}
		switch spec.Type {
		case "int":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parameter %s: %w", k, err)
			}
			out[k] = n
		case "bool":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("parameter %s: %w", k, err)
			}
			out[k] = b
		case "string_list":
			if v == "" {
				out[k] = []string{}
			} else {
				out[k] = strings.Split(v, ",")
			}
		default:
			out[k] = v
		}
	}
	return out, nil
}

// MarkDelivered records a delivery (5.5 step 5, D2): ready → delivered, last_delivered_at, delivery_count + 1.
func MarkDelivered(ctx context.Context, tx *sql.Tx, jobIDs []string, now int64) error {
	for _, id := range jobIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state = IF(state = 'ready', 'delivered', state),
			last_delivered_at = ?, delivery_count = delivery_count + 1 WHERE job_id = ?`, now, id); err != nil {
			return err
		}
	}
	return nil
}

// Advance moves a job to the state a RESULT reports, never backwards (5.6, 7.1). A job already final (lost
// included) keeps its state: a late final RESULT is stored and shown but doesn't change it (R237).
func Advance(ctx context.Context, tx *sql.Tx, jobID, to, refusalCode, actor string) (bool, error) {
	var cur string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ? FOR UPDATE", jobID).Scan(&cur); err != nil {
		return false, err
	}
	if Terminal(cur) || rank(to) <= rank(cur) {
		return false, nil
	}
	rc := sql.NullString{String: refusalCode, Valid: refusalCode != ""}
	if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = ?, refusal_code = COALESCE(?, refusal_code) WHERE job_id = ?", to, rc, jobID); err != nil {
		return false, err
	}
	return true, audit.Append(ctx, tx, actor, "job.state", jobID, map[string]any{"from": cur, "to": to, "refusal_code": refusalCode})
}

// Sweep expires undelivered jobs past not_after and marks jobs lost (7.1, HLD R237): delivered without queued or
// a final RESULT by not_after + tol + 1 h; queued without a final RESULT by not_after + tol + timeout_s + 1 h.
// cancel_pending follows the queued rule (7.7, N296); slice 7: lease fencing (2.2) and the alert of 10.
func Sweep(ctx context.Context, d *sql.DB, now int64) (int, error) {
	pol, err := db.CurrentPolicy(ctx, d)
	if err != nil || pol == nil {
		return 0, err
	}
	tol := pol.Time.ToleranceS
	maxAge := pol.ApprovalRules.ApprovalMaxAgeS
	n := 0
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT job_id, state FROM jobs WHERE
			(state = 'awaiting_approval' AND ? > LEAST(not_after, not_before + ?)) OR
			(state = 'ready' AND ? > not_after) OR
			(state = 'delivered' AND ? > not_after + ? + 3600) OR
			(state IN ('queued', 'cancel_pending') AND ? > not_after + ? + timeout_s + 3600) FOR UPDATE`, now, maxAge, now, now, tol, now, tol)
		if err != nil {
			return err
		}
		type change struct{ id, from string }
		var cs []change
		for rows.Next() {
			var c change
			if err := rows.Scan(&c.id, &c.from); err != nil {
				rows.Close()
				return err
			}
			cs = append(cs, c)
		}
		rows.Close()
		for _, c := range cs {
			to := "lost"
			switch c.from {
			case "ready":
				to = "expired"
			case "awaiting_approval":
				to = "lapsed" // 7.1: approvals not collected in time
			}
			if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = ? WHERE job_id = ? AND state = ?", to, c.id, c.from); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, "sweep", "job.state", c.id, map[string]any{"from": c.from, "to": to}); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
