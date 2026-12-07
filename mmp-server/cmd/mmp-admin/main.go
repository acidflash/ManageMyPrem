// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// mmp-admin is the server-side admin CLI (LLD Server 2.1), slice 1 and 2a subset:
//
//	mmp-admin new-id                                          prints a new UUIDv7 (e.g. the installation ID)
//	mmp-admin keys new-job-key --out FILE [--policy-entry FILE]
//	mmp-admin export policy|baseline|task|catalog|revocation|checkpoint --config CFG --out DRAFT [options]   (LLD Server 6.1 step 1)
//	mmp-admin import --config CFG FILE...                    (POLICY, BASELINE, TASK, CATALOG, REVOCATION, DEVICE_RECORD)
//	mmp-admin group put --config CFG --name N --priority P [--all | --device-id ID | --tag T | --class C]... [--settings FILE]
//	mmp-admin group list [--json] | group delete NAME          (static groups, LLD Server 6.2)
//	mmp-admin settings show DEVICE_ID | settings publish       (SETTINGS, Common 5.11)
//	mmp-admin import-history --config CFG [--accept-tail] FILE  (mmp-sign export-history; the historical import, 6.1 step 5)
//	mmp-admin trust-file --config CFG --server-tls-ca PEM --server-name NAME [--agent-url URL] --out trust.json
//	mmp-admin job create --config CFG --device ID --task DIGEST [--param name=value]... [--validity 3600] [--not-before UNIX] [--outside-window]
//	mmp-admin job show --config CFG JOB_ID
//	mmp-admin job cancel --config CFG [--reason TEXT] JOB_ID...   (7.7, N296: undelivered → cancelled; delivered/queued → CANCEL)
//	mmp-admin batch cancel --config CFG [--reason TEXT] BATCH_ID  (every job of the batch, and the batch; not a rollout ring's)
//	mmp-admin standing create --file PAYLOAD.json [--days N] | standing list [--state S] [--json] | standing show [--json] ID | standing revoke ID
//	mmp-admin schedule put … | schedule list [--json] | schedule show [--json] NAME|ID | schedule delete NAME | schedule run
//	mmp-admin logs query [--device ID|HOST] [--since 24h] [--level L] [--source S] [--text T] [--json] | logs gaps --device ID|HOST
//	mmp-admin restore [--note TEXT] | recovery status [--json] | recovery reconcile | recovery finish [--accept-partial]
//	mmp-admin pki init --out DIR --name HOST...                (server TLS CA, server certificate, device CA)
//	mmp-admin enroll token create --config CFG [--class C]... [--expires 24h] [--note TEXT]   (shown once)
//	mmp-admin enroll token list|revoke --config CFG [HASH_PREFIX]
//	mmp-admin enroll list --config CFG [--state pending|approved|issued|rejected|expired|all] [--json]
//	mmp-admin enroll approve --config CFG [--class C]... ENROLLMENT_ID | enroll reject --config CFG ENROLLMENT_ID
//	mmp-admin user add --config CFG --name NAME [--role admin|approver|operator]... [--break-glass]
//	mmp-admin user role --config CFG --name NAME --role ROLE
//	mmp-admin user registration-code --config CFG --name NAME [--purpose both|approver|login]
//	mmp-admin user list --config CFG
//	mmp-admin user codes | user revoke-code CODE_HASH_PREFIX               (open registration codes; revoke one, audited)
//	mmp-admin role list [--json] | role bind|unbind --name USER --role ROLE       (8.2; bind refuses step-up roles for totp-level OIDC users)
//	mmp-admin oidc list [--json] | oidc map|unmap --provider P --group G --role R | oidc sync   (slice 11b, 8.1)
//	mmp-admin oidc purge --provider P                       (a provider removed from the config: mappings, users; audited)
//	mmp-admin device list --config CFG [--state pending|active|blocked|retired | --pending] [--json]   (sorted by hostname)
//	mmp-admin device show --config CFG [--json] DEVICE_ID                   (with its certificates)
//	mmp-admin device record-draft --config CFG --device ID [--class C]...    (next record version, for mmp-approve sign-record)
//	mmp-admin batch create --config CFG --device-id ID [--device-id ID]... --task DIGEST [--param name=value]... [--outside-window]
//	mmp-admin device tag|untag --config CFG DEVICE_ID TAG                     (canary: ring 0 of every rollout, 9.2)
//	mmp-admin rollout create --config CFG --task DIGEST (--device-id ID | --class C)... [--param name=value]... [--name N]
//	        [--authorization batch|none] [--ring-percent 5,25] [--wait S0,S1 | --urgent] [--stop-percent 10]
//	        [--checkin-timeout 2700] [--validity 86400] [--require-service NAME]...
//	mmp-admin db grants [--config CFG] [--app U@H] [--retention U@H] [--migrate U@H]   (N154 grants script, to stdout)
//	mmp-admin keys seal [--config CFG] [--job FILE] [--device-ca FILE]    (N218: key files → systemd-creds, see INSTALL.md)
//	mmp-admin rollout list|show [--json] [ROLLOUT_ID] | pause|resume ROLLOUT_ID | abort [--yes] ROLLOUT_ID
//
// Run mmp-admin export with no options for the next version of the current object; see exportCmd for the options.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"mmp/common/version"
	"os"
	"strings"
	"time"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/authn"
	"mmp/server/internal/ca"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/devlist"
	"mmp/server/internal/enroll"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keys"
	"mmp/server/internal/oidc"
	"mmp/server/internal/publish"
	"mmp/server/internal/rbac"
	"mmp/server/internal/replace"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/secrets"
	"path/filepath"
	"slices"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func die(err error) {
	fmt.Fprintln(os.Stderr, "mmp-admin:", err)
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: mmp-admin new-id | keys new-job-key|seal | db grants | export KIND | import | import-history | group put|list|delete | settings show|publish | standing create|list|show|revoke | schedule put|list|show|delete|run | logs query|gaps | restore | recovery status|reconcile|finish | trust-file | user add|role|registration-code|codes|revoke-code|list | role list|bind|unbind | oidc list|map|unmap|sync|purge | device list|show|tag|untag|record-draft | job create|show|cancel | batch create|cancel | rollout create|list|show|pause|resume|abort|reboot | pki init | enroll token create|list|revoke | enroll list|approve|reject (see package comment)")
	os.Exit(2)
}

func openDB(path string) (*config.Config, *sql.DB) {
	cfg, err := config.Load(path)
	if err != nil {
		die(err)
	}
	dsn, err := cfg.DSN()
	if err != nil {
		die(err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		die(err)
	}
	if err := db.CheckVersion(context.Background(), d); err != nil {
		die(err)
	}
	return cfg, d
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx := context.Background()
	args := os.Args[2:]
	switch os.Args[1] {
	case "version":
		fmt.Println("mmp-admin", version.Product, version.SourceURL())
	case "new-id":
		fmt.Println(ids.NewUUIDv7())
	case "keys":
		if len(args) >= 1 && args[0] == "seal" {
			keysSealCmd(args[1:])
			return
		}
		if len(args) < 1 || args[0] != "new-job-key" {
			usage()
		}
		fs := flag.NewFlagSet("keys", flag.ExitOnError)
		out := fs.String("out", "/etc/mmp/job.key", "key file to create (0600)")
		entry := fs.String("policy-entry", "", "also write the POLICY.server_job_keys entry (JSON) here, for mmp-admin export policy --job-key")
		days := fs.Int("days", 365, "validity of the policy entry")
		fs.Parse(args[1:])
		s, err := keys.New(*out)
		if err != nil {
			die(err)
		}
		now := time.Now().Unix()
		b, _ := json.MarshalIndent(keys.PolicyEntry(s, now-3600, now+int64(*days)*86400), "", "  ")
		if *entry != "" {
			if err := os.WriteFile(*entry, b, 0o644); err != nil {
				die(err)
			}
		}
		fmt.Println(string(b))
	case "import":
		fs := flag.NewFlagSet("import", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
		oldOK := fs.Bool("allow-old-clients", false, "import an envelope of ver 2 although active devices run a client older than 0.14.0 (they will refuse it; N362)")
		fs.Parse(args)
		cfg, d := openDB(*cfgPath)
		im := &publish.Importer{DB: d, InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs, FleetCheck: !*oldOK}
		for _, f := range fs.Args() {
			raw, err := os.ReadFile(f)
			if err != nil {
				die(err)
			}
			res, err := im.Import(ctx, raw, "admin:"+os.Getenv("USER"))
			if err != nil {
				die(fmt.Errorf("%s: %w", f, err))
			}
			fmt.Printf("imported %s %s %s\n", res.Type, res.Version, res.Digest)
			if res.Type == "CATALOG" {
				followUpReplace(ctx, cfg, d, "admin:"+os.Getenv("USER"))
			}
		}
	case "import-history":
		fs := flag.NewFlagSet("import-history", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
		tail := fs.Bool("accept-tail", false, "also store envelopes at the end of the history (nothing stored after them), after you checked them")
		fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New("import-history --config CFG [--accept-tail] FILE (from mmp-sign export-history)"))
		}
		cfg, d := openDB(*cfgPath)
		im := &publish.Importer{DB: d, InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs, FleetCheck: true}
		b, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			die(err)
		}
		var raws []json.RawMessage
		if err := json.Unmarshal(b, &raws); err != nil {
			die(fmt.Errorf("%s: %w", fs.Arg(0), err))
		}
		var envs [][]byte
		for _, r := range raws {
			envs = append(envs, r)
		}
		out, err := im.ImportHistory(ctx, envs, *tail, "admin:"+os.Getenv("USER"))
		for _, o := range out {
			fmt.Printf("seq %d %s %s %s\n", o.Seq, o.Status, o.Digest, o.Reason)
		}
		if err != nil {
			die(err)
		}
	case "db":
		if len(args) < 1 || args[0] != "grants" {
			usage()
		}
		dbGrantsCmd(args[1:])
	case "job":
		if len(args) < 1 {
			usage()
		}
		jobCmd(ctx, args[0], args[1:])
	case "artifact":
		if len(args) < 1 {
			usage()
		}
		artifactCmd(ctx, args[0], args[1:])
	case "export":
		if len(args) < 1 {
			usage()
		}
		exportCmd(ctx, args[0], args[1:])
	case "trust-file":
		trustFile(args)
	case "user":
		if len(args) < 1 {
			usage()
		}
		userCmd(ctx, args[0], args[1:])
	case "role":
		if len(args) < 1 {
			usage()
		}
		roleCmd(ctx, args[0], args[1:])
	case "oidc":
		if len(args) < 1 {
			usage()
		}
		oidcCmd(ctx, args[0], args[1:])
	case "group":
		if len(args) < 1 {
			usage()
		}
		groupCmd(ctx, args[0], args[1:])
	case "settings":
		if len(args) < 1 {
			usage()
		}
		settingsCmd(ctx, args[0], args[1:])
	case "standing":
		if len(args) < 1 {
			usage()
		}
		standingCmd(ctx, args[0], args[1:])
	case "schedule":
		if len(args) < 1 {
			usage()
		}
		scheduleCmd(ctx, args[0], args[1:])
	case "logs":
		if len(args) < 1 {
			usage()
		}
		logsCmd(ctx, args[0], args[1:])
	case "restore":
		restoreCmd(ctx, args)
	case "recovery":
		if len(args) < 1 {
			usage()
		}
		recoveryCmd(ctx, args[0], args[1:])
	case "device":
		if len(args) >= 1 && (args[0] == "list" || args[0] == "show") {
			deviceList(ctx, args[0], args[1:])
			return
		}
		if len(args) >= 1 && (args[0] == "tag" || args[0] == "untag") {
			tagCmd(ctx, args[0], args[1:])
			return
		}
		if len(args) < 1 || args[0] != "record-draft" {
			usage()
		}
		fs := flag.NewFlagSet("device record-draft", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
		device := fs.String("device", "", "device ID")
		var classes multi
		fs.Var(&classes, "class", "authorization class (repeat; default: unchanged)")
		fs.Parse(args[1:])
		_, d := openDB(*cfgPath)
		r, err := enroll.RecordDraft(ctx, d, *device, classes, "admin:"+os.Getenv("USER"))
		if err != nil {
			die(err)
		}
		fmt.Printf("record draft %s version %d (classes %s) waiting; an approver signs it with mmp-approve sign-record %s\n",
			r.DeviceID, r.RecordVersion, strings.Join(r.Classes, ","), r.DeviceID)
	case "rollout":
		if len(args) < 1 {
			usage()
		}
		rolloutCmd(ctx, args[0], args[1:])
	case "batch":
		switch {
		case len(args) >= 1 && args[0] == "create":
			jobCmd(ctx, "batch", args[1:])
		case len(args) >= 1 && args[0] == "cancel":
			jobCmd(ctx, "batch-cancel", args[1:])
		default:
			usage()
		}
	case "pki":
		pkiCmd(args)
	case "enroll":
		enrollCmd(ctx, args)
	default:
		usage()
	}
}

func jobCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("job "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	device := fs.String("device", "", "device ID")
	task := fs.String("task", "", "task digest (sha256:…)")
	validity := fs.Int64("validity", 3600, "not_after − not_before, seconds")
	notBefore := fs.Int64("not-before", 0, "Unix time (default now)")
	outside := fs.Bool("outside-window", false, "the job may start outside the maintenance windows; its approval must say so (D25)")
	standingID := fs.String("standing", "", "create: run under this active standing approval (mode standing, no per-job approval)")
	reason := fs.String("reason", "", "cancel: why (audited)")
	var params, devices multi
	fs.Var(&params, "param", "name=value (repeat)")
	fs.Var(&devices, "device-id", "batch: device (repeat)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	switch sub {
	case "create", "batch":
		var env []byte
		if err := d.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", *task).Scan(&env); err != nil {
			die(fmt.Errorf("task %s: %w", *task, err))
		}
		var t payload.Task
		if err := db.PayloadOf(env, &t); err != nil {
			die(err)
		}
		p, err := jobs.ParseParams(t.Params, params)
		if err != nil {
			die(err)
		}
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			die(err)
		}
		c := &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
		rq := jobs.Request{DeviceID: *device, TaskDigest: *task, Params: p, NotBefore: *notBefore,
			ValidityS: *validity, CreatedBy: "admin:" + os.Getenv("USER"), OutsideWindow: *outside, StandingID: *standingID}
		if sub == "batch" {
			if *device != "" {
				devices = append(devices, *device)
			}
			b, err := c.CreateBatch(ctx, jobs.BatchRequest{Request: rq, DeviceIDs: devices})
			if err != nil {
				die(err)
			}
			fmt.Printf("batch %s created (awaiting_approval), %d jobs, root %s\n", b.ID, b.Count, b.Root)
			return
		}
		id, digest, state, err := c.CreateWithState(ctx, rq)
		if err != nil {
			die(err)
		}
		fmt.Printf("job %s created (%s), digest %s\n", id, state, digest)
		var jenv []byte
		var nb, na int64
		if d.QueryRowContext(ctx, "SELECT envelope, not_before, not_after FROM jobs WHERE job_id = ?", id).Scan(&jenv, &nb, &na) == nil {
			fmt.Printf("valid %s .. %s\n", time.Unix(nb, 0).UTC().Format("2006-01-02 15:04 UTC"), time.Unix(na, 0).UTC().Format("2006-01-02 15:04 UTC"))
			if ws, err := jobs.CheckWindow(ctx, d, cfg.InstallationID, jenv, *outside, time.Now().Unix()); err == nil && ws.Applies {
				fmt.Println("maintenance window:", ws) // N297: planned to reach it
			}
		}
	case "show":
		if fs.NArg() != 1 {
			die(errors.New("job show JOB_ID"))
		}
		show(ctx, d, fs.Arg(0))
	case "cancel", "batch-cancel":
		if fs.NArg() < 1 || (sub == "batch-cancel" && fs.NArg() != 1) {
			die(errors.New("job cancel [--reason TEXT] JOB_ID... | batch cancel [--reason TEXT] BATCH_ID"))
		}
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			die(err)
		}
		c := &jobs.Canceller{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
		actor := "admin:" + os.Getenv("USER")
		var outs []jobs.CancelOutcome
		if sub == "batch-cancel" {
			outs, err = c.CancelBatch(ctx, fs.Arg(0), actor, *reason)
		} else {
			outs, err = c.CancelJobs(ctx, fs.Args(), actor, *reason)
		}
		if err != nil {
			die(err)
		}
		if sub == "batch-cancel" {
			fmt.Printf("batch %s cancelled\n", fs.Arg(0))
		}
		for _, o := range outs {
			switch {
			case o.Note != "":
				fmt.Printf("job %s  %s unchanged: %s\n", o.JobID, o.From, o.Note)
			case o.To == "cancelled":
				fmt.Printf("job %s  %s -> cancelled\n", o.JobID, o.From)
			case o.To == "cancel_pending":
				fmt.Printf("job %s  %s -> cancel_pending (CANCEL %s sent to device %s; the executor cancels it unless it has started)\n",
					o.JobID, o.From, o.CancelID, o.DeviceID)
			default:
				fmt.Printf("job %s  %s unchanged: %s\n", o.JobID, o.From, o.Note)
			}
		}
	default:
		usage()
	}
}

func show(ctx context.Context, d *sql.DB, id string) {
	var state, device string
	var delivered sql.NullInt64
	var n int
	if err := d.QueryRowContext(ctx, "SELECT state, device_id, last_delivered_at, delivery_count FROM jobs WHERE job_id = ?", id).
		Scan(&state, &device, &delivered, &n); err != nil {
		die(err)
	}
	fmt.Printf("job %s  device %s  state %s  deliveries %d\n", id, device, state, n)
	var cancelBy sql.NullString
	var cancelID sql.NullString
	d.QueryRowContext(ctx, "SELECT cancel_requested_by, cancel_id FROM jobs WHERE job_id = ?", id).Scan(&cancelBy, &cancelID)
	switch {
	case cancelBy.Valid && state == "cancel_pending":
		fmt.Printf("  cancel requested by %s: CANCEL %s sent, waiting for the device\n", cancelBy.String, cancelID.String)
	case cancelBy.Valid && (state == "finished" || state == "failed" || state == "interrupted"):
		fmt.Printf("  cancel requested by %s came too late: the job had already started (R148)\n", cancelBy.String)
	case cancelBy.Valid && state == "cancelled":
		fmt.Printf("  cancelled by %s\n", cancelBy.String)
	case cancelBy.Valid:
		fmt.Printf("  cancel requested by %s\n", cancelBy.String)
	}
	rows, err := d.QueryContext(ctx, "SELECT run_id, state, structured_valid, envelope FROM job_results WHERE job_id = ? ORDER BY received_at", id)
	if err != nil {
		die(err)
	}
	defer rows.Close()
	for rows.Next() {
		var run, st string
		var valid sql.NullBool
		var env []byte
		rows.Scan(&run, &st, &valid, &env)
		var r payload.Result
		if err := db.PayloadOf(env, &r); err != nil {
			die(err)
		}
		fmt.Printf("  RESULT %s run %s", st, run)
		if r.ExitCode != nil {
			fmt.Printf("  exit %d", *r.ExitCode)
		}
		if r.RefusalCode != "" {
			fmt.Printf("  refusal %s", r.RefusalCode)
		}
		if r.RebootRequired != nil {
			fmt.Printf("  reboot_required %v", *r.RebootRequired)
		}
		fmt.Println()
		if r.Stdout != "" {
			fmt.Printf("    stdout%s: %s\n", trunc(r.StdoutTruncated), strings.TrimRight(r.Stdout, "\n"))
		}
		if r.Stderr != "" {
			fmt.Printf("    stderr%s: %s\n", trunc(r.StderrTruncated), strings.TrimRight(r.Stderr, "\n"))
		}
		if r.Structured != nil {
			b, _ := canon.Marshal(r.Structured)
			fmt.Printf("    structured (valid %v): %s\n", valid.Bool, b)
		}
		if r.StructuredError != "" || r.Termination != "" {
			fmt.Printf("    structured_error %q termination %q\n", r.StructuredError, r.Termination)
		}
	}
}

func trunc(b bool) string {
	if b {
		return " (truncated)"
	}
	return ""
}

func userCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("user "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	name := fs.String("name", "", "user name (display_name)")
	purpose := fs.String("purpose", "both", "registration-code: login, approver or both")
	breakGlass := fs.Bool("break-glass", false, "add: the break-glass account (WebAuthn only, every sign-in alerts)")
	var roles multi
	fs.Var(&roles, "role", "role (repeat): admin, approver, operator")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	if err := rbac.EnsureDefaults(ctx, d); err != nil {
		die(err)
	}
	a := &authn.Service{DB: d, RPID: cfg.Admin.RPID, ServerName: cfg.Admin.ServerName, Origins: cfg.Admin.Origins}
	actor := "admin:" + os.Getenv("USER")
	switch sub {
	case "add":
		u, err := a.CreateUser(ctx, *name, *breakGlass)
		if err != nil {
			die(err)
		}
		for _, r := range roles {
			if err := rbac.Bind(ctx, d, u.ID, r); err != nil {
				die(err)
			}
		}
		fmt.Printf("user %s %s created, roles %s\n", u.ID, u.Name, strings.Join(roles, ","))
	case "role":
		u, err := authn.UserByName(ctx, d, *name)
		if err != nil {
			die(err)
		}
		for _, r := range roles {
			if err := db.Tx(ctx, d, func(tx *sql.Tx) error {
				return rbac.BindChecked(ctx, tx, u.ID, r, actor, oidc.WebAuthnProviders(cfg.Auth.OIDC))
			}); err != nil {
				die(err)
			}
		}
		fmt.Printf("user %s: roles %s added\n", u.Name, strings.Join(roles, ","))
	case "registration-code":
		u, err := authn.UserByName(ctx, d, *name)
		if err != nil {
			die(err)
		}
		code, err := a.RegistrationCode(ctx, u.ID, *purpose, actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("registration code for %s (user %s, purpose %s, valid 24 h, shown once):\n%s\n", u.Name, u.ID, *purpose, code)
	case "codes": // open registration codes (hash prefix, user, purpose, creator, expiry)
		cs, err := a.OpenCodes(ctx)
		if err != nil {
			die(err)
		}
		for _, c := range cs {
			fmt.Printf("%s  %-30s %-8s by %-45s expires %s\n", c.HashPrefix, c.User, c.Purpose, c.CreatedBy, time.Unix(c.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC"))
		}
		if len(cs) == 0 {
			fmt.Println("no open registration codes")
		}
	case "revoke-code":
		if fs.NArg() != 1 {
			die(errors.New("user revoke-code CODE_HASH_PREFIX (from user codes)"))
		}
		c, err := a.RevokeCode(ctx, fs.Arg(0), actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("revoked code %s (purpose %s, user %s, created by %s)\n", c.HashPrefix, c.Purpose, c.UserID, c.CreatedBy)
	case "list":
		rows, err := d.QueryContext(ctx, `SELECT u.user_id, u.display_name, u.state, COALESCE(GROUP_CONCAT(DISTINCT b.role_id), ''),
			(SELECT COUNT(*) FROM webauthn_credentials c WHERE c.user_id = u.user_id) FROM users u
			LEFT JOIN role_bindings b ON b.principal_id = u.user_id GROUP BY u.user_id, u.display_name, u.state ORDER BY u.display_name`)
		if err != nil {
			die(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, n, st, rs string
			var creds int
			rows.Scan(&id, &n, &st, &rs, &creds)
			fmt.Printf("%s  %-20s %-8s roles %-25s %d credential(s)\n", id, n, st, rs, creds)
		}
		cs, err := authn.Credentials(ctx, d, "")
		if err != nil {
			die(err)
		}
		for _, c := range cs {
			state := "pending"
			if c.InPolicyVersion > 0 {
				state = fmt.Sprintf("active in POLICY %d", c.InPolicyVersion)
			}
			fmt.Printf("  credential %s of %s: %s, alg %d, attestation %s/%s, device_bound %v, aaguid %s, %s\n", c.KeyID, c.UserID,
				c.Purpose, c.Alg, c.AttestationFmt, c.AttestationType, c.DeviceBound, c.AAGUID, state)
		}
	default:
		usage()
	}
}

// deviceList is `device list` and `device show` (read-only).
func deviceList(ctx context.Context, cmd string, args []string) {
	fs := flag.NewFlagSet("device "+cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	asJSON := fs.Bool("json", false, "JSON instead of a table")
	state := fs.String("state", "", "list: only devices in this state (pending, active, blocked, retired)")
	pending := fs.Bool("pending", false, "list: only pending devices (waiting for a device record signature); same as --state pending")
	fs.Parse(args)
	_, d := openDB(*cfgPath)
	out := func(v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
	}
	if cmd == "show" {
		if fs.NArg() != 1 {
			die(errors.New("device show DEVICE_ID"))
		}
		dev, err := devlist.Show(ctx, d, fs.Arg(0))
		if err != nil {
			die(err)
		}
		if *asJSON {
			out(dev)
		} else {
			devlist.Detail(os.Stdout, dev)
		}
		return
	}
	if *pending {
		if *state != "" && *state != "pending" {
			die(errors.New("--pending and --state " + *state + " contradict each other"))
		}
		*state = "pending"
	}
	devs, err := devlist.List(ctx, d, *state)
	if err != nil {
		die(err)
	}
	if *asJSON {
		out(devs)
		return
	}
	var enrolls []enroll.Enrollment
	if *state == "pending" { // pending enrollments wait for an admin before there is a device (5.1 step 3)
		if enrolls, err = (&enroll.Service{DB: d}).List(ctx, "pending"); err != nil {
			die(err)
		}
		if len(enrolls) > 0 {
			fmt.Println("Enrollments waiting for an admin (mmp-admin enroll approve|reject ENROLLMENT_ID):")
			enrollTable(os.Stdout, enrolls)
			if len(devs) > 0 {
				fmt.Println("\nDevices waiting for a device record signature (mmp-approve sign-record DEVICE_ID):")
			}
		}
	}
	if len(devs) == 0 {
		if len(enrolls) == 0 {
			fmt.Println("no devices")
		}
		return
	}
	devlist.Table(os.Stdout, devs)
}

// dbGrantsCmd prints the grants script of the three database accounts (LLD Server 3.5, N154). It runs nothing: the
// administrator pipes it into mariadb as root after creating the accounts, and again after every migration.
func dbGrantsCmd(args []string) {
	fs := flag.NewFlagSet("db grants", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config (for the schema name in db.dsn)")
	schema := fs.String("schema", "", "schema; default: the database of db.dsn")
	app := fs.String("app", "mmp_app@localhost", "run-time account (db.dsn); empty to leave out")
	ret := fs.String("retention", "mmp_retention@localhost", "retention account (db.retention_dsn); empty to leave out")
	mig := fs.String("migrate", "mmp_migrate@localhost", "migration account (db.migrate_dsn); empty to leave out")
	fs.Parse(args)
	if *schema == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			die(err)
		}
		i := strings.LastIndex(cfg.DB.DSN, "/")
		if i < 0 {
			die(errors.New("db.dsn has no database name; use --schema"))
		}
		*schema, _, _ = strings.Cut(cfg.DB.DSN[i+1:], "?")
	}
	out, err := db.GrantsSQL(*schema, *app, *ret, *mig)
	if err != nil {
		die(err)
	}
	fmt.Print(out)
}

// keysSealCmd moves the job key and the device CA key from their 0600 files into systemd credentials (LLD Server 3.3,
// N218): each file is encrypted with systemd-creds into /etc/credstore.encrypted/<name> (TPM2 and host key when the
// host has a usable TPM2, else the host key; no PCR binding), decrypted again and compared, and checked to load as
// the same key. It changes nothing else: it prints the config members and unit drop-ins to add, and leaves the
// plain files for the administrator to back up and remove. Run as root on the server.
func keysSealCmd(args []string) {
	fs := flag.NewFlagSet("keys seal", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config (keys.job and tls.pki_dir are the defaults)")
	job := fs.String("job", "", "job key file; default keys.job; \"-\" to skip")
	dca := fs.String("device-ca", "", "device CA key file; default <tls.pki_dir>/device-ca.key; \"-\" to skip")
	jobName := fs.String("job-name", "mmp-job-key", "credential name of the job key")
	dcaName := fs.String("device-ca-name", "mmp-device-ca-key", "credential name of the device CA key")
	withKey := fs.String("with-key", "auto", "systemd-creds --with-key: auto (TPM2+host when usable, else host), host, tpm2, host+tpm2")
	fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		die(err)
	}
	if *job == "" {
		*job = cfg.Keys.Job
	}
	if *dca == "" && cfg.TLS.PKIDir != "" {
		*dca = filepath.Join(cfg.TLS.PKIDir, "device-ca.key")
	}
	tpm := secrets.HasTPM2()
	fmt.Printf("TPM2 usable by systemd: %v; --with-key=%s\n", tpm, *withKey)
	if *withKey == "auto" && !tpm {
		fmt.Println("note: sealing to the host key only (/var/lib/systemd/credential.secret); see INSTALL.md for TPM2")
	}
	var sealed []string
	if *job != "" && *job != "-" {
		s, err := keys.Load(*job)
		if err != nil {
			die(err)
		}
		b, err := os.ReadFile(*job)
		if err != nil {
			die(err)
		}
		p, err := secrets.Seal(*jobName, b, *withKey)
		secrets.Clear(b)
		if err != nil {
			die(err)
		}
		back, err := keys.Open("", *jobName)
		if err != nil || back.KeyID() != s.KeyID() {
			die(fmt.Errorf("sealed job key doesn't load as %s: %v", s.KeyID(), err))
		}
		fmt.Printf("job key %s sealed: %s (from %s)\n", s.KeyID(), p, *job)
		sealed = append(sealed, "job")
	}
	if *dca != "" && *dca != "-" {
		if _, err := ca.ReadKey(*dca); err != nil {
			die(err)
		}
		b, err := os.ReadFile(*dca)
		if err != nil {
			die(err)
		}
		p, err := secrets.Seal(*dcaName, b, *withKey)
		secrets.Clear(b)
		if err != nil {
			die(err)
		}
		if _, err := ca.LoadAuthorityCredential(filepath.Dir(*dca), "device-ca", *dcaName); err != nil {
			die(fmt.Errorf("sealed device CA key doesn't load with device-ca.crt: %v", err))
		}
		fmt.Printf("device CA key sealed: %s (from %s)\n", p, *dca)
		sealed = append(sealed, "device-ca")
	}
	if len(sealed) == 0 {
		die(errors.New("nothing to seal"))
	}
	fmt.Println("\nNext (INSTALL.md):")
	fmt.Println("1. Config members:")
	if slices.Contains(sealed, "job") {
		fmt.Printf("     \"keys\": {\"job_credential\": %q}            (remove \"job\")\n", *jobName)
	}
	if slices.Contains(sealed, "device-ca") {
		fmt.Printf("     \"tls\": {..., \"device_ca_key_credential\": %q}\n", *dcaName)
	}
	fmt.Println("2. Unit drop-ins (systemctl edit), then systemctl daemon-reload and restart both:")
	fmt.Println("     mmp-serve (API node):")
	if slices.Contains(sealed, "job") {
		fmt.Printf("       LoadCredentialEncrypted=%s:%s/%s\n", *jobName, secrets.EncryptedDir, *jobName)
	}
	if slices.Contains(sealed, "device-ca") {
		fmt.Printf("       LoadCredentialEncrypted=%s:%s/%s\n", *dcaName, secrets.EncryptedDir, *dcaName)
	}
	if slices.Contains(sealed, "job") {
		fmt.Println("     mmp-worker (no device CA key):")
		fmt.Printf("       LoadCredentialEncrypted=%s:%s/%s\n", *jobName, secrets.EncryptedDir, *jobName)
	}
	fmt.Println("3. After the services run from the credentials: keep an offline backup of the plain files if you want one,")
	fmt.Println("   then remove them (shred -u FILE). A sealed credential can't be moved to another host.")
}

// followUpReplace runs the follow-up of a catalog that took task versions out (N385) right after mmp-admin import:
// a catalog not made by the builder moves no schedule (each keeps its version and raises schedule_task_inactive);
// the replaced versions' jobs that haven't started are cancelled; rollouts of them are paused. Without the job key
// the worker does it on its next tick.
func followUpReplace(ctx context.Context, cfg *config.Config, d *sql.DB, actor string) {
	n, err := replace.Pending(ctx, d)
	if err != nil || n == 0 {
		return
	}
	signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
	if err != nil {
		fmt.Printf("this catalog takes %d task version(s) out; the worker cancels their jobs that haven't started within a minute (no job key here: %v)\n", n, err)
		return
	}
	c := &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
	a := &replace.Applier{DB: d, Canceller: &jobs.Canceller{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now},
		Engine: &scheduler.Engine{DB: d, Creator: c, Now: time.Now}}
	o, err := a.Apply(ctx, actor)
	if err != nil {
		fmt.Printf("follow-up of the replaced task versions: %v (the worker tries again within a minute)\n", err)
		return
	}
	if msg := o.Sentence(); msg != "" {
		fmt.Println(msg)
	}
}
