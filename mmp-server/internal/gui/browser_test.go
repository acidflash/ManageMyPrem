// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
	"mmp/server/internal/adminapi"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/config"
	"mmp/server/internal/fixture"
	"mmp/server/internal/gui"
	"mmp/server/internal/jobs"
	"mmp/server/internal/oidc"
	"mmp/server/internal/oidc/oidctest"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// TestBrowser drives the GUI in headless Chromium through testdata/browser.py (Playwright) with a CDP virtual
// authenticator that holds the same ES256 key as a registered credential: sign-in, every main page (with a
// screenshot each), a job created through the form, and a job approved in the browser. Chromium refuses WebAuthn on
// a page with TLS errors, so this run serves the GUI over http://localhost (a secure context); the lab runs it on
// https :9443. The script fails on any console error, CSP violation included. Set MMP_GUI_BROWSER=1 to run it;
// MMP_GUI_SHOTS=DIR keeps the screenshots.
func TestBrowser(t *testing.T) {
	if os.Getenv("MMP_GUI_BROWSER") == "" {
		t.Skip("MMP_GUI_BROWSER not set")
	}
	if ca == nil {
		var err error
		if ca, err = testauthn.NewTestCA(); err != nil {
			t.Fatal(err)
		}
	}
	change := fixture.Script("lab.pkg.upgrade", "echo upgraded\n", "text")
	change.Risk, change.Name = "change", "Upgrade packages"
	scan := fixture.Script("lab.wua.scan", "Get-Date\n", "json")
	scan.Name, scan.Interpreter = "Windows Update scan", "powershell"
	scan.OS = []payload.TaskOS{{Family: "windows", MinVersion: "10.0"}}
	list := fixture.Script("lab.pkg.list", "dnf -q check-update || true\n", "text")
	list.Name = "List package updates"
	list.OS = []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}, {Family: "rhel", MinVersion: "9"}}
	f := fixture.New(t, change, scan, list)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://localhost:%d", ln.Addr().(*net.TCPAddr).Port)
	cfg := &config.Config{InstallationID: f.Installation, TrustRootKeyIDs: []string{f.Keys.RootKeyID()}}
	cfg.Admin.RPID, cfg.Admin.ServerName, cfg.Admin.Origins = "localhost", "localhost", []string{base}
	lg := log.New(os.Stderr, "gui: ", 0)
	api, err := adminapi.New(cfg, f.DB, lg)
	if err != nil {
		t.Fatal(err)
	}
	g := &gui.Server{DB: f.DB, Auth: api.Auth, Approvals: api.Approvals, Rollouts: api.Rollouts, Enroll: api.Enroll, Signer: f.JobKey,
		InstallationID: f.Installation, TrustRoots: cfg.TrustRootKeyIDs, Origins: cfg.Admin.Origins, Log: lg}
	if err := g.Init(); err != nil {
		t.Fatal(err)
	}
	api.GUI = g.Handler()
	rbac.EnsureDefaults(ctx, f.DB)
	// Slice 11b: the fake OIDC provider on 127.0.0.1 (another site than localhost, so its redirect back is cross-site
	// as with a real provider); alice is in mmp-admins, mapped to admin.
	idp := oidctest.New(t)
	pc := config.OIDCProvider{Name: "kc", DisplayName: "Keycloak", Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecretCredential: "x",
		GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: base + "/auth/oidc/kc/callback",
		RequiredClaims: map[string][]string{"amr": {"hwk"}}, PhishingResistant: true, PostLogoutRedirectURL: base + "/login"}
	op, err := oidc.NewProvider(pc, idp.ClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	g.OIDC = &oidc.Service{DB: f.DB, Auth: api.Auth, Providers: []*oidc.Provider{op}, Log: lg}
	if _, err := (&oidc.Admin{DB: f.DB, Providers: []config.OIDCProvider{pc}}).AddMapping(ctx, "kc", "mmp-admins", "admin", "admin:root"); err != nil {
		t.Fatal(err)
	}
	idp.AddUser(&oidctest.User{Sub: "u-alice", Username: "alice", Groups: []string{"mmp-admins"}, Claims: map[string]any{"amr": []string{"hwk"}}})
	idp.SignIn("u-alice")
	// N335: like Entra, exp = auth_time + max_age; the first sign-in's auth_time is 10 minutes old, so the Users
	// action needs a step-up, which (prompt=login) is fresh.
	idp.ExpFromMaxAge = true
	idp.AuthTimeFunc = func(prompt string) int64 {
		if prompt == "login" {
			return time.Now().Unix()
		}
		return time.Now().Add(-10 * time.Minute).Unix()
	}
	srv := httptest.NewUnstartedServer(api.Handler())
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	// ada, an admin with an ES256 key; a POLICY that lists her and allows browser approvals of jobs from base.
	u, _ := api.Auth.CreateUser(ctx, "ada", false)
	rbac.Bind(ctx, f.DB, u.ID, "admin")
	code, _ := api.Auth.RegistrationCode(ctx, u.ID, "both", "test")
	a := testauthn.MustNew(webauthn.AlgES256)
	a.Browser = true
	reg, err := (&approveclient.Client{BaseURL: srv.URL, ServerName: "localhost", HTTP: srv.Client()}).Register(u.ID, "both", code, &testBackend{a})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, f: f, ctx: ctx}
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange, cls.AllowStandingApprovals = true, true
	cls.MaintenanceWindows = append(cls.MaintenanceWindows, payload.Window{ID: "lab-night", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
		Start: "02:00", End: "03:00", TZ: "Europe/Stockholm"})
	be, _ := f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	f.Import(t, be)

	// Lab-like data for the screenshots.
	f.DB.Exec("UPDATE devices SET hostname_reported = 'ubuntu-host', client_version = '0.11.0' WHERE device_id = ?", f.DeviceID)
	hosts := map[string]string{"ubuntu-host": f.DeviceID}
	for _, h := range [][2]string{{"rhel-host", "rhel"}, {"WS2025-HOST", "windows"}, {"WIN11-HOST", "windows"}} {
		id, _ := f.AddDevice(t, h[0], h[1])
		f.DB.Exec("UPDATE devices SET hostname_reported = ?, client_version = '0.11.0', last_seen_at = NOW(6), key_storage = IF(os_family = 'windows', 'tpm', NULL) WHERE device_id = ?", h[0], id)
		hosts[h[0]] = id
	}
	browserPolicy(w, &user{name: "ada", id: u.ID, keyID: reg.KeyID, a: a}, base) // after the devices: their records use the fixture's RP ID
	f.DB.Exec("UPDATE devices SET last_seen_at = NOW(6), held = '{\"policy\":3,\"baseline\":2,\"catalog\":1,\"revocation\":0,\"settings\":2}'")
	f.DB.Exec("UPDATE device_record_drafts SET state = 'signed' WHERE state = 'pending'") // AddDevice imported the records directly
	cr := f.Creator
	for _, j := range []struct{ host, task, state string }{{"ubuntu-host", "lab.uptime", "finished"}, {"rhel-host", "lab.pkg.list", "finished"},
		{"WS2025-HOST", "lab.wua.scan", "failed"}, {"WIN11-HOST", "lab.wua.scan", "queued"}, {"ubuntu-host", "lab.pkg.list", "delivered"}} {
		id, _, err := cr.Create(ctx, jobs.Request{DeviceID: hosts[j.host], TaskDigest: f.Tasks[j.task], CreatedBy: "user:" + u.ID})
		if err != nil {
			t.Logf("seed job %s on %s: %v", j.task, j.host, err)
			continue
		}
		f.DB.Exec("UPDATE jobs SET state = ? WHERE job_id = ?", j.state, id)
	}
	pending, _, st, err := cr.CreateWithState(ctx, jobs.Request{DeviceID: hosts["ubuntu-host"], TaskDigest: f.Tasks["lab.pkg.upgrade"],
		Params: map[string]any{}, CreatedBy: "user:" + u.ID})
	if err != nil || st != "awaiting_approval" {
		t.Fatal(st, err)
	}
	now := time.Now().Unix()
	for i, m := range []struct{ host, level, src, msg string }{
		{"rhel-host", "error", "journald", "ops-test password=*** from the guide check"},
		{"WIN11-HOST", "error", "eventlog:Application", "ops-test token=*** from the guide check"},
		{"WS2025-HOST", "error", "eventlog:Application", "Application or service 'MMP Executor' could not be shut down."},
		{"ubuntu-host", "critical", "journald", `<script>alert("not markup")</script> shown as text`},
	} {
		f.DB.Exec(`INSERT INTO log_entries (device_id, batch_seq, ts, source, level, message, fields) VALUES (?, 1, ?, ?, ?, ?, '{}')`,
			hosts[m.host], now-int64(i*120), m.src, m.level, m.msg)
	}
	f.DB.Exec(`INSERT INTO alerts (kind, severity, device_id, object_ref, data, state, created_at) VALUES
		('logs_dropped', 'warning', ?, 'logs:1', '{"dropped":12}', 'open', NOW(6)),
		('job_rejected_by_device', 'high', ?, 'job:x', '{"code":"E_TASK_UNKNOWN"}', 'open', NOW(6))`, hosts["WS2025-HOST"], hosts["ubuntu-host"])
	sa, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.wua.scan"}}, DeviceIDs: []string{hosts["WS2025-HOST"], hosts["WIN11-HOST"]}, MaxJobsPerDevicePerDay: 2,
		Purpose: "Windows lab: daily Windows Update scan", ValidUntil: now + 30*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "windows-wua-scan", TaskDigest: f.Tasks["lab.wua.scan"], RRule: "FREQ=DAILY;BYHOUR=7;BYMINUTE=20",
		TZ: "Europe/Stockholm", StandingID: sa.StandingID, Rule: settings.Rule{DeviceIDs: []string{hosts["WS2025-HOST"], hosts["WIN11-HOST"]}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	// N385: a schedule whose standing approval lists only this version of the scan task can't move to a new version.
	pin, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.wua.scan", TaskDigests: []string{f.Tasks["lab.wua.scan"]}}}, DeviceIDs: []string{hosts["WIN11-HOST"]},
		MaxJobsPerDevicePerDay: 1, Purpose: "WIN11 only: this scan version", ValidUntil: now + 30*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "win11-scan-pinned", TaskDigest: f.Tasks["lab.wua.scan"], RRule: "FREQ=WEEKLY;BYDAY=SU;BYHOUR=6",
		TZ: "Europe/Stockholm", StandingID: pin.StandingID, Rule: settings.Rule{DeviceIDs: []string{hosts["WIN11-HOST"]}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	(&scheduler.Engine{DB: f.DB, Creator: cr, Now: time.Now}).Tick(ctx)
	if _, err := api.Rollouts.Create(ctx, rollout.CreateRequest{Name: "uptime check", TaskDigest: f.Tasks["lab.uptime"],
		DeviceIDs: []string{hosts["ubuntu-host"], hosts["rhel-host"], hosts["WS2025-HOST"], hosts["WIN11-HOST"]}, Auth: "none", CreatedBy: "user:" + u.ID}); err != nil {
		t.Fatal(err)
	}
	enrollSvc := api.Enroll
	enrollSvc.CreateToken(ctx, "user:"+u.ID, 24*time.Hour, []string{"lab"}, "WS2019-HOST reinstall")

	dir := t.TempDir()
	shots := os.Getenv("MMP_GUI_SHOTS")
	if shots == "" {
		shots = filepath.Join(dir, "shots")
	}
	os.MkdirAll(shots, 0o755)
	conf := map[string]any{"base": base, "user": "ada", "credential_id": base64.StdEncoding.EncodeToString(a.CredentialID),
		"private_key": base64.StdEncoding.EncodeToString(a.PKCS8), "rp_id": "localhost", "approve_job": pending, "device": hosts["WIN11-HOST"], "job_device": hosts["ubuntu-host"],
		"task": f.Tasks["lab.uptime"], "batch_task": f.Tasks["lab.wua.scan"], "standing": sa.StandingID, "shots": shots}
	cb, _ := json.Marshal(conf)
	confPath := filepath.Join(dir, "conf.json")
	os.WriteFile(confPath, cb, 0o600)
	script, _ := filepath.Abs("testdata/browser.py")
	cmd := exec.Command("python3", "-I", script, confPath)
	out, err := cmd.CombinedOutput()
	t.Logf("browser:\n%s", out)
	if err != nil {
		t.Fatalf("browser run: %v", err)
	}
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", pending).Scan(&st)
	if st != "ready" {
		t.Fatalf("the job approved in the browser is %s", st)
	}
	var created int
	f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE device_id = ? AND created_by = ? AND task_digest = ?", hosts["ubuntu-host"], "user:"+u.ID, f.Tasks["lab.uptime"]).Scan(&created)
	var oidcLogins int
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND object_ref = 'oidc:kc'").Scan(&oidcLogins)
	if oidcLogins != 2 {
		t.Fatalf("OIDC sign-ins in the audit log (sign-in and step-up): %d", oidcLogins)
	}
	var stepUps, left int
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND object_ref = 'oidc:kc' AND JSON_EXTRACT(data, '$.step_up') = true").Scan(&stepUps)
	f.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE oidc_provider = 'kc'").Scan(&left)
	if stepUps != 1 || left != 0 {
		t.Fatalf("step-ups %d, OIDC sessions left %d (the replaced and the signed-out one must be gone)", stepUps, left)
	}
	if idp.LastLogout.Get("id_token_hint") == "" || idp.LastLogout.Get("post_logout_redirect_uri") != base+"/login" {
		t.Fatalf("RP-initiated logout from the browser: %v", idp.LastLogout)
	}
	if created < 2 {
		t.Fatalf("the job created in the browser is missing (%d)", created)
	}
	var origin string
	f.DB.QueryRow("SELECT JSON_UNQUOTE(JSON_EXTRACT(data, '$.origin')) FROM audit_log WHERE action = 'auth.login' AND object_ref <> 'oidc:kc' ORDER BY seq DESC LIMIT 1").Scan(&origin)
	if origin != base {
		t.Fatalf("sign-in origin %q, want the browser's %q", origin, base)
	}
	_ = http.StatusOK
	_ = strings.TrimSpace
}

// browserPolicy imports a POLICY listing u as approver with browser approvals of jobs from origin.
func browserPolicy(w *world, u *user, origin string) {
	w.policyOrigin(u, origin)
}
