// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
	"mmp/server/internal/adminapi"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/export"
	"mmp/server/internal/fixture"
	"mmp/server/internal/gui"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rbac"
)

const origin = "https://mmp.example.test:9443"

type testBackend struct{ a *testauthn.Authenticator }

func (b *testBackend) Name() string { return "test" }
func (b *testBackend) Assert(rpID string, cdj []byte, allow [][]byte) (*approveclient.Assertion, error) {
	ad, sig, err := b.a.AssertClientData(rpID, cdj)
	return &approveclient.Assertion{CredentialID: b.a.CredentialID, AuthenticatorData: ad, Signature: sig}, err
}
func (b *testBackend) Create(rpID, rpName string, u approveclient.User, cdj []byte, algs []int, excl [][]byte) (*approveclient.Attestation, error) {
	r, err := b.a.CreateClientData(rpID, cdj, ca)
	if err != nil {
		return nil, err
	}
	return &approveclient.Attestation{CredentialID: r.CredentialID, AttestationObject: r.AttestationObject}, nil
}

var ca *testauthn.TestCA

type world struct {
	t   *testing.T
	f   *fixture.Fixture
	srv *httptest.Server
	api *adminapi.Server
	g   *gui.Server
	ctx context.Context
	now time.Time
}

type user struct {
	name, id, keyID string
	a               *testauthn.Authenticator
}

// browser is a signed-in (or not) browser: a cookie jar, and Origin/CSRF headers like a page's form or mmp.js.
type browser struct {
	w      *world
	c      *http.Client
	origin string
}

func newWorld(t *testing.T, extra ...payload.Task) *world {
	var err error
	if ca == nil {
		if ca, err = testauthn.NewTestCA(); err != nil {
			t.Fatal(err)
		}
	}
	change := fixture.Script("lab.change", "true\n", "text")
	change.Risk = "change"
	f := fixture.New(t, append([]payload.Task{change}, extra...)...)
	cfg := &config.Config{InstallationID: f.Installation, TrustRootKeyIDs: []string{f.Keys.RootKeyID()}}
	cfg.Admin.RPID, cfg.Admin.ServerName, cfg.Admin.Origins = "mmp.example.test", "mmp.example.test", []string{origin}
	lg := log.New(io.Discard, "", 0)
	if testing.Verbose() {
		lg = log.New(os.Stderr, "gui test: ", 0)
	}
	api, err := adminapi.New(cfg, f.DB, lg)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, f: f, api: api, ctx: context.Background(), now: time.Now()}
	api.Auth.Now = func() time.Time { return w.now }
	w.g = &gui.Server{DB: f.DB, Auth: api.Auth, Approvals: api.Approvals, Rollouts: api.Rollouts, Enroll: api.Enroll, Signer: f.JobKey,
		InstallationID: f.Installation, TrustRoots: cfg.TrustRootKeyIDs, Origins: cfg.Admin.Origins, Log: lg, Now: func() time.Time { return w.now }}
	if err := w.g.Init(); err != nil {
		t.Fatal(err)
	}
	api.GUI = w.g.Handler()
	rbac.EnsureDefaults(w.ctx, f.DB)
	w.srv = httptest.NewTLSServer(api.Handler())
	t.Cleanup(w.srv.Close)
	return w
}

func (w *world) user(name, purpose string, roles ...string) *user {
	u, err := w.api.Auth.CreateUser(w.ctx, name, false)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range roles {
		rbac.Bind(w.ctx, w.f.DB, u.ID, r)
	}
	code, err := w.api.Auth.RegistrationCode(w.ctx, u.ID, purpose, "test")
	if err != nil {
		w.t.Fatal(err)
	}
	a := testauthn.MustNew(webauthn.AlgES256)
	c := &approveclient.Client{BaseURL: w.srv.URL, ServerName: "mmp.example.test", HTTP: w.srv.Client()}
	r, err := c.Register(u.ID, purpose, code, &testBackend{a})
	if err != nil {
		w.t.Fatalf("register %s: %v", name, err)
	}
	return &user{name: name, id: u.ID, keyID: r.KeyID, a: a}
}

func (w *world) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: w.srv.Client().Transport, Jar: jar}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{w: w, c: c, origin: origin}
}

func (b *browser) cookie(name string) string {
	u, _ := url.Parse(b.w.srv.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) get(path string) (*http.Response, string) {
	b.w.t.Helper()
	resp, err := b.c.Get(b.w.srv.URL + path)
	if err != nil {
		b.w.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// post sends a form (with the csrf field unless noCSRF) or JSON (with the X-CSRF-Token header).
func (b *browser) post(path string, form url.Values, js any, noCSRF bool) (*http.Response, string) {
	b.w.t.Helper()
	if b.cookie("__Host-mmp_csrf") == "" {
		b.get("/login")
	}
	var req *http.Request
	if js != nil {
		raw, _ := json.Marshal(js)
		req, _ = http.NewRequest("POST", b.w.srv.URL+path, strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		if !noCSRF {
			req.Header.Set("X-CSRF-Token", b.cookie("__Host-mmp_csrf"))
		}
	} else {
		if form == nil {
			form = url.Values{}
		}
		if !noCSRF {
			form.Set("csrf", b.cookie("__Host-mmp_csrf"))
		}
		req, _ = http.NewRequest("POST", b.w.srv.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.w.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// assertion is what mmp.js posts for a WebAuthn get() in this browser.
func assertion(u *user, rpID, origin string, challenge []byte) map[string]string {
	s, err := u.a.Assert(rpID, origin, challenge)
	if err != nil {
		panic(err)
	}
	return map[string]string{"raw_id": webauthn.B64.EncodeToString(u.a.CredentialID), "authenticator_data": s.AuthenticatorData,
		"client_data_json": s.ClientDataJSON, "signature": s.Signature}
}

// login runs the browser sign-in: begin, the challenge mmp.js computes, finish (with the given origin in client data).
func (b *browser) login(u *user, cdOrigin string) int {
	b.w.t.Helper()
	resp, body := b.post("/ui/auth/begin", nil, map[string]string{"user": u.name}, false)
	if resp.StatusCode != 200 {
		b.w.t.Fatalf("begin: %d %s", resp.StatusCode, body)
	}
	var begin struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       string `json:"nonce"`
		RPID        string `json:"rp_id"`
		ServerName  string `json:"server_name"`
	}
	json.Unmarshal([]byte(body), &begin)
	nonce, _ := webauthn.B64.DecodeString(begin.Nonce)
	ch, _ := webauthn.LoginChallenge(nonce, begin.ServerName)
	resp, _ = b.post("/ui/auth/finish", nil, map[string]any{"challenge_id": begin.ChallengeID, "assertion": assertion(u, begin.RPID, cdOrigin, ch[:])}, false)
	return resp.StatusCode
}

func (w *world) signedIn(u *user) *browser {
	b := w.browser()
	if c := b.login(u, origin); c != 200 {
		w.t.Fatalf("sign-in of %s: %d", u.name, c)
	}
	return b
}

// policy imports a POLICY listing u as approver; browser lets jobs be approved in the browser from origin.
func (w *world) policy(u *user, browser bool) { w.policyFor(u, browser, origin) }

// policyOrigin: browser approvals of jobs from o.
func (w *world) policyOrigin(u *user, o string) { w.policyFor(u, true, o) }

func (w *world) policyFor(u *user, browser bool, origin string) {
	x := &export.Exporter{DB: w.f.DB, InstallationID: w.f.Installation, Now: time.Now}
	d, err := x.Policy(w.ctx, nil, "", func(p *payload.Policy) error {
		cs, err := authn.Credentials(w.ctx, w.f.DB, "")
		if err != nil {
			return err
		}
		for _, c := range cs {
			if c.KeyID == u.keyID {
				p.Approvers = slices.DeleteFunc(p.Approvers, func(x webauthn.Approver) bool { return x.KeyID == c.KeyID })
				p.Approvers = append(p.Approvers, webauthn.Approver{KeyID: c.KeyID, UserID: c.UserID, DisplayName: u.name, CredentialID: c.CredentialID,
					Alg: c.Alg, PublicKeySPKI: c.PublicKeySPKI, DeviceBound: c.DeviceBound, AAGUID: c.AAGUID, Roles: []string{"approve", "request", "device_record"}})
			}
		}
		p.ApprovalRules.Origins["browser"] = []string{origin}
		if u, err := url.Parse(origin); err == nil && u.Hostname() == "localhost" {
			p.ApprovalRules.RPID = "localhost" // the browser run (browser_test.go): RP ID = the page's host
		}
		if browser {
			p.ApprovalRules.Allowed["job"] = []string{"client", "browser"}
			t := true
			p.DowngradeAck = &t
		}
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
	pb, _ := d.PayloadBytes()
	var pp payload.Policy
	json.Unmarshal(pb, &pp)
	env, err := devtrust.Sign("POLICY", w.f.Installation, &pp, w.f.Keys.Root())
	if err != nil {
		w.t.Fatal(err)
	}
	w.f.Import(w.t, env)
}

var pages = []string{"/", "/devices", "/devices/%DEV%", "/groups", "/jobs", "/jobs/new", "/jobs/%JOB%", "/approvals", "/rollouts", "/rollouts/new",
	"/schedules", "/standing", "/catalog", "/catalog/%TASK%", "/trust", "/logs", "/logs?text=x&level=error", "/alerts", "/audit", "/enrollment", "/users", "/access",
	"/about"}

func (w *world) page(p, job string) string {
	return strings.NewReplacer("%DEV%", w.f.DeviceID, "%JOB%", job, "%TASK%", w.f.Tasks["lab.uptime"]).Replace(p)
}

var (
	inlineScript = regexp.MustCompile(`(?i)<script(\s[^>]*)?>`)
	eventAttr    = regexp.MustCompile(`(?i)<[a-z][^>]*\son[a-z]+\s*=`)
	styleAttr    = regexp.MustCompile(`(?i)<[a-z][^>]*\sstyle\s*=|<style`)
)

// LLD Server 12.2: every page carries the CSP and the other headers, has no inline script, event handler attribute,
// style attribute or javascript: URL; scripts come only from /static.
func TestPagesHeadersNoInline(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	job, _, err := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(pages, "/login", "/static/mmp.js", "/no-such-page") {
		resp, body := b.get(w.page(p, job))
		want := 200
		if p == "/no-such-page" {
			want = 404
		}
		if resp.StatusCode != want {
			t.Errorf("%s: %d\n%s", p, resp.StatusCode, body)
			continue
		}
		h := resp.Header
		if h.Get("Content-Security-Policy") != gui.CSP || !strings.Contains(gui.CSP, "default-src 'self'; script-src 'self'; frame-ancestors 'none'") ||
			h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s: headers %v", p, h)
		}
		if strings.HasPrefix(p, "/static") {
			continue
		}
		for _, m := range inlineScript.FindAllStringSubmatch(body, -1) {
			if !regexp.MustCompile(`^\s+src="/static/[a-z.]+\.js"\s+defer$`).MatchString(m[1]) {
				t.Errorf("%s: a script tag that isn't a /static file: %q", p, m[0])
			}
		}
		if eventAttr.MatchString(body) || styleAttr.MatchString(body) || strings.Contains(strings.ToLower(body), "javascript:") {
			t.Errorf("%s: inline handler, style or javascript: URL", p)
		}
		if !strings.Contains(body, `<meta name="csrf-token" content="`) {
			t.Errorf("%s: no CSRF meta", p)
		}
	}
	// The session cookie: Secure, HttpOnly, SameSite=Strict, __Host- prefix.
	resp, _ := b.post("/ui/auth/begin", nil, map[string]string{"user": "olle"}, false)
	_ = resp
	b2 := w.browser()
	b2.get("/login")
	resp, _ = b2.post("/ui/auth/begin", nil, map[string]string{"user": "olle"}, false)
	resp2 := b2.loginResp(admin)
	for _, c := range resp2.Cookies() {
		if c.Name == "__Host-mmp_session" && (!c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/") {
			t.Fatalf("session cookie %+v", c)
		}
	}
}

func (b *browser) loginResp(u *user) *http.Response {
	_, body := b.post("/ui/auth/begin", nil, map[string]string{"user": u.name}, false)
	var begin struct {
		ChallengeID, Nonce, ServerName string `json:"-"`
	}
	var m map[string]any
	json.Unmarshal([]byte(body), &m)
	begin.ChallengeID, begin.Nonce, begin.ServerName = m["challenge_id"].(string), m["nonce"].(string), m["server_name"].(string)
	nonce, _ := webauthn.B64.DecodeString(begin.Nonce)
	ch, _ := webauthn.LoginChallenge(nonce, begin.ServerName)
	resp, _ := b.post("/ui/auth/finish", nil, map[string]any{"challenge_id": begin.ChallengeID, "assertion": assertion(u, "mmp.example.test", origin, ch[:])}, false)
	return resp
}

// CSRF (8.1): a state-changing request needs the token (form field or header, equal to the cookie) and a same-origin
// Origin; anything else is refused before the handler runs.
func TestCSRF(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	job, _, _ := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"})
	if resp, _ := b.post("/jobs/"+job+"/cancel", nil, nil, true); resp.StatusCode != 403 {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	if resp, _ := b.post("/jobs/"+job+"/cancel", url.Values{"csrf": {strings.Repeat("a", 64)}}, nil, true); resp.StatusCode != 403 {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
	b.origin = "https://evil.example"
	if resp, _ := b.post("/jobs/"+job+"/cancel", nil, nil, false); resp.StatusCode != 403 {
		t.Fatalf("cross origin: %d", resp.StatusCode)
	}
	b.origin = ""
	if resp, _ := b.post("/jobs/"+job+"/cancel", nil, nil, false); resp.StatusCode != 403 {
		t.Fatalf("no Origin or Referer: %d", resp.StatusCode)
	}
	if resp, _ := b.post("/ui/auth/begin", nil, map[string]string{"user": "olle"}, false); resp.StatusCode != 403 {
		t.Fatalf("JSON call without Origin: %d", resp.StatusCode)
	}
	b.origin = origin
	var state string
	w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", job).Scan(&state)
	if state != "ready" {
		t.Fatalf("a refused request changed the job: %s", state)
	}
	if resp, _ := b.post("/jobs/"+job+"/cancel", url.Values{"reason": {"test"}}, nil, false); resp.StatusCode != 303 {
		t.Fatalf("with token: %d", resp.StatusCode)
	}
	w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", job).Scan(&state)
	if state != "cancelled" {
		t.Fatalf("cancel: %s", state)
	}
	// Signed out, a POST with a valid token gets 401; a GET redirects to sign-in.
	nb := w.browser()
	if resp, _ := nb.post("/jobs/"+job+"/cancel", nil, nil, false); resp.StatusCode != 401 {
		t.Fatalf("signed out POST: %d", resp.StatusCode)
	}
	if resp, _ := nb.get("/devices"); resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("signed out GET: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// Content from devices, logs and catalog items is shown as text (12.2): a hostile host name, log message and task
// name appear escaped on every page that shows them.
func TestEscaping(t *testing.T) {
	evil := fixture.Script("lab.evil", "echo hi\n", "text")
	evil.Name = `<script>alert("task")</script>`
	w := newWorld(t, evil)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	w.f.DB.Exec(`UPDATE devices SET hostname_reported = '<img src=x onerror=alert(1)>' WHERE device_id = ?`, w.f.DeviceID)
	w.f.DB.Exec(`INSERT INTO log_entries (device_id, batch_seq, ts, source, level, message, fields) VALUES (?, 1, ?, 'journald', 'error',
		'<script>alert("log")</script>', '{"unit":"<b>u</b>"}')`, w.f.DeviceID, w.now.Unix()) // the GUI's clock: a later ts falls outside the window
	job, _, _ := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"})
	for _, p := range []string{"/devices", "/devices/%DEV%", "/logs", "/logs?device=%DEV%", "/jobs", "/jobs/%JOB%", "/jobs/new", "/catalog",
		"/catalog/" + w.f.Tasks["lab.evil"], "/"} {
		_, body := b.get(w.page(p, job))
		for _, raw := range []string{`<script>alert`, `<img src=x`, `<b>u</b>`} {
			if strings.Contains(body, raw) {
				t.Errorf("%s: unescaped %q", p, raw)
			}
		}
		if eventAttr.MatchString(body) {
			t.Errorf("%s: an event attribute got through", p)
		}
	}
	_, body := b.get("/devices")
	if !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("the host name isn't shown escaped")
	}
	_, body = b.get("/logs")
	if !strings.Contains(body, "&lt;script&gt;alert(&#34;log&#34;)&lt;/script&gt;") {
		t.Fatalf("the log message isn't shown escaped")
	}
	_, body = b.get("/jobs/new")
	if !strings.Contains(body, "&lt;script&gt;alert(&#34;task&#34;)&lt;/script&gt;") {
		t.Fatal("the task name isn't shown escaped")
	}
}

// RBAC per page (8.2, the existing permissions): read pages need run, approvals approve, enrollment manage-devices,
// users manage-users; the dashboard any signed-in user.
func TestPermissions(t *testing.T) {
	w := newWorld(t)
	op := w.user("carol", "login", "operator")
	nobody := w.user("ann", "login")
	bo, bn := w.signedIn(op), w.signedIn(nobody)
	for p, want := range map[string]int{"/": 200, "/devices": 200, "/jobs": 200, "/logs": 200, "/audit": 200, "/users": 403, "/enrollment": 403,
		"/approvals": 403} {
		if resp, _ := bo.get(p); resp.StatusCode != want {
			t.Errorf("operator %s: %d, want %d", p, resp.StatusCode, want)
		}
	}
	for p, want := range map[string]int{"/": 200, "/devices": 403, "/jobs": 403, "/approvals": 403, "/users": 403} {
		if resp, _ := bn.get(p); resp.StatusCode != want {
			t.Errorf("no roles %s: %d, want %d", p, resp.StatusCode, want)
		}
	}
	if resp, _ := bo.post("/users/"+op.id+"/registration-code", url.Values{"purpose": {"both"}}, nil, false); resp.StatusCode != 403 {
		t.Errorf("operator registration code: %d", resp.StatusCode)
	}
	if resp, _ := bo.post("/enrollment/tokens", url.Values{"expires": {"1h"}}, nil, false); resp.StatusCode != 403 {
		t.Errorf("operator token: %d", resp.StatusCode)
	}
	if resp, _ := bn.post("/jobs/new", url.Values{"task": {w.f.Tasks["lab.uptime"]}, "device": {w.f.DeviceID}}, nil, false); resp.StatusCode != 403 {
		t.Errorf("no roles, job create: %d", resp.StatusCode)
	}
	_, body := bo.get("/")
	if strings.Contains(body, `href="/users"`) || strings.Contains(body, `href="/approvals"`) {
		t.Error("the navigation offers pages the user can't open")
	}
}

// Sign-in (Design 4.1, 8.1, R215): WebAuthn only; an mmp-approve-origin assertion makes no GUI session; a wrong key or
// a user without one fails. Sessions end after 15 idle minutes or 8 hours. Step-up guards registration codes.
func TestSignInSessionsStepUp(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	other := w.user("bea", "both", "admin")
	b := w.browser()
	if c := b.login(admin, testauthn.NativeOrigin); c != 401 {
		t.Fatalf("mmp-approve origin as a browser sign-in: %d", c)
	}
	// The credential decides who signs in (the name only narrows allowCredentials): bea's key signs in as bea.
	if c := b.login(&user{name: "olle", a: other.a}, origin); c != 200 {
		t.Fatalf("another user's key: %d", c)
	}
	if _, body := b.get("/"); !strings.Contains(body, `<span class="who">bea`) {
		t.Fatal("bea's key didn't sign in as bea")
	}
	b = w.browser()
	if c := b.login(admin, origin); c != 200 {
		t.Fatalf("sign-in: %d", c)
	}
	// Step-up: fresh sign-in → a registration code is shown once.
	resp, body := b.post("/users/"+admin.id+"/registration-code", url.Values{"purpose": {"login"}}, nil, false)
	if resp.StatusCode != 200 || !strings.Contains(body, "shown only now") {
		t.Fatalf("registration code: %d", resp.StatusCode)
	}
	// 6 minutes later: step-up needed; confirming with another user's key is refused, with one's own it works.
	w.now = w.now.Add(6 * time.Minute)
	resp, body = b.post("/users/"+admin.id+"/registration-code", url.Values{"purpose": {"login"}}, nil, false)
	if resp.StatusCode != 403 || !strings.Contains(body, "stepup-button") {
		t.Fatalf("stale session: %d", resp.StatusCode)
	}
	if code := b.stepUp(other); code != 403 {
		t.Fatalf("step-up with another user's key: %d", code)
	}
	back := regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`).FindStringSubmatch(body)
	if back == nil {
		t.Fatal("step-up page without the pending action")
	}
	if code := b.stepUp(admin); code != 200 {
		t.Fatalf("step-up: %d", code)
	}
	// N336: the refused request is finished from /resume after the step-up (the new session inherits it).
	if r, _ := b.get("/resume/" + back[1]); r.StatusCode != 200 {
		t.Fatalf("resume page after a WebAuthn step-up: %d", r.StatusCode)
	}
	if r, body := b.post("/resume/"+back[1], nil, nil, false); r.StatusCode != 200 || !strings.Contains(body, "shown only now") {
		t.Fatalf("resume after a WebAuthn step-up: %d", r.StatusCode)
	}
	if resp, _ := b.post("/users/"+admin.id+"/registration-code", url.Values{"purpose": {"login"}}, nil, false); resp.StatusCode != 200 {
		t.Fatalf("after step-up: %d", resp.StatusCode)
	}
	// Idle 16 minutes: signed out.
	w.now = w.now.Add(16 * time.Minute)
	if resp, _ := b.get("/devices"); resp.StatusCode != 303 {
		t.Fatalf("idle session: %d", resp.StatusCode)
	}
	// 8 hours: signed out even when used.
	b = w.signedIn(admin)
	for i := 0; i < 36; i++ { // 8 h 24 min, never 15 minutes idle
		w.now = w.now.Add(14 * time.Minute)
		b.get("/")
	}
	if resp, _ := b.get("/devices"); resp.StatusCode != 303 {
		t.Fatalf("8-hour session: %d", resp.StatusCode)
	}
	// Sign out ends the session.
	b = w.signedIn(admin)
	b.post("/logout", nil, nil, false)
	if resp, _ := b.get("/devices"); resp.StatusCode != 303 {
		t.Fatal("signed out session still works")
	}
}

func (b *browser) stepUp(u *user) int {
	_, body := b.post("/ui/auth/begin", nil, map[string]string{"user": u.name}, false)
	var m map[string]any
	json.Unmarshal([]byte(body), &m)
	nonce, _ := webauthn.B64.DecodeString(m["nonce"].(string))
	ch, _ := webauthn.LoginChallenge(nonce, m["server_name"].(string))
	resp, _ := b.post("/ui/stepup/finish", nil, map[string]any{"challenge_id": m["challenge_id"], "assertion": assertion(u, "mmp.example.test", origin, ch[:])}, false)
	return resp.StatusCode
}

// The forms: a job from a catalog task (then its page), cancel, an enrollment token shown once, tags, alert ack, a
// trust draft export after step-up.
func TestFlows(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	resp, _ := b.post("/jobs/new", url.Values{"task": {w.f.Tasks["lab.uptime"]}, "device": {w.f.DeviceID}, "validity": {"600"}}, nil, false)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 303 || !strings.HasPrefix(loc, "/jobs/") {
		t.Fatalf("job create: %d %s", resp.StatusCode, loc)
	}
	id := strings.TrimPrefix(strings.SplitN(loc, "?", 2)[0], "/jobs/")
	_, body := b.get(loc)
	if !strings.Contains(body, "job created (ready)") || !strings.Contains(body, id) {
		t.Fatalf("job page:\n%s", body)
	}
	// A label (29 Nov 2026): stored next to the job, shown as the job's name and marked as unsigned; it is in no
	// signed object and the approval requests mmp-approve reads don't carry it.
	resp, _ = b.post("/jobs/new", url.Values{"task": {w.f.Tasks["lab.uptime"]}, "device": {w.f.DeviceID}, "validity": {"600"},
		"label": {"  Check uptime <b>before</b> the upgrade "}}, nil, false)
	lid := path.Base(strings.SplitN(resp.Header.Get("Location"), "?", 2)[0])
	var stored string
	var env []byte
	w.f.DB.QueryRow("SELECT label, envelope FROM jobs WHERE job_id = ?", lid).Scan(&stored, &env)
	if stored != "Check uptime <b>before</b> the upgrade" || bytes.Contains(env, []byte("Check uptime")) {
		t.Fatalf("label stored as %q; in the signed envelope: %v", stored, bytes.Contains(env, []byte("Check uptime")))
	}
	if _, lb := b.get("/jobs/" + lid); !strings.Contains(lb, "<h1>Check uptime &lt;b&gt;before&lt;/b&gt; the upgrade</h1>") || !strings.Contains(lb, "· not signed</span>") {
		t.Fatal("job page: the label isn't the heading, escaped and marked as not signed")
	}
	if _, lb := b.get("/jobs?q=before"); !strings.Contains(lb, lid) || strings.Contains(lb, id) {
		t.Fatal("job list: the text filter doesn't find the job by its label")
	}
	if r2, _ := b.post("/jobs/new", url.Values{"task": {w.f.Tasks["lab.uptime"]}, "device": {w.f.DeviceID}, "label": {strings.Repeat("x", 121)}}, nil, false); r2.StatusCode != 400 {
		t.Fatalf("a 121-character label: %d", r2.StatusCode)
	}
	if r2, _ := b.post("/jobs/new", url.Values{"task": {w.f.Tasks["lab.uptime"]}, "device": {w.f.DeviceID}, "label": {"two\nlines"}}, nil, false); r2.StatusCode != 400 {
		t.Fatalf("a label with a line break: %d", r2.StatusCode)
	}
	// A whole ID in the search box goes straight to the page; a name lists the hits.
	if r2, _ := b.get("/search?q=" + lid); r2.StatusCode != 303 || r2.Header.Get("Location") != "/jobs/"+lid {
		t.Fatalf("search by ID: %d %s", r2.StatusCode, r2.Header.Get("Location"))
	}
	if _, sb := b.get("/search?q=Check+uptime"); !strings.Contains(sb, `href="/jobs/`+lid+`"`) {
		t.Fatal("search by label finds nothing")
	}
	// The creator is shown by name, with the ID as the tooltip.
	if _, dash := b.get("/"); !strings.Contains(dash, `<td title="user:`+admin.id+`">olle</td>`) {
		t.Fatal("dashboard: the creator isn't shown by name")
	}
	b.post("/jobs/"+id+"/cancel", url.Values{"reason": {"gui test"}}, nil, false)

	_, body = b.get("/jobs/" + id)
	if !strings.Contains(body, `Cancelled by <span title="user:`+admin.id+`">olle</span>`) { // by name, the stored actor as the tooltip
		t.Fatal("cancel not shown")
	}
	resp, body = b.post("/enrollment/tokens", url.Values{"expires": {"2h"}, "classes": {"lab"}, "note": {"gui"}}, nil, false)
	if resp.StatusCode != 200 || !strings.Contains(body, "shown only now") {
		t.Fatalf("token: %d", resp.StatusCode)
	}
	if _, body = b.get("/enrollment"); strings.Contains(body, "shown only now") {
		t.Fatal("the token is shown again")
	}
	b.post("/devices/"+w.f.DeviceID+"/tags", url.Values{"tag": {"canary"}, "op": {"tag"}}, nil, false)
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM device_tags WHERE device_id = ? AND tag = 'canary'", w.f.DeviceID).Scan(&n)
	if n != 1 {
		t.Fatal("tag")
	}
	w.f.DB.Exec(`INSERT INTO alerts (kind, severity, object_ref, data, state, created_at) VALUES ('test', 'warning', 'x', '{}', 'open', NOW(6))`)
	var aid int64
	w.f.DB.QueryRow("SELECT MAX(alert_id) FROM alerts").Scan(&aid)
	b.post(fmt.Sprintf("/alerts/%d/ack", aid), nil, nil, false)
	var st string
	w.f.DB.QueryRow("SELECT state FROM alerts WHERE alert_id = ?", aid).Scan(&st)
	if st != "acknowledged" {
		t.Fatal("ack")
	}
	resp, body = b.post("/trust/export/catalog", nil, nil, false)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Disposition") == "" || !strings.Contains(body, `"CATALOG"`) {
		t.Fatalf("catalog draft: %d %s", resp.StatusCode, body)
	}
	var audited int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('job.state', 'device.tag', 'alert.ack', 'trust.export_draft') AND actor = ?", "user:"+admin.id).Scan(&audited)
	if audited < 4 {
		t.Fatalf("%d audited GUI actions", audited)
	}
}

// Browser approvals (Common 6.3, 6.4): the review page shows the mmp-approve text; with a POLICY that doesn't allow
// browser approvals the page shows the mmp-approve command and begin is refused; once it allows them (simple mode),
// the security key signs the object digest and the job becomes ready.
func TestBrowserApproval(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange = true
	be, _ := w.f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	w.f.Import(t, be)
	w.policy(admin, false)
	b := w.signedIn(admin)
	id, _, st, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "test"})
	if err != nil || st != "awaiting_approval" {
		t.Fatal(st, err)
	}
	_, body := b.get("/approvals/" + id)
	if !strings.Contains(body, "mmp-approve approve "+id) || strings.Contains(body, "approve-button") || !strings.Contains(body, "lab.change") {
		t.Fatalf("review without browser approvals:\n%s", body)
	}
	if resp, body := b.post("/ui/approve/"+id+"/begin", nil, map[string]string{}, false); resp.StatusCode != 409 || !strings.Contains(body, "mmp-approve") {
		t.Fatalf("begin without browser approvals: %d %s", resp.StatusCode, body)
	}
	w.policy(admin, true)
	_, body = b.get("/approvals/" + id)
	if !strings.Contains(body, `id="approve-button"`) {
		t.Fatalf("review with browser approvals:\n%s", body)
	}
	resp, body := b.post("/ui/approve/"+id+"/begin", nil, map[string]string{}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("begin: %d %s", resp.StatusCode, body)
	}
	var bg struct {
		PendingID string   `json:"pending_id"`
		Challenge string   `json:"challenge"`
		RPID      string   `json:"rp_id"`
		Creds     []string `json:"credential_ids"`
	}
	json.Unmarshal([]byte(body), &bg)
	ch, _ := webauthn.B64.DecodeString(bg.Challenge)
	if len(ch) != 32 || !slices.Contains(bg.Creds, webauthn.B64.EncodeToString(admin.a.CredentialID)) {
		t.Fatalf("begin %+v", bg)
	}
	// An assertion made with mmp-approve's origin through the GUI is still checked against the POLICY and works too
	// (client is allowed); a foreign origin is refused by the server's own check.
	if resp, body := b.post("/ui/approve/"+id+"/finish", nil, map[string]any{"pending_id": bg.PendingID, "assertion": assertion(admin, bg.RPID, "https://evil.example", ch)}, false); resp.StatusCode != 422 || !strings.Contains(body, "E_APPROVAL_ORIGIN") {
		t.Fatalf("foreign origin: %d %s", resp.StatusCode, body)
	}
	if resp, _ := b.post("/ui/approve/"+id+"/finish", nil, map[string]any{"pending_id": bg.PendingID, "assertion": assertion(admin, bg.RPID, origin, ch)}, false); resp.StatusCode != 409 {
		t.Fatalf("a used pending approval again: %d", resp.StatusCode)
	}
	_, body = b.post("/ui/approve/"+id+"/begin", nil, map[string]string{}, false)
	json.Unmarshal([]byte(body), &bg)
	ch, _ = webauthn.B64.DecodeString(bg.Challenge)
	resp, body = b.post("/ui/approve/"+id+"/finish", nil, map[string]any{"pending_id": bg.PendingID, "assertion": assertion(admin, bg.RPID, origin, ch)}, false)
	if resp.StatusCode != 200 || !strings.Contains(body, "approvals complete") {
		t.Fatalf("finish: %d %s", resp.StatusCode, body)
	}
	w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&st)
	if st != "ready" {
		t.Fatalf("job after a browser approval: %s", st)
	}
}
