// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package gui is the web GUI (LLD Server 12.2, slice 11a): server-rendered html/template pages with htmx on the
// admin listener (:9443, next to /admin/v1). Every response carries the CSP default-src 'self'; script-src 'self';
// frame-ancestors 'none' (and nosniff, same-origin referrers, no-store); there are no inline scripts or styles: the WebAuthn
// calls and the htmx set-up are in static/mmp.js, the look in static/mmp.css, and htmx runs without eval and without
// its injected indicator styles. All output is HTML-escaped; device, log and task content is shown as text.
//
// Sign-in (Design 4.1, no passwords) is WebAuthn with a local account, or OIDC with a configured provider (oidc.go,
// slice 11b). With WebAuthn the browser builds the same challenge as mmp-approve,
// webauthn.LoginChallenge(nonce, server name), with its own origin (Common 6.3, R215); the session is the
// __Host-mmp_session cookie (Secure, HttpOnly, SameSite=Strict), ended after 15 idle minutes or 8 hours (8.1).
// Every state-changing request needs the CSRF token (double submit: the __Host-mmp_csrf cookie and the form field
// or X-CSRF-Token header) and a same-origin Origin header. Step-up (a WebAuthn-level sign-in within 5 minutes) guards
// user administration, trust exports and the builder's signing requests and uploads (builder.go). Approvals in the browser follow the POLICY: only kinds whose
// approval_rules.allowed lists "browser" with this origin (simple mode; hardened mode allows mmp-approve only).
// The GUI holds no trust root or catalog key: trust objects are exported as drafts for mmp-sign.
package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"mmp/common/version"
	"mmp/server/internal/approvals"
	"mmp/server/internal/authn"
	"mmp/server/internal/enroll"
	"mmp/server/internal/keys"
	"mmp/server/internal/oidc"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// CSP is the Content-Security-Policy of every GUI response (12.2), with base-uri, form-action and object-src locked
// down as well.
const CSP = "default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

const (
	sessionCookie = "__Host-mmp_session"
	csrfCookie    = "__Host-mmp_csrf"
)

// Server is the GUI.
type Server struct {
	DB             *sql.DB
	Auth           *authn.Service
	Approvals      *approvals.Service
	Rollouts       *rollout.Engine
	Enroll         *enroll.Service
	Signer         keys.Signer // the job key: job create and cancel; nil = those pages say so
	InstallationID string
	TrustRoots     []string // pins for approval.Verify (the trust root key IDs of the config)
	Origins        []string // the browser origins of the admin listener (config admin.origins)
	SourceURL      string   // About: [about] source_url, default the release tag (HLD R168)
	Log            *log.Logger
	Now            func() time.Time
	OIDC           *oidc.Service // sign-in providers (slice 11b); nil = local sign-in only

	pages map[string]*template.Template
	mux   *http.ServeMux // resumes a pending action through the normal route (N336)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

var funcs = template.FuncMap{
	"join":  strings.Join,
	"lower": strings.ToLower,
	"add":   func(a, b int) int { return a + b },
	"list":  func(a ...string) []string { return a },
}

// Init parses the templates; New calls it.
func (s *Server) Init() error {
	s.pages = map[string]*template.Template{}
	base, err := template.New("base").Funcs(funcs).ParseFS(templateFS, "templates/base.html")
	if err != nil {
		return err
	}
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, f := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(f, "templates/"), ".html")
		if name == "base" {
			continue
		}
		t, err := template.Must(base.Clone()).ParseFS(templateFS, f)
		if err != nil {
			return fmt.Errorf("gui: template %s: %w", f, err)
		}
		s.pages[name] = t
	}
	if s.SourceURL == "" {
		s.SourceURL = version.SourceURL()
	}
	return nil
}

// Page is what every template gets.
type Page struct {
	Title   string
	Nav     string
	User    string
	UserID  string
	Level   string // the session's sign-in level (webauthn or totp), shown next to the user name (N334)
	CSRF    string
	Flash   string
	Error   string
	Version string
	Can     map[string]bool // the user's permissions: approve, run, manage-users, manage-devices, author
	Counts  map[string]int  // the sidebar's waiting counts: approvals, enrollment, alerts, requests
	Data    any
}

type ctxKey int

const (
	keySession ctxKey = iota
	keyCSRF
)

func session(r *http.Request) *authn.Session {
	se, _ := r.Context().Value(keySession).(*authn.Session)
	return se
}

func csrfOf(r *http.Request) string { v, _ := r.Context().Value(keyCSRF).(string); return v }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// headers are set on every GUI response, errors included.
func headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin") // no-referrer would make Chrome send Origin: null on form POSTs, failing the CSRF Origin check
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
}

// sameOrigin reports whether a state-changing request comes from one of the GUI's origins (8.1: the Origin check of
// the double-submit CSRF defence). Without an Origin header the Referer's origin counts; without either it fails.
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		if ref := r.Header.Get("Referer"); ref != "" {
			if u, err := url.Parse(ref); err == nil {
				o = u.Scheme + "://" + u.Host
			}
		}
	}
	if o == "" {
		return false
	}
	for _, a := range s.Origins {
		if o == a {
			return true
		}
	}
	return false
}

// wrap adds the headers, the CSRF cookie and token, the CSRF check on state-changing methods, and the session.
// need: "" = public (sign-in page, static), "session" = any signed-in user, else an rbac action.
func (s *Server) wrap(need string, h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		w.Header().Set("Cache-Control", "no-store")
		tok := ""
		if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 64 {
			tok = c.Value
		} else {
			tok = randHex(32)
			http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}
		ctx := context.WithValue(r.Context(), keyCSRF, tok)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			sent := r.Header.Get("X-CSRF-Token")
			if sent == "" {
				sent = r.PostFormValue("csrf")
			}
			c, err := r.Cookie(csrfCookie)
			if err != nil || sent == "" || subtle.ConstantTimeCompare([]byte(sent), []byte(c.Value)) != 1 || !s.sameOrigin(r) {
				s.Log.Printf("gui: CSRF refused %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
				http.Error(w, "CSRF check failed: reload the page and try again", http.StatusForbidden)
				return
			}
		}
		if need != "" {
			c, err := r.Cookie(sessionCookie)
			var se *authn.Session
			if err == nil {
				se, err = s.Auth.Lookup(ctx, c.Value)
			}
			if err != nil || se == nil || se.Client != "browser" {
				if r.Method == http.MethodGet && r.Header.Get("HX-Request") == "" {
					http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
					return
				}
				http.Error(w, "signed out: sign in again", http.StatusUnauthorized)
				return
			}
			ctx = context.WithValue(ctx, keySession, se)
			if need != "session" && !s.can(ctx, se, need) {
				s.deny(r.WithContext(ctx), fmt.Sprintf("permission %s not held in this %s-level session", need, se.AuthLevel)) // N337
				w.WriteHeader(http.StatusForbidden)
				s.render(w, r.WithContext(ctx), "error", "Not allowed", "", fmt.Sprintf("Your roles don't grant %q, which this page needs.", need))
				return
			}
		}
		h(w, r.WithContext(ctx))
	}
}

func (s *Server) can(ctx context.Context, se *authn.Session, action string) bool {
	ok, _, err := rbac.AllowedAt(ctx, s.DB, se.AuthLevel, se.UserID, action, "", nil)
	return err == nil && ok
}

// canFor checks an action for a task and devices (job create, rollouts).
func (s *Server) canFor(r *http.Request, action, taskID string, devices []string) bool {
	se := session(r)
	ok, _, err := rbac.AllowedAt(r.Context(), s.DB, se.AuthLevel, se.UserID, action, taskID, devices)
	return err == nil && ok
}

// render executes a page template inside the layout.
func (s *Server) render(w http.ResponseWriter, r *http.Request, page, title, nav string, data any) {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	p := Page{Title: title, Nav: nav, CSRF: csrfOf(r), Version: version.Product, Data: data, Can: map[string]bool{}}
	if se := session(r); se != nil {
		p.UserID = se.UserID
		p.Level = se.AuthLevel
		s.DB.QueryRowContext(r.Context(), "SELECT display_name FROM users WHERE user_id = ?", se.UserID).Scan(&p.User)
		for _, a := range []string{rbac.Approve, rbac.Run, rbac.ManageUsers, rbac.ManageDevices, rbac.Author} {
			p.Can[a] = s.can(r.Context(), se, a)
		}
		if p.Can[rbac.Run] && r.Header.Get("HX-Request") == "" {
			p.Counts = s.navCounts(r.Context())
			if p.Can[rbac.Author] {
				p.Counts["requests"] = s.builder().OpenRequests(r.Context())
			}
		}
	}
	if page == "error" {
		p.Error, _ = data.(string)
		p.Data = nil
	}
	p.Flash = r.URL.Query().Get("done")
	var buf bytes.Buffer
	name := "base"
	if r.Header.Get("HX-Request") != "" && t.Lookup("partial") != nil {
		name = "partial"
	}
	if err := t.ExecuteTemplate(&buf, name, p); err != nil {
		s.Log.Printf("gui: render %s: %v", page, err)
		http.Error(w, "page error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

// fail shows an error page.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, err error) {
	if status >= 500 {
		s.Log.Printf("gui: %s %s: %v", r.Method, r.URL.Path, err)
	}
	w.WriteHeader(status)
	s.render(w, r, "error", "Error", "", err.Error())
}

// done redirects after a successful POST (POST, redirect, GET), with a message shown once.
func done(w http.ResponseWriter, r *http.Request, to, msg string) {
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	http.Redirect(w, r, to+sep+"done="+url.QueryEscape(msg), http.StatusSeeOther)
}

func actor(r *http.Request) string { return "user:" + session(r).UserID }

// stepUp reports whether the session signed in within 5 minutes; else it shows the step-up page.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, back string) bool {
	se := session(r)
	now := s.now().Unix()
	if se.StepUp(now) {
		return true
	}
	reason := s.stepUpReason(r, se, now)
	s.deny(r, reason)                // N337
	if r.Method == http.MethodPost { // N336: kept as a pending action, finished on /resume/{id} after the step-up
		if id, err := s.savePending(r); err == nil {
			back = "/resume/" + id
		} else {
			s.Log.Printf("gui: pending action for %s: %v", r.URL.Path, err)
		}
	}
	w.WriteHeader(http.StatusForbidden)
	s.render(w, r, "stepup", "Confirm it's you", "", map[string]any{"Back": back, "Provider": s.stepUpProvider(r, session(r).UserID, back),
		"Reason": reason, "Resume": strings.HasPrefix(back, "/resume/")})
	return false
}

// stepUpReason says why a step-up is needed (N357). For an OIDC session auth_at is the provider's auth_time: with
// single sign-on at the provider, signing in to MMP may reuse an authentication that is days old, so the message
// names the provider instead of "the last sign-in".
func (s *Server) stepUpReason(r *http.Request, se *authn.Session, now int64) string {
	if se.AuthLevel != "webauthn" {
		return "step-up required: the session is " + se.AuthLevel + " level"
	}
	limit := humanDuration(authn.StepUpWindow)
	age := humanDuration(now - se.AuthAt)
	if c, err := r.Cookie(sessionCookie); err == nil && s.Auth != nil {
		if prov, _ := s.Auth.SessionOIDC(r.Context(), c.Value); prov != "" {
			name := prov
			if s.OIDC != nil {
				if p := s.OIDC.Provider(prov); p != nil && p.Cfg.DisplayName != "" {
					name = p.Cfg.DisplayName
				}
			}
			return fmt.Sprintf("step-up required: your last authentication at %s was %s ago (signing in to MMP reused the %s session; limit %s)",
				name, age, name, limit)
		}
	}
	return fmt.Sprintf("step-up required: your last sign-in was %s ago (limit %s)", age, limit)
}

// humanDuration writes seconds as "45 s", "12 min", "3 h 5 min", "32 h" or "4 days".
func humanDuration(s int64) string {
	switch {
	case s < 0:
		s = 0
		fallthrough
	case s < 120:
		return fmt.Sprintf("%d s", s)
	case s < 2*3600:
		return fmt.Sprintf("%d min", s/60)
	case s < 10*3600:
		if m := s % 3600 / 60; m != 0 {
			return fmt.Sprintf("%d h %d min", s/3600, m)
		}
		return fmt.Sprintf("%d h", s/3600)
	case s < 72*3600:
		return fmt.Sprintf("%d h", s/3600)
	}
	return fmt.Sprintf("%d days", s/86400)
}

// ErrNotFound for unknown objects.
var ErrNotFound = errors.New("not found")

// staticTypes are the content types of the static files, independent of the host's MIME table.
var staticTypes = map[string]string{".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".png": "image/png",
	".ico": "image/x-icon", ".webmanifest": "application/manifest+json", ".txt": "text/plain; charset=utf-8",
	".md": "text/plain; charset=utf-8"}

// Handler serves the GUI pages, its JSON calls for WebAuthn and the static files. The admin API keeps /admin/v1.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	s.mux = m
	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServer(http.FS(sub))
	m.Handle("GET /static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		if ct := staticTypes[path.Ext(r.URL.Path)]; ct != "" { // not left to the host's MIME table
			w.Header().Set("Content-Type", ct)
		}
		files.ServeHTTP(w, r)
	})))
	// Browsers ask for /favicon.ico on their own.
	m.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Type", "image/x-icon")
		b, _ := fs.ReadFile(staticFS, "static/brand/favicon.ico")
		w.Write(b)
	})
	// Public
	m.HandleFunc("GET /login", s.wrap("", s.loginPage))
	m.HandleFunc("POST /ui/auth/begin", s.wrap("", s.authBegin))
	m.HandleFunc("POST /ui/auth/finish", s.wrap("", s.authFinish))
	m.HandleFunc("POST /logout", s.wrap("", s.logout))
	m.HandleFunc("GET /about", s.wrap("", s.about))
	m.HandleFunc("GET /auth/oidc/{provider}/start", s.wrap("", s.oidcStart))
	m.HandleFunc("GET /auth/oidc/{provider}/callback", s.wrap("", s.oidcCallback))
	// Any signed-in user
	m.HandleFunc("GET /{$}", s.wrap("session", s.dashboard))
	m.HandleFunc("POST /ui/stepup/finish", s.wrap("session", s.stepUpFinish))
	m.HandleFunc("GET /resume/{id}", s.wrap("session", s.resumePage))
	m.HandleFunc("POST /resume/{id}", s.wrap("session", s.resumeDo))
	// Read (run, as the admin API)
	m.HandleFunc("GET /search", s.wrap(rbac.Run, s.search))
	m.HandleFunc("GET /devices", s.wrap(rbac.Run, s.devices))
	m.HandleFunc("GET /devices/{id}", s.wrap(rbac.Run, s.device))
	m.HandleFunc("GET /groups", s.wrap(rbac.Run, s.groups))
	m.HandleFunc("GET /jobs", s.wrap(rbac.Run, s.jobList))
	m.HandleFunc("GET /jobs/new", s.wrap(rbac.Run, s.jobNew))
	m.HandleFunc("POST /jobs/new", s.wrap(rbac.Run, s.jobCreate))
	m.HandleFunc("GET /jobs/{id}", s.wrap(rbac.Run, s.job))
	m.HandleFunc("POST /jobs/{id}/cancel", s.wrap(rbac.Run, s.jobCancel))
	m.HandleFunc("GET /batches/{id}", s.wrap(rbac.Run, s.batch))
	m.HandleFunc("POST /batches/{id}/cancel", s.wrap(rbac.Run, s.batchCancel))
	m.HandleFunc("GET /rollouts", s.wrap(rbac.Run, s.rolloutList))
	m.HandleFunc("GET /rollouts/new", s.wrap(rbac.Run, s.rolloutNew))
	m.HandleFunc("POST /rollouts/new", s.wrap(rbac.Run, s.rolloutCreate))
	m.HandleFunc("GET /rollouts/{id}", s.wrap(rbac.Run, s.rolloutShow))
	m.HandleFunc("POST /rollouts/{id}/{action}", s.wrap(rbac.Run, s.rolloutAction))
	m.HandleFunc("GET /schedules", s.wrap(rbac.Run, s.schedules))
	m.HandleFunc("GET /schedules/{id}", s.wrap(rbac.Run, s.schedule))
	m.HandleFunc("GET /standing", s.wrap(rbac.Run, s.standingList))
	m.HandleFunc("GET /standing/{id}", s.wrap(rbac.Run, s.standing))
	m.HandleFunc("GET /catalog", s.wrap(rbac.Run, s.catalog))
	m.HandleFunc("GET /catalog/{digest}", s.wrap(rbac.Run, s.catalogItem))
	// The builder (author; a request and an upload also need a step-up)
	m.HandleFunc("POST /catalog/drafts", s.wrap(rbac.Author, s.draftNew))
	m.HandleFunc("GET /catalog/drafts/{id}", s.wrap(rbac.Author, s.draftEdit))
	m.HandleFunc("POST /catalog/drafts/{id}", s.wrap(rbac.Author, s.draftSave))
	m.HandleFunc("POST /catalog/drafts/{id}/discard", s.wrap(rbac.Author, s.draftDiscard))
	m.HandleFunc("GET /catalog/drafts/{id}/confirm", s.wrap(rbac.Author, s.draftConfirm))
	m.HandleFunc("POST /catalog/drafts/{id}/request", s.wrap(rbac.Author, s.draftRequest))
	m.HandleFunc("POST /catalog/activate/{digest}", s.wrap(rbac.Author, s.catalogActivate))
	m.HandleFunc("GET /catalog/requests", s.wrap(rbac.Author, s.requestList))
	m.HandleFunc("GET /catalog/requests/{id}", s.wrap(rbac.Author, s.requestPage))
	m.HandleFunc("GET /catalog/requests/{id}/file", s.wrap(rbac.Author, s.requestFile))
	m.HandleFunc("POST /catalog/requests/{id}/reopen", s.wrap(rbac.Author, s.requestReopen))
	m.HandleFunc("POST /catalog/requests/{id}/upload", s.wrap(rbac.Author, s.requestUpload))
	m.HandleFunc("GET /trust", s.wrap(rbac.Run, s.trust))
	m.HandleFunc("GET /logs", s.wrap(rbac.Run, s.logs))
	m.HandleFunc("GET /alerts", s.wrap(rbac.Run, s.alerts))
	m.HandleFunc("GET /audit", s.wrap(rbac.Run, s.audit))
	// Approvals
	m.HandleFunc("GET /approvals", s.wrap(rbac.Approve, s.approvalList))
	m.HandleFunc("GET /approvals/{id}", s.wrap(rbac.Approve, s.approvalReview))
	m.HandleFunc("POST /ui/approve/{id}/begin", s.wrap(rbac.Approve, s.approveBegin))
	m.HandleFunc("POST /ui/approve/{id}/finish", s.wrap(rbac.Approve, s.approveFinish))
	// Devices and enrollment (manage-devices)
	m.HandleFunc("POST /devices/{id}/tags", s.wrap(rbac.ManageDevices, s.deviceTag))
	m.HandleFunc("GET /enrollment", s.wrap(rbac.ManageDevices, s.enrollment))
	m.HandleFunc("POST /enrollment/tokens", s.wrap(rbac.ManageDevices, s.tokenCreate))
	m.HandleFunc("POST /enrollment/tokens/{hash}/revoke", s.wrap(rbac.ManageDevices, s.tokenRevoke))
	m.HandleFunc("POST /enrollment/{id}/{action}", s.wrap(rbac.ManageDevices, s.enrollDecide))
	m.HandleFunc("POST /alerts/{id}/ack", s.wrap(rbac.ManageDevices, s.alertAck))
	m.HandleFunc("POST /trust/export/{kind}", s.wrap(rbac.ManageDevices, s.trustExport))
	// Users (manage-users, step-up for changes)
	m.HandleFunc("GET /users", s.wrap(rbac.ManageUsers, s.users))
	m.HandleFunc("GET /access", s.wrap(rbac.ManageUsers, s.access))
	m.HandleFunc("POST /users/{id}/registration-code", s.wrap(rbac.ManageUsers, s.regCode))
	m.HandleFunc("/", s.wrap("", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such page"))
	}))
	return m
}
