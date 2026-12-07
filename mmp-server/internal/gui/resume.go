// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"mmp/common/ids"
	"mmp/server/internal/audit"
	"mmp/server/internal/authn"
	"mmp/server/internal/db"
)

// Step-up resume (N336). A step-up-guarded POST refused for an old sign-in is kept as a pending action:
// auth_challenges purpose "pending", the user, the session's key (so only this session, and the session a step-up
// replaces it with, can finish it), the path and the form without its CSRF field; single use, 5 minutes. After the
// step-up the browser lands on /resume/{id}, which says what is about to happen; its button POSTs (with the page's
// own fresh CSRF token) and the original handler runs again with every check, step-up included. Nothing is
// replayed from the old request's CSRF token, and nothing happens on a GET.

const pendingTTL = 300

// resumable are the paths a pending action may name: every step-up-guarded form (TestStepUpRoutesResumable checks
// that each handler calling stepUp has its route here). Job and batch cancel came with N301 and were missing until
// N357.
var resumable = regexp.MustCompile(`^/(users/[0-9a-f-]{36}/registration-code|trust/export/[a-z]+|(jobs|batches)/[0-9a-f-]{36}/cancel|` +
	`catalog/drafts/[0-9a-f-]{36}/request|catalog/requests/[0-9a-f-]{36}/upload|catalog/activate/sha256:[0-9a-f]{64})$`)

type pendingAction struct {
	Path string     `json:"path"`
	Form url.Values `json:"form"`
}

func (s *Server) savePending(r *http.Request) (string, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || !resumable.MatchString(r.URL.Path) {
		return "", errors.New("not resumable")
	}
	form := url.Values{}
	for k, v := range r.PostForm {
		if k != "csrf" {
			form[k] = v
		}
	}
	data, _ := json.Marshal(pendingAction{Path: r.URL.Path, Form: form})
	id := ids.NewUUIDv7()
	_, err = s.DB.ExecContext(r.Context(), `INSERT INTO auth_challenges (challenge_id, purpose, user_id, nonce, data, expires_at)
		VALUES (?, 'pending', ?, ?, ?, ?)`, id, session(r).UserID, []byte(authn.SessionKey(c.Value)), data, s.now().Unix()+pendingTTL)
	return id, err
}

// loadPending returns the pending action if it is this session's, unused and unexpired.
func (s *Server) loadPending(r *http.Request, id string) (*pendingAction, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, errors.New("no session")
	}
	var data []byte
	err = s.DB.QueryRowContext(r.Context(), `SELECT data FROM auth_challenges WHERE challenge_id = ? AND purpose = 'pending' AND user_id = ?
		AND nonce = ? AND used_at IS NULL AND expires_at >= ?`, id, session(r).UserID, []byte(authn.SessionKey(c.Value)), s.now().Unix()).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("this action has expired (5 minutes), was already done, or belongs to another session: start it again")
	}
	if err != nil {
		return nil, err
	}
	var p pendingAction
	if err := json.Unmarshal(data, &p); err != nil || !resumable.MatchString(p.Path) {
		return nil, errors.New("bad pending action")
	}
	return &p, nil
}

// describe says in words what a pending action does.
func (s *Server) describe(ctx context.Context, p *pendingAction) (string, string) {
	parts := strings.Split(p.Path, "/")
	if strings.HasPrefix(p.Path, "/jobs/") {
		id, task, host := parts[2], "", ""
		s.DB.QueryRowContext(ctx, `SELECT COALESCE(CONCAT(c.item_id, ' ', c.version), j.task_digest), COALESCE(d.hostname_reported, j.device_id)
			FROM jobs j LEFT JOIN devices d ON d.device_id = j.device_id LEFT JOIN catalog_items c ON c.digest = j.task_digest
			WHERE j.job_id = ?`, id).Scan(&task, &host)
		return fmt.Sprintf("Cancel job %s (%s, %s).", id, task, host), "Cancel job " + id
	}
	if strings.HasPrefix(p.Path, "/batches/") {
		id := parts[2]
		return fmt.Sprintf("Cancel batch %s (every job of it that hasn't finished).", id), "Cancel batch " + id
	}
	if strings.HasPrefix(p.Path, "/users/") {
		uid := strings.Split(p.Path, "/")[2]
		name := uid
		s.DB.QueryRowContext(ctx, "SELECT display_name FROM users WHERE user_id = ?", uid).Scan(&name)
		return fmt.Sprintf("Create a one-time registration code (purpose %s) for %s.", p.Form.Get("purpose"), name), "New code for " + name
	}
	if strings.HasPrefix(p.Path, "/catalog/") { // the builder (builder.go)
		switch parts[2] {
		case "drafts":
			what := "this task"
			if d, err := s.builder().Get(ctx, parts[3]); err == nil {
				what = d.Title() + " " + d.Version
			}
			return fmt.Sprintf("Create the signing request for %s.", what), "Create signing request"
		case "requests":
			what := "this signing request"
			if d, err := s.builder().Get(ctx, parts[3]); err == nil {
				what = d.Title() + " " + d.Version
			}
			return fmt.Sprintf("Import the signed file you chose for %s. The server checks every signature first.", what), "Import the signed file"
		}
		t := s.taskName(ctx, parts[3])
		return fmt.Sprintf("Create a signing request that adds %s %s to the catalog.", t.Name, t.Version), "Create signing request"
	}
	kind := strings.TrimPrefix(p.Path, "/trust/export/")
	return fmt.Sprintf("Export the next %s draft for mmp-sign.", strings.ToUpper(kind)), "Export " + strings.ToUpper(kind) + " draft"
}

// resumePage: GET /resume/{id}, after the step-up.
func (s *Server) resumePage(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPending(r, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusGone, err)
		return
	}
	what, button := s.describe(r.Context(), p)
	s.render(w, r, "resume", "Confirmed", "", map[string]string{"ID": r.PathValue("id"), "What": what, "Button": button})
}

// resumeDo: POST /resume/{id}: consume the pending action and run the original handler with its form and this
// request's CSRF token and origin; every check of that handler applies again.
func (s *Server) resumeDo(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.loadPending(r, id)
	if err != nil {
		s.fail(w, r, http.StatusGone, err)
		return
	}
	res, err := s.DB.ExecContext(r.Context(), "UPDATE auth_challenges SET used_at = ? WHERE challenge_id = ? AND purpose = 'pending' AND used_at IS NULL",
		s.now().Unix(), id)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		s.fail(w, r, http.StatusGone, errors.New("this action was already done"))
		return
	}
	form := url.Values{}
	for k, v := range p.Form {
		form[k] = v
	}
	form.Set("csrf", csrfOf(r))
	body := form.Encode()
	r2 := r.Clone(r.Context())
	r2.URL = &url.URL{Path: p.Path}
	r2.RequestURI = p.Path
	r2.Form, r2.PostForm = nil, nil
	r2.Body = readCloser{strings.NewReader(body)}
	r2.ContentLength = int64(len(body))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.Header.Del("X-CSRF-Token")
	s.mux.ServeHTTP(w, r2)
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

// deny records a refused request: the server log always; the audit log for state-changing requests and step-up
// refusals (N337).
func (s *Server) deny(r *http.Request, reason string) {
	uid := ""
	if se := session(r); se != nil {
		uid = se.UserID
	}
	s.Log.Printf("gui: denied %s %s for user %s: %s", r.Method, r.URL.Path, uid, reason)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return
	}
	actor := "anonymous@" + sourceIP(r)
	if uid != "" {
		actor = "user:" + uid
	}
	if err := db.Tx(r.Context(), s.DB, func(tx *sql.Tx) error {
		return audit.Append(r.Context(), tx, actor, "access.denied", r.Method+" "+r.URL.Path, map[string]any{"reason": reason})
	}); err != nil {
		s.Log.Printf("gui: audit of a denial: %v", err)
	}
}
