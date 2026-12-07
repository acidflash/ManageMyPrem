// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package builder is the server side of the GUI builder (decided 1 Dec 2026): an author writes a TASK in a form
// (form.go); the draft is stored unsigned (table builder_drafts); a signing request is built from it for mmp-sign
// (package signreq: the TASK draft and, when the author ticked the box, the CATALOG draft that lists it and
// replaces the task's older version); the signed file comes back and is imported with the checks of mmp-admin
// import (package publish).
//
// The builder signs nothing and nothing it stores is trusted. A draft is the author's text. The request is what
// this server made of it, and a server that was tampered with could make something else: the review in mmp-sign,
// on the signer's workstation, is where a person sees what the keys are about to sign. An upload can import
// exactly the objects its request was built for (by digest), and only with signatures that verify.
package builder

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/semantic"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/export"
	"mmp/server/internal/publish"
	"mmp/server/internal/replace"
	"mmp/server/internal/signreq"
)

// States of a draft.
const (
	StateDraft     = "draft"
	StateRequested = "requested"
	StateImported  = "imported"
	StateDiscarded = "discarded"
)

// Kinds of a draft.
const (
	KindTask    = "TASK"
	KindCatalog = "CATALOG" // only adds an imported item to the catalog
)

// MaxSigned is the largest signed file an upload takes (a TASK body is at most 256 KiB, Common 5.4).
const MaxSigned = 640 << 10

// Service is the builder.
type Service struct {
	DB             *sql.DB
	InstallationID string
	TrustRoots     []string
	Now            func() time.Time
	// Replace follows a catalog import up at once (N385: schedules moved, the replaced version's jobs cancelled,
	// moved schedules planned again). Nil: the worker does it on its next tick.
	Replace *replace.Applier
}

// Draft is a builder_drafts row.
type Draft struct {
	ID, Kind, ItemID, Version, Name string
	Task                            payload.Task // KindTask
	Add                             string       // KindCatalog: the item's digest
	AddToCatalog                    bool
	State                           string
	Request                         []byte
	ObjectDigest, CatalogDigest     string
	BaseGeneration                  int64
	Outcome                         string
	CreatedBy, UpdatedBy            string
	CreatedAt, UpdatedAt            int64          // Unix seconds
	Moves                           []replace.Move // a request's schedule choices (N385)
}

// ErrNotFound: no such draft.
var ErrNotFound = errors.New("builder: no such draft")

// ErrState: the draft isn't in the state the action needs.
type ErrState struct{ Have, Want string }

func (e *ErrState) Error() string {
	return fmt.Sprintf("this is %s, not %s: reload the page", stateWord(e.Have), stateWord(e.Want))
}

func stateWord(s string) string {
	switch s {
	case StateDraft:
		return "a draft"
	case StateRequested:
		return "a signing request"
	case StateImported:
		return "already imported"
	}
	return s
}

type catalogPayload struct {
	Add string `json:"add"`
}

func (s *Service) exporter() *export.Exporter {
	return &export.Exporter{DB: s.DB, InstallationID: s.InstallationID, Now: s.Now}
}

// EmptyTask is what a new draft starts as: a read-only, unprivileged PowerShell script for Windows.
func EmptyTask() payload.Task {
	return payload.Task{Version: "1.0.0", OS: []payload.TaskOS{{Family: "windows", MinVersion: DefaultMinVersion["windows"]}},
		Kind: "script", Interpreter: "powershell", RunAs: "unprivileged", Params: map[string]payload.ParamSpec{}, Risk: "read-only",
		Reboot: "never", Network: "none", TimeoutS: 120, Output: payload.TaskOutput{Format: "json"}, Idempotent: true}
}

// NewTask creates a task draft: empty, or a copy of the imported script task from (a digest) with the next version.
func (s *Service) NewTask(ctx context.Context, actor, from string) (string, error) {
	t := EmptyTask()
	if from != "" {
		var env []byte
		err := s.DB.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", from).Scan(&env)
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("no imported task %s", from)
		}
		if err != nil {
			return "", err
		}
		if err := decodePayload(env, &t); err != nil {
			return "", err
		}
		if t.Kind != "script" {
			return "", fmt.Errorf("%s is a built-in task; the builder writes script tasks", t.TaskID)
		}
		t.Version = NextVersion(t.Version)
	}
	id := ids.NewUUIDv7()
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO builder_drafts (draft_id, kind, item_id, version, name, payload, add_to_catalog, state,
			created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, UTC_TIMESTAMP(6), ?, UTC_TIMESTAMP(6))`,
			id, KindTask, t.TaskID, t.Version, t.Name, raw, StateDraft, actor, actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "builder.draft", id, map[string]any{"kind": KindTask, "from": from})
	})
	return id, err
}

// decodePayload decodes a stored envelope's payload keeping numbers exact (a parameter default).
func decodePayload(env []byte, out any) error {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return err
	}
	return decodeJSON(p, out)
}

func decodeJSON(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(out)
}

const cols = `draft_id, kind, item_id, version, name, payload, add_to_catalog, state, COALESCE(request, ''), COALESCE(object_digest, ''),
	COALESCE(catalog_digest, ''), COALESCE(base_generation, 0), COALESCE(outcome, ''), created_by, updated_by,
	FLOOR(UNIX_TIMESTAMP(created_at)), FLOOR(UNIX_TIMESTAMP(updated_at)), COALESCE(schedule_moves, '')`

type scanner interface{ Scan(...any) error }

func scan(r scanner) (*Draft, error) {
	var d Draft
	var raw []byte
	var moves string
	if err := r.Scan(&d.ID, &d.Kind, &d.ItemID, &d.Version, &d.Name, &raw, &d.AddToCatalog, &d.State, &d.Request, &d.ObjectDigest,
		&d.CatalogDigest, &d.BaseGeneration, &d.Outcome, &d.CreatedBy, &d.UpdatedBy, &d.CreatedAt, &d.UpdatedAt, &moves); err != nil {
		return nil, err
	}
	if moves != "" {
		if err := json.Unmarshal([]byte(moves), &d.Moves); err != nil {
			return nil, err
		}
	}
	if d.Kind == KindCatalog {
		var c catalogPayload
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		d.Add = c.Add
		return &d, nil
	}
	if err := decodeJSON(raw, &d.Task); err != nil {
		return nil, err
	}
	if d.Task.Params == nil {
		d.Task.Params = map[string]payload.ParamSpec{}
	}
	return &d, nil
}

// Get loads a draft (any state but discarded).
func (s *Service) Get(ctx context.Context, id string) (*Draft, error) {
	d, err := scan(s.DB.QueryRowContext(ctx, "SELECT "+cols+" FROM builder_drafts WHERE draft_id = ? AND state <> ?", id, StateDiscarded))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// List returns the drafts and open signing requests, newest change first, and the last few imported ones.
func (s *Service) List(ctx context.Context) ([]*Draft, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+cols+` FROM builder_drafts WHERE state IN (?, ?) OR (state = ? AND updated_at > UTC_TIMESTAMP(6) - INTERVAL 7 DAY)
		ORDER BY state = ? , updated_at DESC LIMIT 200`, StateDraft, StateRequested, StateImported, StateImported)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Draft
	for rows.Next() {
		d, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// OpenRequests counts the signing requests that wait for their signed file.
func (s *Service) OpenRequests(ctx context.Context) int {
	var n int
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM builder_drafts WHERE state = ?", StateRequested).Scan(&n)
	return n
}

// SaveTask stores the form's task in a draft that is still a draft.
func (s *Service) SaveTask(ctx context.Context, id, actor string, t payload.Task, addToCatalog bool) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("the task is larger than 1 MiB")
	}
	cut := func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n])
		}
		return s
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE builder_drafts SET item_id = ?, version = ?, name = ?, payload = ?, add_to_catalog = ?, updated_by = ?,
		updated_at = UTC_TIMESTAMP(6) WHERE draft_id = ? AND kind = ? AND state = ?`, cut(t.TaskID, 64), cut(t.Version, 255), cut(t.Name, 255), raw,
		addToCatalog, actor, id, KindTask, StateDraft)
	if err != nil {
		return err
	}
	return s.changed(ctx, res, id, StateDraft)
}

// changed turns "no row updated" into ErrNotFound or ErrState.
func (s *Service) changed(ctx context.Context, res sql.Result, id, want string) error {
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	d, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if d.State != want {
		return &ErrState{d.State, want}
	}
	return nil // an update that changed nothing
}

// Replaced is an active version of the same task that the request's catalog takes out.
type Replaced struct {
	Digest, Version string
	Schedules       []string // names of the schedules that create jobs of this version
	Rollouts        []string // names of the rollouts of this version that haven't ended
	// P is what the import of the request's catalog will do (N385): each schedule's verdict (can it move to the new
	// version), the standing approvals that cover this version, its other jobs that haven't started, its rollouts.
	P *replace.Preview
}

// Report is what the builder can say about a task draft before anyone signs.
type Report struct {
	Problems  []string // the request can't be built
	Notes     []string
	Effective string   // the effective risk (Common 7.1)
	Needed    int64    // catalog signatures the TASK needs under the current POLICY
	Signers   []string // the POLICY's catalog signers, by name
	Policy    int64    // the POLICY version this was judged under
	Digest    string   // the TASK's object digest, known before it is signed
	Replaces  []Replaced
	NextGen   int64 // the catalog generation the request would sign
}

// OK reports whether a request can be built.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

// pathWords says where a schema or semantic refusal is, in the form's words.
func pathWords(path string) string {
	switch {
	case path == "":
		return "the task"
	case path == "/task_id":
		return "Task ID (lower-case letters, digits, dots, - and _; 3 to 64 characters)"
	case path == "/version":
		return "Version (three numbers, like 1.0.0)"
	case path == "/name":
		return "Name"
	case path == "/body":
		return "Script (it can't be empty, and at most 256 KiB)"
	case path == "/os":
		return "Where it runs (pick at least one operating system)"
	case path == "/timeout_s":
		return "Stop after (1 to 86400 seconds)"
	case path == "/run_as":
		return "Runs as (a read-only script runs as the unprivileged account)"
	case strings.HasPrefix(path, "/params/"):
		p := strings.SplitN(strings.TrimPrefix(path, "/params/"), "/", 2)
		if len(p) == 2 {
			switch p[1] {
			case "default":
				return "parameter " + p[0] + ": the default doesn't fit its own rule"
			case "pattern":
				return "parameter " + p[0] + ": the pattern isn't a valid expression (RE2)"
			case "max":
				return "parameter " + p[0] + ": the lowest value is above the highest"
			}
			return "parameter " + p[0] + " (" + p[1] + ")"
		}
		return "parameter " + p[0]
	}
	return strings.TrimPrefix(path, "/")
}

// Check judges a task draft: the form's own rules, the TASK schema and semantic rules, what is imported already,
// and (through the same code mmp-sign runs) the effective risk and the signatures it needs.
func (s *Service) Check(ctx context.Context, d *Draft) (*Report, error) {
	r := &Report{}
	t := d.Task
	if t.Kind != "script" {
		r.Problems = append(r.Problems, "The builder writes script tasks only")
		return r, nil
	}
	win := slices.ContainsFunc(t.OS, func(o payload.TaskOS) bool { return o.Family == "windows" })
	switch {
	case t.Interpreter == "powershell" && (!win || len(t.OS) > 1):
		r.Problems = append(r.Problems, "A PowerShell script runs on Windows only: untick the other systems")
	case t.Interpreter != "powershell" && win:
		r.Problems = append(r.Problems, "A bash or sh script doesn't run on Windows: untick Windows or pick PowerShell")
	}
	if t.Network != "none" && t.Network != "repo-egress" {
		r.Problems = append(r.Problems, "Network: the builder offers none or the package repositories")
	}
	pb, err := canon.Marshal(t)
	if err != nil {
		return nil, err
	}
	if code, path, _ := semantic.Validate("TASK", pb); code != refusal.OK {
		r.Problems = append(r.Problems, fmt.Sprintf("Not valid: %s (%s)", pathWords(path), code))
		return r, nil
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_items WHERE item_id = ? AND version = ?", t.TaskID, t.Version).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		r.Problems = append(r.Problems, fmt.Sprintf("%s %s is imported already: raise the version", t.TaskID, t.Version))
	}
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM builder_drafts WHERE item_id = ? AND version = ? AND state = ? AND draft_id <> ?",
		t.TaskID, t.Version, StateRequested, d.ID).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		r.Problems = append(r.Problems, fmt.Sprintf("Another signing request for %s %s is open", t.TaskID, t.Version))
	}
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_items WHERE item_id = ? AND kind <> 'TASK'", t.TaskID).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		r.Problems = append(r.Problems, fmt.Sprintf("%s is the ID of a configuration item", t.TaskID))
	}
	td, err := s.exporter().Task(ctx, t)
	if err != nil {
		return nil, err
	}
	c, err := draft.Check(td, s.InstallationID, s.TrustRoots)
	if err != nil {
		var de *draft.Error
		if errors.As(err, &de) || errors.Is(err, draft.ErrNotConfigured) {
			r.Problems = append(r.Problems, "mmp-sign would refuse it: "+err.Error())
			return r, nil
		}
		return nil, err
	}
	r.Digest, r.Effective, r.Policy = c.Digest, string(c.Effective), c.Current.PolicyVersion
	r.Needed = max(policy.CatalogThreshold(c.Current, r.Effective), 1)
	for _, k := range c.Current.CatalogSigners {
		r.Signers = append(r.Signers, k.Name)
	}
	if int64(len(r.Signers)) < r.Needed {
		r.Problems = append(r.Problems, fmt.Sprintf("The POLICY names %d catalog signer(s); a task of %s risk needs %d signatures", len(r.Signers), r.Effective, r.Needed))
	}
	if r.Effective != t.Risk {
		r.Notes = append(r.Notes, fmt.Sprintf("Counts as %s, not %s: how it runs (account, network, restart) or the task's history raises the risk", r.Effective, t.Risk))
	}
	for _, w := range c.Warnings {
		r.Notes = append(r.Notes, w)
	}
	if d.AddToCatalog {
		if r.Replaces, err = s.replaces(ctx, t.TaskID, r.Digest, &t); err != nil {
			return nil, err
		}
		gen, _, err := db.Latest(ctx, s.DB, "CATALOG")
		if err != nil {
			return nil, err
		}
		r.NextGen = gen + 1
	}
	return r, nil
}

// replaces lists the versions of item that the newest catalog has active, with what points at them and what the
// import of a catalog that replaces them with newTask (digest newDigest) would do.
func (s *Service) replaces(ctx context.Context, item, newDigest string, newTask *payload.Task) ([]Replaced, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT i.digest, i.version FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
		WHERE a.generation = (SELECT MAX(generation) FROM catalog_active) AND i.item_id = ? AND i.kind = 'TASK' ORDER BY i.version`, item)
	if err != nil {
		return nil, err
	}
	var out []Replaced
	for rows.Next() {
		var r Replaced
		if err := rows.Scan(&r.Digest, &r.Version); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	names := func(q string, arg string) ([]string, error) {
		rows, err := s.DB.QueryContext(ctx, q, arg)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var ns []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return nil, err
			}
			ns = append(ns, n)
		}
		return ns, rows.Err()
	}
	for i := range out {
		if out[i].Schedules, err = names("SELECT name FROM schedules WHERE task_digest = ? AND enabled ORDER BY name", out[i].Digest); err != nil {
			return nil, err
		}
		if out[i].Rollouts, err = names("SELECT name FROM rollouts WHERE task_digest = ? AND state IN ('active', 'paused') ORDER BY name", out[i].Digest); err != nil {
			return nil, err
		}
		if out[i].P, err = replace.Inspect(ctx, s.DB, out[i].Digest, newDigest, newTask); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// moves turns the summary page's ticks into the request's schedule choices: a schedule moves when it is ticked and
// can move; ticked nil means the default (every schedule that can move, moves).
func moves(reps []Replaced, ticked map[string]bool) []replace.Move {
	var out []replace.Move
	for _, r := range reps {
		if r.P == nil {
			continue
		}
		for _, m := range replace.DefaultMoves(r.Digest, r.P) {
			if ticked != nil {
				m.Move = m.Move && ticked[m.ScheduleID]
			}
			out = append(out, m)
		}
	}
	return out
}

func movesJSON(ms []replace.Move) any {
	if len(ms) == 0 {
		return nil
	}
	b, _ := json.Marshal(ms)
	return string(b)
}

// Title is the request's display name.
func (d *Draft) Title() string {
	if d.Name != "" {
		return d.Name
	}
	if d.ItemID != "" {
		return d.ItemID
	}
	return "Untitled task"
}

// FileName is the request's file name without its extension: the item ID, safe for a file system.
func (d *Draft) FileName() string {
	var b strings.Builder
	for _, c := range d.ItemID + "-" + d.Version {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' {
			b.WriteRune(c)
		}
	}
	if b.Len() < 2 {
		return "request-" + d.ID[:8]
	}
	return b.String()
}

// Request turns a checked task draft into a signing request: the TASK draft and, with AddToCatalog, the CATALOG
// draft that adds it and takes the task's other active versions out (decided 1 Dec: a new version replaces the
// old one). Both drafts pass the check mmp-sign runs before they are stored. ticked are the schedules ticked on
// the summary page to move to the new version at import (N385; nil: every schedule that can move); they are kept
// with the request, in no signed object.
func (s *Service) Request(ctx context.Context, id, actor string, ticked map[string]bool) error {
	d, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if d.Kind != KindTask || d.State != StateDraft {
		return &ErrState{d.State, StateDraft}
	}
	rep, err := s.Check(ctx, d)
	if err != nil {
		return err
	}
	if !rep.OK() {
		return errors.New(strings.Join(rep.Problems, "; "))
	}
	x := s.exporter()
	td, err := x.Task(ctx, d.Task)
	if err != nil {
		return err
	}
	drafts := []*draft.Draft{td}
	var catDigest string
	var base int64
	var ms []replace.Move
	if d.AddToCatalog {
		ms = moves(rep.Replaces, ticked)
		var remove []string
		for _, r := range rep.Replaces {
			remove = append(remove, r.Digest)
		}
		cd, err := s.catalogDraft(ctx, x, rep.Digest, remove, true)
		if err != nil {
			return err
		}
		if catDigest, err = cd.Digest(); err != nil {
			return err
		}
		drafts, base = append(drafts, cd), rep.NextGen-1
	}
	req, err := signreq.New(id, s.InstallationID, d.Title()+" "+d.Version, drafts...)
	if err != nil {
		return err
	}
	return db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE builder_drafts SET state = ?, request = ?, object_digest = ?, catalog_digest = ?, base_generation = ?,
			schedule_moves = ?, outcome = NULL, updated_by = ?, updated_at = UTC_TIMESTAMP(6) WHERE draft_id = ? AND state = ?`, StateRequested, req.JSON(), rep.Digest,
			nullable(catDigest), base, movesJSON(ms), actor, id, StateDraft)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return &ErrState{"changed meanwhile", StateDraft}
		}
		return audit.Append(ctx, tx, actor, "builder.request", id, map[string]any{"task": d.ItemID + " " + d.Version, "task_digest": rep.Digest,
			"catalog_digest": catDigest, "replaces": len(rep.Replaces), "schedule_moves": ms})
	})
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// catalogDraft builds and checks the CATALOG draft that adds digest and removes remove; pending: digest is a draft
// of the same request.
func (s *Service) catalogDraft(ctx context.Context, x *export.Exporter, digest string, remove []string, pending bool) (*draft.Draft, error) {
	var pend []string
	if pending {
		pend = []string{digest}
	}
	cd, err := x.CatalogWith(ctx, nil, []string{digest}, remove, pend)
	if err != nil {
		return nil, err
	}
	if _, err := draft.Check(cd, s.InstallationID, s.TrustRoots); err != nil {
		return nil, fmt.Errorf("the catalog draft: %w", err)
	}
	return cd, nil
}

// RequestCatalog creates a signing request that only adds the imported item digest to the catalog (a task that was
// signed without it), replacing the item's other active versions. It returns the request's ID.
func (s *Service) RequestCatalog(ctx context.Context, actor, digest string) (string, error) {
	var kind, item, version string
	var env []byte
	var active, open int
	err := s.DB.QueryRowContext(ctx, `SELECT i.kind, i.item_id, i.version, i.envelope,
		(SELECT COUNT(*) FROM catalog_active a WHERE a.digest = i.digest AND a.generation = (SELECT MAX(generation) FROM catalog_active)),
		(SELECT COUNT(*) FROM builder_drafts b WHERE b.kind = ? AND b.state = ? AND b.object_digest = i.digest)
		FROM catalog_items i WHERE i.digest = ?`, KindCatalog, StateRequested, digest).Scan(&kind, &item, &version, &env, &active, &open)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("no imported item %s", digest)
	}
	if err != nil {
		return "", err
	}
	switch {
	case kind != "TASK":
		return "", errors.New("the builder adds tasks to the catalog; configuration items come later")
	case active > 0:
		return "", fmt.Errorf("%s %s is in the catalog already", item, version)
	case open > 0:
		return "", fmt.Errorf("a signing request that adds %s %s to the catalog is open", item, version)
	}
	var revoked int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE (kind = 'task_digest' AND ref = ?) OR (kind = 'task_id' AND ref = ?)",
		digest, item).Scan(&revoked); err != nil {
		return "", err
	}
	if revoked > 0 {
		return "", fmt.Errorf("%s %s is revoked: a catalog can't bring it back", item, version)
	}
	var t payload.Task
	if err := decodePayload(env, &t); err != nil {
		return "", err
	}
	reps, err := s.replaces(ctx, item, digest, &t)
	if err != nil {
		return "", err
	}
	ms := moves(reps, nil) // no summary page before this request: every schedule that can move, moves
	var remove []string
	for _, r := range reps {
		remove = append(remove, r.Digest)
	}
	gen, _, err := db.Latest(ctx, s.DB, "CATALOG")
	if err != nil {
		return "", err
	}
	cd, err := s.catalogDraft(ctx, s.exporter(), digest, remove, false)
	if err != nil {
		return "", err
	}
	catDigest, err := cd.Digest()
	if err != nil {
		return "", err
	}
	id := ids.NewUUIDv7()
	req, err := signreq.New(id, s.InstallationID, "Catalog: add "+t.Name+" "+version, cd)
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(catalogPayload{Add: digest})
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO builder_drafts (draft_id, kind, item_id, version, name, payload, add_to_catalog, state, request,
			object_digest, catalog_digest, base_generation, schedule_moves, created_by, created_at, updated_by, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(6), ?, UTC_TIMESTAMP(6))`, id, KindCatalog, item, version, t.Name, raw,
			StateRequested, req.JSON(), digest, catDigest, gen, movesJSON(ms), actor, actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "builder.request", id, map[string]any{"catalog_add": digest, "catalog_digest": catDigest, "replaces": len(remove),
			"schedule_moves": ms})
	})
	return id, err
}

// Stale reports whether a request's CATALOG draft was built on a catalog that is no longer the newest: its
// generation is taken, the import would refuse it, and the request has to be built again.
func (s *Service) Stale(ctx context.Context, d *Draft) (bool, error) {
	if d.State != StateRequested || d.CatalogDigest == "" {
		return false, nil
	}
	gen, _, err := db.Latest(ctx, s.DB, "CATALOG")
	return gen != d.BaseGeneration, err
}

// Reopen turns a task's signing request back into a draft (to edit it, or to build the request again). A
// catalog-only request is discarded instead.
func (s *Service) Reopen(ctx context.Context, id, actor string) error {
	d, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	to := StateDraft
	if d.Kind == KindCatalog {
		to = StateDiscarded
	}
	return db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE builder_drafts SET state = ?, request = NULL, object_digest = NULL, catalog_digest = NULL,
			base_generation = NULL, schedule_moves = NULL, updated_by = ?, updated_at = UTC_TIMESTAMP(6) WHERE draft_id = ? AND state = ?`, to, actor, id, StateRequested)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return &ErrState{d.State, StateRequested}
		}
		return audit.Append(ctx, tx, actor, "builder.request_cancel", id, map[string]any{"to": to})
	})
}

// Discard hides a draft (not a request: cancel that first).
func (s *Service) Discard(ctx context.Context, id, actor string) error {
	return db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE builder_drafts SET state = ?, updated_by = ?, updated_at = UTC_TIMESTAMP(6) WHERE draft_id = ? AND state = ?",
			StateDiscarded, actor, id, StateDraft)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return &ErrState{"not a draft", StateDraft}
		}
		return audit.Append(ctx, tx, actor, "builder.discard", id, nil)
	})
}

// Refused: the signed file can't be imported for this request; nothing changed (unless Partly says what did).
type Refused struct{ Msg string }

func (e *Refused) Error() string { return e.Msg }

func refusedf(f string, a ...any) error { return &Refused{fmt.Sprintf(f, a...)} }

// Upload imports the signed file of a request: only envelopes of the request's own objects (by digest), in the
// request's order, each through publish.Importer, which verifies exactly what mmp-admin import verifies. It
// returns what happened in a sentence. A TASK that imports while its CATALOG is refused stays imported (not
// active); the sentence says so.
func (s *Service) Upload(ctx context.Context, id, actor string, signed []byte) (string, error) {
	if len(signed) > MaxSigned {
		return "", refusedf("the file is larger than %d KiB", MaxSigned>>10)
	}
	d, err := s.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if d.State != StateRequested {
		return "", &ErrState{d.State, StateRequested}
	}
	sf, err := signreq.ParseSigned(signed)
	if err != nil {
		if signreq.IsRequest(signed) {
			return "", refusedf("this is the request file itself, not the signed file mmp-sign wrote next to it (%s)", signreq.ExtSigned)
		}
		return "", refusedf("not a signed file from mmp-sign: %v", err)
	}
	if sf.RequestID != id {
		return "", refusedf("this signed file belongs to another request (%s)", sf.RequestID)
	}
	if sf.InstallationID != s.InstallationID {
		return "", refusedf("this signed file is for another installation")
	}
	if len(sf.Envelopes) == 0 {
		return "", refusedf("the signed file holds no object: nothing got all its signatures yet")
	}
	// Which of the request's objects each envelope is; anything else is refused before anything is imported.
	var obj, cat []byte
	for i, raw := range sf.Envelopes {
		o, code, err := envelope.Open(raw, s.InstallationID)
		if code != refusal.OK {
			return "", refusedf("object %d of the file: %s: %v", i+1, code, err)
		}
		switch dg := o.DigestString(); {
		case d.Kind == KindTask && dg == d.ObjectDigest && o.Env.Type == "TASK" && obj == nil:
			obj = raw
		case d.CatalogDigest != "" && dg == d.CatalogDigest && o.Env.Type == "CATALOG" && cat == nil:
			cat = raw
		default:
			return "", refusedf("object %d of the file (%s %s) is not what this request was built for: nothing imported", i+1, o.Env.Type, dg)
		}
	}
	if d.Kind == KindTask && obj == nil {
		return "", refusedf("the signed file has the catalog but not the task: nothing imported")
	}
	im := &publish.Importer{DB: s.DB, InstallationID: s.InstallationID, TrustRoots: s.TrustRoots, FleetCheck: true}
	var parts []string
	if obj != nil {
		res, err := im.Import(ctx, obj, actor)
		if err != nil {
			return "", refusedf("the task was not imported: %v", err)
		}
		parts = append(parts, "Imported TASK "+res.Version+".")
	}
	var catErr error
	switch {
	case cat != nil:
		res, err := im.Import(ctx, cat, actor)
		if err != nil {
			catErr = err
			parts = append(parts, fmt.Sprintf("The catalog was NOT imported (%v), so the task is not active.", err))
		} else {
			parts = append(parts, "Imported CATALOG "+res.Version+": devices get it at their next check-in.")
			parts = append(parts, s.followUp(ctx, actor))
		}
	case d.CatalogDigest != "":
		parts = append(parts, "The file has no signed catalog, so the task is not active yet: add it to the catalog from its page.")
	default:
		parts = append(parts, "It is not in a catalog yet: add it to the catalog from its page.")
	}
	if d.Kind == KindCatalog && catErr != nil {
		return "", refusedf("the catalog was not imported: %v", catErr)
	}
	out := strings.TrimSpace(strings.Join(parts, " "))
	short := out
	if r := []rune(short); len(r) > 255 {
		short = string(r[:255])
	}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE builder_drafts SET state = ?, outcome = ?, updated_by = ?, updated_at = UTC_TIMESTAMP(6) WHERE draft_id = ? AND state = ?",
			StateImported, short, actor, id, StateRequested); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "builder.upload", id, map[string]any{"task": obj != nil, "catalog": cat != nil && catErr == nil})
	})
	return out, err
}

// followUp runs the catalog import's follow-up (N385) at once and says what it did; without an Applier, or when it
// fails here, the worker runs it on its next tick.
func (s *Service) followUp(ctx context.Context, actor string) string {
	if s.Replace == nil {
		if n, _ := replace.Pending(ctx, s.DB); n > 0 {
			return "The server moves the ticked schedules and cancels the old version's jobs that haven't started within a minute."
		}
		return ""
	}
	o, err := s.Replace.Apply(ctx, actor)
	if err != nil {
		return "Moving schedules and cancelling the old version's jobs didn't run here (" + err.Error() + "); the worker does it within a minute."
	}
	return o.Sentence()
}
