// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mmp/common/ids"
	"mmp/server/internal/authn"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/common/approval"
	"mmp/common/payload"
	"mmp/common/version"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/devlist"
	"mmp/server/internal/enroll"
	"mmp/server/internal/export"
	"mmp/server/internal/jobs"
	"mmp/server/internal/logquery"
	"mmp/server/internal/opsview"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
	"mmp/server/internal/settings"
)

func pretty(b []byte) string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return string(b)
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	return string(out)
}

// ---- dashboard and about

type kv struct {
	Key   string
	Value int
}

func (s *Server) counts(ctx context.Context, q string, args ...any) []kv {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []kv
	for rows.Next() {
		var x kv
		rows.Scan(&x.Key, &x.Value)
		out = append(out, x)
	}
	return out
}

func (s *Server) count(ctx context.Context, q string, args ...any) int {
	var n int
	s.DB.QueryRowContext(ctx, q, args...).Scan(&n)
	return n
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	reqs, _ := s.Approvals.List(ctx)
	data := map[string]any{
		"Devices":     s.counts(ctx, "SELECT state, COUNT(*) FROM devices GROUP BY state ORDER BY state"),
		"Enrollments": s.count(ctx, "SELECT COUNT(*) FROM enrollments WHERE state = 'pending'"),
		"Approvals":   len(reqs),
		"Rollouts":    s.count(ctx, "SELECT COUNT(*) FROM rollouts WHERE state IN ('active', 'paused')"),
		"Alerts":      s.alertRows(ctx, "WHERE a.state = 'open'", 10),
		"OpenAlerts":  s.count(ctx, "SELECT COUNT(*) FROM alerts WHERE state = 'open'"),
		"Jobs":        s.jobRows(ctx, "", nil, 10),
		"Clients":     s.counts(ctx, "SELECT COALESCE(client_version, '?'), COUNT(*) FROM devices WHERE state = 'active' GROUP BY 1 ORDER BY 1"),
	}
	s.render(w, r, "dashboard", "Dashboard", "dashboard", data)
}

func (s *Server) about(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if se, err := s.Auth.Lookup(r.Context(), c.Value); err == nil {
			r = r.WithContext(context.WithValue(r.Context(), keySession, se))
		}
	}
	s.render(w, r, "about", "About", "about", map[string]string{"Version": version.Product, "Source": s.SourceURL})
}

// ---- devices

type deviceView struct {
	Dev       *devlist.Device
	Held      string
	Tags      []string
	Inventory string
	InvAt     int64
	Health    string
	HealthAt  int64
	Reboot    string
	Settings  string
	Sources   string
	SettingsE string
	Jobs      []jobRow
	Logs      []logquery.Entry
	Gaps      string
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	devs, err := devlist.List(r.Context(), s.DB, state)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	s.render(w, r, "devices", "Devices", "devices", map[string]any{"Devices": devs, "State": state})
}

// rebootPending finds a reboot_pending flag in the inventory sections (Common 5.14).
func rebootPending(sections map[string]any) string {
	for name, sec := range sections {
		if m, ok := sec.(map[string]any); ok {
			if v, ok := m["reboot_pending"]; ok {
				return fmt.Sprintf("%v (%s)", v, name)
			}
		}
	}
	return "unknown"
}

func (s *Server) device(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	d, err := devlist.Show(ctx, s.DB, id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	v := deviceView{Dev: d, Reboot: "unknown (no inventory yet)"}
	var held, inv, health sql.NullString
	s.DB.QueryRowContext(ctx, "SELECT held FROM devices WHERE device_id = ?", id).Scan(&held)
	v.Held = held.String
	rows, _ := s.DB.QueryContext(ctx, "SELECT tag FROM device_tags WHERE device_id = ? ORDER BY tag", id)
	if rows != nil {
		for rows.Next() {
			var t string
			rows.Scan(&t)
			v.Tags = append(v.Tags, t)
		}
		rows.Close()
	}
	if s.DB.QueryRowContext(ctx, "SELECT sections, collected_at FROM inventory_latest WHERE device_id = ?", id).Scan(&inv, &v.InvAt) == nil {
		v.Inventory = pretty([]byte(inv.String))
		var secs map[string]any
		json.Unmarshal([]byte(inv.String), &secs)
		v.Reboot = rebootPending(secs)
	}
	if s.DB.QueryRowContext(ctx, "SELECT services, collected_at FROM health_latest WHERE device_id = ?", id).Scan(&health, &v.HealthAt) == nil {
		v.Health = pretty([]byte(health.String))
	}
	if c, err := settings.Compile(ctx, s.DB, id); err == nil {
		b, _ := json.MarshalIndent(c.Settings, "", "  ")
		src, _ := json.MarshalIndent(c.Sources, "", "  ")
		v.Settings, v.Sources = string(b), string(src)
	} else {
		v.SettingsE = err.Error()
	}
	v.Jobs = s.jobRows(ctx, "WHERE j.device_id = ?", []any{id}, 20)
	v.Logs, _ = logquery.Query(ctx, s.DB, logquery.Filter{From: 0, To: s.now().Unix(), Device: id, Limit: 20})
	s.render(w, r, "device", "Device "+d.Hostname, "devices", v)
}

func (s *Server) deviceTag(w http.ResponseWriter, r *http.Request) {
	id, tag, op := r.PathValue("id"), strings.TrimSpace(r.PostFormValue("tag")), r.PostFormValue("op")
	if tag == "" || len(tag) > 64 || (op != "tag" && op != "untag") {
		s.fail(w, r, http.StatusBadRequest, errors.New("a tag of 1 to 64 characters, op tag or untag"))
		return
	}
	err := db.Tx(r.Context(), s.DB, func(tx *sql.Tx) error {
		var err error
		if op == "tag" {
			_, err = tx.ExecContext(r.Context(), "INSERT IGNORE INTO device_tags (device_id, tag) VALUES (?, ?)", id, tag)
		} else {
			_, err = tx.ExecContext(r.Context(), "DELETE FROM device_tags WHERE device_id = ? AND tag = ?", id, tag)
		}
		if err != nil {
			return err
		}
		return audit.Append(r.Context(), tx, actor(r), "device."+op, id, map[string]any{"tag": tag})
	})
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	done(w, r, "/devices/"+id, "tag "+tag+": "+op)
}

func (s *Server) groups(w http.ResponseWriter, r *http.Request) {
	gs, err := settings.Groups(r.Context(), s.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	type g struct {
		Name     string
		Priority int
		Rule     string
		Values   string
	}
	var out []g
	for _, x := range gs {
		rb, _ := json.Marshal(x.Rule)
		vb, _ := json.MarshalIndent(x.Values, "", "  ")
		out = append(out, g{x.Name, x.Priority, string(rb), string(vb)})
	}
	s.render(w, r, "groups", "Groups and settings", "groups", out)
}

// ---- jobs

type taskOpt struct {
	Digest, ID, Version, Risk, Name string
	Params                          string
}

func (s *Server) activeTasks(ctx context.Context) []taskOpt {
	rows, err := s.DB.QueryContext(ctx, `SELECT c.digest, c.item_id, c.version, c.effective_risk, c.envelope FROM catalog_items c
		JOIN catalog_active a ON a.digest = c.digest AND a.generation = (SELECT MAX(generation) FROM catalog_active) WHERE c.kind = 'TASK' ORDER BY c.item_id, c.version`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []taskOpt
	for rows.Next() {
		var t taskOpt
		var env []byte
		rows.Scan(&t.Digest, &t.ID, &t.Version, &t.Risk, &env)
		var tk payload.Task
		if db.PayloadOf(env, &tk) == nil {
			t.Name = tk.Name
			var ps []string
			for n, sp := range tk.Params {
				ps = append(ps, n+" ("+sp.Type+")")
			}
			sort.Strings(ps)
			t.Params = strings.Join(ps, ", ")
		}
		out = append(out, t)
	}
	return out
}

func (s *Server) activeStanding(ctx context.Context) []opsview.StandingRow {
	rs, _ := (&opsview.Views{DB: s.DB, Now: s.Now}).Standing(ctx, "active")
	return rs
}

// params reads "name=value" lines into the task's typed parameters (as mmp-admin --param).
func params(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (s *Server) taskOf(ctx context.Context, digest string) (*payload.Task, error) {
	var env []byte
	if err := s.DB.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", digest).Scan(&env); err != nil {
		return nil, fmt.Errorf("task %s isn't imported", digest)
	}
	var t payload.Task
	return &t, db.PayloadOf(env, &t)
}

func (s *Server) jobCreate(w http.ResponseWriter, r *http.Request) {
	if s.Signer == nil {
		s.fail(w, r, http.StatusServiceUnavailable, errors.New("this server process has no job key (config keys.job)"))
		return
	}
	ctx := r.Context()
	t, err := s.taskOf(ctx, r.PostFormValue("task"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	devs := r.PostForm["device"]
	if len(devs) == 0 {
		s.fail(w, r, http.StatusBadRequest, errors.New("choose at least one device"))
		return
	}
	if !s.canFor(r, rbac.Run, t.TaskID, devs) {
		s.fail(w, r, http.StatusForbidden, errors.New("your roles don't let you run this task on these devices"))
		return
	}
	p, err := jobs.ParseParams(t.Params, params(r.PostFormValue("params")))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	validity, _ := strconv.ParseInt(r.PostFormValue("validity"), 10, 64)
	notBefore, err := formTime(r, "not_before")
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	label, err := jobs.CleanLabel(r.PostFormValue("label"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	c := &jobs.Creator{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.Now}
	if c.Now == nil {
		c.Now = time.Now
	}
	rq := jobs.Request{TaskDigest: r.PostFormValue("task"), Params: p, NotBefore: notBefore, ValidityS: validity, CreatedBy: actor(r),
		OutsideWindow: r.PostFormValue("outside_window") == "on", StandingID: r.PostFormValue("standing"), Label: label}
	if len(devs) > 1 {
		b, err := c.CreateBatch(ctx, jobs.BatchRequest{Request: rq, DeviceIDs: devs})
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, err)
			return
		}
		done(w, r, "/batches/"+b.ID, fmt.Sprintf("batch of %d jobs created, waiting for approval", b.Count)) // N382: its own page
		return
	}
	rq.DeviceID = devs[0]
	id, _, state, err := c.CreateWithState(ctx, rq)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	done(w, r, "/jobs/"+id, "job created ("+state+")")
}

func (s *Server) jobCancel(w http.ResponseWriter, r *http.Request) {
	if s.Signer == nil {
		s.fail(w, r, http.StatusServiceUnavailable, errors.New("this server process has no job key (config keys.job)"))
		return
	}
	id := r.PathValue("id")
	back := "/jobs/" + id
	if r.PostFormValue("back") == "approvals" { // N382: cancelled from the approval request
		back = "/approvals"
	}
	// N301: a cancel is a step-up action in the GUI (a sign-in within 5 minutes); the cancel itself is audited.
	if !s.stepUp(w, r, back) {
		return
	}
	c := &jobs.Canceller{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.Now}
	if c.Now == nil {
		c.Now = time.Now
	}
	outs, err := c.CancelJobs(r.Context(), []string{id}, actor(r), r.PostFormValue("reason"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	o := outs[0]
	msg := o.From + " → " + o.To
	if o.Note != "" {
		msg = "unchanged: " + o.Note
	}
	if back == "/approvals" {
		msg = "job " + msg
	}
	done(w, r, back, msg)
}

// batchCancel cancels every job of a batch (N301; mmp-admin batch cancel, N296): step-up, audited (batch.cancel and
// one job.state per job). It goes back to where it came from: the batch page, a job page or the Approvals page.
func (s *Server) batchCancel(w http.ResponseWriter, r *http.Request) {
	if s.Signer == nil {
		s.fail(w, r, http.StatusServiceUnavailable, errors.New("this server process has no job key (config keys.job)"))
		return
	}
	id := r.PathValue("id")
	back := "/batches/" + id // N382: the batch has a page of its own
	if j := r.PostFormValue("job"); ids.ValidUUIDv7(j) {
		back = "/jobs/" + j
	}
	if r.PostFormValue("back") == "approvals" {
		back = "/approvals"
	}
	if !s.stepUp(w, r, back) {
		return
	}
	c := &jobs.Canceller{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.Now}
	if c.Now == nil {
		c.Now = time.Now
	}
	outs, err := c.CancelBatch(r.Context(), id, actor(r), r.PostFormValue("reason"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	n := map[string]int{}
	for _, o := range outs {
		if o.Note != "" {
			n["unchanged"]++
		} else {
			n[o.To]++
		}
	}
	done(w, r, back, fmt.Sprintf("batch: %d cancelled, %d cancel pending, %d unchanged", n["cancelled"], n["cancel_pending"], n["unchanged"]))
}

// ---- approvals

func (s *Server) approvalReview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	v, err := s.verified(r, id)
	if err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	kind := kindOf(v)
	role := map[string]string{approval.KindDeviceRecord: "device_record", approval.KindStanding: "standing"}[kind]
	if role == "" {
		role = "approve"
	}
	origin := s.originFor(r)
	// N297: the server's own window check (with each device's SETTINGS), next to the review text.
	var wins []string
	for _, j := range v.Bundle.Jobs {
		if ws, err := jobs.CheckWindow(r.Context(), s.DB, s.InstallationID, j.Job, v.Bundle.OutsideWindow, s.now().Unix()); err == nil && ws.Applies {
			mark := ""
			if !ws.Fits {
				mark = "E_NO_WINDOW: "
			}
			wins = append(wins, fmt.Sprintf("%sjob %s: %s", mark, ws.JobID, ws))
		}
	}
	label, labelBy := s.requestLabel(r.Context(), id)
	s.render(w, r, "review", "Review "+shortID(id), "approvals", map[string]any{"ID": id, "Kind": kind, "Text": v.Render(s.now().Unix()), "Windows": wins,
		"Label": label, "LabelBy": labelBy, "NoCancel": s.noCancel(r, ""),
		"Browser": browserAllowed(v, kind, origin), "Origin": origin, "Policy": v.Policy.PolicyVersion, "Mode": v.Policy.Mode,
		"HasRole": v.HasRole(session(r).UserID, role), "Role": role})
}

// userNames maps "user:<id>" to display names.
func (s *Server) userNames(ctx context.Context) map[string]string {
	out := map[string]string{}
	rows, err := s.DB.QueryContext(ctx, "SELECT user_id, display_name FROM users")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, n string
		rows.Scan(&id, &n)
		out["user:"+id] = n
	}
	return out
}

// ---- rollouts

func (s *Server) rolloutNew(w http.ResponseWriter, r *http.Request) {
	devs, _ := devlist.List(r.Context(), s.DB, "active")
	s.render(w, r, "rolloutnew", "New rollout", "rollouts", map[string]any{"Tasks": s.activeTasks(r.Context()), "Devices": devs,
		"Standing": s.activeStanding(r.Context())})
}

func ints(s string) ([]int64, error) {
	var out []int64
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q: numbers separated by commas", s)
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Server) rolloutCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, err := s.taskOf(ctx, r.PostFormValue("task"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	devs := r.PostForm["device"]
	if !s.canFor(r, rbac.Run, t.TaskID, devs) {
		s.fail(w, r, http.StatusForbidden, errors.New("your roles don't let you run this task on these devices"))
		return
	}
	p, err := jobs.ParseParams(t.Params, params(r.PostFormValue("params")))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	pol := rollout.Policy{Urgent: r.PostFormValue("urgent") == "on"}
	if pol.RingPercent, err = ints(r.PostFormValue("ring_percent")); err == nil {
		pol.WaitS, err = ints(r.PostFormValue("wait_s"))
	}
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	pol.StopPercent, _ = strconv.ParseInt(r.PostFormValue("stop_percent"), 10, 64)
	pol.ValidityS, _ = strconv.ParseInt(r.PostFormValue("validity"), 10, 64)
	id, err := s.Rollouts.Create(ctx, rollout.CreateRequest{Name: r.PostFormValue("name"), TaskDigest: r.PostFormValue("task"), Params: p,
		DeviceIDs: devs, Policy: pol, Auth: r.PostFormValue("authorization"), StandingID: r.PostFormValue("standing"), CreatedBy: actor(r)})
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	done(w, r, "/rollouts/"+id, "rollout created")
}

func (s *Server) rolloutAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	v, err := rollout.Show(ctx, s.DB, id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	var devs []string
	for _, d := range v.Devices {
		devs = append(devs, d.DeviceID)
	}
	if !s.canFor(r, rbac.Run, v.TaskID, devs) {
		s.fail(w, r, http.StatusForbidden, errors.New("your roles don't cover this rollout's task and devices"))
		return
	}
	a := actor(r)
	msg := r.PathValue("action")
	switch r.PathValue("action") {
	case "pause":
		err = s.Rollouts.Pause(ctx, id, a)
	case "resume":
		err = s.Rollouts.Resume(ctx, id, a)
	case "abort":
		err = s.Rollouts.Abort(ctx, id, a)
	case "reboot":
		var job, state string
		job, state, err = s.Rollouts.Reboot(ctx, id, r.PostFormValue("device"), a)
		msg = "reboot job " + job + " (" + state + ")"
	default:
		s.fail(w, r, http.StatusNotFound, errors.New("action is pause, resume, abort or reboot"))
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	done(w, r, "/rollouts/"+id, msg)
}

// ---- schedules and standing approvals

func (s *Server) views() *opsview.Views { return &opsview.Views{DB: s.DB, Now: s.Now} }

// ---- catalog and trust

func (s *Server) catalogItem(w http.ResponseWriter, r *http.Request) {
	var c catRow
	var env []byte
	err := s.DB.QueryRowContext(r.Context(), `SELECT c.digest, c.kind, c.item_id, c.version, c.effective_risk, a.digest IS NOT NULL, c.first_generation, c.envelope
		FROM catalog_items c LEFT JOIN catalog_active a ON a.digest = c.digest AND a.generation = (SELECT MAX(generation) FROM catalog_active) WHERE c.digest = ?`, r.PathValue("digest")).
		Scan(&c.Digest, &c.Kind, &c.ID, &c.Version, &c.Risk, &c.Active, &c.Gen, &env)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, errors.New("no such catalog item"))
		return
	}
	c.Name = s.taskName(r.Context(), c.Digest).Name
	var body string
	var pl map[string]any
	if db.PayloadOf(env, &pl) == nil {
		if b, ok := pl["body"].(string); ok {
			body = b
			delete(pl, "body")
		}
	}
	mb, _ := json.MarshalIndent(pl, "", "  ")
	script := c.Kind == "TASK" && pl["kind"] == "script"
	s.render(w, r, "catalogitem", c.ID+" "+c.Version, "catalog", map[string]any{"C": c, "Manifest": string(mb), "Body": body,
		"CanCopy": script, "CanActivate": c.Kind == "TASK" && !c.Active})
}

type trustRow struct {
	Type       string
	Version    int64
	Digest     string
	ImportedBy string
	At         string
}

func (s *Server) trust(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT type, version, digest, imported_by, DATE_FORMAT(imported_at, '%Y-%m-%d %H:%i UTC') FROM trust_objects
		ORDER BY type, version DESC`)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	defer rows.Close()
	var out []trustRow
	for rows.Next() {
		var t trustRow
		rows.Scan(&t.Type, &t.Version, &t.Digest, &t.ImportedBy, &t.At)
		out = append(out, t)
	}
	pol, _ := db.CurrentPolicy(r.Context(), s.DB)
	var rules string
	if pol != nil {
		b, _ := json.MarshalIndent(pol.ApprovalRules, "", "  ")
		rules = string(b)
	}
	mode := ""
	if pol != nil {
		mode = pol.Mode
	}
	s.render(w, r, "trust", "Trust objects", "trust", map[string]any{"Rows": out, "Rules": rules, "Mode": mode})
}

// trustExport writes the next draft of a trust object for mmp-sign (6.1 step 1); nothing is signed here. Step-up.
func (s *Server) trustExport(w http.ResponseWriter, r *http.Request) {
	if !s.stepUp(w, r, "/trust") {
		return
	}
	ctx := r.Context()
	x := &export.Exporter{DB: s.DB, InstallationID: s.InstallationID, Now: s.Now}
	if x.Now == nil {
		x.Now = time.Now
	}
	kind := r.PathValue("kind")
	var raw []byte
	var err error
	switch kind {
	case "policy":
		pol, _ := db.CurrentPolicy(ctx, s.DB)
		rp := ""
		if pol != nil {
			rp = pol.ApprovalRules.RPID
		}
		d, comps, perr := x.PolicyRound(ctx, nil, rp, func(*payload.Policy) error { return nil })
		if perr == nil && len(comps) > 0 {
			perr = errors.New("this POLICY needs companion drafts in the same signing round: export it with mmp-admin export policy")
		}
		if err = perr; err == nil {
			raw, err = json.MarshalIndent(d, "", "  ")
		}
	case "baseline":
		d, berr := x.Baseline(ctx, nil, nil)
		if err = berr; err == nil {
			raw, err = json.MarshalIndent(d, "", "  ")
		}
	case "catalog":
		d, cerr := x.Catalog(ctx, nil, nil, nil)
		if err = cerr; err == nil {
			raw, err = json.MarshalIndent(d, "", "  ")
		}
	default:
		s.fail(w, r, http.StatusNotFound, errors.New("export policy, baseline or catalog (the other drafts: mmp-admin export)"))
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		return audit.Append(ctx, tx, actor(r), "trust.export_draft", kind, map[string]any{"bytes": len(raw), "client": "gui"})
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", kind+"-next.draft.json"))
	w.Write(raw)
}

// ---- logs, alerts, audit

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, until := q.Get("since"), q.Get("until")
	if since == "" {
		since = "24h"
	}
	now := s.now()
	f := logquery.Filter{To: now.Unix(), Device: q.Get("device"), Level: q.Get("level"), Source: q.Get("source"), Text: q.Get("text"), Limit: 200}
	var err error
	var entries []logquery.Entry
	if f.From, err = logquery.ParseWhen(since, now); err == nil && until != "" {
		f.To, err = logquery.ParseWhen(until, now)
	}
	if err == nil {
		entries, err = logquery.Query(r.Context(), s.DB, f)
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.render(w, r, "logs", "Logs", "logs", map[string]any{"Entries": entries, "Q": map[string]string{"since": since, "until": until,
		"device": f.Device, "level": f.Level, "source": f.Source, "text": f.Text}, "Levels": logquery.Levels, "Err": msg})
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	where := ""
	if state == "open" || state == "acknowledged" || state == "resolved" {
		where = "WHERE a.state = '" + state + "'"
	}
	s.render(w, r, "alerts", "Alerts", "alerts", map[string]any{"Alerts": s.alertRows(r.Context(), where, 200), "State": state})
}

func (s *Server) alertAck(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	err = db.Tx(r.Context(), s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), "UPDATE alerts SET state = 'acknowledged' WHERE alert_id = ? AND state = 'open'", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("no open alert with that number")
		}
		return audit.Append(r.Context(), tx, actor(r), "alert.ack", strconv.FormatInt(id, 10), map[string]any{})
	})
	if err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	done(w, r, "/alerts", fmt.Sprintf("alert %d acknowledged", id))
}

// ---- enrollment

func (s *Server) enrollment(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	toks, err := s.Enroll.ListTokens(ctx)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	pend, err := s.Enroll.List(ctx, "pending")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "enrollment", "Enrollment", "enrollment", map[string]any{"Tokens": toks, "Pending": pend, "NewToken": "", "Names": s.userNames(ctx)})
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ttl, err := time.ParseDuration(r.PostFormValue("expires"))
	if err != nil || ttl <= 0 || ttl > 30*24*time.Hour {
		s.fail(w, r, http.StatusBadRequest, errors.New("expires: a duration up to 720h, e.g. 24h"))
		return
	}
	var classes []string
	for _, c := range strings.Split(r.PostFormValue("classes"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			classes = append(classes, c)
		}
	}
	tok, _, err := s.Enroll.CreateToken(ctx, actor(r), ttl, classes, r.PostFormValue("note"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	toks, _ := s.Enroll.ListTokens(ctx)
	pend, _ := s.Enroll.List(ctx, "pending")
	// Shown once, in this response only (no redirect, so it never lands in a URL or the history).
	s.render(w, r, "enrollment", "Enrollment", "enrollment", map[string]any{"Tokens": toks, "Pending": pend, "NewToken": tok, "Names": s.userNames(ctx)})
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	h, err := s.Enroll.RevokeToken(r.Context(), r.PathValue("hash"), actor(r))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	done(w, r, "/enrollment", "token "+shortID(h)+" revoked")
}

func (s *Server) enrollDecide(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	switch r.PathValue("action") {
	case "approve":
		var classes []string
		for _, c := range strings.Split(r.PostFormValue("classes"), ",") {
			if c = strings.TrimSpace(c); c != "" {
				classes = append(classes, c)
			}
		}
		a, err := s.Enroll.Approve(r.Context(), id, classes, actor(r))
		if err != nil {
			s.fail(w, r, http.StatusConflict, err)
			return
		}
		done(w, r, "/approvals", fmt.Sprintf("approved: device %s, record v%d waits for an approver's signature", a.DeviceID, a.RecordVersion))
	case "reject":
		if err := s.Enroll.Reject(r.Context(), id, actor(r)); err != nil {
			s.fail(w, r, http.StatusConflict, err)
			return
		}
		done(w, r, "/enrollment", "enrollment rejected")
	default:
		s.fail(w, r, http.StatusNotFound, errors.New("approve or reject"))
	}
}

var _ = enroll.ErrState

// ---- users

type userRow struct {
	ID, Name, Kind, State, Roles, LastSeen string
	BreakGlass                             bool
	Creds                                  []credRow
}

type credRow struct {
	KeyID, Purpose, AAGUID, Created string
	DeviceBound                     bool
	InPolicy                        sql.NullInt64
}

func (s *Server) userRows(ctx context.Context) ([]userRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT u.user_id, u.display_name, u.kind, u.state, u.break_glass, COALESCE(DATE_FORMAT(u.last_seen_at, '%Y-%m-%d %H:%i UTC'), '-'),
		COALESCE((SELECT GROUP_CONCAT(role_id ORDER BY role_id) FROM role_bindings b WHERE b.principal_kind = 'user' AND b.principal_id = u.user_id), '')
		FROM users u ORDER BY u.display_name`)
	if err != nil {
		return nil, err
	}
	var out []userRow
	for rows.Next() {
		var u userRow
		rows.Scan(&u.ID, &u.Name, &u.Kind, &u.State, &u.BreakGlass, &u.LastSeen, &u.Roles)
		out = append(out, u)
	}
	rows.Close()
	for i := range out {
		cr, err := s.DB.QueryContext(ctx, `SELECT key_id, purpose, COALESCE(aaguid, ''), DATE_FORMAT(created_at, '%Y-%m-%d'), device_bound, in_policy_version
			FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at`, out[i].ID)
		if err != nil {
			return nil, err
		}
		for cr.Next() {
			var c credRow
			cr.Scan(&c.KeyID, &c.Purpose, &c.AAGUID, &c.Created, &c.DeviceBound, &c.InPolicy)
			out[i].Creds = append(out[i].Creds, c)
		}
		cr.Close()
	}
	return out, nil
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	us, err := s.userRows(r.Context())
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "users", "Users", "users", map[string]any{"Users": us})
}

// regCode issues a one-time registration code (8.4; user administration needs step-up). Shown once in this response.
func (s *Server) regCode(w http.ResponseWriter, r *http.Request) {
	if !s.stepUp(w, r, "/users") {
		return
	}
	id, purpose := r.PathValue("id"), r.PostFormValue("purpose")
	if purpose != "login" && purpose != "approver" && purpose != "both" {
		s.fail(w, r, http.StatusBadRequest, errors.New("purpose: login, approver or both"))
		return
	}
	code, err := s.Auth.RegistrationCode(r.Context(), id, purpose, actor(r))
	if errors.Is(err, authn.ErrOIDCApproverOnly) { // N338
		s.deny(r, err.Error())
		s.fail(w, r, http.StatusForbidden, err)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	us, _ := s.userRows(r.Context())
	s.render(w, r, "users", "Users", "users", map[string]any{"Users": us, "Code": code, "CodeUser": id, "CodePurpose": purpose})
}
