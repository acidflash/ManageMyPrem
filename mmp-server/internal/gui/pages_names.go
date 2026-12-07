// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"mmp/common/approval"
	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/server/internal/approvals"
	"mmp/server/internal/db"
	"mmp/server/internal/devlist"
	"mmp/server/internal/jobs"
	"mmp/server/internal/logquery"
	"mmp/server/internal/opsview"
	"mmp/server/internal/rollout"
	"mmp/server/internal/standingstore"
)

// The pages that list and show jobs, approvals, rollouts, schedules, standing approvals, alerts, the audit log and
// the catalog by name (names.go), and the search box of the top bar.

// formTime reads a time field of a form. The browser's script sends the chosen local time as UTC in <name>_utc
// (2006-01-02T15:04Z); without it the field itself is read as UTC. Empty = 0.
func formTime(r *http.Request, name string) (int64, error) {
	if v := strings.TrimSpace(r.PostFormValue(name + "_utc")); v != "" {
		t, err := time.Parse("2006-01-02T15:04Z", v)
		if err != nil {
			return 0, errors.New(name + ": the time the browser sent isn't valid")
		}
		return t.Unix(), nil
	}
	v := strings.TrimSpace(r.PostFormValue(name))
	if v == "" {
		return 0, nil
	}
	t, err := time.Parse("2006-01-02T15:04", v)
	if err != nil {
		return 0, errors.New(name + ": YYYY-MM-DDTHH:MM")
	}
	return t.Unix(), nil
}

// ---- jobs

type jobRow struct {
	ID, Device, Host, OS, Task, TaskID, TaskName, Risk, State, Mode, Origin, CreatedBy string
	CreatedByName, CreatedByHref                                                       string // the display name for user:<id>, "rollout <name>", "schedule <name>"
	Label                                                                              string // unsigned display text, may be empty
	Title                                                                              string // the label, else task name and host
	Why                                                                                string // the reason line under the state
	PartOf, PartOfHref, PartOfSub                                                      string
	StandingID, Standing                                                               string
	Batch                                                                              string
	NotBefore, NotAfter, CreatedAt                                                     int64
}

func (s *Server) jobRows(ctx context.Context, where string, args []any, limit int) []jobRow {
	rows, err := s.DB.QueryContext(ctx, `SELECT j.job_id, j.device_id, COALESCE(d.hostname_reported, ''), COALESCE(d.os_family, ''), j.task_digest,
		j.state, j.mode, j.origin, j.origin_ref, j.created_by, j.not_before, j.not_after, UNIX_TIMESTAMP(j.created_at), COALESCE(j.label, ''),
		COALESCE(j.batch_id, ''), COALESCE(j.standing_id, ''), COALESCE(j.refusal_code, ''), COALESCE(j.cancel_requested_by, ''), j.held_for_job IS NOT NULL,
		(SELECT COUNT(*) FROM approvals a WHERE a.subject = j.digest OR a.subject = (SELECT b.root FROM batches b WHERE b.batch_id = j.batch_id)),
		(SELECT r.exit_code FROM job_results r WHERE r.job_id = j.job_id AND r.exit_code IS NOT NULL ORDER BY r.received_at DESC LIMIT 1)
		FROM jobs j LEFT JOIN devices d ON d.device_id = j.device_id LEFT JOIN catalog_items c ON c.digest = j.task_digest `+where+
		` ORDER BY j.created_at DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		s.Log.Printf("gui: jobs: %v", err)
		return nil
	}
	type raw struct {
		j                          jobRow
		digest, originRef, refusal string
		cancelBy                   string
		held                       bool
		approvals                  int
		exit                       sql.NullInt64
		created                    float64
	}
	var rs []raw
	for rows.Next() {
		var x raw
		if err := rows.Scan(&x.j.ID, &x.j.Device, &x.j.Host, &x.j.OS, &x.digest, &x.j.State, &x.j.Mode, &x.j.Origin, &x.originRef, &x.j.CreatedBy,
			&x.j.NotBefore, &x.j.NotAfter, &x.created, &x.j.Label, &x.j.Batch, &x.j.StandingID, &x.refusal, &x.cancelBy, &x.held, &x.approvals, &x.exit); err != nil {
			s.Log.Printf("gui: jobs: %v", err)
			continue
		}
		rs = append(rs, x)
	}
	rows.Close()
	n := s.names(ctx)
	out := make([]jobRow, 0, len(rs))
	for _, x := range rs {
		j := x.j
		j.CreatedAt = int64(x.created)
		t := s.taskName(ctx, x.digest)
		j.TaskID, j.TaskName, j.Risk, j.Task = t.ID, t.Name, t.Risk, strings.TrimSpace(t.ID+" "+t.Version)
		if j.Host == "" {
			j.Host = shortID(j.Device)
		}
		j.Title = j.Label
		if j.Title == "" {
			j.Title = j.TaskName + " on " + j.Host
		}
		j.CreatedByName, j.CreatedByHref = n.actor(j.CreatedBy)
		j.PartOf, j.PartOfHref, j.PartOfSub = n.partOf(j.Origin, x.originRef, j.CreatedBy, j.Batch)
		if j.StandingID != "" {
			j.Standing = n.standing(j.StandingID)
		}
		cb, _ := n.actor(x.cancelBy)
		j.Why = jobWhy(&j, x.approvals, x.exit, x.refusal, cb, x.held)
		out = append(out, j)
	}
	return out
}

// jobGroups are the filter chips of the job list.
var jobGroups = []struct {
	Key, Label string
	States     []string
}{
	{"", "All", nil},
	{"approval", "Needs approval", []string{"awaiting_approval"}},
	{"progress", "In progress", []string{"ready", "delivered", "queued", "cancel_pending"}},
	{"finished", "Finished", []string{"finished"}},
	{"problems", "Problems", []string{"failed", "refused", "expired", "lost", "lapsed", "unknown", "interrupted"}},
	{"cancelled", "Cancelled", []string{"cancelled"}},
}

type chip struct {
	Label, Href string
	N           int
	On          bool
}

func (s *Server) jobList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	where, args := []string{}, []any{}
	devID := ""
	if dev := q.Get("device"); dev != "" {
		id, err := logquery.ResolveDevice(ctx, s.DB, dev)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, err)
			return
		}
		devID = id
		where, args = append(where, "j.device_id = ?"), append(args, id)
	}
	if b := q.Get("batch"); b != "" {
		where, args = append(where, "j.batch_id = ?"), append(args, b)
	}
	// The chips count within the device and batch filter, before the state and text filters.
	base, baseArgs := "", append([]any{}, args...)
	if len(where) > 0 {
		base = "WHERE " + strings.Join(where, " AND ")
	}
	byState := map[string]int{}
	total := 0
	for _, c := range s.counts(ctx, "SELECT j.state, COUNT(*) FROM jobs j "+base+" GROUP BY j.state", baseArgs...) {
		byState[c.Key] = c.Value
		total += c.Value
	}
	group := q.Get("group")
	keep := func(k string) string {
		v := r.URL.Query()
		v.Del("state")
		v.Del("done")
		if k == "" {
			v.Del("group")
		} else {
			v.Set("group", k)
		}
		if e := v.Encode(); e != "" {
			return "/jobs?" + e
		}
		return "/jobs"
	}
	var chips []chip
	for _, g := range jobGroups {
		c := chip{Label: g.Label, Href: keep(g.Key), On: g.Key == group && q.Get("state") == "", N: total}
		if g.States != nil {
			c.N = 0
			for _, st := range g.States {
				c.N += byState[st]
			}
		}
		chips = append(chips, c)
		if g.Key == group && g.States != nil && q.Get("state") == "" {
			where = append(where, "j.state IN ('"+strings.Join(g.States, "', '")+"')") // fixed words from jobGroups
		}
	}
	if st := q.Get("state"); st != "" {
		where, args = append(where, "j.state = ?"), append(args, st)
	}
	if text := strings.TrimSpace(q.Get("q")); text != "" {
		like := "%" + likeEscape(text) + "%"
		where = append(where, "(j.label LIKE ? OR d.hostname_reported LIKE ? OR c.item_id LIKE ? OR j.job_id LIKE ? OR j.created_by LIKE ?)")
		args = append(args, like, like, like, likeEscape(text)+"%", like)
	}
	w2 := ""
	if len(where) > 0 {
		w2 = "WHERE " + strings.Join(where, " AND ")
	}
	host := ""
	if devID != "" {
		host = s.names(ctx).host(devID)
	}
	s.render(w, r, "jobs", "Jobs", "jobs", map[string]any{"Jobs": s.jobRows(ctx, w2, args, 200), "State": q.Get("state"), "Device": q.Get("device"),
		"Host": host, "Batch": q.Get("batch"), "Q": q.Get("q"), "Group": group, "Chips": chips})
}

type resultView struct {
	State, Run, Stdout, Stderr, Structured, Refusal, Summary string
	Exit                                                     *int64
	Valid, Reboot                                            bool
	Started, Finished                                        int64
	Updates                                                  []updateRow
}

// updateRow is one update of a wua.scan or wua.install result.
type updateRow struct{ Title, KB, Severity, Result, Reboot string }

type step struct {
	Name, Note, Tone string // Tone: done, now, todo, bad
	At               int64
}

type param struct{ K, V string }

type techRow struct{ K, V string }

// updatesOf reads the update list and the counts of a wua.* result's structured object.
func updatesOf(st any) ([]updateRow, string) {
	m, ok := st.(map[string]any)
	if !ok {
		return nil, ""
	}
	str := func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case nil:
			return ""
		}
		return fmt.Sprint(v)
	}
	var out []updateRow
	if us, ok := m["updates"].([]any); ok {
		for _, u := range us {
			if um, ok := u.(map[string]any); ok {
				out = append(out, updateRow{str(um["title"]), str(um["kb"]), str(um["severity"]), stateOf(str(um["result"])).Phrase, str(um["reboot"])})
			}
		}
	}
	summary := ""
	if c, ok := m["counts"].(map[string]any); ok {
		var parts []string
		for _, k := range []string{"installed", "failed", "download_failed", "staged_by_os", "held_back", "not_applicable"} {
			if v, ok := c[k]; ok && str(v) != "0" {
				parts = append(parts, str(v)+" "+strings.ReplaceAll(k, "_", " "))
			}
		}
		summary = strings.Join(parts, ", ")
	} else if len(out) > 0 {
		summary = fmt.Sprintf("%d updates listed", len(out))
	}
	if src := str(m["source_used"]); src != "" {
		if summary != "" {
			summary += "; "
		}
		summary += "source: " + map[string]string{"wu": "Windows Update", "mu": "Microsoft Update", "wsus": "WSUS"}[src]
		if ep := str(m["source_endpoint"]); ep != "" {
			summary += " " + ep
		}
	}
	return out, summary
}

func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	js := s.jobRows(ctx, "WHERE j.job_id = ?", []any{id}, 1)
	if len(js) == 0 {
		s.fail(w, r, http.StatusNotFound, errors.New("no such job"))
		return
	}
	j := js[0]
	n := s.names(ctx)
	var cancelBy, paramsJSON, batchID sql.NullString
	var delivered sql.NullInt64
	var deliveries int
	var env []byte
	var outside bool
	var digest, taskDigest, originRef string
	s.DB.QueryRowContext(ctx, `SELECT cancel_requested_by, params, delivery_count, batch_id, envelope, outside_window, last_delivered_at, digest, task_digest,
		origin_ref FROM jobs WHERE job_id = ?`, id).Scan(&cancelBy, &paramsJSON, &deliveries, &batchID, &env, &outside, &delivered, &digest, &taskDigest, &originRef)
	// N297: where an approval-waiting or ready job stands against its device's maintenance windows.
	winText := ""
	if st := j.State; st == "awaiting_approval" || st == "ready" {
		if ws, err := jobs.CheckWindow(ctx, s.DB, s.InstallationID, env, outside, s.now().Unix()); err == nil && ws.Applies {
			winText = ws.String()
		}
	}
	var ps []param
	var pm map[string]any
	if json.Unmarshal([]byte(paramsJSON.String), &pm) == nil {
		for k, v := range pm {
			b, _ := json.Marshal(v)
			ps = append(ps, param{k, strings.Trim(string(b), `"`)})
		}
		sort.Slice(ps, func(a, b int) bool { return ps[a].K < ps[b].K })
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT run_id, state, structured_valid, envelope FROM job_results WHERE job_id = ? ORDER BY received_at", id)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	var results []resultView
	var started, finished int64
	tech := []techRow{{"Job ID", id}}
	for rows.Next() {
		var run, st string
		var valid sql.NullBool
		var renv []byte
		rows.Scan(&run, &st, &valid, &renv)
		var p payload.Result
		if db.PayloadOf(renv, &p) != nil {
			continue
		}
		rv := resultView{State: st, Run: run, Stdout: p.Stdout, Stderr: p.Stderr, Refusal: p.RefusalCode, Valid: valid.Bool}
		if p.ExitCode != nil {
			e := int64(*p.ExitCode)
			rv.Exit = &e
		}
		if p.StartedAt != nil {
			rv.Started, started = *p.StartedAt, *p.StartedAt
		}
		if p.FinishedAt != nil {
			rv.Finished, finished = *p.FinishedAt, *p.FinishedAt
		}
		rv.Reboot = p.RebootRequired != nil && *p.RebootRequired
		if p.Structured != nil {
			b, _ := canon.Marshal(p.Structured)
			rv.Structured = pretty(b)
			if valid.Bool {
				rv.Updates, rv.Summary = updatesOf(p.Structured)
			}
		}
		results = append(results, rv)
	}
	rows.Close()

	// The steps: created, approved (when the job needs approvals), delivered, started, the end.
	steps := []step{{Name: "Created", At: j.CreatedAt, Note: "by " + j.CreatedByName, Tone: "done"}}
	type appr struct {
		User string
		At   int64
	}
	var apprs []appr
	arows, _ := s.DB.QueryContext(ctx, `SELECT a.user_id, a.created_at FROM approvals a WHERE a.subject = ? OR a.subject =
		(SELECT b.root FROM batches b WHERE b.batch_id = ?) ORDER BY a.created_at`, digest, batchID.String)
	if arows != nil {
		for arows.Next() {
			var a appr
			arows.Scan(&a.User, &a.At)
			if u := n.user(a.User); u != "" {
				a.User = u
			}
			apprs = append(apprs, a)
		}
		arows.Close()
	}
	terminal := jobs.Terminal(j.State)
	switch {
	case len(apprs) > 0:
		who := make([]string, len(apprs))
		for i, a := range apprs {
			who[i] = a.User
		}
		steps = append(steps, step{Name: "Approved", At: apprs[len(apprs)-1].At, Note: "by " + strings.Join(who, ", "), Tone: "done"})
	case j.State == "awaiting_approval":
		steps = append(steps, step{Name: "Approval", Note: "waiting for an approver", Tone: "now"})
	case j.Standing != "":
		steps = append(steps, step{Name: "Approved", Note: "standing approval: " + j.Standing, Tone: "done"})
	}
	switch {
	case delivered.Valid && delivered.Int64 > 0:
		note := "the device fetched the job"
		if deliveries > 1 {
			note = fmt.Sprintf("fetched %d times", deliveries)
		}
		steps = append(steps, step{Name: "Delivered", At: delivered.Int64, Note: note, Tone: "done"})
	case !terminal:
		tone := "todo"
		if j.State == "ready" {
			tone = "now"
		}
		steps = append(steps, step{Name: "Delivery", Note: "at the device's next check-in", Tone: tone})
	}
	if started != 0 {
		steps = append(steps, step{Name: "Started", At: started, Tone: "done"})
	} else if !terminal {
		steps = append(steps, step{Name: "Start", Note: "not yet", Tone: "todo"})
	}
	if terminal {
		e := step{Name: stateOf(j.State).Phrase, At: finished, Tone: "done", Note: j.Why}
		if stateOf(j.State).Tone == "bad" {
			e.Tone = "bad"
		}
		if started != 0 && finished >= started && j.State == "finished" {
			e.Note = "took " + humanSeconds(finished-started)
		}
		steps = append(steps, e)
	} else {
		steps = append(steps, step{Name: "Result", Note: "not yet", Tone: "todo"})
	}

	if batchID.String != "" {
		tech = append(tech, techRow{"Batch ID", batchID.String})
	}
	tech = append(tech, techRow{"Device ID", j.Device}, techRow{"Job digest", digest}, techRow{"Task digest", taskDigest})
	if j.StandingID != "" {
		tech = append(tech, techRow{"Standing approval ID", j.StandingID})
	}
	if j.Origin != "user" {
		tech = append(tech, techRow{"Origin", originRef})
	}
	for _, rv := range results {
		tech = append(tech, techRow{"Run ID (" + rv.State + ")", rv.Run})
	}
	cb, _ := n.actor(cancelBy.String)
	s.render(w, r, "job", j.Title, "jobs", map[string]any{"Job": j, "Results": results, "Params": ps, "Steps": steps, "Approvals": apprs,
		"CancelBy": cb, "CancelByRaw": cancelBy.String, "Deliveries": deliveries, "Cancellable": !terminal && j.State != "cancel_pending",
		"CanCancel": s.Signer != nil, "Batch": batchID.String, "Window": winText, "Tech": tech, "Outside": outside,
		"NoCancel": s.noCancel(r, j.State)})
}

func (s *Server) jobNew(w http.ResponseWriter, r *http.Request) {
	devs, _ := devlist.List(r.Context(), s.DB, "active")
	s.render(w, r, "jobnew", "New job", "jobs", map[string]any{"Tasks": s.activeTasks(r.Context()), "Devices": devs,
		"Standing": s.activeStanding(r.Context()), "CanCreate": s.Signer != nil, "Device": r.URL.Query().Get("device"), "MaxLabel": jobs.MaxLabel})
}

// ---- approvals

// approvalCard is a pending request as the Approvals page shows it. Title is the requester's label when the job or
// batch has one; a label is in no signed object, so the page marks it and keeps it apart from What, Where and When.
type approvalCard struct {
	approvals.Request
	By                            string
	Title, Label, KindText        string
	What, TaskID, Risk            string
	Where                         []string
	More                          int
	NotBefore, Expires, Created   int64
	PartOf, PartOfHref, PartOfSub string
	Scope                         string // standing approvals
}

func (s *Server) approvalCards(ctx context.Context) ([]approvalCard, error) {
	l, err := s.Approvals.List(ctx)
	if err != nil {
		return nil, err
	}
	n := s.names(ctx)
	var out []approvalCard
	for _, x := range l {
		c := approvalCard{Request: x}
		c.By, _ = n.actor(x.CreatedBy)
		switch x.Kind {
		case approval.KindJob:
			c.KindText = "Job"
			if js := s.jobRows(ctx, "WHERE j.job_id = ?", []any{x.ID}, 1); len(js) == 1 {
				j := js[0]
				c.Label, c.What, c.TaskID, c.Risk, c.Where = j.Label, j.TaskName, j.Task, j.Risk, []string{j.Host}
				c.NotBefore, c.Expires, c.Created = j.NotBefore, j.NotAfter, j.CreatedAt
				c.PartOf, c.PartOfHref, c.PartOfSub = j.PartOf, j.PartOfHref, j.PartOfSub
				c.Title = j.TaskName + " on " + j.Host
			}
		case approval.KindBatch:
			c.KindText = fmt.Sprintf("Batch of %d jobs", x.Jobs)
			var label sql.NullString
			var created float64
			s.DB.QueryRowContext(ctx, "SELECT label, UNIX_TIMESTAMP(created_at) FROM batches WHERE batch_id = ?", x.ID).Scan(&label, &created)
			c.Label, c.Created = label.String, int64(created)
			js := s.jobRows(ctx, "WHERE j.batch_id = ?", []any{x.ID}, 500)
			seen, tasks := map[string]bool{}, map[string]bool{}
			var whats, ids []string
			for i, j := range js {
				if !seen[j.Host] {
					seen[j.Host] = true
					if len(c.Where) < 6 {
						c.Where = append(c.Where, j.Host)
					} else {
						c.More++
					}
				}
				if !tasks[j.Task] {
					tasks[j.Task] = true
					whats, ids = append(whats, j.TaskName), append(ids, j.Task)
					if c.Risk == "" || j.Risk == "privileged" {
						c.Risk = j.Risk
					}
				}
				if i == 0 || j.NotBefore < c.NotBefore {
					c.NotBefore = j.NotBefore
				}
				if i == 0 || j.NotAfter < c.Expires {
					c.Expires = j.NotAfter
				}
				if i == 0 {
					c.PartOf, c.PartOfHref, c.PartOfSub = j.PartOf, j.PartOfHref, j.PartOfSub
				}
			}
			sort.Strings(c.Where)
			c.What, c.TaskID = strings.Join(whats, ", then "), strings.Join(ids, " + ")
			c.Title = fmt.Sprintf("%s on %d devices", c.What, len(seen))
			if len(seen) == 1 {
				c.Title = c.What + " on " + c.Where[0]
			}
			if strings.HasPrefix(c.PartOf, "Rollout: ") {
				c.Title = strings.TrimPrefix(c.PartOf, "Rollout: ") + ", " + c.PartOfSub + ": " + c.Title
			} else {
				c.PartOf, c.PartOfHref, c.PartOfSub = "", "", ""
			}
		case approval.KindDeviceRecord:
			c.KindText = "Device record"
			host := n.host(x.ID)
			c.Title, c.What, c.Where = "Device record of "+host, "Sign the device record, so the device gets its certificate", []string{host}
			var created float64
			s.DB.QueryRowContext(ctx, "SELECT UNIX_TIMESTAMP(created_at) FROM device_record_drafts WHERE device_id = ? AND state = 'pending'", x.ID).Scan(&created)
			c.Created = int64(created)
		case approval.KindStanding:
			c.KindText = "Standing approval"
			c.Title, c.What = x.Description, "Lets the listed tasks run without an approval each time"
			if d, err := s.views().StandingShow(ctx, x.ID); err == nil {
				c.Scope, c.NotBefore, c.Expires = d.Scope, d.ValidFrom, d.ValidUntil
				c.TaskID = strings.Join(d.Tasks, ", ")
			}
		}
		if c.Title == "" {
			c.Title = x.Description
		}
		out = append(out, c)
	}
	return out, nil
}

// decided is a recent approval of a job or batch.
type decided struct {
	Title, Label, KindText, Where, By, Href string
	At                                      int64
	ID                                      string
}

func (s *Server) recentApprovals(ctx context.Context) []decided {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.user_id, a.created_at, COALESCE(j.job_id, ''), COALESCE(b.batch_id, ''), COALESCE(j.label, b.label, ''),
		COALESCE(j.task_digest, b.task_digest, ''), COALESCE(j.device_id, ''), COALESCE(b.count, 1)
		FROM approvals a LEFT JOIN jobs j ON a.subject_kind = 'job' AND j.digest = a.subject
		LEFT JOIN batches b ON a.subject_kind = 'batch' AND b.root = a.subject ORDER BY a.created_at DESC LIMIT 15`)
	if err != nil {
		return nil
	}
	type raw struct {
		user, job, batch, label, task, dev string
		at                                 int64
		count                              int
	}
	var rs []raw
	for rows.Next() {
		var x raw
		rows.Scan(&x.user, &x.at, &x.job, &x.batch, &x.label, &x.task, &x.dev, &x.count)
		rs = append(rs, x)
	}
	rows.Close()
	n := s.names(ctx)
	var out []decided
	for _, x := range rs {
		d := decided{Label: x.label, At: x.at, By: n.user(x.user)}
		if d.By == "" {
			d.By = shortID(x.user)
		}
		name := s.taskName(ctx, x.task).Name
		if x.job != "" {
			d.ID, d.KindText, d.Where, d.Href = x.job, "Job", n.host(x.dev), "/jobs/"+x.job
			d.Title = name + " on " + d.Where
		} else if x.batch != "" {
			d.ID, d.KindText, d.Where, d.Href = x.batch, fmt.Sprintf("Batch of %d jobs", x.count), fmt.Sprintf("%d devices", x.count), "/batches/"+x.batch
			d.Title = name + " on " + d.Where
		} else {
			continue
		}
		if d.Label != "" {
			d.Title = d.Label
		}
		out = append(out, d)
	}
	return out
}

func (s *Server) approvalList(w http.ResponseWriter, r *http.Request) {
	cards, err := s.approvalCards(r.Context())
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "approvals", "Approvals", "approvals", map[string]any{"Cards": cards, "Recent": s.recentApprovals(r.Context()),
		"NoCancel": s.noCancel(r, "")})
}

// noCancel says why this user can't cancel a job or batch in this state here ("" = they can). N382: the page says
// it instead of leaving the button out without a word.
func (s *Server) noCancel(r *http.Request, state string) string {
	switch {
	case state == "cancel_pending":
		return "A cancel has been sent and is waiting for the device."
	case state != "" && (jobs.Terminal(state)):
		return "It has ended; there is nothing left to cancel."
	case !s.can(r.Context(), session(r), "run"):
		return "Cancelling needs the run permission, which your roles don't give you."
	case s.Signer == nil:
		return "This server process has no job key (config keys.job), so it can't cancel here. Use mmp-admin job cancel or batch cancel."
	}
	return ""
}

// batch is the page of a batch (N382): what it is, its jobs, and the cancel of the whole batch.
func (s *Server) batch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	var taskDigest, state, by, paramsHash string
	var root, label sql.NullString
	var count int
	var outside bool
	var created float64
	if err := s.DB.QueryRowContext(ctx, `SELECT task_digest, params_hash, count, root, state, requested_by, outside_window, UNIX_TIMESTAMP(created_at), label
		FROM batches WHERE batch_id = ?`, id).Scan(&taskDigest, &paramsHash, &count, &root, &state, &by, &outside, &created, &label); err != nil {
		s.fail(w, r, http.StatusNotFound, errors.New("no such batch"))
		return
	}
	js := s.jobRows(ctx, "WHERE j.batch_id = ?", []any{id}, 1000)
	n := s.names(ctx)
	byName, _ := n.actor(by)
	t := s.taskName(ctx, taskDigest)
	title := fmt.Sprintf("%s on %d devices", t.Name, count)
	partOf, partHref, partSub, open := "", "", "", 0
	byState := map[string]int{}
	var order []string
	for i, j := range js {
		if i == 0 && j.Origin == "rollout" {
			partOf, partHref, partSub = j.PartOf, j.PartOfHref, j.PartOfSub
		}
		if !jobs.Terminal(j.State) && j.State != "cancel_pending" {
			open++
		}
		if byState[j.State] == 0 {
			order = append(order, j.State)
		}
		byState[j.State]++
	}
	if partOf != "" {
		title = strings.TrimPrefix(partOf, "Rollout: ") + ", " + partSub + ": " + title
	}
	type cnt struct {
		State string
		N     int
	}
	var counts []cnt
	for _, st := range order {
		counts = append(counts, cnt{st, byState[st]})
	}
	var apprs []struct {
		User string
		At   int64
	}
	if rows, err := s.DB.QueryContext(ctx, "SELECT user_id, created_at FROM approvals WHERE subject = ? ORDER BY created_at", root.String); err == nil {
		for rows.Next() {
			var a struct {
				User string
				At   int64
			}
			rows.Scan(&a.User, &a.At)
			if u := n.user(a.User); u != "" {
				a.User = u
			}
			apprs = append(apprs, a)
		}
		rows.Close()
	}
	no := s.noCancel(r, "")
	if open == 0 {
		no = "Every job of this batch has ended or is already being cancelled; there is nothing left to cancel."
	}
	heading := title
	if label.String != "" {
		heading = label.String
	}
	s.render(w, r, "batch", heading, "jobs", map[string]any{"ID": id, "Title": title, "Label": label.String, "By": byName, "ByRaw": by, "State": state,
		"Task": t, "Count": count, "Created": int64(created), "Jobs": js, "Counts": counts, "Open": open, "NoCancel": no, "Outside": outside,
		"PartOf": partOf, "PartOfHref": partHref, "PartOfSub": partSub, "Approvals": apprs,
		"Tech": []techRow{{"Batch ID", id}, {"Merkle root", root.String}, {"Task digest", taskDigest}, {"Parameters hash", paramsHash}}})
}

// requestLabel is the unsigned label of a job or batch request and who wrote it ("" when it has none).
func (s *Server) requestLabel(ctx context.Context, id string) (label, by string) {
	var l, c sql.NullString
	if s.DB.QueryRowContext(ctx, "SELECT label, created_by FROM jobs WHERE job_id = ?", id).Scan(&l, &c) != nil {
		s.DB.QueryRowContext(ctx, "SELECT label, requested_by FROM batches WHERE batch_id = ?", id).Scan(&l, &c)
	}
	if l.String == "" {
		return "", ""
	}
	by, _ = s.names(ctx).actor(c.String)
	return l.String, by
}

// ---- alerts and the audit log

type alertRow struct {
	ID                                          int64
	Kind, Severity, Device, DeviceID, Ref, Data string
	RefName, RefHref, State, Created            string
}

func (s *Server) alertRows(ctx context.Context, where string, limit int) []alertRow {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.alert_id, a.kind, a.severity, COALESCE(d.hostname_reported, COALESCE(a.device_id, '')), COALESCE(a.device_id, ''),
		a.object_ref, a.data, a.state, DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i UTC') FROM alerts a LEFT JOIN devices d ON d.device_id = a.device_id `+where+
		` ORDER BY a.alert_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil
	}
	var out []alertRow
	for rows.Next() {
		var a alertRow
		rows.Scan(&a.ID, &a.Kind, &a.Severity, &a.Device, &a.DeviceID, &a.Ref, &a.Data, &a.State, &a.Created)
		out = append(out, a)
	}
	rows.Close()
	n := s.names(ctx)
	for i := range out {
		out[i].RefName, out[i].RefHref = n.ref(out[i].Ref)
		if rest, ok := strings.CutPrefix(out[i].Ref, "schedule:"); ok && out[i].RefName == "" { // schedule_task_inactive (N385)
			id, _, _ := strings.Cut(rest, ":")
			out[i].RefName, out[i].RefHref = n.ref(id)
		}
		if out[i].Ref == out[i].DeviceID { // the device column already says it
			out[i].RefName, out[i].RefHref, out[i].Ref = "", "", ""
		}
	}
	return out
}

type auditRow struct {
	Seq                                     int64
	TS, Actor, ActorName, ActorHref, Action string
	Ref, RefName, RefHref, Data             string
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	where, args := []string{"1 = 1"}, []any{}
	for _, f := range []struct{ col, val string }{{"actor", q.Get("actor")}, {"action", q.Get("action")}, {"object_ref", q.Get("ref")}} {
		if f.val != "" {
			where, args = append(where, f.col+" LIKE CONCAT(?, '%')"), append(args, f.val)
		}
	}
	rows, err := s.DB.QueryContext(r.Context(), `SELECT seq, DATE_FORMAT(ts, '%Y-%m-%d %H:%i:%s UTC'), actor, action, object_ref, data FROM audit_log
		WHERE `+strings.Join(where, " AND ")+` ORDER BY seq DESC LIMIT 300`, args...)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	var out []auditRow
	for rows.Next() {
		var a auditRow
		rows.Scan(&a.Seq, &a.TS, &a.Actor, &a.Action, &a.Ref, &a.Data)
		out = append(out, a)
	}
	rows.Close()
	n := s.names(r.Context())
	for i := range out {
		out[i].ActorName, out[i].ActorHref = n.actor(out[i].Actor)
		out[i].RefName, out[i].RefHref = n.ref(out[i].Ref)
	}
	s.render(w, r, "audit", "Audit log", "audit", map[string]any{"Rows": out, "Q": map[string]string{"actor": q.Get("actor"), "action": q.Get("action"), "ref": q.Get("ref")}})
}

// ---- rollouts

func (s *Server) rolloutList(w http.ResponseWriter, r *http.Request) {
	l, err := rollout.List(r.Context(), s.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "rollouts", "Rollouts", "rollouts", l)
}

func (s *Server) rolloutShow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := rollout.Show(ctx, s.DB, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	var b bytes.Buffer
	v.Text(&b)
	n := s.names(ctx)
	by, _ := n.actor(v.CreatedBy)
	standing := ""
	if v.StandingID != "" {
		standing = n.standing(v.StandingID)
	}
	var ps []param
	for k, val := range v.Params {
		pb, _ := json.Marshal(val)
		ps = append(ps, param{k, strings.Trim(string(pb), `"`)})
	}
	sort.Slice(ps, func(a, c int) bool { return ps[a].K < ps[c].K })
	s.render(w, r, "rollout", "Rollout "+v.Name, "rollouts", map[string]any{"V": v, "Text": b.String(), "Task": s.taskName(ctx, v.TaskDigest),
		"By": by, "Standing": standing, "Params": ps, "Rings": len(v.Rings)})
}

// ---- schedules and standing approvals

type scheduleRow struct {
	opsview.ScheduleRow
	TaskName, Standing string
}

func (s *Server) schedules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l, err := s.views().Schedules(ctx)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	n := s.names(ctx)
	out := make([]scheduleRow, 0, len(l))
	for _, x := range l {
		row := scheduleRow{ScheduleRow: x, TaskName: s.taskName(ctx, x.TaskDigest).Name}
		if x.StandingID != "" {
			row.Standing = n.standing(x.StandingID)
		}
		out = append(out, row)
	}
	s.render(w, r, "schedules", "Schedules", "schedules", out)
}

func (s *Server) schedule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := s.views().ScheduleShow(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	pb, _ := json.Marshal(v.Params)
	n := s.names(ctx)
	by, _ := n.actor(v.CreatedBy)
	standing := ""
	if v.StandingID != "" {
		standing = n.standing(v.StandingID)
	}
	s.render(w, r, "schedule", "Schedule "+v.Name, "schedules", map[string]any{"V": v, "Params": string(pb), "TaskName": s.taskName(ctx, v.TaskDigest).Name,
		"By": by, "Standing": standing})
}

type standingRow struct {
	opsview.StandingRow
	By string
}

func (s *Server) standingList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l, err := s.views().Standing(ctx, r.URL.Query().Get("state"))
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	n := s.names(ctx)
	out := make([]standingRow, 0, len(l))
	for _, x := range l {
		by, _ := n.actor(x.CreatedBy)
		out = append(out, standingRow{x, by})
	}
	s.render(w, r, "standinglist", "Standing approvals", "standing", map[string]any{"Rows": out, "State": r.URL.Query().Get("state")})
}

func (s *Server) standing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := s.views().StandingShow(ctx, r.PathValue("id"))
	if errors.Is(err, standingstore.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	type task struct{ ID, Digests, Constraints string }
	var ts []task
	for _, t := range v.TaskList {
		c, _ := json.Marshal(t.ParamConstraints)
		d := "every version"
		if len(t.TaskDigests) > 0 {
			d = strings.Join(t.TaskDigests, ", ")
		}
		ts = append(ts, task{t.TaskID, d, string(c)})
	}
	by, _ := s.names(ctx).actor(v.CreatedBy)
	s.render(w, r, "standing", v.Purpose, "standing", map[string]any{"V": v, "Tasks": ts, "By": by})
}

// ---- catalog

type catRow struct {
	Digest, Kind, ID, Version, Risk, Name string
	Active                                bool
	Gen                                   int64
}

func (s *Server) catalog(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT c.digest, c.kind, c.item_id, c.version, c.effective_risk, a.digest IS NOT NULL, c.first_generation
		FROM catalog_items c LEFT JOIN catalog_active a ON a.digest = c.digest AND a.generation = (SELECT MAX(generation) FROM catalog_active) ORDER BY a.digest IS NULL, c.kind DESC, c.item_id, c.version`)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	var out []catRow
	for rows.Next() {
		var c catRow
		rows.Scan(&c.Digest, &c.Kind, &c.ID, &c.Version, &c.Risk, &c.Active, &c.Gen)
		out = append(out, c)
	}
	rows.Close()
	for i := range out {
		out[i].Name = s.taskName(r.Context(), out[i].Digest).Name
	}
	data := map[string]any{"Items": out}
	if s.canAuthor(r) {
		data["Drafts"] = s.draftRows(r)
	}
	s.render(w, r, "catalog", "Catalog", "catalog", data)
}

// ---- search

type hit struct{ Kind, Name, Sub, Href string }

// search finds devices, jobs, rollouts, schedules, standing approvals and tasks by name, and any of them by ID or
// the start of an ID. A single hit by ID goes straight to its page.
func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var hits []hit
	if len(q) > 200 {
		q = q[:200]
	}
	if q != "" {
		like, pre := "%"+likeEscape(q)+"%", likeEscape(strings.ToLower(q))+"%"
		add := func(kind, href, query string, args ...any) {
			rows, err := s.DB.QueryContext(ctx, query, args...)
			if err != nil {
				s.Log.Printf("gui: search %s: %v", kind, err)
				return
			}
			defer rows.Close()
			for rows.Next() {
				var id, name, sub sql.NullString
				rows.Scan(&id, &name, &sub)
				hits = append(hits, hit{kind, name.String, sub.String, href + id.String})
			}
		}
		add("Device", "/devices/", `SELECT device_id, COALESCE(hostname_reported, device_id), CONCAT(os_family, ' · ', state) FROM devices
			WHERE hostname_reported LIKE ? OR device_id LIKE ? ORDER BY hostname_reported LIMIT 20`, like, pre)
		add("Rollout", "/rollouts/", "SELECT rollout_id, name, state FROM rollouts WHERE name LIKE ? OR rollout_id LIKE ? ORDER BY created_at DESC LIMIT 20", like, pre)
		add("Schedule", "/schedules/", "SELECT schedule_id, name, IF(enabled, 'enabled', 'disabled') FROM schedules WHERE name LIKE ? OR schedule_id LIKE ? ORDER BY name LIMIT 20", like, pre)
		add("Standing approval", "/standing/", "SELECT standing_id, purpose, state FROM standing_approvals WHERE purpose LIKE ? OR standing_id LIKE ? ORDER BY created_at DESC LIMIT 20", like, pre)
		add("Catalog item", "/catalog/", `SELECT c.digest, CONCAT(c.item_id, ' ', c.version), c.kind FROM catalog_items c WHERE c.item_id LIKE ? OR c.digest LIKE ?
			ORDER BY c.item_id, c.version DESC LIMIT 20`, like, "sha256:"+strings.TrimPrefix(pre, "sha256:"))
		for _, j := range s.jobRows(ctx, "WHERE j.label LIKE ? OR j.job_id LIKE ? OR j.batch_id LIKE ?", []any{like, pre, pre}, 30) {
			hits = append(hits, hit{"Job", j.Title, stateOf(j.State).Phrase + " · " + j.Host, "/jobs/" + j.ID})
		}
		if session(r) != nil && s.can(ctx, session(r), "approve") {
			if cards, err := s.approvalCards(ctx); err == nil {
				for _, c := range cards {
					if strings.HasPrefix(c.ID, strings.ToLower(q)) {
						hits = append(hits, hit{"Approval request", c.Title, c.KindText, "/approvals/" + c.ID})
					}
				}
			}
		}
		if len(hits) == 1 && uuidRe.MatchString(strings.ToLower(q)) {
			http.Redirect(w, r, hits[0].Href, http.StatusSeeOther)
			return
		}
	}
	s.render(w, r, "search", "Search", "", map[string]any{"Q": q, "Hits": hits})
}

// navCounts are the numbers next to the sidebar's items that wait for someone.
func (s *Server) navCounts(ctx context.Context) map[string]int {
	return map[string]int{
		"approvals": s.count(ctx, `SELECT (SELECT COUNT(*) FROM jobs WHERE state = 'awaiting_approval' AND batch_id IS NULL) +
			(SELECT COUNT(*) FROM batches WHERE state = 'awaiting_approval') + (SELECT COUNT(*) FROM device_record_drafts WHERE state = 'pending') +
			(SELECT COUNT(*) FROM standing_approvals WHERE state = 'pending')`),
		"enrollment": s.count(ctx, "SELECT COUNT(*) FROM enrollments WHERE state = 'pending'"),
		"alerts":     s.count(ctx, "SELECT COUNT(*) FROM alerts WHERE state = 'open'"),
	}
}
