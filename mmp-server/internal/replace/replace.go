// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package replace follows up a CATALOG that takes an active TASK version out (GUI builder step 3, N385, decided
// 4 Dec 2026). Devices refuse an inactive task at start (E_TASK_UNKNOWN) and schedules create jobs up to a
// device's max_advance_s ahead, so when such a catalog is imported (any path: the builder's upload, mmp-admin
// import, the admin API; the import notes each replaced version in task_replacements) the server:
//
//   - moves the schedules the builder request ticked ("move to the new version when the catalog is imported") to the
//     new version, when they can move (Decide); a schedule that isn't ticked, can't move, or whose catalog didn't
//     come from the builder keeps the old version and raises the alert schedule_task_inactive;
//   - cancels every job of the replaced version that hasn't started (draft, awaiting_approval, ready at once;
//     delivered and queued with a CANCEL signed with the job key, as jobs.Canceller does for an admin);
//   - pauses a rollout of the replaced version that hasn't ended and cancels its jobs that haven't started: its
//     devices count as excluded, not bad, and the rollout can't resume while its task is out of the catalog;
//   - plans the moved schedules again at once (Applier.Engine), with the new version.
//
// Nothing here changes a signed object. The choices are server-side data kept with the builder request.
package replace

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"

	"mmp/common/authz"
	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/standingstore"
)

// AlertKind is the alert a schedule raises when it stays on a task version that left the catalog.
const AlertKind = "schedule_task_inactive"

// NotStarted are the job states of a job that hasn't started on its device.
var NotStarted = []string{"draft", "awaiting_approval", "ready", "delivered", "queued"}

// Move is one schedule choice of a builder request: move it to the new version at import, or not.
type Move struct {
	ScheduleID string `json:"schedule_id"`
	Name       string `json:"name"`
	From       string `json:"from"` // the replaced task digest
	Move       bool   `json:"move"`
}

// Verdict says whether a schedule can move to a new task version, and if not why and what to do.
type Verdict struct {
	OK     bool
	Reason string
	Fix    string
}

// Decide judges whether schedule s can move to the task version newDigest (task newTask, version newVersion). sa is
// the schedule's standing approval (nil: none on this server) when s.StandingID is set. A schedule can't move when
// its parameters don't validate against the new version's parameter spec, or, with a standing approval, when the
// approval doesn't cover the new version (it lists only other digests), its param_constraints don't narrow the new
// version's spec, or the schedule's parameters are outside them.
func Decide(s scheduler.Schedule, sa *payload.StandingApproval, newDigest string, newTask *payload.Task) Verdict {
	if newTask == nil || newDigest == "" {
		return Verdict{Reason: "the new catalog has no other version of this task",
			Fix: "point it at an active task (mmp-admin schedule put --name " + s.Name + " --task DIGEST …) or delete it (mmp-admin schedule delete " + s.Name + ")"}
	}
	put := fmt.Sprintf("mmp-admin schedule put --name %s --task %s", s.Name, newDigest)
	final, err := checkParams(newTask.Params, s.Params)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("its parameters don't fit version %s: %v", newTask.Version, err),
			Fix: "give it parameters that fit the new version: " + put + " --param NAME=VALUE … (with all its other settings again)"}
	}
	if s.StandingID == "" {
		return Verdict{OK: true}
	}
	standingFix := fmt.Sprintf("create a standing approval that covers version %s (mmp-admin standing create --file FILE --days N, with task_digests left out or listing %s), have it signed with mmp-approve, then %s --standing NEW-STANDING-ID (with all its other settings again)",
		newTask.Version, newDigest, put)
	if sa == nil {
		return Verdict{Reason: fmt.Sprintf("its standing approval %s isn't on this server", s.StandingID), Fix: standingFix}
	}
	label := sa.Purpose
	if label == "" {
		label = s.StandingID
	}
	entry, ok := standing.Entry(sa, newTask.TaskID, newDigest)
	if !ok {
		if slices.ContainsFunc(sa.Tasks, func(t payload.StandingTask) bool { return t.TaskID == newTask.TaskID }) {
			return Verdict{Reason: fmt.Sprintf("its standing approval “%s” lists only the old version's digest", label), Fix: standingFix}
		}
		return Verdict{Reason: fmt.Sprintf("its standing approval “%s” doesn't cover task %s", label, newTask.TaskID), Fix: standingFix}
	}
	if err := standing.Narrow(entry.ParamConstraints, newTask.Params); err != nil {
		return Verdict{Reason: fmt.Sprintf("the param_constraints of its standing approval “%s” don't fit version %s: %v", label, newTask.Version, err), Fix: standingFix}
	}
	if err := standing.CheckValues(entry.ParamConstraints, final); err != nil {
		return Verdict{Reason: fmt.Sprintf("with version %s its %v", newTask.Version, err), Fix: standingFix + "; or give it parameters inside the approval: " + put + " --param NAME=VALUE …"}
	}
	return Verdict{OK: true}
}

// checkParams validates a schedule's parameters against a task's parameter specs as the executor does (authz.Params,
// step 9) and returns the final values (defaults applied).
func checkParams(specs map[string]payload.ParamSpec, given map[string]any) (map[string]any, error) {
	if specs == nil {
		specs = map[string]payload.ParamSpec{}
	}
	if given == nil {
		given = map[string]any{}
	}
	sb, err := canon.Marshal(specs)
	if err != nil {
		return nil, err
	}
	st, err := canon.Parse(sb)
	if err != nil {
		return nil, err
	}
	gb, err := canon.Marshal(given)
	if err != nil {
		return nil, err
	}
	gt, err := canon.Parse(gb)
	if err != nil {
		return nil, err
	}
	sm, _ := st.(map[string]any)
	gm, _ := gt.(map[string]any)
	return authz.Params(sm, gm)
}

// ---- the summary page: what an import would do

// ScheduleChoice is one schedule that uses the version being replaced, with its verdict.
type ScheduleChoice struct {
	ID, Name, StandingID, StandingName string
	Pending                            int // its jobs of the old version that haven't started
	Verdict
}

// StandingCover is a standing approval that covers the version being replaced.
type StandingCover struct {
	ID, Purpose, State string
	CoversNew          bool
	Why                string // why it doesn't cover the new version
}

// OldJob is a job of the version being replaced that hasn't started and isn't a schedule's.
type OldJob struct {
	JobID, DeviceID, Host, State, Origin, BatchID, Label string
}

// RolloutRef is a rollout of the version being replaced that hasn't ended.
type RolloutRef struct {
	ID, Name, State string
	Pending         int
}

// Preview is what importing a catalog that replaces OldDigest with the new version would do.
type Preview struct {
	Schedules []ScheduleChoice
	Standing  []StandingCover
	Jobs      []OldJob // one-off jobs and batches: cancelled, recreate them by hand
	MoreJobs  int      // jobs beyond the first 50
	Rollouts  []RolloutRef
}

// Inspect builds the Preview for the replaced version oldDigest and the new version (newDigest, newTask; newTask
// may still be a draft).
func Inspect(ctx context.Context, q db.Querier, oldDigest, newDigest string, newTask *payload.Task) (*Preview, error) {
	p := &Preview{}
	ss, err := scheduler.List(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, s := range ss {
		if s.TaskDigest != oldDigest {
			continue
		}
		c := ScheduleChoice{ID: s.ID, Name: s.Name, StandingID: s.StandingID}
		var sa *payload.StandingApproval
		if s.StandingID != "" {
			if row, err := standingstore.Get(ctx, q, s.StandingID); err == nil {
				sa = &row.SA
				c.StandingName = row.SA.Purpose
			} else if !errors.Is(err, standingstore.ErrNotFound) {
				return nil, err
			}
		}
		c.Verdict = Decide(s, sa, newDigest, newTask)
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND origin = 'schedule' AND origin_ref LIKE ? AND state IN "+inList(NotStarted),
			oldDigest, "schedule:"+s.ID+":%").Scan(&c.Pending); err != nil {
			return nil, err
		}
		p.Schedules = append(p.Schedules, c)
	}
	taskID := ""
	if newTask != nil {
		taskID = newTask.TaskID
	}
	srows, err := q.QueryContext(ctx, "SELECT standing_id FROM standing_approvals WHERE state <> 'revoked' ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	var sids []string
	for srows.Next() {
		var id string
		if err := srows.Scan(&id); err != nil {
			srows.Close()
			return nil, err
		}
		sids = append(sids, id)
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}
	for _, id := range sids {
		row, err := standingstore.Get(ctx, q, id)
		if err != nil {
			return nil, err
		}
		if _, ok := standing.Entry(&row.SA, taskID, oldDigest); !ok {
			continue
		}
		c := StandingCover{ID: id, Purpose: row.SA.Purpose, State: row.State}
		if e, ok := standing.Entry(&row.SA, taskID, newDigest); !ok || newTask == nil {
			c.Why = "it lists only the old version's digest"
		} else if err := standing.Narrow(e.ParamConstraints, newTask.Params); err != nil {
			c.Why = "its param_constraints don't fit the new version: " + err.Error()
		} else {
			c.CoversNew = true
		}
		p.Standing = append(p.Standing, c)
	}
	rows, err := q.QueryContext(ctx, `SELECT j.job_id, j.device_id, COALESCE(d.hostname_reported, ''), j.state, j.origin, COALESCE(j.batch_id, ''),
		COALESCE(j.label, '') FROM jobs j LEFT JOIN devices d ON d.device_id = j.device_id
		WHERE j.task_digest = ? AND j.origin NOT IN ('schedule', 'rollout') AND j.state IN `+inList(NotStarted)+` ORDER BY j.not_before, j.job_id`, oldDigest)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var j OldJob
		if err := rows.Scan(&j.JobID, &j.DeviceID, &j.Host, &j.State, &j.Origin, &j.BatchID, &j.Label); err != nil {
			rows.Close()
			return nil, err
		}
		if len(p.Jobs) == 50 {
			p.MoreJobs++
			continue
		}
		p.Jobs = append(p.Jobs, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// A schedule's job whose schedule is gone counts as a one-off job.
	var orphans int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs j WHERE j.task_digest = ? AND j.origin = 'schedule' AND j.state IN `+inList(NotStarted)+`
		AND NOT EXISTS (SELECT 1 FROM schedules s WHERE j.origin_ref LIKE CONCAT('schedule:', s.schedule_id, ':%') AND s.task_digest = ?)`, oldDigest, oldDigest).Scan(&orphans); err != nil {
		return nil, err
	}
	p.MoreJobs += orphans
	rrows, err := q.QueryContext(ctx, "SELECT rollout_id, name, state FROM rollouts WHERE task_digest = ? AND state IN ('active', 'paused') ORDER BY name", oldDigest)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var r RolloutRef
		if err := rrows.Scan(&r.ID, &r.Name, &r.State); err != nil {
			rrows.Close()
			return nil, err
		}
		p.Rollouts = append(p.Rollouts, r)
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return nil, err
	}
	for i := range p.Rollouts {
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE origin = 'rollout' AND origin_ref LIKE ? AND state IN "+inList(NotStarted),
			"rollout:"+p.Rollouts[i].ID+":%").Scan(&p.Rollouts[i].Pending); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func inList(states []string) string {
	return "('" + strings.Join(states, "', '") + "')"
}

// DefaultMoves is the choice when nobody ticked anything (the catalog-only request): every schedule that can move,
// moves.
func DefaultMoves(oldDigest string, p *Preview) []Move {
	var out []Move
	for _, c := range p.Schedules {
		out = append(out, Move{ScheduleID: c.ID, Name: c.Name, From: oldDigest, Move: c.OK})
	}
	return out
}

// ---- the follow-up at import

// Applier runs the follow-up of the catalogs imported since its last run.
type Applier struct {
	DB        *sql.DB
	Canceller *jobs.Canceller   // with the job key: a delivered or queued job needs a signed CANCEL
	Engine    *scheduler.Engine // plans moved schedules again at once; nil: the worker's next tick does
	Log       *log.Logger
}

// Outcome is what one Apply did.
type Outcome struct {
	Moved     []string // schedule names
	Kept      []string // schedule names, with the reason
	Cancelled int
	Planned   int
	Rollouts  []string // paused rollouts
}

// Sentence says what happened, for the page or the terminal; "" when nothing did.
func (o *Outcome) Sentence() string {
	if o == nil || len(o.Moved)+len(o.Kept)+len(o.Rollouts) == 0 && o.Cancelled == 0 {
		return ""
	}
	var parts []string
	if len(o.Moved) > 0 {
		parts = append(parts, fmt.Sprintf("Moved to the new version: %s (%d job(s) planned again).", strings.Join(o.Moved, ", "), o.Planned))
	}
	if len(o.Kept) > 0 {
		parts = append(parts, "Left on the old version (alert raised): "+strings.Join(o.Kept, "; ")+".")
	}
	if o.Cancelled > 0 {
		parts = append(parts, fmt.Sprintf("%d job(s) of the replaced version that hadn't started were cancelled.", o.Cancelled))
	}
	if len(o.Rollouts) > 0 {
		parts = append(parts, "Paused (abort them and start a rollout of the new version): "+strings.Join(o.Rollouts, ", ")+".")
	}
	return strings.Join(parts, " ")
}

type pendingRow struct {
	gen                       int64
	old, new, catalog, taskID string
}

// Pending counts the replacements not yet followed up.
func Pending(ctx context.Context, q db.Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM task_replacements WHERE state = 'pending'").Scan(&n)
	return n, err
}

// Apply follows up every pending replacement, oldest catalog first, each in its own transaction; then it plans the
// moved schedules again. actor is recorded in the audit rows and as the cancel's requester.
func (a *Applier) Apply(ctx context.Context, actor string) (*Outcome, error) {
	out := &Outcome{}
	if a.Canceller == nil || a.Canceller.Signer == nil {
		return out, errors.New("replace: no job key (the worker follows up)")
	}
	rows, err := a.DB.QueryContext(ctx, `SELECT generation, old_digest, COALESCE(new_digest, ''), catalog_digest, task_id FROM task_replacements
		WHERE state = 'pending' ORDER BY generation, old_digest`)
	if err != nil {
		return out, err
	}
	var ps []pendingRow
	for rows.Next() {
		var p pendingRow
		if err := rows.Scan(&p.gen, &p.old, &p.new, &p.catalog, &p.taskID); err != nil {
			rows.Close()
			return out, err
		}
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	type moved struct{ id, name, digest, old string }
	var replan []moved
	for _, p := range ps {
		var ms []moved
		err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
			ms = nil
			var st string
			err := tx.QueryRowContext(ctx, "SELECT state FROM task_replacements WHERE generation = ? AND old_digest = ? FOR UPDATE", p.gen, p.old).Scan(&st)
			if err != nil || st != "pending" {
				return err // another worker did it
			}
			o, m, err := a.applyOne(ctx, tx, p, actor)
			if err != nil {
				return err
			}
			for _, x := range m {
				ms = append(ms, moved{x.ID, x.Name, p.new, p.old})
			}
			out.Moved = append(out.Moved, o.Moved...)
			out.Kept = append(out.Kept, o.Kept...)
			out.Cancelled += o.Cancelled
			out.Rollouts = append(out.Rollouts, o.Rollouts...)
			return nil
		})
		if err != nil {
			return out, fmt.Errorf("replace: generation %d, %s: %w", p.gen, p.old, err)
		}
		replan = append(replan, ms...)
	}
	if a.Engine == nil {
		return out, nil
	}
	for _, m := range replan {
		n, problems, err := a.Engine.RunOne(ctx, m.id)
		if err != nil {
			a.logf("replace: plan schedule %s again: %v", m.name, err)
			continue
		}
		out.Planned += n
		data := map[string]any{"name": m.name, "task_digest": m.digest, "replaces": m.old, "jobs": n}
		if problems != "" {
			data["problems"] = cut(problems, 500)
		}
		if err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error { return audit.Append(ctx, tx, actor, "schedule.replan", m.id, data) }); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (a *Applier) logf(f string, v ...any) {
	if a.Log != nil {
		a.Log.Printf(f, v...)
	}
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// choices returns the builder request's schedule choices for the catalog, and whether the catalog came from a
// builder request at all.
func choices(ctx context.Context, tx *sql.Tx, catalogDigest string) (map[string]bool, bool, error) {
	var raw sql.NullString
	err := tx.QueryRowContext(ctx, "SELECT schedule_moves FROM builder_drafts WHERE catalog_digest = ? AND state IN ('requested', 'imported') ORDER BY updated_at DESC LIMIT 1",
		catalogDigest).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := map[string]bool{}
	if raw.Valid && raw.String != "" {
		var ms []Move
		if err := json.Unmarshal([]byte(raw.String), &ms); err != nil {
			return nil, true, err
		}
		for _, m := range ms {
			out[m.ScheduleID] = m.Move
		}
	}
	return out, true, nil
}

func (a *Applier) applyOne(ctx context.Context, tx *sql.Tx, p pendingRow, actor string) (*Outcome, []scheduler.Schedule, error) {
	out := &Outcome{}
	reason := "task version replaced by " + p.new
	if p.new == "" {
		reason = "task version removed from the catalog (CATALOG " + fmt.Sprint(p.gen) + ")"
	}
	var newTask *payload.Task
	if p.new != "" {
		var env []byte
		if err := tx.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", p.new).Scan(&env); err != nil {
			return nil, nil, err
		}
		newTask = &payload.Task{}
		if err := db.PayloadOf(env, newTask); err != nil {
			return nil, nil, err
		}
	}
	picked, fromBuilder, err := choices(ctx, tx, p.catalog)
	if err != nil {
		return nil, nil, err
	}
	// Schedules.
	if lr, err := tx.QueryContext(ctx, "SELECT schedule_id FROM schedules WHERE task_digest = ? FOR UPDATE", p.old); err != nil {
		return nil, nil, err
	} else {
		lr.Close()
	}
	all, err := scheduler.List(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	var moved []scheduler.Schedule
	var keptNames []string
	for _, s := range all {
		if s.TaskDigest != p.old {
			continue
		}
		var sa *payload.StandingApproval
		if s.StandingID != "" {
			if row, err := standingstore.Get(ctx, tx, s.StandingID); err == nil {
				sa = &row.SA
			} else if !errors.Is(err, standingstore.ErrNotFound) {
				return nil, nil, err
			}
		}
		v := Decide(s, sa, p.new, newTask)
		why := ""
		switch {
		case !v.OK:
			why = v.Reason
		case !fromBuilder:
			why = "the catalog didn't come from a builder request, so nobody chose to move it"
			v.Fix = fmt.Sprintf("point it at the new version: mmp-admin schedule put --name %s --task %s … (with all its other settings again)", s.Name, p.new)
		case !picked[s.ID]:
			why = "it wasn't ticked on the request's summary page"
			v.Fix = fmt.Sprintf("point it at the new version: mmp-admin schedule put --name %s --task %s … (with all its other settings again)", s.Name, p.new)
		}
		if why == "" {
			if _, err := tx.ExecContext(ctx, "UPDATE schedules SET task_digest = ?, last_error = NULL WHERE schedule_id = ?", p.new, s.ID); err != nil {
				return nil, nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = 'resolved' WHERE kind = ? AND object_ref LIKE ? AND state <> 'resolved'`,
				AlertKind, "schedule:"+s.ID+":%"); err != nil {
				return nil, nil, err
			}
			if err := audit.Append(ctx, tx, actor, "schedule.move", s.ID, map[string]any{"name": s.Name, "from": p.old, "to": p.new,
				"generation": p.gen, "catalog_digest": p.catalog}); err != nil {
				return nil, nil, err
			}
			moved = append(moved, s)
			out.Moved = append(out.Moved, s.Name)
			continue
		}
		data := map[string]any{"schedule_id": s.ID, "name": s.Name, "task_id": p.taskID, "task_digest": p.old, "new_digest": p.new,
			"generation": p.gen, "reason": why, "fix": v.Fix}
		if _, err := alerts.Raise(ctx, tx, AlertKind, "warning", "", "schedule:"+s.ID+":"+p.old, data); err != nil {
			return nil, nil, err
		}
		msg := cut("task version no longer in the catalog: "+why+"; "+v.Fix, 2000)
		if _, err := tx.ExecContext(ctx, "UPDATE schedules SET last_error = ? WHERE schedule_id = ?", msg, s.ID); err != nil {
			return nil, nil, err
		}
		if err := audit.Append(ctx, tx, actor, "schedule.task_inactive", s.ID, data); err != nil {
			return nil, nil, err
		}
		keptNames = append(keptNames, s.Name+" ("+why+")")
	}
	out.Kept = keptNames
	// Rollouts of the replaced version that haven't ended: paused, their jobs that haven't started cancelled.
	type ro struct{ id, name, state string }
	rrows, err := tx.QueryContext(ctx, "SELECT rollout_id, name, state FROM rollouts WHERE task_digest = ? AND state IN ('active', 'paused') ORDER BY name FOR UPDATE", p.old)
	if err != nil {
		return nil, nil, err
	}
	var ros []ro
	for rrows.Next() {
		var r ro
		if err := rrows.Scan(&r.id, &r.name, &r.state); err != nil {
			rrows.Close()
			return nil, nil, err
		}
		ros = append(ros, r)
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return nil, nil, err
	}
	ids := map[string]bool{}
	var jobIDs []string
	add := func(q string, args ...any) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if !ids[id] {
				ids[id] = true
				jobIDs = append(jobIDs, id)
			}
		}
		return rows.Err()
	}
	for _, r := range ros {
		note := cut("paused: "+reason+"; abort it and start a rollout of the new version", 2000)
		if _, err := tx.ExecContext(ctx, "UPDATE rollouts SET state = 'paused', last_error = ?, updated_at = NOW(6) WHERE rollout_id = ?", note, r.id); err != nil {
			return nil, nil, err
		}
		if err := audit.Append(ctx, tx, actor, "rollout.state", r.id, map[string]any{"from": r.state, "to": "paused", "reason": reason}); err != nil {
			return nil, nil, err
		}
		// The rollout's jobs that haven't started, its reboot follow-ups included (they name a job that won't run).
		if err := add("SELECT job_id FROM jobs WHERE origin = 'rollout' AND origin_ref LIKE ? AND state IN "+inList(NotStarted)+" ORDER BY job_id",
			"rollout:"+r.id+":%"); err != nil {
			return nil, nil, err
		}
		out.Rollouts = append(out.Rollouts, r.name)
	}
	if err := add("SELECT job_id FROM jobs WHERE task_digest = ? AND state IN "+inList(NotStarted)+" ORDER BY job_id", p.old); err != nil {
		return nil, nil, err
	}
	if len(jobIDs) > 0 {
		res, err := a.Canceller.CancelTx(ctx, tx, jobIDs, actor, reason)
		if err != nil {
			return nil, nil, err
		}
		for _, o := range res {
			if o.To != o.From {
				out.Cancelled++
				// N389: remembered, so that the scheduler plans the occurrence again (also while cancel_pending).
				if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO task_replacement_jobs (job_id, generation, old_digest, created_at)
					VALUES (?, ?, ?, UTC_TIMESTAMP(6))`, o.JobID, p.gen, p.old); err != nil {
					return nil, nil, err
				}
			}
		}
		// A batch (or a rollout ring's batch) waiting for its approval with nothing left to approve leaves the inbox.
		brows, err := tx.QueryContext(ctx, `SELECT DISTINCT b.batch_id FROM batches b JOIN jobs j ON j.batch_id = b.batch_id
			WHERE j.job_id IN (`+placeholders(len(jobIDs))+`) AND b.state = 'awaiting_approval'`, anys(jobIDs)...)
		if err != nil {
			return nil, nil, err
		}
		var batches []string
		for brows.Next() {
			var b string
			if err := brows.Scan(&b); err != nil {
				brows.Close()
				return nil, nil, err
			}
			batches = append(batches, b)
		}
		brows.Close()
		if err := brows.Err(); err != nil {
			return nil, nil, err
		}
		sort.Strings(batches)
		for _, b := range batches {
			var open int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE batch_id = ? AND state IN ('draft', 'awaiting_approval')", b).Scan(&open); err != nil {
				return nil, nil, err
			}
			if open > 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, "UPDATE batches SET state = 'cancelled' WHERE batch_id = ?", b); err != nil {
				return nil, nil, err
			}
			if err := audit.Append(ctx, tx, actor, "batch.cancel", b, map[string]any{"from": "awaiting_approval", "reason": reason}); err != nil {
				return nil, nil, err
			}
		}
	}
	summary, _ := json.Marshal(map[string]any{"moved": out.Moved, "kept": out.Kept, "cancelled": out.Cancelled, "rollouts": out.Rollouts})
	if _, err := tx.ExecContext(ctx, "UPDATE task_replacements SET state = 'done', applied_at = UTC_TIMESTAMP(6), summary = ? WHERE generation = ? AND old_digest = ?",
		string(summary), p.gen, p.old); err != nil {
		return nil, nil, err
	}
	if err := audit.Append(ctx, tx, actor, "catalog.replace", p.old, map[string]any{"generation": p.gen, "task_id": p.taskID, "from": p.old, "to": p.new,
		"catalog_digest": p.catalog, "builder_request": fromBuilder, "moved": out.Moved, "kept": out.Kept, "cancelled_jobs": out.Cancelled,
		"paused_rollouts": out.Rollouts}); err != nil {
		return nil, nil, err
	}
	return out, moved, nil
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }

func anys(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
