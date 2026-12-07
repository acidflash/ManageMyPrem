// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package replace_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/replace"
	"mmp/server/internal/rollout"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
)

func listTask(version string) payload.Task {
	t := fixture.Script("lab.list", "ls -1 \"$1\"\n", "text")
	t.Version = version
	pat, ml := "/.*", int64(200)
	t.Params = map[string]payload.ParamSpec{"path": {Type: "string", Pattern: &pat, MaxLen: &ml, Default: "/tmp"}}
	return t
}

type rig struct {
	t   *testing.T
	f   *fixture.Fixture
	ctx context.Context
	gen int64
	cat []string // the active digests of the newest catalog
}

func (r *rig) digestOf(env []byte) string {
	o, _, err := envelope.Open(env, r.f.Installation)
	if err != nil {
		r.t.Fatal(err)
	}
	return o.DigestString()
}

// replaceWith imports TASK t and a CATALOG that has it in place of old; it returns the task's and the catalog's
// digests. builderMoves, when not nil, is stored first as a builder request for that catalog.
func (r *rig) replaceWith(t payload.Task, old string, builderMoves []replace.Move) (string, string) {
	r.t.Helper()
	env, dg, err := r.f.Keys.Task(t)
	if err != nil {
		r.t.Fatal(err)
	}
	r.f.Import(r.t, env)
	var next []string
	for _, d := range r.cat {
		if d != old {
			next = append(next, d)
		}
	}
	next = append(next, dg)
	r.gen++
	cat, err := r.f.Keys.Catalog(r.gen, time.Now().Unix()-10, next)
	if err != nil {
		r.t.Fatal(err)
	}
	cd := r.digestOf(cat)
	if builderMoves != nil {
		b, _ := json.Marshal(builderMoves)
		if _, err := r.f.DB.Exec(`INSERT INTO builder_drafts (draft_id, kind, item_id, version, name, payload, add_to_catalog, state, catalog_digest,
			schedule_moves, created_by, created_at, updated_by, updated_at) VALUES (?, 'TASK', ?, ?, ?, '{}', 1, 'requested', ?, ?, 'user:test', UTC_TIMESTAMP(6),
			'user:test', UTC_TIMESTAMP(6))`, fmt.Sprintf("01900000-0000-7000-8000-%012d", r.gen), t.TaskID, t.Version, t.Name, cd, string(b)); err != nil {
			r.t.Fatal(err)
		}
	}
	r.f.Import(r.t, cat)
	r.cat = next
	return dg, cd
}

func (r *rig) count(q string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.f.DB.QueryRow(q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *rig) str(q string, args ...any) string {
	r.t.Helper()
	var s string
	if err := r.f.DB.QueryRow(q, args...).Scan(&s); err != nil {
		r.t.Fatal(err)
	}
	return s
}

// The import transaction and its follow-up (N385): a builder catalog that replaces lab.list 1.0.0 with 1.0.1 moves
// the ticked schedule (and plans it again at once), leaves the unticked one and the one that can't move on 1.0.0
// with an alert, cancels every job of 1.0.0 that hasn't started (a signed CANCEL for a delivered one), pauses the
// rollout of 1.0.0 without making its device bad, and audits all of it. A catalog not made by the builder moves
// nothing.
func TestApply(t *testing.T) {
	v1t := listTask("1.0.0")
	f := fixture.New(t, v1t)
	r := &rig{t: t, f: f, ctx: context.Background(), gen: 1, cat: []string{f.Tasks["lab.uptime"], f.Tasks["lab.list"]}}
	ctx := r.ctx
	v1 := f.Tasks["lab.list"]
	eng := &scheduler.Engine{DB: f.DB, Creator: f.Creator, Now: time.Now}
	ap := &replace.Applier{DB: f.DB, Canceller: &jobs.Canceller{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now}, Engine: eng}

	// Schedules on 1.0.0: an occurrence 10 minutes from now, inside every device's horizon.
	at := time.Now().UTC().Add(10 * time.Minute)
	rr := fmt.Sprintf("FREQ=DAILY;BYHOUR=%d;BYMINUTE=%d", at.Hour(), at.Minute())
	put := func(name string, params map[string]any) string {
		s, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: name, TaskDigest: v1, Params: params, RRule: rr,
			Rule: settings.Rule{DeviceIDs: []string{f.DeviceID}}}, "user:test")
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	moveID := put("move-me", map[string]any{"path": "/var/log"})
	keepID := put("keep-me", nil)
	k, err := eng.Tick(ctx) // occurrences per schedule inside the device's max_advance_s
	if err != nil || k < 2 || k%2 != 0 {
		t.Fatalf("tick: %d %v", k, err)
	}
	k /= 2
	badID := put("bad-params", map[string]any{"folder": "/x"}) // creates no jobs (unknown parameter), and can't move
	// A one-off job, delivered to the device: it gets a signed CANCEL.
	oneOff, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: v1, Params: map[string]any{"path": "/etc"}, CreatedBy: "user:test"})
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", oneOff)
	// A rollout of 1.0.0 with its ring 0 job created.
	ro := &rollout.Engine{DB: f.DB, Creator: f.Creator, Now: time.Now}
	rid, err := ro.Create(ctx, rollout.CreateRequest{Name: "list rollout", TaskDigest: v1, DeviceIDs: []string{f.DeviceID}, Auth: "none", CreatedBy: "user:test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.Evaluate(ctx, rid); err != nil {
		t.Fatal(err)
	}
	if n := r.count("SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND state IN ('ready', 'delivered')", v1); n != 2*k+2 {
		t.Fatalf("%d jobs of 1.0.0 before the import, want %d (two schedules, one-off, rollout)", n, 2*k+2)
	}

	// The preview the summary page shows.
	v2t := listTask("1.0.1")
	_, v2pre, _ := f.Keys.Task(v2t)
	p, err := replace.Inspect(ctx, f.DB, v1, v2pre, &v2t)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := map[string]replace.ScheduleChoice{}
	for _, c := range p.Schedules {
		verdicts[c.Name] = c
	}
	if len(p.Schedules) != 3 || !verdicts["move-me"].OK || verdicts["move-me"].Pending != k || !verdicts["keep-me"].OK || verdicts["bad-params"].OK ||
		!strings.Contains(verdicts["bad-params"].Reason, `unknown parameter "folder"`) {
		t.Fatalf("preview schedules: %+v", p.Schedules)
	}
	if len(p.Jobs) != 1 || p.Jobs[0].JobID != oneOff || len(p.Rollouts) != 1 || p.Rollouts[0].Pending != 1 {
		t.Fatalf("preview jobs %+v rollouts %+v", p.Jobs, p.Rollouts)
	}
	moves := replace.DefaultMoves(v1, p)
	for i := range moves {
		moves[i].Move = moves[i].Move && moves[i].ScheduleID != keepID // keep-me unticked; bad-params can't move
	}

	// The import: TASK 1.0.1 and CATALOG 2 without 1.0.0, from a builder request.
	v2, cd := r.replaceWith(v2t, v1, moves)
	if v2 != v2pre {
		t.Fatal("the digest known before signing differs")
	}
	if r.str("SELECT CONCAT(state, ' ', new_digest, ' ', catalog_digest) FROM task_replacements WHERE generation = 2 AND old_digest = ?", v1) != "pending "+v2+" "+cd {
		t.Fatal("the import didn't record the replaced version")
	}
	o, err := ap.Apply(ctx, "user:test")
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Moved) != 1 || o.Moved[0] != "move-me" || len(o.Kept) != 2 || o.Cancelled != 2*k+2 || o.Planned != k || len(o.Rollouts) != 1 {
		t.Fatalf("outcome: %+v (%s)", o, o.Sentence())
	}
	// (a) schedules
	if r.str("SELECT task_digest FROM schedules WHERE schedule_id = ?", moveID) != v2 || r.str("SELECT task_digest FROM schedules WHERE schedule_id = ?", keepID) != v1 ||
		r.str("SELECT task_digest FROM schedules WHERE schedule_id = ?", badID) != v1 {
		t.Fatal("schedules: want move-me on 1.0.1, the others on 1.0.0")
	}
	for _, id := range []string{keepID, badID} {
		if n := r.count("SELECT COUNT(*) FROM alerts WHERE kind = 'schedule_task_inactive' AND object_ref = ? AND state = 'open'", "schedule:"+id+":"+v1); n != 1 {
			t.Fatalf("no alert for schedule %s", id)
		}
	}
	if !strings.Contains(r.str("SELECT data FROM alerts WHERE object_ref = ?", "schedule:"+keepID+":"+v1), "wasn't ticked") {
		t.Fatal("the alert doesn't say why")
	}
	// (b) jobs: nothing of 1.0.0 left that hasn't started; the delivered one waits for its CANCEL.
	if n := r.count("SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND state IN ('draft', 'awaiting_approval', 'ready', 'delivered', 'queued')", v1); n != 0 {
		t.Fatalf("%d jobs of 1.0.0 not cancelled", n)
	}
	if r.str("SELECT state FROM jobs WHERE job_id = ?", oneOff) != "cancel_pending" || r.count("SELECT COUNT(*) FROM cancels WHERE device_id = ? AND reason LIKE 'task version replaced by %'", f.DeviceID) != 1 {
		t.Fatal("the delivered job didn't get a signed CANCEL")
	}
	// (c) move-me planned again with 1.0.1 for the same occurrence; keep-me plans nothing.
	if n := r.count("SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND origin = 'schedule' AND origin_ref LIKE ? AND state = 'ready'", v2, "schedule:"+moveID+":%:"+scheduler.ShortDigest(v2)); n != k {
		t.Fatalf("move-me: %d ready jobs of 1.0.1, want %d", n, k)
	}
	if n, _ := eng.Tick(ctx); n != 0 {
		t.Fatalf("a tick after the re-plan created %d jobs", n)
	}
	// The rollout: paused, its device excluded (not bad), and it can't resume while 1.0.0 is out of the catalog.
	if r.str("SELECT state FROM rollouts WHERE rollout_id = ?", rid) != "paused" {
		t.Fatal("the rollout isn't paused")
	}
	if err := ro.Evaluate(ctx, rid); err != nil {
		t.Fatal(err)
	}
	if c := r.str("SELECT class FROM rollout_devices WHERE rollout_id = ?", rid); c != rollout.Excluded {
		t.Fatalf("the rollout's device is %s, want excluded", c)
	}
	if err := ro.Resume(ctx, rid, "user:test"); err == nil || !strings.Contains(err.Error(), "no longer in the catalog") {
		t.Fatalf("resume: %v", err)
	}
	// (d) audit
	for action, want := range map[string]int{"schedule.move": 1, "schedule.task_inactive": 2, "catalog.replace": 1, "schedule.replan": 1} {
		if n := r.count("SELECT COUNT(*) FROM audit_log WHERE action = ?", action); n != want {
			t.Fatalf("%d audit rows %s, want %d", n, action, want)
		}
	}
	if n := r.count(`SELECT COUNT(*) FROM audit_log WHERE action = 'job.state' AND JSON_VALUE(data, '$.reason') = ?`, "task version replaced by "+v2); n != 2*k+2 {
		t.Fatalf("%d job.state audit rows with the reason, want %d", n, 2*k+2)
	}
	if r.str("SELECT state FROM task_replacements WHERE old_digest = ?", v1) != "done" {
		t.Fatal("the replacement isn't done")
	}
	if o, err := ap.Apply(ctx, "user:test"); err != nil || o.Sentence() != "" {
		t.Fatalf("a second Apply did something: %v %+v", err, o)
	}

	// mmp-admin import of a catalog not made by the builder: 1.0.2 replaces 1.0.1; move-me stays (alert), its job is cancelled.
	v3, _ := r.replaceWith(listTask("1.0.2"), v2, nil)
	o, err = ap.Apply(ctx, "admin:test")
	if err != nil || len(o.Moved) != 0 || len(o.Kept) != 1 || o.Cancelled != k || !strings.Contains(o.Kept[0], "didn't come from a builder request") {
		t.Fatalf("non-builder catalog: %v %+v", err, o)
	}
	if r.str("SELECT task_digest FROM schedules WHERE schedule_id = ?", moveID) != v2 {
		t.Fatal("a non-builder catalog moved a schedule")
	}
	// Pointing the schedule at the active version clears its alert.
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "move-me", TaskDigest: v3, Params: map[string]any{"path": "/var/log"}, RRule: rr,
		Rule: settings.Rule{DeviceIDs: []string{f.DeviceID}}}, "user:test"); err != nil {
		t.Fatal(err)
	}
	if n := r.count("SELECT COUNT(*) FROM alerts WHERE object_ref LIKE ? AND state = 'open'", "schedule:"+moveID+":%"); n != 0 {
		t.Fatal("schedule put didn't resolve the alert")
	}
	if n, _ := eng.Tick(ctx); n != k {
		t.Fatalf("move-me on 1.0.2: %d jobs, want %d", n, k)
	}
}

// Without the job key Apply does nothing and leaves the rows for the worker.
func TestApplyNeedsKey(t *testing.T) {
	f := fixture.New(t)
	if _, err := (&replace.Applier{DB: f.DB, Canceller: &jobs.Canceller{DB: f.DB}}).Apply(context.Background(), "x"); err == nil {
		t.Fatal("Apply without a key")
	}
}

// N389 (lab 5 Dec): the schedule's jobs were on the device (delivered/queued), so at the import they went to
// cancel_pending, not cancelled. The moved schedule must still plan every occurrence again at once with the new
// version; and when the follow-up runs without the scheduler (the worker's path), the next tick must do it. Never a
// second job of the same digest for one occurrence and device; an ordinary cancel still ends the occurrence.
func TestReplanCancelPending(t *testing.T) {
	for _, withEngine := range []bool{true, false} {
		t.Run(fmt.Sprintf("engine=%v", withEngine), func(t *testing.T) {
			f := fixture.New(t, listTask("1.0.0"))
			r := &rig{t: t, f: f, ctx: context.Background(), gen: 1, cat: []string{f.Tasks["lab.uptime"], f.Tasks["lab.list"]}}
			ctx, v1 := r.ctx, f.Tasks["lab.list"]
			eng := &scheduler.Engine{DB: f.DB, Creator: f.Creator, Now: time.Now}
			ap := &replace.Applier{DB: f.DB, Canceller: &jobs.Canceller{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now}}
			if withEngine {
				ap.Engine = eng
			}
			at := time.Now().UTC().Add(10 * time.Minute)
			s, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "nightly", TaskDigest: v1, RRule: fmt.Sprintf("FREQ=DAILY;BYHOUR=%d;BYMINUTE=%d", at.Hour(), at.Minute()),
				Rule: settings.Rule{DeviceIDs: []string{f.DeviceID}}}, "user:test")
			if err != nil {
				t.Fatal(err)
			}
			k, err := eng.Tick(ctx)
			if err != nil || k < 2 {
				t.Fatalf("tick: %d %v (want at least 2 occurrences)", k, err)
			}
			// On the device: the first delivered, the others queued. One queued job is cancelled by an admin first:
			// its occurrence is done and must stay done.
			var ids []string
			rows, _ := f.DB.Query("SELECT job_id FROM jobs WHERE task_digest = ? ORDER BY not_before", v1)
			for rows.Next() {
				var id string
				rows.Scan(&id)
				ids = append(ids, id)
			}
			rows.Close()
			f.DB.Exec("UPDATE jobs SET state = 'queued' WHERE task_digest = ?", v1)
			f.DB.Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", ids[0])
			if _, err := ap.Canceller.CancelJobs(ctx, []string{ids[len(ids)-1]}, "user:test", "not wanted"); err != nil {
				t.Fatal(err)
			}
			f.DB.Exec("UPDATE jobs SET state = 'cancelled' WHERE job_id = ?", ids[len(ids)-1]) // the device confirmed
			v2t := listTask("1.0.1")
			_, v2pre, _ := f.Keys.Task(v2t)
			p, err := replace.Inspect(ctx, f.DB, v1, v2pre, &v2t)
			if err != nil {
				t.Fatal(err)
			}
			v2, _ := r.replaceWith(v2t, v1, replace.DefaultMoves(v1, p))
			o, err := ap.Apply(ctx, "user:test")
			if err != nil || len(o.Moved) != 1 || o.Cancelled != k-1 {
				t.Fatalf("apply: %v %+v", err, o)
			}
			if n := r.count("SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND state = 'cancel_pending'", v1); n != k-1 {
				t.Fatalf("%d old jobs cancel_pending, want %d", n, k-1)
			}
			want := 0
			if withEngine {
				want = k - 1
				if o.Planned != want || !strings.Contains(o.Sentence(), fmt.Sprintf("(%d job(s) planned again)", want)) {
					t.Fatalf("planned at the import: %d, want %d: %s", o.Planned, want, o.Sentence())
				}
			}
			live := func() int {
				return r.count("SELECT COUNT(*) FROM jobs WHERE task_digest = ? AND state IN ('ready', 'delivered', 'queued')", v2)
			}
			if live() != want {
				t.Fatalf("%d live 1.0.1 jobs after the import, want %d", live(), want)
			}
			// The worker's tick (the devices haven't confirmed yet): plans what the import didn't, never twice.
			eng.Tick(ctx)
			eng.Tick(ctx)
			if live() != k-1 {
				t.Fatalf("%d live 1.0.1 jobs after the ticks, want %d (the admin-cancelled occurrence stays done)", live(), k-1)
			}
			// The devices confirm the cancels; ticks still add nothing.
			f.DB.Exec("UPDATE jobs SET state = 'cancelled' WHERE task_digest = ? AND state = 'cancel_pending'", v1)
			if n, _ := eng.Tick(ctx); n != 0 || live() != k-1 {
				t.Fatalf("after the confirmations: tick created %d, %d live", n, live())
			}
			if n := r.count(`SELECT COUNT(*) FROM (SELECT device_id, SUBSTRING_INDEX(origin_ref, ':', 3) occ, task_digest FROM jobs WHERE origin = 'schedule'
				AND origin_ref LIKE ? GROUP BY 1, 2, 3 HAVING COUNT(*) > 1) x`, "schedule:"+s.ID+":%"); n != 0 {
				t.Fatalf("%d occurrences with two jobs of the same digest", n)
			}
			// An ordinary cancel of a 1.0.1 job ends its occurrence too.
			var j string
			f.DB.QueryRow("SELECT job_id FROM jobs WHERE task_digest = ? AND state IN ('ready', 'queued') LIMIT 1", v2).Scan(&j)
			ap.Canceller.CancelJobs(ctx, []string{j}, "user:test", "not wanted")
			f.DB.Exec("UPDATE jobs SET state = 'cancelled' WHERE job_id = ?", j)
			if n, _ := eng.Tick(ctx); n != 0 {
				t.Fatalf("an ordinary cancel was planned again (%d)", n)
			}
		})
	}
}
