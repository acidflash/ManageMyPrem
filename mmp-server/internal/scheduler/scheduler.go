// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package scheduler is the scheduler role's schedules (LLD Server 9.1): a task with parameters for the devices a
// rule selects, on an RRULE subset in a time zone. Every 5 minutes Tick creates one job per occurrence and device
// that has entered the device's max_advance_s horizon, with origin schedule and origin_ref schedule:<id>:<unix time>
// (UNIQUE (origin, origin_ref, device_id) keeps it to one, also across workers). With a standing approval the jobs
// are ready at once (mode standing, 7.6); without one a change/privileged task's jobs wait for approval like any
// other, and only once their not_before is within approval_max_age_s (D31). With a window ID a job runs from its
// occurrence to the end of that maintenance window; an occurrence outside the window is skipped and reported.
package scheduler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/window"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/settings"
)

// Interval is how often the scheduler role runs (9.1).
const Interval = 5 * time.Minute

// Schedule is one row of schedules.
type Schedule struct {
	ID         string         `json:"schedule_id"`
	Name       string         `json:"name"`
	TaskDigest string         `json:"task_digest"`
	Params     map[string]any `json:"params"`
	Rule       settings.Rule  `json:"rule"`
	RRule      string         `json:"rrule"`
	TZ         string         `json:"tz"`
	WindowID   string         `json:"window_id,omitempty"`
	ValidityS  int64          `json:"validity_s"`
	StandingID string         `json:"standing_id,omitempty"`
	Enabled    bool           `json:"enabled"`
	LastError  string         `json:"last_error,omitempty"`
	CreatedBy  string         `json:"created_by"`
}

// Put checks and stores (creates or replaces, by name) a schedule: the RRULE subset, the time zone, an imported
// task, the window ID among the baseline's windows. The standing approval is checked when jobs are created.
func Put(ctx context.Context, d *sql.DB, s Schedule, by string) (*Schedule, error) {
	if s.Name == "" || len(s.Name) > 64 {
		return nil, errors.New("schedule: a name of 1 to 64 characters")
	}
	if _, err := ParseRRule(s.RRule); err != nil {
		return nil, err
	}
	if s.TZ == "" {
		s.TZ = "UTC"
	}
	if _, err := time.LoadLocation(s.TZ); err != nil {
		return nil, fmt.Errorf("schedule: time zone %q: %v", s.TZ, err)
	}
	if s.ValidityS <= 0 {
		s.ValidityS = 3600
	}
	if s.Params == nil {
		s.Params = map[string]any{}
	}
	if !s.Rule.All && len(s.Rule.DeviceIDs)+len(s.Rule.Tags)+len(s.Rule.Classes) == 0 {
		return nil, errors.New("schedule: the rule selects no device (device IDs, tags, classes or all)")
	}
	var n int
	if err := d.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_items WHERE kind = 'TASK' AND digest = ?", s.TaskDigest).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("schedule: task %s isn't imported", s.TaskDigest)
	}
	if s.WindowID != "" {
		bl, err := db.CurrentBaseline(ctx, d)
		if err != nil {
			return nil, err
		}
		found := false
		if bl != nil {
			for _, cb := range bl.Classes {
				found = found || slices.ContainsFunc(cb.MaintenanceWindows, func(w payload.Window) bool { return w.ID == s.WindowID })
			}
		}
		if !found {
			return nil, fmt.Errorf("schedule: window %s isn't a maintenance window of the baseline", s.WindowID)
		}
	}
	s.Enabled, s.CreatedBy = true, by
	params, _ := canon.Marshal(s.Params)
	rule, _ := json.Marshal(s.Rule)
	nul := func(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }
	err := db.Tx(ctx, d, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, "SELECT schedule_id FROM schedules WHERE name = ? FOR UPDATE", s.Name).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			s.ID = ids.NewUUIDv7()
			_, err = tx.ExecContext(ctx, `INSERT INTO schedules (schedule_id, name, task_digest, params, rule, rrule, tz, window_id, validity_s,
				standing_id, enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, TRUE, ?, NOW(6))`,
				s.ID, s.Name, s.TaskDigest, string(params), string(rule), s.RRule, s.TZ, nul(s.WindowID), s.ValidityS, nul(s.StandingID), by)
		case err == nil:
			s.ID = id
			_, err = tx.ExecContext(ctx, `UPDATE schedules SET task_digest = ?, params = ?, rule = ?, rrule = ?, tz = ?, window_id = ?,
				validity_s = ?, standing_id = ?, enabled = TRUE, last_error = NULL WHERE schedule_id = ?`,
				s.TaskDigest, string(params), string(rule), s.RRule, s.TZ, nul(s.WindowID), s.ValidityS, nul(s.StandingID), id)
		}
		if err != nil {
			return err
		}
		// N385: a schedule that pointed at a task version a catalog replaced is fixed by pointing it elsewhere.
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = 'resolved' WHERE kind = 'schedule_task_inactive' AND object_ref LIKE ?
			AND object_ref <> ? AND state <> 'resolved'`, "schedule:"+s.ID+":%", "schedule:"+s.ID+":"+s.TaskDigest); err != nil {
			return err
		}
		return audit.Append(ctx, tx, by, "schedule.put", s.ID, map[string]any{"name": s.Name, "task_digest": s.TaskDigest,
			"rrule": s.RRule, "tz": s.TZ, "window_id": s.WindowID, "standing_id": s.StandingID, "rule": s.Rule})
	})
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// List returns the schedules by name.
func List(ctx context.Context, q db.Querier) ([]Schedule, error) {
	rows, err := q.QueryContext(ctx, `SELECT schedule_id, name, task_digest, params, rule, rrule, tz, COALESCE(window_id, ''), validity_s,
		COALESCE(standing_id, ''), enabled, COALESCE(last_error, ''), created_by FROM schedules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		var s Schedule
		var params, rule []byte
		if err := rows.Scan(&s.ID, &s.Name, &s.TaskDigest, &params, &rule, &s.RRule, &s.TZ, &s.WindowID, &s.ValidityS,
			&s.StandingID, &s.Enabled, &s.LastError, &s.CreatedBy); err != nil {
			return nil, err
		}
		if err := canon.Decode(params, &s.Params); err != nil {
			return nil, err
		}
		json.Unmarshal(rule, &s.Rule)
		out = append(out, s)
	}
	return out, rows.Err()
}

// Delete removes a schedule by name; jobs it already created stay.
func Delete(ctx context.Context, d *sql.DB, name, by string) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, "SELECT schedule_id FROM schedules WHERE name = ? FOR UPDATE", name).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM schedules WHERE name = ?", name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("schedule: no schedule %s", name)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = 'resolved' WHERE kind = 'schedule_task_inactive' AND state <> 'resolved'
			AND object_ref LIKE ?`, "schedule:"+id+":%"); err != nil {
			return err
		}
		return audit.Append(ctx, tx, by, "schedule.delete", name, map[string]any{})
	})
}

// Engine runs the schedules.
type Engine struct {
	DB      *sql.DB
	Creator *jobs.Creator
	Now     func() time.Time
	Log     *log.Logger
}

// Tick creates the jobs of every enabled schedule whose occurrences entered the horizon, and records each
// schedule's last problem (cleared when a tick has none). It returns the number of jobs created.
func (e *Engine) Tick(ctx context.Context) (int, error) {
	ss, err := List(ctx, e.DB)
	if err != nil {
		return 0, err
	}
	bl, err := db.CurrentBaseline(ctx, e.DB)
	if err != nil {
		return 0, err
	}
	now := e.Now().Unix()
	created := 0
	for _, s := range ss {
		if !s.Enabled {
			continue
		}
		created += e.runAndRecord(ctx, s, bl, now)
	}
	return created, nil
}

// RunOne plans one schedule now, as Tick does (N385: a schedule moved to a new task version plans again at once).
// It returns the number of jobs created and the problems of this run.
func (e *Engine) RunOne(ctx context.Context, id string) (int, string, error) {
	ss, err := List(ctx, e.DB)
	if err != nil {
		return 0, "", err
	}
	i := slices.IndexFunc(ss, func(s Schedule) bool { return s.ID == id })
	if i < 0 {
		return 0, "", fmt.Errorf("schedule: no schedule %s", id)
	}
	if !ss[i].Enabled {
		return 0, "", nil
	}
	bl, err := db.CurrentBaseline(ctx, e.DB)
	if err != nil {
		return 0, "", err
	}
	n := e.runAndRecord(ctx, ss[i], bl, e.Now().Unix())
	var msg string
	e.DB.QueryRowContext(ctx, "SELECT COALESCE(last_error, '') FROM schedules WHERE schedule_id = ?", id).Scan(&msg)
	return n, msg, nil
}

func (e *Engine) runAndRecord(ctx context.Context, s Schedule, bl *payload.Baseline, now int64) int {
	n, problems := e.run(ctx, s, bl, now)
	msg := strings.Join(problems, "; ")
	if len(msg) > 2000 {
		msg = msg[:2000] + " …"
	}
	if msg != s.LastError {
		e.DB.ExecContext(ctx, "UPDATE schedules SET last_error = NULLIF(?, '') WHERE schedule_id = ?", msg, s.ID)
	}
	return n
}

// occurrenceRef is the origin_ref of a schedule's job for one occurrence and device, or "" when the occurrence has
// its job. The first job of an occurrence has schedule:<id>:<unix time>. When every job of the occurrence was
// cancelled by the follow-up of a replaced task version (N385; listed in task_replacement_jobs, N389), also while
// its device hasn't confirmed the CANCEL yet (cancel_pending: the device refuses the inactive old version anyway),
// the occurrence is planned again with the schedule's current version under
// schedule:<id>:<unix time>:<12 hex digits of the digest> (uq_origin allows one job per origin_ref). A job of the
// schedule's current digest, a job cancelled for another reason, or one that ran ("came too late") ends the
// occurrence: never a second job of the same digest for one occurrence and device.
func (e *Engine) occurrenceRef(ctx context.Context, s Schedule, occ int64, dev string) (string, error) {
	ref := fmt.Sprintf("schedule:%s:%d", s.ID, occ)
	rows, err := e.DB.QueryContext(ctx, `SELECT j.task_digest, j.state, r.job_id IS NOT NULL FROM jobs j LEFT JOIN task_replacement_jobs r ON r.job_id = j.job_id
		WHERE j.origin = 'schedule' AND j.device_id = ? AND (j.origin_ref = ? OR j.origin_ref LIKE ?)`, dev, ref, ref+":%")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var digest, state string
		var replaced bool
		if err := rows.Scan(&digest, &state, &replaced); err != nil {
			return "", err
		}
		n++
		if digest == s.TaskDigest || !replaced || (state != "cancelled" && state != "cancel_pending") {
			return "", nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if n == 0 {
		return ref, nil
	}
	return ref + ":" + ShortDigest(s.TaskDigest), nil
}

// ShortDigest is the first 12 hex digits of a sha256:… digest.
func ShortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		d = d[:12]
	}
	return d
}

func (e *Engine) run(ctx context.Context, s Schedule, bl *payload.Baseline, now int64) (int, []string) {
	var problems []string
	rr, err := ParseRRule(s.RRule)
	if err != nil {
		return 0, []string{err.Error()}
	}
	loc, err := time.LoadLocation(s.TZ)
	if err != nil {
		return 0, []string{err.Error()}
	}
	devs, err := settings.Members(ctx, e.DB, s.Rule)
	if err != nil {
		return 0, []string{err.Error()}
	}
	created := 0
	for _, dev := range devs {
		d, err := db.GetDevice(ctx, e.DB, dev)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", dev, err))
			continue
		}
		horizon := int64(3600)
		if lim := baseline.Effective(bl, d.Classes); lim.Any {
			horizon = lim.MaxAdvanceS
		}
		for _, occ := range rr.Occurrences(loc, now, now+horizon) {
			ref, err := e.occurrenceRef(ctx, s, occ, dev)
			if err != nil {
				return created, append(problems, err.Error())
			}
			if ref == "" {
				continue
			}
			validity := s.ValidityS
			if s.WindowID != "" {
				start, end, err := window.Next(baseline.Windows(bl, d.Classes, []string{s.WindowID}), occ, 60, 2*86400)
				if err != nil || start != occ {
					problems = append(problems, fmt.Sprintf("%s at %s: outside window %s, skipped", dev, time.Unix(occ, 0).In(loc).Format("2006-01-02 15:04 MST"), s.WindowID))
					continue
				}
				validity = min(validity, end-occ)
			}
			_, _, err = e.Creator.Create(ctx, jobs.Request{DeviceID: dev, TaskDigest: s.TaskDigest, Params: s.Params, NotBefore: occ,
				ValidityS: validity, CreatedBy: "schedule:" + s.Name, Origin: "schedule", OriginRef: ref, StandingID: s.StandingID})
			var re *jobs.RefusedError
			switch {
			case err == nil:
				created++
				if e.Log != nil {
					e.Log.Printf("schedule %s: job for %s at %s", s.Name, dev, time.Unix(occ, 0).UTC().Format(time.RFC3339))
				}
			case errors.As(err, &re) && re.Code == refusal.ApprovalExpired:
				// D31: an approval-mode job is created once its not_before is within approval_max_age_s.
			default:
				problems = append(problems, fmt.Sprintf("%s at %s: %v", dev, time.Unix(occ, 0).In(loc).Format("2006-01-02 15:04 MST"), err))
			}
		}
	}
	return created, problems
}
