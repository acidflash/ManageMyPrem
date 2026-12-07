// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package opsview builds the operator views of standing approvals and schedules (N298) for mmp-admin and the admin
// API: one row per object for the lists, and the detail views with signatures, users, recent jobs, quota usage,
// upcoming occurrences and the schedule's last problems.
package opsview

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/server/internal/db"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// StandingRow is one standing approval in the list.
type StandingRow struct {
	StandingID string   `json:"standing_id"`
	Purpose    string   `json:"purpose"`
	State      string   `json:"state"` // pending, active, not_yet_valid, expired, revoked
	Tasks      []string `json:"tasks"`
	Classes    []string `json:"classes"`
	Devices    []string `json:"devices"`
	Scope      string   `json:"scope"` // classes and devices in words
	ValidFrom  int64    `json:"valid_from"`
	ValidUntil int64    `json:"valid_until"`
	MaxPerDay  int64    `json:"max_jobs_per_device_per_day"`
	UsedToday  int64    `json:"used_today"` // the most jobs any one device has under it on today's UTC day
	Signatures int      `json:"signatures"`
	Required   int      `json:"signatures_required"`
	CreatedBy  string   `json:"created_by"`
}

// Signature is one approver's signature on a standing approval.
type Signature struct {
	UserID string `json:"user_id"`
	User   string `json:"user"`
	At     string `json:"at"`
}

// Ref names a schedule or rollout that uses a standing approval.
type Ref struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state,omitempty"`
}

// JobRef is a job in a detail view.
type JobRef struct {
	JobID     string `json:"job_id"`
	DeviceID  string `json:"device_id"`
	Host      string `json:"host"`
	State     string `json:"state"`
	NotBefore int64  `json:"not_before"`
	Origin    string `json:"origin"`
}

// Usage is the jobs one device has under a standing approval on one UTC day.
type Usage struct {
	Day      string `json:"day"`
	DeviceID string `json:"device_id"`
	Host     string `json:"host"`
	Jobs     int64  `json:"jobs"`
}

// StandingDetail is the show view.
type StandingDetail struct {
	StandingRow
	Digest     string                 `json:"digest"`
	TaskList   []payload.StandingTask `json:"task_entries"`
	Windows    []string               `json:"window_ids"`
	SignedBy   []Signature            `json:"signed_by"`
	Schedules  []Ref                  `json:"schedules"`
	Rollouts   []Ref                  `json:"rollouts"`
	RecentJobs []JobRef               `json:"recent_jobs"`
	UsageDays  []Usage                `json:"usage"`
}

// effective is the state an operator needs: a stored pending/active approval outside its validity is shown as
// expired or not yet valid, one revoked by an imported REVOCATION as revoked.
func effective(q db.Querier, ctx context.Context, r *standingstore.Row, now int64) string {
	var n int
	q.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE kind = 'standing_id' AND ref = ?", r.StandingID).Scan(&n)
	switch {
	case n > 0 || r.State == "revoked":
		return "revoked"
	case now > r.SA.ValidUntil:
		return "expired"
	case r.State == "active" && now < r.SA.ValidFrom:
		return "not_yet_valid"
	}
	return r.State
}

func (v *Views) row(ctx context.Context, r *standingstore.Row, required int) StandingRow {
	sr := StandingRow{StandingID: r.StandingID, Purpose: r.SA.Purpose, State: effective(v.DB, ctx, r, v.now().Unix()), Classes: r.SA.DeviceClasses,
		Devices: r.SA.DeviceIDs, ValidFrom: r.SA.ValidFrom, ValidUntil: r.SA.ValidUntil, MaxPerDay: r.SA.MaxJobsPerDevicePerDay,
		Signatures: len(r.Approvers), Required: required, CreatedBy: r.CreatedBy, Tasks: []string{}}
	for _, t := range r.SA.Tasks {
		sr.Tasks = append(sr.Tasks, t.TaskID)
	}
	if sr.Classes == nil {
		sr.Classes = []string{}
	}
	if sr.Devices == nil {
		sr.Devices = []string{}
	}
	var scope []string
	if len(sr.Classes) > 0 {
		scope = append(scope, "classes "+strings.Join(sr.Classes, ","))
	}
	if n := len(sr.Devices); n > 0 && n <= 2 {
		var hs []string
		for _, d := range sr.Devices {
			if h := v.host(ctx, d); h != "" {
				hs = append(hs, h)
			} else {
				hs = append(hs, d)
			}
		}
		scope = append(scope, fmt.Sprintf("%d device(s) (%s)", n, strings.Join(hs, ", ")))
	} else if n > 2 {
		scope = append(scope, fmt.Sprintf("%d devices", n))
	}
	sr.Scope = strings.Join(scope, "; ")
	day := v.now().UTC().Truncate(24 * time.Hour).Unix()
	v.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(n), 0) FROM (SELECT COUNT(*) n FROM jobs WHERE standing_id = ? AND not_before >= ?
		AND not_before < ? AND state NOT IN ('cancelled', 'rejected') GROUP BY device_id) x`, r.StandingID, day, day+86400).Scan(&sr.UsedToday)
	return sr
}

// Views reads the views from the database.
type Views struct {
	DB  *sql.DB
	Now func() time.Time
}

func (v *Views) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Views) required(ctx context.Context) int {
	pol, err := db.CurrentPolicy(ctx, v.DB)
	if err != nil || pol == nil {
		return 1
	}
	return standing.Threshold(pol)
}

// Standing lists the standing approvals, newest first; state filters by the effective state ("" = all).
func (v *Views) Standing(ctx context.Context, state string) ([]StandingRow, error) {
	rs, err := (&standingstore.Store{DB: v.DB}).List(ctx)
	if err != nil {
		return nil, err
	}
	req := v.required(ctx)
	out := []StandingRow{}
	for _, r := range rs {
		sr := v.row(ctx, r, req)
		if state == "" || sr.State == state {
			out = append(out, sr)
		}
	}
	return out, nil
}

func (v *Views) host(ctx context.Context, dev string) string {
	var h sql.NullString
	v.DB.QueryRowContext(ctx, "SELECT hostname_reported FROM devices WHERE device_id = ?", dev).Scan(&h)
	return h.String
}

func (v *Views) jobRefs(ctx context.Context, query string, args ...any) ([]JobRef, error) {
	rows, err := v.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JobRef{}
	for rows.Next() {
		var j JobRef
		var host sql.NullString
		if err := rows.Scan(&j.JobID, &j.DeviceID, &host, &j.State, &j.NotBefore, &j.Origin); err != nil {
			return nil, err
		}
		j.Host = host.String
		out = append(out, j)
	}
	return out, rows.Err()
}

const jobCols = `j.job_id, j.device_id, d.hostname_reported, j.state, j.not_before, j.origin FROM jobs j LEFT JOIN devices d USING (device_id)`

// StandingShow is one standing approval with its signatures, users, recent jobs and the last 14 days' usage.
func (v *Views) StandingShow(ctx context.Context, id string) (*StandingDetail, error) {
	r, err := standingstore.Get(ctx, v.DB, id)
	if err != nil {
		return nil, err
	}
	d := &StandingDetail{StandingRow: v.row(ctx, r, v.required(ctx)), Digest: r.Digest, TaskList: r.SA.Tasks, Windows: r.SA.WindowIDs,
		SignedBy: []Signature{}, Schedules: []Ref{}, Rollouts: []Ref{}}
	if d.Windows == nil {
		d.Windows = []string{}
	}
	rows, err := v.DB.QueryContext(ctx, `SELECT a.actor, COALESCE(u.display_name, ''), DATE_FORMAT(a.ts, '%Y-%m-%d %H:%i UTC') FROM audit_log a
		LEFT JOIN users u ON a.actor = CONCAT('user:', u.user_id) WHERE a.action = 'standing.sign' AND a.object_ref = ? ORDER BY a.seq`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var s Signature
		if err := rows.Scan(&s.UserID, &s.User, &s.At); err != nil {
			rows.Close()
			return nil, err
		}
		s.UserID = strings.TrimPrefix(s.UserID, "user:")
		d.SignedBy = append(d.SignedBy, s)
	}
	rows.Close()
	for _, q := range []struct {
		sql string
		out *[]Ref
	}{
		{"SELECT schedule_id, name, IF(enabled, 'enabled', 'disabled') FROM schedules WHERE standing_id = ? ORDER BY name", &d.Schedules},
		{"SELECT rollout_id, name, state FROM rollouts WHERE standing_id = ? ORDER BY created_at", &d.Rollouts},
	} {
		rows, err := v.DB.QueryContext(ctx, q.sql, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var x Ref
			rows.Scan(&x.ID, &x.Name, &x.State)
			*q.out = append(*q.out, x)
		}
		rows.Close()
	}
	if d.RecentJobs, err = v.jobRefs(ctx, "SELECT "+jobCols+" WHERE j.standing_id = ? ORDER BY j.created_at DESC LIMIT 20", id); err != nil {
		return nil, err
	}
	from := v.now().UTC().Truncate(24*time.Hour).Unix() - 13*86400
	urows, err := v.DB.QueryContext(ctx, `SELECT DATE_FORMAT(FROM_UNIXTIME(not_before), '%Y-%m-%d') day, device_id, COUNT(*) FROM jobs
		WHERE standing_id = ? AND not_before >= ? AND state NOT IN ('cancelled', 'rejected') GROUP BY day, device_id ORDER BY day DESC, device_id`, id, from)
	if err != nil {
		return nil, err
	}
	for urows.Next() {
		var u Usage
		urows.Scan(&u.Day, &u.DeviceID, &u.Jobs)
		d.UsageDays = append(d.UsageDays, u)
	}
	urows.Close()
	for i := range d.UsageDays {
		d.UsageDays[i].Host = v.host(ctx, d.UsageDays[i].DeviceID)
	}
	if d.UsageDays == nil {
		d.UsageDays = []Usage{}
	}
	return d, nil
}

// ScheduleRow is one schedule in the list.
type ScheduleRow struct {
	ScheduleID    string  `json:"schedule_id"`
	Name          string  `json:"name"`
	Task          string  `json:"task"` // task_id version
	TaskDigest    string  `json:"task_digest"`
	Targets       string  `json:"targets"`
	RRule         string  `json:"rrule"`
	When          string  `json:"when"` // the RRULE in words, with its time zone
	TZ            string  `json:"tz"`
	WindowID      string  `json:"window_id,omitempty"`
	StandingID    string  `json:"standing_id,omitempty"`
	StandingState string  `json:"standing_state,omitempty"`
	Enabled       bool    `json:"enabled"`
	Next          string  `json:"next,omitempty"` // the next occurrence in the schedule's time zone
	LastJob       *JobRef `json:"last_job,omitempty"`
	Problems      int     `json:"problems"`
	ProblemText   string  `json:"problem_summary,omitempty"`
	// TaskInactive: the schedule's task version isn't in the newest catalog (N385: a catalog replaced it and the
	// schedule didn't move); it creates no jobs until it points at an active version.
	TaskInactive bool `json:"task_inactive,omitempty"`
}

// ScheduleDetail is the show view.
type ScheduleDetail struct {
	ScheduleRow
	Params    map[string]any `json:"params"`
	Rule      settings.Rule  `json:"rule"`
	ValidityS int64          `json:"validity_s"`
	CreatedBy string         `json:"created_by"`
	LastError []string       `json:"last_errors"`
	NextFive  []string       `json:"next_occurrences"`
	Jobs      []JobRef       `json:"jobs"`
}

var problemRE = regexp.MustCompile(`^(\S+) at (\d{4}-\d\d-\d\d \d\d:\d\d \S+): (.*)$`)

// summarize: the number of problems, and the most frequent message with how many devices and occurrences it hit.
func summarize(last string) (int, string) {
	if last == "" {
		return 0, ""
	}
	parts := strings.Split(last, "; ")
	count := map[string]int{}
	devs := map[string]map[string]bool{}
	var order []string
	for _, p := range parts {
		msg, dev := p, ""
		if m := problemRE.FindStringSubmatch(p); m != nil {
			msg, dev = m[3], m[1]
		}
		if count[msg] == 0 {
			order = append(order, msg)
			devs[msg] = map[string]bool{}
		}
		count[msg]++
		devs[msg][dev] = true
	}
	top := order[0]
	for _, m := range order {
		if count[m] > count[top] {
			top = m
		}
	}
	if len(top) > 110 {
		top = top[:110] + "…"
	}
	s := fmt.Sprintf("%s (%d occurrence(s)", top, count[top])
	if n := len(devs[top]); n > 1 || !devs[top][""] {
		s += fmt.Sprintf(", %d device(s)", n)
	}
	s += ")"
	if len(order) > 1 {
		s += fmt.Sprintf(" and %d other problem(s)", len(order)-1)
	}
	return len(parts), s
}

func (v *Views) targets(ctx context.Context, r settings.Rule) string {
	var parts []string
	if r.All {
		parts = append(parts, "all devices")
	}
	if len(r.DeviceIDs) > 0 {
		var hs []string
		for _, d := range r.DeviceIDs {
			h := v.host(ctx, d)
			if h == "" {
				h = d
			}
			hs = append(hs, h)
		}
		parts = append(parts, strings.Join(hs, ", "))
	}
	if len(r.Tags) > 0 {
		parts = append(parts, "tags "+strings.Join(r.Tags, ", "))
	}
	if len(r.Classes) > 0 {
		parts = append(parts, "classes "+strings.Join(r.Classes, ", "))
	}
	return strings.Join(parts, "; ")
}

func (v *Views) schedRow(ctx context.Context, s scheduler.Schedule) ScheduleRow {
	r := ScheduleRow{ScheduleID: s.ID, Name: s.Name, TaskDigest: s.TaskDigest, Targets: v.targets(ctx, s.Rule), RRule: s.RRule, TZ: s.TZ,
		WindowID: s.WindowID, StandingID: s.StandingID, Enabled: s.Enabled}
	var item, ver sql.NullString
	v.DB.QueryRowContext(ctx, "SELECT item_id, version FROM catalog_items WHERE digest = ?", s.TaskDigest).Scan(&item, &ver)
	r.Task = strings.TrimSpace(item.String + " " + ver.String)
	var active int
	v.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_active WHERE digest = ? AND generation = (SELECT MAX(generation) FROM catalog_active)", s.TaskDigest).Scan(&active)
	r.TaskInactive = active == 0
	if rr, err := scheduler.ParseRRule(s.RRule); err == nil {
		r.When = rr.Describe() + " " + s.TZ
		if loc, err := time.LoadLocation(s.TZ); err == nil {
			now := v.now().Unix()
			if occ := rr.Occurrences(loc, now, now+400*86400); len(occ) > 0 {
				r.Next = time.Unix(occ[0], 0).In(loc).Format("2006-01-02 15:04 MST")
			}
		}
	}
	if s.StandingID != "" {
		if sr, err := standingstore.Get(ctx, v.DB, s.StandingID); err == nil {
			r.StandingState = effective(v.DB, ctx, sr, v.now().Unix())
		} else {
			r.StandingState = "missing"
		}
	}
	if js, err := v.jobRefs(ctx, "SELECT "+jobCols+" WHERE j.origin = 'schedule' AND j.origin_ref LIKE ? ORDER BY j.created_at DESC LIMIT 1",
		"schedule:"+s.ID+":%"); err == nil && len(js) == 1 {
		r.LastJob = &js[0]
	}
	r.Problems, r.ProblemText = summarize(s.LastError)
	return r
}

// Schedules lists the schedules by name.
func (v *Views) Schedules(ctx context.Context) ([]ScheduleRow, error) {
	ss, err := scheduler.List(ctx, v.DB)
	if err != nil {
		return nil, err
	}
	out := []ScheduleRow{}
	for _, s := range ss {
		out = append(out, v.schedRow(ctx, s))
	}
	return out, nil
}

// ErrNoSchedule: no schedule with that ID or name.
var ErrNoSchedule = fmt.Errorf("opsview: no such schedule")

// ScheduleShow is one schedule (by ID or name) with its last problems (at most 50, each cut at 300 characters), the
// next five occurrences and the jobs it created (newest 30).
func (v *Views) ScheduleShow(ctx context.Context, idOrName string) (*ScheduleDetail, error) {
	ss, err := scheduler.List(ctx, v.DB)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ss, func(s scheduler.Schedule) bool { return s.ID == idOrName || s.Name == idOrName })
	if i < 0 {
		return nil, ErrNoSchedule
	}
	s := ss[i]
	d := &ScheduleDetail{ScheduleRow: v.schedRow(ctx, s), Params: s.Params, Rule: s.Rule, ValidityS: s.ValidityS, CreatedBy: s.CreatedBy,
		LastError: []string{}, NextFive: []string{}}
	if s.LastError != "" {
		parts := strings.Split(s.LastError, "; ")
		for j, p := range parts {
			if j == 50 {
				d.LastError = append(d.LastError, fmt.Sprintf("… and %d more", len(parts)-50))
				break
			}
			if len(p) > 300 {
				p = p[:300] + "…"
			}
			d.LastError = append(d.LastError, p)
		}
	}
	if rr, err := scheduler.ParseRRule(s.RRule); err == nil {
		if loc, err := time.LoadLocation(s.TZ); err == nil {
			now := v.now().Unix()
			for _, o := range rr.Occurrences(loc, now, now+400*86400) {
				if len(d.NextFive) == 5 {
					break
				}
				d.NextFive = append(d.NextFive, time.Unix(o, 0).In(loc).Format("2006-01-02 15:04 MST (Mon)"))
			}
		}
	}
	if d.Jobs, err = v.jobRefs(ctx, "SELECT "+jobCols+" WHERE j.origin = 'schedule' AND j.origin_ref LIKE ? ORDER BY j.created_at DESC LIMIT 30",
		"schedule:"+s.ID+":%"); err != nil {
		return nil, err
	}
	return d, nil
}

// JSON is a helper for the CLI's --json.
func JSON(v any) string { b, _ := json.MarshalIndent(v, "", "  "); return string(b) }
