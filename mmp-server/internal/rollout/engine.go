// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package rollout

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
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/common/window"
	"mmp/common/wua"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// Rollout states.
const (
	Active    = "active"
	Paused    = "paused"
	Stopped   = "stopped"
	Completed = "completed"
	Aborted   = "aborted"
)

// Device classes (R234).
const (
	Pending = "pending"
	Passed  = "passed"
	// RebootOutstanding (N233): the install of a reboot-after-install device succeeded but its reboot job expired or
	// lapsed without running. It counts as pending (stop rule, ring transition) until its evidence deadline.
	RebootOutstanding = "reboot_outstanding"
	Bad               = "bad"
	Excluded          = "excluded"
)

// Engine runs rollouts. Creator is nil where no job key is held (the admin API process): rings are then planned by
// the worker's next tick.
type Engine struct {
	DB            *sql.DB
	Creator       *jobs.Creator
	HealthMaxAgeS int64 // [rollout] health_max_age_min × 60; default 900
	Now           func() time.Time
	Log           *log.Logger
}

func (e *Engine) now() int64 {
	if e.Now == nil {
		return time.Now().Unix()
	}
	return e.Now().Unix()
}

func (e *Engine) maxAge() int64 {
	if e.HealthMaxAgeS <= 0 {
		return 900
	}
	return e.HealthMaxAgeS
}

// CreateRequest is a new rollout (9.2).
type CreateRequest struct {
	Name       string
	TaskDigest string
	Params     map[string]any
	DeviceIDs  []string
	Policy     Policy
	Auth       string // batch (one batch approval per ring, D31; default), none (jobs that need no approval) or standing
	StandingID string // Auth standing: the active standing approval every ring's jobs run under (9.2, N172)
	CreatedBy  string
}

// ErrState is an admin action the rollout's state doesn't allow.
var ErrState = errors.New("rollout: not allowed in this state")

// Create stores a rollout with its ring assignment; ring 0 is due at once (the worker, or Evaluate, creates its
// jobs).
func (e *Engine) Create(ctx context.Context, r CreateRequest) (string, error) {
	r.Policy.Defaults()
	if err := r.Policy.Check(); err != nil {
		return "", err
	}
	if r.Auth == "" {
		r.Auth = "batch"
	}
	switch r.Auth {
	case "batch", "none":
		if r.StandingID != "" {
			return "", errors.New("rollout: a standing approval goes with authorization standing")
		}
	case "standing":
		if r.StandingID == "" {
			return "", errors.New("rollout: authorization standing needs the standing approval's ID")
		}
	default:
		return "", errors.New("rollout: authorization is batch, none or standing")
	}
	if r.Params == nil {
		r.Params = map[string]any{}
	}
	devs := slices.Compact(slices.Sorted(slices.Values(r.DeviceIDs)))
	if len(devs) == 0 {
		return "", errors.New("rollout: no target devices")
	}
	id := ids.NewUUIDv7()
	err := db.Tx(ctx, e.DB, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_items WHERE digest = ? AND kind = 'TASK'", r.TaskDigest).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("rollout: task %s not imported", r.TaskDigest)
		}
		if r.Policy.Reboot != "" {
			if err := checkReboot(ctx, tx, r); err != nil {
				return err
			}
		}
		if r.Auth == "standing" {
			sr, err := standingstore.Active(ctx, tx, r.StandingID)
			if err != nil {
				return fmt.Errorf("rollout: %w", err)
			}
			var env []byte
			if err := tx.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", r.TaskDigest).Scan(&env); err != nil {
				return err
			}
			var t payload.Task
			if err := db.PayloadOf(env, &t); err != nil {
				return err
			}
			if _, ok := standing.Entry(&sr.SA, t.TaskID, r.TaskDigest); !ok {
				return fmt.Errorf("rollout: standing approval %s doesn't cover task %s (%s)", r.StandingID, t.TaskID, r.TaskDigest)
			}
		}
		canary := map[string]bool{}
		for _, d := range devs {
			var state string
			if err := tx.QueryRowContext(ctx, "SELECT state FROM devices WHERE device_id = ?", d).Scan(&state); err != nil {
				return fmt.Errorf("rollout: device %s: %w", d, err)
			}
			var tagged int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM device_tags WHERE device_id = ? AND tag = 'canary'", d).Scan(&tagged); err != nil {
				return err
			}
			canary[d] = tagged > 0
		}
		rings := Assign(id, devs, canary, r.Policy.RingPercent)
		params, _ := canon.Marshal(r.Params)
		pol, _ := json.Marshal(r.Policy)
		sid := sql.NullString{String: r.StandingID, Valid: r.StandingID != ""}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rollouts (rollout_id, name, task_digest, params, policy, auth_mode, standing_id, state,
			current_ring, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, NOW(6), NOW(6))`,
			id, r.Name, r.TaskDigest, string(params), string(pol), r.Auth, sid, r.CreatedBy); err != nil {
			return err
		}
		used := map[int]bool{}
		for _, d := range devs {
			used[rings[d]] = true
			if _, err := tx.ExecContext(ctx, `INSERT INTO rollout_devices (rollout_id, device_id, ring, hash, class, reasons)
				VALUES (?, ?, ?, ?, 'pending', '[]')`, id, d, rings[d], Hash(id, d)); err != nil {
				return err
			}
		}
		for ring := range 3 {
			if used[ring] {
				if _, err := tx.ExecContext(ctx, "INSERT INTO rollout_rings (rollout_id, ring, state) VALUES (?, ?, 'planned')", id, ring); err != nil {
					return err
				}
			}
		}
		return audit.Append(ctx, tx, r.CreatedBy, "rollout.create", id, map[string]any{"task_digest": r.TaskDigest,
			"devices": len(devs), "authorization": r.Auth, "standing_id": r.StandingID, "policy": r.Policy})
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// checkReboot checks the reboot-after-install option (N222): batch authorization, a wua.install rollout task and a
// system.reboot reboot task, both imported.
func checkReboot(ctx context.Context, tx *sql.Tx, r CreateRequest) error {
	if r.Auth != "batch" {
		return errors.New("rollout: reboot after-install needs batch authorization (both jobs in one approved batch)")
	}
	for _, c := range []struct{ digest, action string }{{r.TaskDigest, "wua.install"}, {r.Policy.RebootTask, "system.reboot"}} {
		var env []byte
		if err := tx.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", c.digest).Scan(&env); err != nil {
			return fmt.Errorf("rollout: task %s: %w", c.digest, err)
		}
		var t payload.Task
		if err := db.PayloadOf(env, &t); err != nil {
			return err
		}
		if t.Kind != "builtin" || t.Action != c.action {
			return fmt.Errorf("rollout: reboot after-install needs a %s task, %s is %s %s", c.action, c.digest, t.Kind, t.Action)
		}
	}
	return nil
}

// Tick evaluates every active or paused rollout (the worker, every 30 s). Re-evaluating on each tick covers the
// triggers of R234: job state changes (the sweep's lost and expired included), STATUS, INVENTORY and HEALTH from a
// ring device, and passed deadlines.
func (e *Engine) Tick(ctx context.Context) error {
	rows, err := e.DB.QueryContext(ctx, "SELECT rollout_id FROM rollouts WHERE state IN ('active', 'paused') ORDER BY created_at")
	if err != nil {
		return err
	}
	var idsList []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		idsList = append(idsList, id)
	}
	rows.Close()
	var errs []error
	for _, id := range idsList {
		if err := e.Evaluate(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("rollout %s: %w", id, err))
			e.DB.ExecContext(ctx, "UPDATE rollouts SET last_error = ? WHERE rollout_id = ?", err.Error(), id)
		}
	}
	return errors.Join(errs...)
}

type ro struct {
	ID, Name, TaskDigest, Auth, State, CreatedBy string
	StandingID                                   string
	Params                                       map[string]any
	Policy                                       Policy
	Ring                                         int
	task                                         payload.Task
}

type ringRow struct {
	Ring                         int
	State                        string
	BatchID                      sql.NullString
	StartedAt, WaitEndsAt        sql.NullInt64
	EndEvaluated, StopOverridden bool
}

type devRow struct {
	DeviceID      string
	Ring          int
	JobID         sql.NullString
	Class         string
	Final         bool
	Reasons       []string
	Deadline      sql.NullInt64
	FirstPassedAt sql.NullInt64
	RebootJobID   sql.NullString // N222
	RebootNote    sql.NullString // NULL (held), released, skipped: …, cancelled: …
	changed       bool
}

func loadRollout(ctx context.Context, q db.Querier, id string, lock bool) (*ro, error) {
	var r ro
	var params, pol string
	qs := "SELECT rollout_id, name, task_digest, params, policy, auth_mode, COALESCE(standing_id, ''), state, current_ring, created_by FROM rollouts WHERE rollout_id = ?"
	if lock {
		qs += " FOR UPDATE"
	}
	err := q.QueryRowContext(ctx, qs, id).Scan(&r.ID, &r.Name, &r.TaskDigest, &params, &pol, &r.Auth, &r.StandingID, &r.State, &r.Ring, &r.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(pol), &r.Policy); err != nil {
		return nil, err
	}
	r.Policy.Defaults()
	v, err := canon.Parse([]byte(params))
	if err != nil {
		return nil, err
	}
	r.Params, _ = v.(map[string]any)
	var env []byte
	if err := q.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", r.TaskDigest).Scan(&env); err != nil {
		return nil, err
	}
	return &r, db.PayloadOf(env, &r.task)
}

func loadRings(ctx context.Context, q db.Querier, id string) (map[int]*ringRow, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT ring, state, batch_id, started_at, wait_ends_at, end_evaluated, stop_overridden
		FROM rollout_rings WHERE rollout_id = ? ORDER BY ring`, id)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[int]*ringRow{}
	last := -1
	for rows.Next() {
		var r ringRow
		if err := rows.Scan(&r.Ring, &r.State, &r.BatchID, &r.StartedAt, &r.WaitEndsAt, &r.EndEvaluated, &r.StopOverridden); err != nil {
			return nil, 0, err
		}
		out[r.Ring] = &r
		last = r.Ring
	}
	return out, last, rows.Err()
}

func loadDevices(ctx context.Context, q db.Querier, id string, ring int) ([]*devRow, error) {
	qs := `SELECT device_id, ring, job_id, class, final, reasons, deadline, first_passed_at, reboot_job_id, reboot_note
		FROM rollout_devices WHERE rollout_id = ?`
	args := []any{id}
	if ring >= 0 {
		qs += " AND ring = ?"
		args = append(args, ring)
	}
	rows, err := q.QueryContext(ctx, qs+" ORDER BY ring, hash", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*devRow
	for rows.Next() {
		var d devRow
		var reasons string
		if err := rows.Scan(&d.DeviceID, &d.Ring, &d.JobID, &d.Class, &d.Final, &reasons, &d.Deadline, &d.FirstPassedAt,
			&d.RebootJobID, &d.RebootNote); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(reasons), &d.Reasons)
		if d.Reasons == nil {
			d.Reasons = []string{}
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

func (d *devRow) set(class string, final bool, reasons []string, deadline int64) {
	if reasons == nil {
		reasons = []string{}
	}
	dl := sql.NullInt64{Int64: deadline, Valid: deadline > 0}
	if d.Class != class || d.Final != final || !slices.Equal(d.Reasons, reasons) || d.Deadline != dl {
		d.changed = true
	}
	d.Class, d.Final, d.Reasons, d.Deadline = class, final, reasons, dl
}

func saveDevice(ctx context.Context, tx *sql.Tx, id string, d *devRow) error {
	if !d.changed {
		return nil
	}
	reasons, _ := json.Marshal(d.Reasons)
	_, err := tx.ExecContext(ctx, `UPDATE rollout_devices SET job_id = ?, class = ?, final = ?, reasons = ?, deadline = ?, first_passed_at = ?,
		reboot_job_id = ?, reboot_note = ? WHERE rollout_id = ? AND device_id = ?`, d.JobID, d.Class, d.Final, string(reasons), d.Deadline,
		d.FirstPassedAt, d.RebootJobID, d.RebootNote, id, d.DeviceID)
	return err
}

func saveRing(ctx context.Context, tx *sql.Tx, id string, r *ringRow) error {
	_, err := tx.ExecContext(ctx, `UPDATE rollout_rings SET state = ?, batch_id = ?, started_at = ?, wait_ends_at = ?, end_evaluated = ?,
		stop_overridden = ? WHERE rollout_id = ? AND ring = ?`, r.State, r.BatchID, r.StartedAt, r.WaitEndsAt, r.EndEvaluated,
		r.StopOverridden, id, r.Ring)
	return err
}

func setState(ctx context.Context, tx *sql.Tx, r *ro, state, actor string, data map[string]any) error {
	if _, err := tx.ExecContext(ctx, "UPDATE rollouts SET state = ?, current_ring = ?, last_error = NULL, updated_at = NOW(6) WHERE rollout_id = ?",
		state, r.Ring, r.ID); err != nil {
		return err
	}
	if data == nil {
		data = map[string]any{}
	}
	data["from"], data["to"], data["ring"] = r.State, state, r.Ring
	r.State = state
	return audit.Append(ctx, tx, actor, "rollout.state", r.ID, data)
}

// Evaluate runs one evaluation of a rollout (9.2): it creates the current ring's jobs when the ring is due,
// classifies the ring's devices, applies the stop rule, re-evaluates at the end of the ring's wait (R174) and moves
// to the next ring when the ring passes (R232).
func (e *Engine) Evaluate(ctx context.Context, id string) error {
	return db.Tx(ctx, e.DB, func(tx *sql.Tx) error {
		r, err := loadRollout(ctx, tx, id, true)
		if err != nil {
			return err
		}
		for range 3 { // a ring that passes at once (all bad devices excluded, say) moves on in the same evaluation
			again, err := e.step(ctx, tx, r)
			if err != nil || !again {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) step(ctx context.Context, tx *sql.Tx, r *ro) (bool, error) {
	if r.State != Active && r.State != Paused {
		return false, nil
	}
	rings, last, err := loadRings(ctx, tx, r.ID)
	if err != nil {
		return false, err
	}
	ring := rings[r.Ring]
	if ring == nil {
		return false, fmt.Errorf("rollout: ring %d missing", r.Ring)
	}
	now := e.now()
	if ring.State == "passed" {
		if r.State != Active {
			return false, nil // paused: the next ring waits for resume
		}
		next := -1
		for k := r.Ring + 1; k <= last; k++ {
			if rings[k] != nil {
				next = k
				break
			}
		}
		if next < 0 {
			return false, setState(ctx, tx, r, Completed, "rollout", nil)
		}
		r.Ring = next
		if err := setState(ctx, tx, r, Active, "rollout", map[string]any{"event": "next_ring"}); err != nil {
			return false, err
		}
		return true, nil
	}
	devs, err := loadDevices(ctx, tx, r.ID, r.Ring)
	if err != nil {
		return false, err
	}
	if ring.State == "planned" {
		if r.State != Active || e.Creator == nil {
			return false, nil
		}
		if err := e.createRing(ctx, tx, r, ring, devs); err != nil {
			return false, err
		}
	}
	// The ring starts when its first job leaves awaiting_approval (the approval arrived, or no approval was needed).
	if !ring.StartedAt.Valid {
		var started int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE origin = 'rollout' AND origin_ref = ? AND state NOT IN ('awaiting_approval', 'draft')`,
			ringRef(r.ID, r.Ring)).Scan(&started); err != nil {
			return false, err
		}
		if started > 0 {
			ring.StartedAt = sql.NullInt64{Int64: now, Valid: true}
			ring.WaitEndsAt = sql.NullInt64{Int64: now + r.Policy.Wait(r.Ring), Valid: r.Ring < last}
			ring.State = "active"
		}
	}
	lastRing := r.Ring == last
	ringStart := ring.StartedAt.Int64
	for _, d := range devs {
		if d.Final || d.Class == Passed && !ring.EndEvaluated && !lastRing {
			continue // passed before the end of the wait: evaluated again then (R174)
		}
		if err := e.classify(ctx, tx, r, d, now, ringStart, ring.EndEvaluated || lastRing); err != nil {
			return false, err
		}
	}
	// End of the ring's wait (R174, R232): passed devices are evaluated again on fresh evidence.
	if ring.StartedAt.Valid && !ring.EndEvaluated && !lastRing && now >= ring.WaitEndsAt.Int64 {
		for _, d := range devs {
			if d.Class != Passed || d.Final {
				continue
			}
			met, _, reasons, _, err := e.gate(ctx, tx, r, d, now, ringStart)
			if err != nil {
				return false, err
			}
			if met {
				d.set(Passed, true, nil, 0)
			} else {
				d.set(Bad, true, append([]string{"unhealthy at the end of the ring's wait"}, reasons...), 0)
			}
		}
		ring.EndEvaluated = true
	}
	var bad, size, pending int64
	for _, d := range devs {
		if err := saveDevice(ctx, tx, r.ID, d); err != nil {
			return false, err
		}
		switch d.Class {
		case Bad:
			bad++
		case Pending, RebootOutstanding:
			pending++
		}
		if d.Class != Excluded {
			size++
		}
	}
	thr := Threshold(size, r.Policy.StopPercent)
	stop := bad > thr && !ring.StopOverridden
	switch {
	case stop:
		ring.State = "stopped"
	case ring.State == "active" && pending == 0 && (lastRing || ring.EndEvaluated):
		ring.State = "passed"
	}
	if err := saveRing(ctx, tx, r.ID, ring); err != nil {
		return false, err
	}
	if stop {
		data := map[string]any{"ring": r.Ring, "bad": bad, "threshold": thr, "size": size}
		if err := setState(ctx, tx, r, Stopped, "rollout", data); err != nil {
			return false, err
		}
		_, err := alerts.Raise(ctx, tx, "rollout_stopped", "error", "", fmt.Sprintf("rollout:%s:ring:%d", r.ID, r.Ring), data)
		return false, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE rollouts SET last_error = NULL, updated_at = NOW(6) WHERE rollout_id = ?", r.ID)
	return ring.State == "passed" && r.State == Active, err
}

// laterBootS: a HEALTH sample in another boot is from a later one only when that boot started this much after the
// qualifying boot; boot times jitter with clock steps, a real reboot takes longer.
const laterBootS = 60

func ringRef(id string, ring int) string { return fmt.Sprintf("rollout:%s:ring:%d", id, ring) }

// createRing creates the ring's jobs (9.2): one batch awaiting one approval (auth batch), or one job per device
// (auth none). Each change/privileged job is planned inside the device's maintenance windows when its classes'
// baseline enforces them, with the task's start margin (D25, R110). A device whose job can't be built is bad.
func (e *Engine) createRing(ctx context.Context, tx *sql.Tx, r *ro, ring *ringRow, devs []*devRow) error {
	now := e.now()
	bl, err := db.CurrentBaseline(ctx, tx)
	if err != nil {
		return err
	}
	pol, err := db.CurrentPolicy(ctx, tx)
	if err != nil || pol == nil {
		return fmt.Errorf("rollout: no policy: %v", err)
	}
	plan := func(dev string) (int64, int64, error) {
		if r.task.Risk == "read-only" || bl == nil {
			return now, r.Policy.ValidityS, nil
		}
		d, err := db.GetDevice(ctx, tx, dev)
		if err != nil {
			return 0, 0, err
		}
		lim := baseline.Effective(bl, d.Classes)
		if !lim.EnforceWindows {
			return now, r.Policy.ValidityS, nil
		}
		key := r.task.Action
		if key == "" {
			key = r.task.Kind
		}
		// The windows the device's SETTINGS select (slice 9a; all of its classes' before it has any) and the start
		// margin, as the executor evaluates them at start (Common 8 step 6a).
		var st *payload.Settings
		if _, env, _, err := settings.Latest(ctx, tx, dev); err != nil {
			return 0, 0, err
		} else if env != nil {
			st = &payload.Settings{}
			if err := db.PayloadOf(env, st); err != nil {
				return 0, 0, err
			}
		}
		ids := baseline.AllWindowIDs(bl, d.Classes)
		if st != nil {
			ids = st.MaintenanceWindowIDs
		}
		ws := baseline.Windows(bl, d.Classes, ids)
		margin := baseline.StartMargin(bl, d.Classes, st, key)
		horizon := lim.MaxAdvanceS
		if r.Auth == "batch" && pol.ApprovalRules.ApprovalMaxAgeS > 0 {
			horizon = min(horizon, pol.ApprovalRules.ApprovalMaxAgeS) // D31
		}
		start, _, err := window.Next(ws, now, margin, horizon)
		if err != nil {
			return 0, 0, err
		}
		return start, r.Policy.ValidityS, nil
	}
	byDev := map[string]*devRow{}
	var targets []string
	for _, d := range devs {
		byDev[d.DeviceID] = d
		if !d.JobID.Valid {
			targets = append(targets, d.DeviceID)
		}
	}
	skip := func(dev string, err error) bool {
		byDev[dev].set(Bad, true, []string{"job not created: " + err.Error()}, 0)
		return true
	}
	rq := jobs.Request{TaskDigest: r.TaskDigest, Params: r.Params, CreatedBy: "rollout:" + r.ID, Origin: "rollout", OriginRef: ringRef(r.ID, r.Ring),
		StandingID: r.StandingID}
	ring.State = "active"
	if len(targets) == 0 {
		return nil
	}
	if r.Auth == "batch" {
		br := jobs.BatchRequest{Request: rq, DeviceIDs: targets, Plan: plan, Skip: skip}
		if r.Policy.Reboot == RebootAfterInstall {
			// N222: the reboot job may start up to the install's timeout after the install's window, plus an hour for
			// the RESULT, the engine's release and delivery, as far as the device's baseline allows (max_validity_s
			// for a change task); an install that starts late can leave its reboot job to expire.
			br.Then = &jobs.FollowUp{TaskDigest: r.Policy.RebootTask, OriginRef: ringRef(r.ID, r.Ring) + ":reboot", Validity: func(dev string, first int64) int64 {
				want := first + r.task.TimeoutS + 3600
				if bl == nil {
					return want
				}
				d, err := db.GetDevice(ctx, tx, dev)
				if err != nil {
					return want // the build reports it
				}
				return max(first, min(want, baseline.Effective(bl, d.Classes).MaxValidity("change")))
			}}
		}
		b, err := e.Creator.CreateBatchTx(ctx, tx, br)
		if errors.Is(err, jobs.ErrEmptyBatch) {
			return nil
		}
		if err != nil {
			return err
		}
		for dev, job := range b.Devices {
			byDev[dev].JobID, byDev[dev].changed = sql.NullString{String: job, Valid: true}, true
		}
		for dev, job := range b.Then {
			byDev[dev].RebootJobID = sql.NullString{String: job, Valid: true}
		}
		ring.BatchID = sql.NullString{String: b.ID, Valid: true}
		ring.State = "awaiting_approval"
		return audit.Append(ctx, tx, "rollout", "rollout.ring", r.ID, map[string]any{"ring": r.Ring, "batch_id": b.ID, "jobs": b.Count})
	}
	for _, dev := range targets {
		q := rq
		q.DeviceID = dev
		nb, v, err := plan(dev)
		if err == nil {
			q.NotBefore, q.ValidityS = nb, v
			var job string
			if job, _, _, err = e.Creator.CreateTx(ctx, tx, q); err == nil {
				byDev[dev].JobID, byDev[dev].changed = sql.NullString{String: job, Valid: true}, true
				continue
			}
		}
		var re *jobs.RefusedError
		if !errors.As(err, &re) && !errors.Is(err, window.ErrNone) {
			return err
		}
		skip(dev, err)
	}
	return audit.Append(ctx, tx, "rollout", "rollout.ring", r.ID, map[string]any{"ring": r.Ring, "jobs": len(targets)})
}

// classify sets a device's class (R234): bad if its job is terminal other than finished, if a finished wua.install
// has install outcome failed, or if its evidence deadline passed without the gate being met; passed if the gate is
// met; pending otherwise. A job cancelled by an admin excludes the device. final: a pass is final (after the end of
// the wait, or in the last ring).
func (e *Engine) classify(ctx context.Context, tx *sql.Tx, r *ro, d *devRow, now, ringStart int64, final bool) error {
	if !d.JobID.Valid {
		d.set(Pending, false, []string{"no job yet"}, 0)
		return nil
	}
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.JobID.String).Scan(&state); err != nil {
		return err
	}
	switch {
	case state == "cancelled":
		d.set(Excluded, true, []string{"job cancelled (by an admin, or because its task version was replaced)"}, 0)
		return nil
	case jobs.Terminal(state) && state != "finished":
		d.set(Bad, true, []string{"job " + state}, 0)
		return nil
	case state == "awaiting_approval":
		d.set(Pending, false, []string{"job awaiting approval"}, 0)
		return nil
	case state != "finished":
		d.set(Pending, false, []string{"job " + state}, 0)
		return nil
	}
	if d.RebootJobID.Valid {
		if err := e.afterInstall(ctx, tx, r, d); err != nil {
			return err
		}
		if d.RebootNote.String == noteReleased {
			var rs string
			if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.RebootJobID.String).Scan(&rs); err != nil {
				return err
			}
			if rs == "cancelled" {
				d.set(Excluded, true, []string{"reboot job cancelled by an admin"}, 0)
				return nil
			}
		}
	}
	met, failed, reasons, deadline, err := e.gate(ctx, tx, r, d, now, ringStart)
	if err != nil {
		return err
	}
	switch {
	case failed:
		d.set(Bad, true, reasons, deadline)
	case met:
		if !d.FirstPassedAt.Valid {
			d.FirstPassedAt, d.changed = sql.NullInt64{Int64: now, Valid: true}, true
		}
		d.set(Passed, final, nil, deadline)
	case deadline > 0 && now > deadline:
		d.set(Bad, true, append([]string{"unhealthy: no gate evidence by the deadline"}, reasons...), deadline)
	case outstanding(d):
		d.set(RebootOutstanding, false, reasons, deadline)
	default:
		d.set(Pending, false, reasons, deadline)
	}
	return nil
}

// Reboot notes of a reboot-after-install device (N222).
const (
	noteReleased    = "released"
	noteOutstanding = "outstanding: " // + "reboot job expired|lapsed" (N233)
	noteNothingToDo = "skipped: nothing_to_do"
	noteInstallBad  = "cancelled: install outcome failed"
	noteNotEvidence = "cancelled: install RESULT not evidence"
)

// afterInstall decides, once, what happens to a device's held reboot job after its wua.install finished (N222):
// outcome ok releases it for delivery; nothing_to_do skips it (nothing was installed, so nothing to restart for); an
// install that failed, or whose RESULT isn't evidence, cancels it (the device is bad or pending on the install's own
// gate). A skipped or cancelled reboot job is cancelled, never delivered.
func (e *Engine) afterInstall(ctx context.Context, tx *sql.Tx, r *ro, d *devRow) error {
	if d.RebootNote.Valid {
		return nil
	}
	note := noteReleased
	fr, err := finished(ctx, tx, d.JobID.String)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil // the job's state moved before its RESULT was stored: next evaluation
	case err != nil:
		return err
	case fr.valid.Valid && !fr.valid.Bool || fr.structured == nil:
		note = noteNotEvidence
	default:
		switch installOutcome(fr.structured) {
		case "failed":
			note = noteInstallBad
		case "nothing_to_do":
			note = noteNothingToDo
		}
	}
	job := d.RebootJobID.String
	if note == noteReleased {
		res, err := tx.ExecContext(ctx, "UPDATE jobs SET held_for_job = NULL WHERE job_id = ? AND held_for_job IS NOT NULL", job)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if err := db.Change(ctx, tx, d.DeviceID, "job"); err != nil {
				return err
			}
		}
	} else {
		var state string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ? FOR UPDATE", job).Scan(&state); err != nil {
			return err
		}
		if state == "ready" || state == "awaiting_approval" {
			if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'cancelled' WHERE job_id = ?", job); err != nil {
				return err
			}
		}
	}
	d.RebootNote, d.changed = sql.NullString{String: note, Valid: true}, true
	return audit.Append(ctx, tx, "rollout", "rollout.reboot", r.ID, map[string]any{"device_id": d.DeviceID, "job_id": job, "note": note})
}

// outstanding: the device's reboot job expired or lapsed after a successful install (N233).
func outstanding(d *devRow) bool { return strings.HasPrefix(d.RebootNote.String, noteOutstanding) }

// markOutstanding records that a released reboot job expired or lapsed without running (N233) and raises the
// warning alert reboot_outstanding, once per device and rollout.
func (e *Engine) markOutstanding(ctx context.Context, tx *sql.Tx, r *ro, d *devRow, state string) error {
	note := noteOutstanding + "reboot job " + state
	d.RebootNote, d.changed = sql.NullString{String: note, Valid: true}, true
	data := map[string]any{"rollout_id": r.ID, "device_id": d.DeviceID, "job_id": d.RebootJobID.String, "job_state": state}
	if _, err := alerts.Raise(ctx, tx, "reboot_outstanding", "warning", d.DeviceID, "rollout:"+r.ID+":device:"+d.DeviceID, data); err != nil {
		return err
	}
	return audit.Append(ctx, tx, "rollout", "rollout.reboot", r.ID, map[string]any{"device_id": d.DeviceID, "job_id": d.RebootJobID.String, "note": note})
}

// laterBoot is a signed STATUS from a boot other than started that began after startedAt (R130).
func laterBoot(ctx context.Context, tx *sql.Tx, deviceID string, started payload.Boot, startedAt int64) (payload.Boot, bool, error) {
	var b payload.Boot
	err := tx.QueryRowContext(ctx, `SELECT boot_id, boot_time FROM status_reports WHERE device_id = ? AND boot_id <> ? AND boot_time > ?
		ORDER BY boot_time LIMIT 1`, deviceID, started.ID, startedAt).Scan(&b.ID, &b.Time)
	if errors.Is(err, sql.ErrNoRows) {
		return b, false, nil
	}
	return b, err == nil, err
}

// finishedResult is a ring job's final finished RESULT that may be evidence: stored (so job_digest matched, R220)
// and with structured_valid true or NULL (R214).
type finishedResult struct {
	res        payload.Result
	structured map[string]any
	valid      sql.NullBool
	receivedAt int64
}

func finished(ctx context.Context, q db.Querier, jobID string) (*finishedResult, error) {
	var env []byte
	var fr finishedResult
	var received float64
	err := q.QueryRowContext(ctx, `SELECT envelope, structured_valid, UNIX_TIMESTAMP(received_at) FROM job_results WHERE job_id = ? AND state = 'finished'
		ORDER BY received_at DESC LIMIT 1`, jobID).Scan(&env, &fr.valid, &received)
	if err != nil {
		return nil, err
	}
	fr.receivedAt = int64(received)
	if err := db.PayloadOf(env, &fr.res); err != nil {
		return nil, err
	}
	if fr.valid.Valid && fr.valid.Bool {
		if v, err := payloadTree(env); err == nil {
			tree, _ := v.(map[string]any)
			fr.structured, _ = tree["structured"].(map[string]any)
		}
	}
	return &fr, nil
}

// gate is the per-device health gate of 9.2 for a finished job. met: the gate is met now. failed: the device is bad
// now whatever comes later (install outcome failed, R227). deadline: the job's finish + checkin_timeout_s.
func (e *Engine) gate(ctx context.Context, tx *sql.Tx, r *ro, d *devRow, now, ringStart int64) (met, failed bool, reasons []string, deadline int64, err error) {
	fr, err := finished(ctx, tx, d.JobID.String)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, []string{"no finished RESULT stored"}, 0, nil
	}
	if err != nil {
		return false, false, nil, 0, err
	}
	res := fr.res
	finishedAt := fr.receivedAt
	if res.FinishedAt != nil {
		finishedAt = *res.FinishedAt
	}
	deadline = finishedAt + r.Policy.CheckinTimeoutS
	if fr.valid.Valid && !fr.valid.Bool {
		return false, false, []string{"RESULT structured invalid: not evidence"}, deadline, nil
	}
	// wua.install: the install outcome (R227, N196).
	var needKBs []string
	if r.task.Kind == "builtin" && r.task.Action == "wua.install" {
		if fr.structured == nil {
			return false, false, []string{"wua.install RESULT without a result object"}, deadline, nil
		}
		switch out := installOutcome(fr.structured); out {
		case "failed":
			failed = true // R227: bad now; the other reasons are still listed (R231)
			reasons = append(reasons, "install outcome failed")
		case "nothing_to_do":
			if all, _ := r.Params["all_security"].(bool); !all {
				for _, k := range stringList(r.Params["kbs"]) {
					needKBs = append(needKBs, strings.ToUpper(k))
				}
			}
		}
	}
	// Reboot proof (R130, R153): the job's boot is started_boot; proof is the finished RESULT's own boot when it
	// differs, else a signed STATUS with another boot ID and a boot time after the job started.
	qual := res.Boot
	anchor := finishedAt // without a reboot: HEALTH collected after the job finished
	isReboot := r.task.Kind == "builtin" && r.task.Action == "system.reboot"
	proven := false // N233: an outstanding device's new boot, proven by STATUS
	if d.RebootJobID.Valid && (d.RebootNote.String == noteReleased || outstanding(d)) && !failed {
		// N222: the device's own system.reboot job, released after the install, is the reboot; its proof replaces
		// the install's reboot_required rule, and the check-in deadline runs from its finish.
		var rs string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.RebootJobID.String).Scan(&rs); err != nil {
			return false, false, nil, 0, err
		}
		if d.RebootNote.String == noteReleased && (rs == "expired" || rs == "lapsed") {
			if err := e.markOutstanding(ctx, tx, r, d, rs); err != nil {
				return false, false, nil, 0, err
			}
		}
		switch {
		case rs == "finished":
		case outstanding(d) && (rs == "failed" || rs == "interrupted" || rs == "refused" || rs == "lost"):
			// N233: an admin's fresh reboot ran and failed: as any failed reboot (N224).
			return false, true, append(reasons, "reboot job "+rs), deadline, nil
		case outstanding(d):
			// N233: no reboot job ran; a new boot after the install, shown by a signed STATUS, is proof too (R130),
			// until the install's evidence deadline. An admin can send a fresh system.reboot (mmp-admin rollout reboot).
			started, startedAt := res.Boot, finishedAt
			if res.StartedBoot != nil {
				started = *res.StartedBoot
			}
			if res.StartedAt != nil {
				startedAt = *res.StartedAt
			}
			b, ok, err := laterBoot(ctx, tx, d.DeviceID, started, startedAt)
			if err != nil {
				return false, false, nil, 0, err
			}
			if !ok {
				return false, false, append(reasons, "reboot outstanding (reboot job "+rs+"): no new boot yet"), deadline, nil
			}
			qual, anchor, proven = b, b.Time, true
		case jobs.Terminal(rs):
			return false, true, append(reasons, "reboot job "+rs), deadline, nil
		default:
			return false, false, append(reasons, "reboot job "+rs), deadline, nil
		}
	}
	if !proven && d.RebootJobID.Valid && (d.RebootNote.String == noteReleased || outstanding(d)) && !failed {
		if fr, err = finished(ctx, tx, d.RebootJobID.String); err != nil {
			return false, false, nil, 0, err
		}
		res = fr.res
		finishedAt = fr.receivedAt
		if res.FinishedAt != nil {
			finishedAt = *res.FinishedAt
		}
		deadline = finishedAt + r.Policy.CheckinTimeoutS
		if fr.valid.Valid && !fr.valid.Bool {
			return false, false, []string{"reboot RESULT structured invalid: not evidence"}, deadline, nil
		}
		isReboot = true
	}
	if isReboot {
		// system.reboot (9.2, R143): its finished RESULT is signed after the restart; proof is boot_before ≠
		// boot_after, RESULT.boot = boot_after, and a signed STATUS in that boot.
		bb, ba, ok := rebootBoots(fr.structured)
		if !ok {
			return false, failed, append(reasons, "system.reboot RESULT without a valid result object"), deadline, nil
		}
		if bb.ID == ba.ID || res.Boot.ID != ba.ID {
			return false, true, append(reasons, "system.reboot RESULT without a new boot"), deadline, nil
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM status_reports WHERE device_id = ? AND boot_id = ?", d.DeviceID, ba.ID).Scan(&n); err != nil {
			return false, false, nil, 0, err
		}
		if n == 0 {
			return false, failed, append(reasons, "system.reboot: no STATUS in the new boot yet"), deadline, nil
		}
		qual, anchor = ba, ba.Time
	} else if !proven && res.RebootRequired != nil && *res.RebootRequired {
		started := res.Boot
		if res.StartedBoot != nil {
			started = *res.StartedBoot
		}
		startedAt := finishedAt
		if res.StartedAt != nil {
			startedAt = *res.StartedAt
		}
		if res.Boot.ID == started.ID {
			var b payload.Boot
			err := tx.QueryRowContext(ctx, `SELECT boot_id, boot_time FROM status_reports WHERE device_id = ? AND boot_id <> ? AND boot_time > ?
				ORDER BY boot_time LIMIT 1`, d.DeviceID, started.ID, startedAt).Scan(&b.ID, &b.Time)
			if errors.Is(err, sql.ErrNoRows) {
				return false, failed, append(reasons, "reboot required: no STATUS with a new boot yet"), deadline, nil
			}
			if err != nil {
				return false, false, nil, 0, err
			}
			qual = b
		}
		anchor = qual.Time
	}
	// HEALTH (R164, R174): the newest sample, after the anchor, in the qualifying boot or a later one, at most
	// health_max_age old by the server's clock, with the required services running.
	var hSeq, hCollected, hBootTime int64
	var hBoot, hServices string
	err = tx.QueryRowContext(ctx, "SELECT seq, collected_at, boot_id, boot_time, services FROM health_latest WHERE device_id = ?", d.DeviceID).
		Scan(&hSeq, &hCollected, &hBoot, &hBootTime, &hServices)
	if errors.Is(err, sql.ErrNoRows) {
		return false, failed, append(reasons, "no HEALTH yet"), deadline, nil
	}
	if err != nil {
		return false, false, nil, 0, err
	}
	switch {
	case hCollected <= anchor:
		reasons = append(reasons, "no HEALTH collected after the job (or the new boot)")
	case hBoot != qual.ID && hBootTime <= qual.Time+laterBootS:
		// A boot is its ID (Common 5.13); the time is derived from the clock and can move by a second or so when the
		// clock is stepped (lab, WIN11-HOST, 23 Nov). Another ID counts as a later boot only when it clearly is one.
		reasons = append(reasons, "HEALTH from an earlier boot")
	case now-hCollected > e.maxAge():
		reasons = append(reasons, fmt.Sprintf("HEALTH %d min old", (now-hCollected)/60))
	}
	var svcs []payload.ServiceActive
	json.Unmarshal([]byte(hServices), &svcs)
	for _, want := range r.Policy.RequiredServices {
		up := false
		for _, s := range svcs {
			if strings.EqualFold(s.Name, want) && s.Active {
				up = true
			}
		}
		if !up {
			reasons = append(reasons, "required service not running: "+want)
		}
	}
	// INVENTORY (R165): collected in the HEALTH sample's boot (the qualifying one or later). The expected
	// build/version check needs the patch reference (slice 5); here the inventory's existence is checked.
	var iBoot, iSections string
	var iCollected int64
	err = tx.QueryRowContext(ctx, "SELECT boot_id, collected_at, sections FROM inventory_latest WHERE device_id = ?", d.DeviceID).Scan(&iBoot, &iCollected, &iSections)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		reasons = append(reasons, "no INVENTORY yet")
	case err != nil:
		return false, false, nil, 0, err
	case iBoot != hBoot:
		reasons = append(reasons, "no INVENTORY from the HEALTH sample's boot")
	case len(needKBs) > 0:
		// N196: an explicit KB list where none was offered passes once an INVENTORY after the job shows them.
		if iCollected <= finishedAt {
			reasons = append(reasons, "nothing to do for "+strings.Join(needKBs, " ")+": waiting for an INVENTORY after the job")
		} else if miss := missingKBs(iSections, needKBs); len(miss) > 0 {
			reasons = append(reasons, "nothing to do, but not in the INVENTORY: "+strings.Join(miss, " "))
		}
	}
	// No new alert of severity warning or higher for the device since the ring started.
	var kind string
	// reboot_outstanding (N233) is the rollout's own note about this device, not news from it.
	err = tx.QueryRowContext(ctx, `SELECT kind FROM alerts WHERE device_id = ? AND severity IN ('warning', 'error', 'critical')
		AND kind <> 'reboot_outstanding' AND created_at >= FROM_UNIXTIME(?) ORDER BY created_at LIMIT 1`, d.DeviceID, ringStart).Scan(&kind)
	switch {
	case err == nil:
		reasons = append(reasons, "new alert: "+kind)
	case !errors.Is(err, sql.ErrNoRows):
		return false, false, nil, 0, err
	}
	return len(reasons) == 0, failed, reasons, deadline, nil
}

// rebootBoots reads boot_before and boot_after from a system.reboot result object (Common 5.14).
func rebootBoots(st map[string]any) (payload.Boot, payload.Boot, bool) {
	get := func(k string) (payload.Boot, bool) {
		m, ok := st[k].(map[string]any)
		if !ok {
			return payload.Boot{}, false
		}
		id, _ := m["id"].(string)
		t, _ := m["time"].(int64)
		return payload.Boot{ID: id, Time: t}, id != ""
	}
	bb, ok1 := get("boot_before")
	ba, ok2 := get("boot_after")
	return bb, ba, ok1 && ok2
}

// payloadTree parses a stored envelope's payload with canon (integers as int64, as wua.InstallOutcome expects).
func payloadTree(env []byte) (canon.Value, error) {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return nil, err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return nil, err
	}
	return canon.Parse(p)
}

func installOutcome(structured map[string]any) string { return wua.InstallOutcome(structured) }

func stringList(v any) []string {
	var out []string
	switch l := v.(type) {
	case []any:
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = l
	}
	return out
}

// missingKBs lists the wanted KBs absent from the inventory's updates.qfe (Common 5.13 Windows sections).
func missingKBs(sections string, want []string) []string {
	var s struct {
		Updates struct {
			QFE []string `json:"qfe"`
		} `json:"updates"`
	}
	json.Unmarshal([]byte(sections), &s)
	have := map[string]bool{}
	for _, k := range s.Updates.QFE {
		have[strings.ToUpper(k)] = true
	}
	var miss []string
	for _, k := range want {
		if !have[k] {
			miss = append(miss, k)
		}
	}
	return miss
}
