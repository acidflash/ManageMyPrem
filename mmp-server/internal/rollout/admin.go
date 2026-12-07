// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package rollout

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"mmp/common/ids"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
)

// Pause stops ring transitions: the current ring is still evaluated (and can stop), but no next ring's jobs are
// created until Resume. Jobs already delivered run on (3.8).
func (e *Engine) Pause(ctx context.Context, id, actor string) error {
	return e.admin(ctx, id, actor, func(tx *sql.Tx, r *ro) error {
		if r.State != Active {
			return ErrState
		}
		return setState(ctx, tx, r, Paused, actor, nil)
	})
}

// Resume continues a paused rollout, or a stopped one: then the stop rule is overridden for the ring that stopped
// (the admin's decision, audited), so its transition follows the gate and the wait only.
func (e *Engine) Resume(ctx context.Context, id, actor string) error {
	return e.admin(ctx, id, actor, func(tx *sql.Tx, r *ro) error {
		// N385: a rollout whose task version left the catalog can't go on; its jobs would be refused.
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM catalog_active WHERE digest = ? AND generation = (SELECT MAX(generation) FROM catalog_active)`,
			r.TaskDigest).Scan(&active); err != nil {
			return err
		}
		if active == 0 {
			return errors.New("rollout: its task version is no longer in the catalog: abort it and start a rollout of the new version")
		}
		switch r.State {
		case Paused:
			return setState(ctx, tx, r, Active, actor, nil)
		case Stopped:
			if _, err := tx.ExecContext(ctx, `UPDATE rollout_rings SET stop_overridden = TRUE,
				state = IF(started_at IS NULL, 'awaiting_approval', 'active') WHERE rollout_id = ? AND ring = ? AND state = 'stopped'`, r.ID, r.Ring); err != nil {
				return err
			}
			return setState(ctx, tx, r, Active, actor, map[string]any{"stop_overridden": true})
		}
		return ErrState
	})
}

// Abort ends a rollout: no further rings; its jobs not yet delivered (awaiting_approval or ready) are cancelled and
// its open ring batches leave the approval inbox. Nothing is uninstalled (HLD 5.1).
func (e *Engine) Abort(ctx context.Context, id, actor string) error {
	return e.admin(ctx, id, actor, func(tx *sql.Tx, r *ro) error {
		if r.State == Completed || r.State == Aborted {
			return ErrState
		}
		rows, err := tx.QueryContext(ctx, `SELECT job_id, state FROM jobs WHERE origin = 'rollout' AND origin_ref LIKE ?
			AND state IN ('awaiting_approval', 'ready') FOR UPDATE`, "rollout:"+r.ID+":%")
		if err != nil {
			return err
		}
		type j struct{ id, state string }
		var js []j
		for rows.Next() {
			var x j
			if err := rows.Scan(&x.id, &x.state); err != nil {
				rows.Close()
				return err
			}
			js = append(js, x)
		}
		rows.Close()
		for _, x := range js {
			if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'cancelled' WHERE job_id = ? AND state = ?", x.id, x.state); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, actor, "job.state", x.id, map[string]any{"from": x.state, "to": "cancelled", "rollout": r.ID}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE batches SET state = 'cancelled' WHERE state = 'awaiting_approval' AND batch_id IN
			(SELECT batch_id FROM rollout_rings WHERE rollout_id = ? AND batch_id IS NOT NULL)`, r.ID); err != nil {
			return err
		}
		return setState(ctx, tx, r, Aborted, actor, map[string]any{"cancelled_jobs": len(js)})
	})
}

// Reboot sends a fresh system.reboot for a reboot_outstanding device (N233): a normal job of the rollout's reboot
// task (approval as its risk and the device's classes need, mmp-approve), linked to the device in place of the
// expired one so that its proof counts. The device's evidence deadline doesn't move. It returns the job ID and state.
func (e *Engine) Reboot(ctx context.Context, id, deviceID, actor string) (string, string, error) {
	if e.Creator == nil {
		return "", "", errors.New("rollout: no job key")
	}
	var job, state string
	err := e.admin(ctx, id, actor, func(tx *sql.Tx, r *ro) error {
		if r.State != Active && r.State != Paused {
			return ErrState
		}
		devs, err := loadDevices(ctx, tx, r.ID, -1)
		if err != nil {
			return err
		}
		var d *devRow
		for _, x := range devs {
			if x.DeviceID == deviceID {
				d = x
			}
		}
		if d == nil {
			return fmt.Errorf("rollout: device %s isn't in rollout %s", deviceID, r.ID)
		}
		if d.Class != RebootOutstanding {
			return fmt.Errorf("rollout: device %s is %s, not %s", deviceID, d.Class, RebootOutstanding)
		}
		var cur string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.RebootJobID.String).Scan(&cur); err != nil {
			return err
		}
		if !jobs.Terminal(cur) {
			return fmt.Errorf("rollout: device %s already has reboot job %s (%s)", deviceID, d.RebootJobID.String, cur)
		}
		old := d.RebootJobID.String
		job, _, state, err = e.Creator.CreateTx(ctx, tx, jobs.Request{DeviceID: deviceID, TaskDigest: r.Policy.RebootTask, ValidityS: 3600,
			CreatedBy: actor, Origin: "rollout", OriginRef: ringRef(r.ID, d.Ring) + ":reboot:" + ids.NewUUIDv7()})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE rollout_devices SET reboot_job_id = ? WHERE rollout_id = ? AND device_id = ?", job, r.ID, deviceID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "rollout.reboot", r.ID, map[string]any{"device_id": deviceID, "job_id": job, "replaces": old})
	})
	return job, state, err
}

func (e *Engine) admin(ctx context.Context, id, actor string, f func(*sql.Tx, *ro) error) error {
	return db.Tx(ctx, e.DB, func(tx *sql.Tx) error {
		r, err := loadRollout(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := f(tx, r); err != nil {
			if err == ErrState {
				return fmt.Errorf("%w (rollout is %s)", ErrState, r.State)
			}
			return err
		}
		return nil
	})
}

// View is the rollout view (9.2): rings with their counts and each device's class and reasons (R231: every reason of
// a bad device, while the stop count counts it once).
type View struct {
	ID          string         `json:"rollout_id"`
	Name        string         `json:"name"`
	TaskDigest  string         `json:"task_digest"`
	TaskID      string         `json:"task_id"`
	Params      map[string]any `json:"params"`
	Policy      Policy         `json:"policy"`
	Auth        string         `json:"authorization"`
	StandingID  string         `json:"standing_id,omitempty"`
	State       string         `json:"state"`
	CurrentRing int            `json:"current_ring"`
	LastError   string         `json:"last_error,omitempty"`
	CreatedBy   string         `json:"created_by"`
	Rings       []RingView     `json:"rings"`
	Devices     []DeviceView   `json:"devices"`
}

type RingView struct {
	Ring           int    `json:"ring"`
	State          string `json:"state"`
	BatchID        string `json:"batch_id,omitempty"`
	StartedAt      int64  `json:"started_at,omitempty"`
	WaitEndsAt     int64  `json:"wait_ends_at,omitempty"`
	EndEvaluated   bool   `json:"end_evaluated"`
	StopOverridden bool   `json:"stop_overridden"`
	Size           int64  `json:"size"`
	Passed         int64  `json:"passed"`
	Bad            int64  `json:"bad"`
	Pending        int64  `json:"pending"`
	Excluded       int64  `json:"excluded"`
	Threshold      int64  `json:"threshold"`
}

type DeviceView struct {
	DeviceID string   `json:"device_id"`
	Hostname string   `json:"hostname"`
	Ring     int      `json:"ring"`
	JobID    string   `json:"job_id,omitempty"`
	JobState string   `json:"job_state,omitempty"`
	Class    string   `json:"class"`
	Final    bool     `json:"final"`
	Reasons  []string `json:"reasons"`
	Deadline int64    `json:"deadline,omitempty"`
	// N222: the reboot job of a reboot-after-install rollout, its state and what the engine did with it.
	RebootJobID    string `json:"reboot_job_id,omitempty"`
	RebootJobState string `json:"reboot_job_state,omitempty"`
	RebootNote     string `json:"reboot_note,omitempty"`
}

// Show reads a rollout's view.
func Show(ctx context.Context, q db.Querier, id string) (*View, error) {
	r, err := loadRollout(ctx, q, id, false)
	if err != nil {
		return nil, err
	}
	v := &View{ID: r.ID, Name: r.Name, TaskDigest: r.TaskDigest, TaskID: r.task.TaskID, Params: r.Params, Policy: r.Policy,
		Auth: r.Auth, StandingID: r.StandingID, State: r.State, CurrentRing: r.Ring, CreatedBy: r.CreatedBy, Rings: []RingView{}, Devices: []DeviceView{}}
	var le sql.NullString
	q.QueryRowContext(ctx, "SELECT last_error FROM rollouts WHERE rollout_id = ?", id).Scan(&le)
	v.LastError = le.String
	rings, _, err := loadRings(ctx, q, id)
	if err != nil {
		return nil, err
	}
	devs, err := loadDevices(ctx, q, id, -1)
	if err != nil {
		return nil, err
	}
	counts := map[int]*RingView{}
	for k := range 3 {
		if rg := rings[k]; rg != nil {
			rv := RingView{Ring: k, State: rg.State, BatchID: rg.BatchID.String, StartedAt: rg.StartedAt.Int64, WaitEndsAt: rg.WaitEndsAt.Int64,
				EndEvaluated: rg.EndEvaluated, StopOverridden: rg.StopOverridden}
			v.Rings = append(v.Rings, rv)
		}
	}
	for i := range v.Rings {
		counts[v.Rings[i].Ring] = &v.Rings[i]
	}
	for _, d := range devs {
		dv := DeviceView{DeviceID: d.DeviceID, Ring: d.Ring, JobID: d.JobID.String, Class: d.Class, Final: d.Final, Reasons: d.Reasons, Deadline: d.Deadline.Int64}
		var host sql.NullString
		q.QueryRowContext(ctx, "SELECT hostname_reported FROM devices WHERE device_id = ?", d.DeviceID).Scan(&host)
		dv.Hostname = host.String
		if d.JobID.Valid {
			q.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.JobID.String).Scan(&dv.JobState)
		}
		if d.RebootJobID.Valid {
			dv.RebootJobID, dv.RebootNote = d.RebootJobID.String, d.RebootNote.String
			q.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ?", d.RebootJobID.String).Scan(&dv.RebootJobState)
			if dv.RebootNote == "" {
				dv.RebootNote = "runs after the install (after_job)"
			}
		}
		v.Devices = append(v.Devices, dv)
		c := counts[d.Ring]
		if c == nil {
			continue
		}
		switch d.Class {
		case Passed:
			c.Passed++
		case Bad:
			c.Bad++
		case Pending, RebootOutstanding:
			c.Pending++
		case Excluded:
			c.Excluded++
		}
		if d.Class != Excluded {
			c.Size++
		}
	}
	for i := range v.Rings {
		v.Rings[i].Threshold = Threshold(v.Rings[i].Size, r.Policy.StopPercent)
	}
	return v, nil
}

// Summary is one line of List.
type Summary struct {
	ID          string `json:"rollout_id"`
	Name        string `json:"name"`
	State       string `json:"state"`
	CurrentRing int    `json:"current_ring"`
	Devices     int    `json:"devices"`
	CreatedAt   string `json:"created_at"`
}

// List lists rollouts, newest first.
func List(ctx context.Context, q db.Querier) ([]Summary, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.rollout_id, r.name, r.state, r.current_ring, COUNT(d.device_id),
		DATE_FORMAT(r.created_at, '%Y-%m-%dT%H:%i:%sZ') FROM rollouts r
		LEFT JOIN rollout_devices d ON d.rollout_id = r.rollout_id GROUP BY r.rollout_id ORDER BY r.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Summary{}
	for rows.Next() {
		var s Summary
		if err := rows.Scan(&s.ID, &s.Name, &s.State, &s.CurrentRing, &s.Devices, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func ts(t int64) string {
	if t == 0 {
		return "-"
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04Z")
}

// Text writes the view for mmp-admin rollout show.
func (v *View) Text(w io.Writer) {
	params, _ := json.Marshal(v.Params)
	fmt.Fprintf(w, "rollout %s  %q\n  state %s, ring %d, authorization %s, created by %s\n  task %s %s params %s\n",
		v.ID, v.Name, v.State, v.CurrentRing, v.Auth, v.CreatedBy, v.TaskID, v.TaskDigest, params)
	fmt.Fprintf(w, "  policy: rings %d%%/%d%%/rest, waits %ds/%ds, stop above %d%% (at least 1), check-in %ds, job validity %ds, services %v\n",
		v.Policy.RingPercent[0], v.Policy.RingPercent[1], v.Policy.Wait(0), v.Policy.Wait(1), v.Policy.StopPercent, v.Policy.CheckinTimeoutS,
		v.Policy.ValidityS, v.Policy.RequiredServices)
	if v.Policy.Reboot != "" {
		fmt.Fprintf(w, "  reboot %s: task %s (skipped when the install had nothing to do)\n", v.Policy.Reboot, v.Policy.RebootTask)
	}
	if v.LastError != "" {
		fmt.Fprintf(w, "  last error: %s\n", v.LastError)
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nRING\tSTATE\tSIZE\tPASSED\tBAD\tPENDING\tSTOP ABOVE\tSTARTED\tWAIT ENDS\tBATCH")
	for _, r := range v.Rings {
		st := r.State
		if r.StopOverridden {
			st += " (stop overridden)"
		}
		fmt.Fprintf(tw, "%d\t%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%s\n", r.Ring, st, r.Size, r.Passed, r.Bad, r.Pending, r.Threshold, ts(r.StartedAt),
			ts(r.WaitEndsAt), r.BatchID)
	}
	reboot := v.Policy.Reboot != ""
	if reboot {
		fmt.Fprintln(tw, "\nRING\tHOST\tDEVICE\tJOB\tJOB STATE\tREBOOT JOB\tREBOOT\tCLASS\tREASONS")
	} else {
		fmt.Fprintln(tw, "\nRING\tHOST\tDEVICE\tJOB\tJOB STATE\tCLASS\tREASONS")
	}
	for _, d := range v.Devices {
		cl := d.Class
		if d.Final && d.Class != Excluded {
			cl += " (final)"
		}
		if reboot {
			rb := d.RebootNote
			if d.RebootJobState != "" && d.RebootNote == "released" {
				rb = d.RebootJobState
			} else if strings.HasPrefix(d.RebootNote, noteOutstanding) {
				rb = d.RebootNote + "; now " + d.RebootJobState
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Ring, d.Hostname, d.DeviceID, d.JobID, d.JobState, d.RebootJobID, rb, cl,
				strings.Join(d.Reasons, "; "))
			continue
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Ring, d.Hostname, d.DeviceID, d.JobID, d.JobState, cl, strings.Join(d.Reasons, "; "))
	}
	tw.Flush()
}
