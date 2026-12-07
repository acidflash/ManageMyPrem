// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/keys"
)

// Canceller cancels jobs and batches (LLD Server 7.7, Common 5.12, N296).
type Canceller struct {
	DB             *sql.DB
	Signer         keys.Signer
	InstallationID string
	Now            func() time.Time
}

// CancelOutcome is what a cancel did to one job: To is cancelled (at once), cancel_pending (a CANCEL was sent), or
// the unchanged state with a Note.
type CancelOutcome struct {
	JobID    string `json:"job_id"`
	DeviceID string `json:"device_id"`
	From     string `json:"from"`
	To       string `json:"to"`
	CancelID string `json:"cancel_id,omitempty"`
	Note     string `json:"note,omitempty"`
}

// ErrNoJob: no such job (or batch).
var ErrNoJob = errors.New("jobs: no such job")

func (c *Canceller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Deliverable locks the jobs about to be sent with /v1/work and returns those still ready or delivered: a cancel
// committed before it removes the job from the response; one after it sees the job delivered and sends a CANCEL.
func Deliverable(ctx context.Context, tx *sql.Tx, jobIDs []string) (map[string]bool, error) {
	ok := map[string]bool{}
	for _, id := range jobIDs {
		var st string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ? FOR UPDATE", id).Scan(&st); err != nil {
			return nil, err
		}
		ok[id] = st == "ready" || st == "delivered"
	}
	return ok, nil
}

// CancelJobs cancels the jobs (7.7): draft, awaiting_approval or ready → cancelled at once; delivered or queued →
// one CANCEL per device signed with the job key, the jobs cancel_pending until the executor's RESULT; a final or
// cancel_pending job is left as it is. Every change is audited with the actor and the reason.
func (c *Canceller) CancelJobs(ctx context.Context, jobIDs []string, actor, reason string) ([]CancelOutcome, error) {
	var out []CancelOutcome
	err := db.Tx(ctx, c.DB, func(tx *sql.Tx) error {
		out = nil
		var err error
		out, err = c.cancelTx(ctx, tx, jobIDs, actor, reason)
		return err
	})
	return out, err
}

// CancelTx is CancelJobs in the caller's transaction (N385: the follow-up of a catalog that replaced a task version).
func (c *Canceller) CancelTx(ctx context.Context, tx *sql.Tx, jobIDs []string, actor, reason string) ([]CancelOutcome, error) {
	return c.cancelTx(ctx, tx, jobIDs, actor, reason)
}

func (c *Canceller) cancelTx(ctx context.Context, tx *sql.Tx, jobIDs []string, actor, reason string) ([]CancelOutcome, error) {
	var out []CancelOutcome
	pending := map[string][]int{} // device → indexes in out
	for _, id := range jobIDs {
		o := CancelOutcome{JobID: id}
		err := tx.QueryRowContext(ctx, "SELECT device_id, state FROM jobs WHERE job_id = ? FOR UPDATE", id).Scan(&o.DeviceID, &o.From)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w %s", ErrNoJob, id)
		}
		if err != nil {
			return nil, err
		}
		o.To = o.From
		switch o.From {
		case "draft", "awaiting_approval", "ready":
			o.To = "cancelled"
			if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'cancelled', cancel_requested_by = ? WHERE job_id = ?", actor, id); err != nil {
				return nil, err
			}
			if err := audit.Append(ctx, tx, actor, "job.state", id, map[string]any{"from": o.From, "to": "cancelled", "reason": reason}); err != nil {
				return nil, err
			}
		case "delivered", "queued":
			o.To = "cancel_pending"
			pending[o.DeviceID] = append(pending[o.DeviceID], len(out))
		case "cancel_pending":
			o.Note = "a CANCEL was already sent"
		default:
			o.Note = "already final"
		}
		out = append(out, o)
	}
	devs := make([]string, 0, len(pending))
	for d := range pending {
		devs = append(devs, d)
	}
	slices.Sort(devs)
	now := c.now().Unix()
	for _, dev := range devs {
		var jobIDs []string
		for _, i := range pending[dev] {
			jobIDs = append(jobIDs, out[i].JobID)
		}
		cancelID := ids.NewUUIDv7()
		env, err := envelope.New("CANCEL", 1, c.InstallationID, payload.Cancel{DeviceID: dev, JobIDs: jobIDs, IssuedAt: now})
		if err != nil {
			return nil, err
		}
		if err := c.Signer.SignEnvelope(env); err != nil {
			return nil, err
		}
		raw, err := env.JSON()
		if err != nil {
			return nil, err
		}
		o, _, err := envelope.Open(raw, c.InstallationID)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cancels (cancel_id, device_id, digest, envelope, created_by, reason, created_at)
			VALUES (?, ?, ?, ?, ?, NULLIF(?, ''), NOW(6))`, cancelID, dev, o.DigestString(), raw, actor, reason); err != nil {
			return nil, err
		}
		for _, i := range pending[dev] {
			out[i].CancelID = cancelID
			if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'cancel_pending', cancel_id = ?, cancel_requested_by = ? WHERE job_id = ?",
				cancelID, actor, out[i].JobID); err != nil {
				return nil, err
			}
			if err := audit.Append(ctx, tx, actor, "job.state", out[i].JobID, map[string]any{"from": out[i].From, "to": "cancel_pending",
				"cancel_id": cancelID, "reason": reason}); err != nil {
				return nil, err
			}
		}
		if err := db.Change(ctx, tx, dev, "cancel"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CancelBatch cancels every job of a batch and marks the batch cancelled. A rollout ring's batch is refused: the
// rollout owns it (mmp-admin rollout abort).
func (c *Canceller) CancelBatch(ctx context.Context, batchID, actor, reason string) ([]CancelOutcome, error) {
	var out []CancelOutcome
	err := db.Tx(ctx, c.DB, func(tx *sql.Tx) error {
		out = nil
		var state string
		err := tx.QueryRowContext(ctx, "SELECT state FROM batches WHERE batch_id = ? FOR UPDATE", batchID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: no batch %s", ErrNoJob, batchID)
		}
		if err != nil {
			return err
		}
		var rollout string
		var ring int
		err = tx.QueryRowContext(ctx, "SELECT r.name, rr.ring FROM rollout_rings rr JOIN rollouts r USING (rollout_id) WHERE rr.batch_id = ?", batchID).Scan(&rollout, &ring)
		if err == nil {
			return fmt.Errorf("batch %s is ring %d of rollout %s: use mmp-admin rollout abort", batchID, ring, rollout)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT job_id FROM jobs WHERE batch_id = ? ORDER BY job_id", batchID)
		if err != nil {
			return err
		}
		var jobIDs []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			jobIDs = append(jobIDs, id)
		}
		rows.Close()
		if out, err = c.cancelTx(ctx, tx, jobIDs, actor, reason); err != nil {
			return err
		}
		if state != "cancelled" {
			if _, err := tx.ExecContext(ctx, "UPDATE batches SET state = 'cancelled' WHERE batch_id = ?", batchID); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, actor, "batch.cancel", batchID, map[string]any{"from": state, "jobs": len(jobIDs), "reason": reason})
	})
	return out, err
}
