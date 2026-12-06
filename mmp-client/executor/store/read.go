// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"mmp/common/authz"
	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/risk"
)

// PayloadOf decodes the payload of an installed (already verified) envelope.
func PayloadOf(env []byte, out any) error {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return err
	}
	return canon.Decode(p, out)
}

// Policy is the installed POLICY, or nil.
func Policy(q Q) (*payload.Policy, error) {
	_, env, err := Object(q, "POLICY")
	if err != nil || env == nil {
		return nil, err
	}
	var p payload.Policy
	return &p, PayloadOf(env, &p)
}

// Baseline is the installed BASELINE, or nil.
func Baseline(q Q) (*payload.Baseline, error) {
	_, env, err := Object(q, "BASELINE")
	if err != nil || env == nil {
		return nil, err
	}
	var b payload.Baseline
	return &b, PayloadOf(env, &b)
}

// Settings is the installed SETTINGS, or nil.
func Settings(q Q) (*payload.Settings, error) {
	_, env, err := Object(q, "SETTINGS")
	if err != nil || env == nil {
		return nil, err
	}
	var s payload.Settings
	return &s, PayloadOf(env, &s)
}

// ValidSettings is the held SETTINGS when they still pass the held BASELINE for the device's classes (Common 5.11),
// else nil, as if none were held. SETTINGS are checked against the baseline when they are installed, but a newer
// BASELINE may forbid what they select (a log filter, an update source, a collector interval), and a server that
// doesn't send new SETTINGS must not keep the old ones in force: like the window check of authorization, every use
// outside it judges them under the current baseline.
func ValidSettings(q Q) (*payload.Settings, error) {
	s, err := Settings(q)
	if err != nil || s == nil {
		return nil, err
	}
	bl, err := Baseline(q)
	if err != nil {
		return nil, err
	}
	rec, err := Record(q)
	if err != nil {
		return nil, err
	}
	if rec == nil || baseline.ValidateSettings(bl, rec.Classes, s) != nil {
		return nil, nil
	}
	return s, nil
}

// ActiveConfig returns the active CONFIG_ITEMs of a kind (log_filters, egress_rules) with their digests, in digest
// order. At most one egress_rules item is ever active (N259). An item whose digest a REVOCATION lists is not active,
// whatever its catalog state: a revoked egress rule or log filter stops applying at once (the egress rules are pushed
// again after every REVOCATION), and a later CATALOG can't bring it back.
func ActiveConfig(q Q, kind string) ([]string, []payload.ConfigItem, error) {
	rows, err := q.Query(`SELECT digest, envelope FROM catalog_items c WHERE kind = 'CONFIG_ITEM' AND state = 'active' AND valid = 1
		AND NOT EXISTS (SELECT 1 FROM revoked_items r WHERE r.kind = 'config_digest' AND r.ref = c.digest) ORDER BY digest`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var ds []string
	var out []payload.ConfigItem
	for rows.Next() {
		var d string
		var env []byte
		if err := rows.Scan(&d, &env); err != nil {
			return nil, nil, err
		}
		var ci payload.ConfigItem
		if PayloadOf(env, &ci) == nil && ci.Kind == kind {
			ds, out = append(ds, d), append(out, ci)
		}
	}
	return ds, out, rows.Err()
}

// Record is the installed DEVICE_RECORD, or nil.
func Record(q Q) (*payload.DeviceRecord, error) {
	_, env, err := Object(q, "DEVICE_RECORD")
	if err != nil || env == nil {
		return nil, err
	}
	var r payload.DeviceRecord
	return &r, PayloadOf(env, &r)
}

// Held returns the six held versions (STATUS.held, versions op).
func Held(q Q) (payload.Held, error) {
	var h payload.Held
	for typ, dst := range map[string]*int64{"POLICY": &h.Policy, "BASELINE": &h.Baseline, "DEVICE_RECORD": &h.Record,
		"CATALOG": &h.Catalog, "SETTINGS": &h.Settings} {
		v, _, err := Object(q, typ)
		if err != nil {
			return h, err
		}
		*dst = v
	}
	rev, err := MetaInt(q, "revocation_seq") // slice 8: install.revocation
	h.Revocation = rev
	return h, err
}

// TaskEntry is authorization's view of a held task (Common 8 step 3).
func TaskEntry(q Q, digest string) (authz.TaskEntry, bool) {
	var env []byte
	var state, itemID string
	var valid bool
	err := q.QueryRow("SELECT envelope, state, item_id, valid FROM catalog_items WHERE digest = ? AND kind = 'TASK'", digest).Scan(&env, &state, &itemID, &valid)
	if err != nil {
		return authz.TaskEntry{}, false
	}
	var n int
	q.QueryRow(`SELECT COUNT(*) FROM revoked_items WHERE (kind = 'task_digest' AND ref = ?) OR (kind = 'task_id' AND ref = ?)`, digest, itemID).Scan(&n)
	return authz.TaskEntry{Envelope: env, Active: state == "active" && valid, Revoked: n > 0}, true
}

// Journal is a job's journal row.
func Journal(q Q, jobID string) (authz.JournalEntry, bool) {
	var e authz.JournalEntry
	var outcome sql.NullString
	err := q.QueryRow(`SELECT j.job_digest, j.state, o.outcome FROM jobs j LEFT JOIN job_outcomes o ON o.job_id = j.job_id
		WHERE j.job_id = ?`, jobID).Scan(&e.Digest, &e.State, &outcome)
	e.Outcome = outcome.String
	return e, err == nil
}

// RiskHistory is the highest effective risk accepted for a task ID (Common 7.1, 9).
func RiskHistory(q Q, taskID string) risk.Level {
	var r string
	if err := q.QueryRow("SELECT risk FROM risk_history WHERE task_id = ?", taskID).Scan(&r); err != nil {
		return ""
	}
	return risk.Level(r)
}

// RaiseRisk records an accepted effective risk.
func RaiseRisk(q Q, taskID string, r risk.Level) error {
	cur := RiskHistory(q, taskID)
	if risk.Higher(cur, r) == cur && cur != "" {
		return nil
	}
	_, err := q.Exec("INSERT INTO risk_history (task_id, risk) VALUES (?, ?) ON CONFLICT (task_id) DO UPDATE SET risk = excluded.risk", taskID, string(r))
	return err
}

// SetObject installs the current object of a type.
func SetObject(q Q, typ string, version int64, digest string, env []byte, now int64) error {
	_, err := q.Exec(`INSERT INTO objects (type, version, digest, envelope, installed_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (type) DO UPDATE SET version = excluded.version, digest = excluded.digest, envelope = excluded.envelope,
		installed_at = excluded.installed_at`, typ, version, digest, env, now)
	return err
}

// Warnings are kept in meta as a JSON list of codes (STATUS.warnings).
func Warnings(q Q) ([]string, error) {
	v, err := Meta(q, "warnings")
	if err != nil || v == "" {
		return []string{}, err
	}
	var w []string
	return w, canon.Decode([]byte(v), &w)
}

// SetWarning adds or removes a warning code.
func SetWarning(q Q, code string, on bool) error {
	w, err := Warnings(q)
	if err != nil {
		return err
	}
	out := []string{}
	for _, c := range w {
		if c != code {
			out = append(out, c)
		}
	}
	if on {
		out = append(out, code)
	}
	b, _ := canon.Marshal(out)
	return SetMeta(q, "warnings", string(b))
}

// ErrNoRows reports sql.ErrNoRows.
func ErrNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// Intake rejections (N145): JOBs refused at intake authentication, reported in STATUS.intake_rejected. Kept in meta
// as JSON, oldest first: at most IntakeMax entries, each for IntakeTTL seconds, one per digest (a repeat replaces the
// older entry and moves to the end).
const (
	IntakeMax = 100
	IntakeTTL = 24 * 3600
)

// IntakeRejected returns the entries still within IntakeTTL of now.
func IntakeRejected(q Q, now int64) ([]payload.IntakeRejection, error) {
	v, err := Meta(q, "intake_rejected")
	if err != nil || v == "" {
		return nil, err
	}
	var all []payload.IntakeRejection
	if err := canon.Decode([]byte(v), &all); err != nil {
		return nil, err
	}
	var out []payload.IntakeRejection
	for _, e := range all {
		if now-e.At < IntakeTTL {
			out = append(out, e)
		}
	}
	return out, nil
}

// AddIntakeRejected records one rejection.
func AddIntakeRejected(q Q, e payload.IntakeRejection) error {
	cur, err := IntakeRejected(q, e.At)
	if err != nil {
		return err
	}
	list := []payload.IntakeRejection{}
	for _, c := range cur {
		if c.Digest != e.Digest {
			list = append(list, c)
		}
	}
	list = append(list, e)
	if len(list) > IntakeMax {
		list = list[len(list)-IntakeMax:]
	}
	b, err := canon.Marshal(list)
	if err != nil {
		return err
	}
	return SetMeta(q, "intake_rejected", string(b))
}

// HeldObjects is get_held_objects (Common 11, 10.4, D29, R146, R175): the held POLICY, BASELINE, DEVICE_RECORD,
// SETTINGS and CATALOG header, then every envelope of revocation_envelopes by seq, as stored (unchanged). The cursor
// is the index of the next object; a page holds at most maxBytes (16 MiB at most) but always at least one object.
func HeldObjects(q Q, cursor string, maxBytes int64) (*ipc.GetHeldObjectsResp, error) {
	if maxBytes <= 0 || maxBytes > 16<<20 {
		maxBytes = 16 << 20
	}
	var envs [][]byte
	for _, t := range []string{"POLICY", "BASELINE", "DEVICE_RECORD", "SETTINGS", "CATALOG"} {
		_, env, err := Object(q, t)
		if err != nil {
			return nil, err
		}
		if env != nil {
			envs = append(envs, env)
		}
	}
	rows, err := q.Query("SELECT envelope FROM revocation_envelopes ORDER BY revocation_seq, COALESCE(part, 0), digest")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return nil, err
		}
		envs = append(envs, b)
	}
	rows.Close()
	start := 0
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil || n < 0 || n > len(envs) {
			return nil, fmt.Errorf("store: held-object cursor %q", cursor)
		}
		start = n
	}
	resp := &ipc.GetHeldObjectsResp{Objects: []json.RawMessage{}}
	var size int64
	i := start
	for ; i < len(envs); i++ {
		if len(resp.Objects) > 0 && size+int64(len(envs[i])) > maxBytes {
			break
		}
		size += int64(len(envs[i]))
		resp.Objects = append(resp.Objects, envs[i])
	}
	if i < len(envs) {
		resp.NextCursor = strconv.Itoa(i)
	}
	return resp, nil
}
