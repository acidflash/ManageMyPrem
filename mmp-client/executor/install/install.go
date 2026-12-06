// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package install is the executor's object install pipeline, install_object (LLD Client 5.2): every check runs in
// one SQLite transaction before anything is stored. Slice 1 installs POLICY, BASELINE, DEVICE_RECORD, TASK and
// CATALOG, slice 8 REVOCATION (ordinary revocations and checkpoint parts), slice 9a CONFIG_ITEM and SETTINGS.
package install

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"mmp/client/executor/store"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/semantic"
)

// Installer installs objects.
type Installer struct {
	Store          *store.Store
	InstallationID string
	TrustRoots     []string            // trust.json
	ExecutorKey    payload.ExecutorKey // own key, for DEVICE_RECORD
	Now            func() int64
	// SandboxEnforceable: the restricted root profile passed the self-test (slice 3; false in slice 1).
	SandboxEnforceable bool
	// OnRevoked runs in the install transaction after a REVOCATION adds items: the job engine refuses queued jobs
	// that are now revoked (Client 5.2).
	OnRevoked func(tx *sql.Tx) error
	// OnApplied runs after an object is installed (committed): SETTINGS and CATALOG changes are applied to the
	// collectors and to mmp-egress (egress_rules) there (slice 9a).
	OnApplied func(typ string)
}

// Refused is an install refusal.
type Refused struct {
	Code refusal.Code
	Err  error
}

func (r *Refused) Error() string { return fmt.Sprintf("%s: %v", r.Code, r.Err) }

func refusef(code refusal.Code, f string, a ...any) error { return &Refused{code, fmt.Errorf(f, a...)} }

// Install runs install_object for one envelope.
func (in *Installer) Install(ctx context.Context, raw []byte) (*ipc.InstallObjectResp, error) {
	o, code, err := envelope.Open(raw, in.InstallationID)
	if code != refusal.OK {
		return &ipc.InstallObjectResp{Refusal: string(code)}, &Refused{code, err}
	}
	resp := &ipc.InstallObjectResp{Installed: true}
	err = in.Store.Tx(ctx, func(tx *sql.Tx) error {
		switch o.Env.Type {
		case "POLICY":
			cas, err := in.policy(tx, raw, o)
			resp.ServerTLSCAs = cas
			return err
		case "BASELINE":
			return in.baseline(tx, raw, o)
		case "DEVICE_RECORD":
			return in.record(tx, raw, o)
		case "TASK":
			return in.task(tx, raw, o)
		case "CATALOG":
			return in.catalog(tx, raw, o)
		case "REVOCATION":
			return in.revocation(tx, raw, o)
		case "CONFIG_ITEM":
			return in.configItem(tx, raw, o)
		case "SETTINGS":
			return in.settings(tx, raw, o)
		}
		return refusef(refusal.Envelope, "installing %s is not implemented in slice 1", o.Env.Type)
	})
	if err == nil && in.OnApplied != nil {
		in.OnApplied(o.Env.Type) // outside the transaction: collectors, egress rules
	}
	if err != nil {
		var r *Refused
		if errors.As(err, &r) {
			// A fork (N28, HLD R183) fails closed and stays visible in STATUS until a linking revocation installs.
			if r.Code == refusal.RevocationFork {
				if werr := in.Store.Tx(ctx, func(tx *sql.Tx) error { return store.SetWarning(tx, "W_REVOCATION_FORK", true) }); werr != nil {
					return nil, werr
				}
			}
			return &ipc.InstallObjectResp{Refusal: string(r.Code)}, err
		}
		return nil, err
	}
	return resp, nil
}

func held(tx *sql.Tx) (*payload.Policy, error) {
	p, err := store.Policy(tx)
	if err == nil && p == nil {
		err = refusef(refusal.SigThreshold, "no POLICY installed yet")
	}
	return p, err
}

// raiseHW: an accepted server-signed timestamp raises the time high-water mark if it is ≤ now + tol (D30); one
// further ahead is refused (E_CLOCK, Common 9.1).
func (in *Installer) raiseHW(tx *sql.Tx, ts, tol int64) error {
	now := in.Now()
	if ts > now+tol {
		return refusef(refusal.Clock, "timestamp %d ahead of the local clock", ts)
	}
	hw, err := store.MetaInt(tx, "time_high_water")
	if err != nil {
		return err
	}
	if ts > hw {
		return store.SetMeta(tx, "time_high_water", fmt.Sprint(ts))
	}
	return nil
}

func (in *Installer) policy(tx *sql.Tx, raw []byte, o *envelope.Opened) ([]payload.TLSCA, error) {
	cur, err := store.Policy(tx)
	if err != nil {
		return nil, err
	}
	var v *policy.Verified
	var code refusal.Code
	if cur == nil {
		v, code, err = policy.VerifyFirst(raw, in.InstallationID, in.TrustRoots)
	} else {
		v, code, err = policy.VerifyNext(cur, raw, in.InstallationID)
	}
	if code != refusal.OK {
		return nil, &Refused{code, err}
	}
	if err := in.raiseHW(tx, v.Policy.CreatedAt, v.Policy.Time.ToleranceS); err != nil {
		return nil, err
	}
	if err := store.SetObject(tx, "POLICY", v.Policy.PolicyVersion, o.DigestString(), raw, in.Now()); err != nil {
		return nil, err
	}
	if v.Downgraded {
		if err := store.SetWarning(tx, "W_DOWNGRADE", true); err != nil {
			return nil, err
		}
	}
	// Re-check every catalog item against the new signers and thresholds (5.2).
	if err := revalidate(tx, v.Policy, in.SandboxEnforceable, in.InstallationID); err != nil {
		return nil, err
	}
	// D6: queued jobs below min_job_policy_version are refused at start (Common 8 step 2b runs then, R126).
	return v.Policy.ServerTLSCAs, nil
}

func (in *Installer) baseline(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	if int64(len(o.ValidKeys(policy.RootKeys(pol)))) < pol.Roots.Threshold {
		return refusef(refusal.SigThreshold, "BASELINE not signed by the trust root threshold")
	}
	var b payload.Baseline
	if code, path, err := o.DecodeChecked(&b); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	v, _, err := store.Object(tx, "BASELINE")
	if err != nil {
		return err
	}
	if b.BaselineVersion <= v {
		return refusef(refusal.VersionRollback, "baseline_version %d not above %d", b.BaselineVersion, v)
	}
	if err := in.raiseHW(tx, b.CreatedAt, pol.Time.ToleranceS); err != nil {
		return err
	}
	// The held SETTINGS aren't re-checked here: every use judges them under the held baseline (store.ValidSettings,
	// authz windows), so SETTINGS this baseline forbids stop applying at once.
	return store.SetObject(tx, "BASELINE", b.BaselineVersion, o.DigestString(), raw, in.Now())
}

func (in *Installer) record(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	counters := map[string]uint32{}
	rows, err := tx.Query("SELECT key_id, counter FROM webauthn_counters")
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var c uint32
		rows.Scan(&k, &c)
		counters[k] = c
	}
	rows.Close()
	out := o.VerifyWebAuthn(pol.Approvers, pol.ApprovalRules.WebAuthn(), counters)
	if len(out.ValidKeys) < 1 { // threshold 1 (Common 4.3)
		return refusef(refusal.SigThreshold, "no valid device_record approver signature")
	}
	var r payload.DeviceRecord
	if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	pv, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("DEVICE_RECORD", pv); code != refusal.OK {
		return refusef(code, "semantic check at %s", path)
	}
	if r.ExecutorKey != in.ExecutorKey {
		return refusef(refusal.Device, "record binds another executor key")
	}
	cur, err := store.Record(tx)
	if err != nil {
		return err
	}
	if cur != nil {
		if cur.DeviceID != r.DeviceID {
			return refusef(refusal.Device, "record for another device ID")
		}
		if r.RecordVersion <= cur.RecordVersion {
			return refusef(refusal.VersionRollback, "record_version %d not above %d", r.RecordVersion, cur.RecordVersion)
		}
	}
	for _, e := range out.Entries {
		if e.Code != refusal.OK {
			continue
		}
		if e.Result.CounterRegression {
			if err := store.SetWarning(tx, "W_COUNTER_REGRESSION", true); err != nil {
				return err
			}
		}
		if e.Result.SignCount > counters[e.KeyID] {
			if _, err := tx.Exec(`INSERT INTO webauthn_counters (key_id, counter) VALUES (?, ?)
				ON CONFLICT (key_id) DO UPDATE SET counter = excluded.counter`, e.KeyID, e.Result.SignCount); err != nil {
				return err
			}
		}
	}
	if err := store.SetMeta(tx, "device_id", r.DeviceID); err != nil {
		return err
	}
	return store.SetObject(tx, "DEVICE_RECORD", r.RecordVersion, o.DigestString(), raw, in.Now())
}

// effective computes a task's effective risk and whether its catalog signatures meet the threshold for it.
func effective(o *envelope.Opened, t *payload.Task, pol *payload.Policy, hist risk.Level, sandboxOK bool) (risk.Level, bool, refusal.Code) {
	in := risk.Task{Kind: t.Kind, Action: t.Action, Declared: risk.Level(t.Risk), RunAs: t.RunAs, Network: t.Network,
		Reboot: t.Reboot, History: hist, SandboxRestricted: t.Sandbox != nil, SandboxEnforceable: sandboxOK}
	for _, f := range pol.RiskFloors {
		if f.TaskID == t.TaskID {
			in.PolicyFloor = risk.Higher(risk.Level(f.MinRisk), in.PolicyFloor)
		}
	}
	for _, e := range pol.RiskExceptions {
		if e.TaskID == t.TaskID && e.TaskDigest == o.DigestString() {
			in.Exception = true
		}
	}
	eff, code := risk.Effective(in)
	if code != refusal.OK {
		return "", false, code
	}
	n := int64(len(o.ValidKeys(policy.CatalogKeys(pol))))
	return eff, n >= 1 && n >= policy.CatalogThreshold(pol, string(eff)), refusal.OK
}

func (in *Installer) task(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	var t payload.Task
	if code, path, err := o.DecodeChecked(&t); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	tv, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("TASK", tv); code != refusal.OK {
		return refusef(code, "semantic check at %s", path)
	}
	eff, ok, code := effective(o, &t, pol, store.RiskHistory(tx, t.TaskID), in.SandboxEnforceable)
	if code != refusal.OK {
		return refusef(code, "effective risk")
	}
	if !ok {
		return refusef(refusal.CatalogSig, "catalog signatures below the %s threshold", eff)
	}
	if e, found := store.TaskEntry(tx, o.DigestString()); found && e.Revoked {
		return refusef(refusal.TaskRevoked, "task revoked")
	}
	if _, err := tx.Exec(`INSERT INTO catalog_items (digest, kind, item_id, version, envelope, state, effective_risk, valid)
		VALUES (?, 'TASK', ?, ?, ?, 'available', ?, 1) ON CONFLICT (digest) DO NOTHING`, o.DigestString(), t.TaskID, t.Version, raw, string(eff)); err != nil {
		return err
	}
	if err := store.RaiseRisk(tx, t.TaskID, eff); err != nil {
		return err
	}
	return in.tryActivate(tx)
}

func (in *Installer) catalog(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	if len(o.ValidKeys(policy.CatalogKeys(pol))) < 1 {
		return refusef(refusal.SigThreshold, "CATALOG not signed by a catalog signer")
	}
	var c payload.Catalog
	if code, path, err := o.DecodeChecked(&c); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	gen, _, err := store.Object(tx, "CATALOG")
	if err != nil {
		return err
	}
	var pending int64
	tx.QueryRow("SELECT generation FROM catalog_pending").Scan(&pending)
	switch {
	case c.Generation <= gen || c.Generation < pol.MinCatalogGeneration:
		return refusef(refusal.VersionRollback, "generation %d not above %d (or below min_catalog_generation)", c.Generation, gen)
	case c.Generation == pending:
		return nil // already pending (a resumed delivery sends the header again)
	case c.Generation < pending:
		return refusef(refusal.VersionRollback, "generation %d older than the pending %d", c.Generation, pending)
	}
	if err := in.raiseHW(tx, c.CreatedAt, pol.Time.ToleranceS); err != nil {
		return err
	}
	// One pending slot, the newest generation wins (5.2).
	if _, err := tx.Exec("DELETE FROM catalog_pending"); err != nil {
		return err
	}
	active, _ := json.Marshal(c.Active)
	if _, err := tx.Exec("INSERT INTO catalog_pending (generation, envelope, missing, received_at) VALUES (?, ?, ?, ?)",
		c.Generation, raw, string(active), in.Now()); err != nil {
		return err
	}
	if err := store.SetMeta(tx, "catalog_pending_digest", o.DigestString()); err != nil {
		return err
	}
	return in.tryActivate(tx)
}

// Pending is the pending catalog: its generation and active set (nil when none).
func Pending(q store.Q) (int64, []string, []byte, error) {
	var gen int64
	var active string
	var env []byte
	err := q.QueryRow("SELECT generation, missing, envelope FROM catalog_pending").Scan(&gen, &active, &env)
	if store.ErrNoRows(err) {
		return 0, nil, nil, nil
	}
	if err != nil {
		return 0, nil, nil, err
	}
	var list []string
	return gen, list, env, json.Unmarshal([]byte(active), &list)
}

func held1(q store.Q, digest string) bool {
	var valid bool
	err := q.QueryRow("SELECT valid FROM catalog_items WHERE digest = ?", digest).Scan(&valid)
	return err == nil && valid
}

// Missing counts the pending catalog's digests not held (STATUS.catalog_missing, R201) and gives catalog_after:
// the highest digest held with every lower one present (R141); nil when none.
func Missing(q store.Q) (int64, *int64, *string, error) {
	gen, active, _, err := Pending(q)
	if err != nil || active == nil {
		return 0, nil, nil, err
	}
	sorted := slices.Clone(active)
	sort.Strings(sorted)
	var n int64
	var after *string
	contiguous := true
	for _, d := range sorted {
		if held1(q, d) {
			if contiguous {
				d := d
				after = &d
			}
		} else {
			n++
			contiguous = false
		}
	}
	return n, &gen, after, nil
}

// tryActivate activates the pending catalog when every digest is held and valid: exactly those items active, the
// rest inactive (D1, Common 5.6).
func (in *Installer) tryActivate(tx *sql.Tx) error {
	gen, active, env, err := Pending(tx)
	if err != nil || active == nil {
		return err
	}
	egress := 0
	for _, d := range active {
		if !held1(tx, d) {
			return nil
		}
		var kind string
		var ienv []byte
		tx.QueryRow("SELECT kind, envelope FROM catalog_items WHERE digest = ?", d).Scan(&kind, &ienv)
		var ci payload.ConfigItem
		if kind == "CONFIG_ITEM" && store.PayloadOf(ienv, &ci) == nil && ci.Kind == "egress_rules" {
			egress++
		}
	}
	if egress > 1 {
		return refusef(refusal.Schema, "catalog generation %d activates %d egress_rules items; at most one (N259)", gen, egress)
	}
	if _, err := tx.Exec("UPDATE catalog_items SET state = 'inactive' WHERE state = 'active'"); err != nil {
		return err
	}
	for _, d := range active {
		if _, err := tx.Exec("UPDATE catalog_items SET state = 'active' WHERE digest = ?", d); err != nil {
			return err
		}
	}
	digest, _ := store.Meta(tx, "catalog_pending_digest")
	if err := store.SetObject(tx, "CATALOG", gen, digest, env, in.Now()); err != nil {
		return err
	}
	_, err = tx.Exec("DELETE FROM catalog_pending")
	return err
}

// revalidate re-checks every held task's catalog signatures under a new policy; items that no longer verify are
// marked invalid (deactivated for authorization).
func revalidate(tx *sql.Tx, pol *payload.Policy, sandboxOK bool, installation string) error {
	rows, err := tx.Query("SELECT digest, envelope, kind FROM catalog_items")
	if err != nil {
		return err
	}
	type item struct {
		digest, kind string
		env          []byte
	}
	var items []item
	for rows.Next() {
		var it item
		rows.Scan(&it.digest, &it.env, &it.kind)
		items = append(items, it)
	}
	rows.Close()
	for _, it := range items {
		valid := false
		var t payload.Task
		var ci payload.ConfigItem
		if it.kind == "CONFIG_ITEM" {
			if o, code, _ := envelope.Open(it.env, installation); code == refusal.OK && store.PayloadOf(it.env, &ci) == nil {
				valid = configValid(o, &ci, pol)
			}
		} else if o, code, _ := envelope.Open(it.env, installation); code == refusal.OK && store.PayloadOf(it.env, &t) == nil {
			_, ok, c := effective(o, &t, pol, store.RiskHistory(tx, t.TaskID), sandboxOK)
			valid = ok && c == refusal.OK
		}
		if _, err := tx.Exec("UPDATE catalog_items SET valid = ? WHERE digest = ?", valid, it.digest); err != nil {
			return err
		}
	}
	return nil
}
