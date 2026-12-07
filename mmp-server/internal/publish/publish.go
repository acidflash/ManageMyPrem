// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package publish imports global signed objects (LLD Server 6.1 step 3): the server verifies exactly what an
// executor would, then stores the envelope verbatim and inserts a change. It imports POLICY, BASELINE, TASK,
// CATALOG and REVOCATIONs (ordinary from slice 2a, checkpoint parts from slice 8), signed with mmp-sign, and
// (development path) DEVICE_RECORD. Declared recovery sets and CONFIG_ITEM come later; SETTINGS is server-built.
package publish

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"mmp/common/authz"
	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/revocation"
	"mmp/common/risk"
	"mmp/common/semantic"
	"mmp/common/version"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/revstore"
)

// Importer imports objects for one installation.
type Importer struct {
	DB             *sql.DB
	InstallationID string
	TrustRoots     []string // pinned trust root key IDs (first POLICY)
	// FleetCheck refuses an envelope of ver 2 or later while an active device runs a client older than
	// MinClientForVer2 (N362): such a client refuses the object, and every object that depends on it. mmp-admin
	// import and the admin API set it; a restore (objects the devices already hold) doesn't.
	FleetCheck bool
}

// MinClientForVer2 is the first client version that verifies envelope ver 2 (N362).
const MinClientForVer2 = "0.14.0"

// OldClients lists the active devices whose client can't verify envelope ver 2 ("host version").
func OldClients(ctx context.Context, q db.Querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT COALESCE(hostname_reported, device_id), COALESCE(client_version, '') FROM devices
		WHERE state = 'active' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h, v string
		if err := rows.Scan(&h, &v); err != nil {
			return nil, err
		}
		if v == version.Dev { // a development build of this source (tests)
			continue
		}
		base, _, _ := strings.Cut(v, "-") // 0.14.0-rc1 counts as 0.14.0
		if v == "" || authz.CompareVersions(base, MinClientForVer2) < 0 {
			out = append(out, h+" "+v)
		}
	}
	return out, rows.Err()
}

// Result describes an imported object.
type Result struct {
	Type    string
	Digest  string
	Version string
}

// RefusedError is an import refusal with its code (Common 12) and, for schema failures, a JSON pointer.
type RefusedError struct {
	Code refusal.Code
	Err  error
}

func (e *RefusedError) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }

func refused(code refusal.Code, err error) error { return &RefusedError{code, err} }

func refusedf(code refusal.Code, f string, a ...any) error {
	return &RefusedError{code, fmt.Errorf(f, a...)}
}

// Import verifies and stores one envelope, as the exact bytes received (LLD Server 1, rule 2). actor goes into imported_by and the audit log.
func (im *Importer) Import(ctx context.Context, raw []byte, actor string) (*Result, error) {
	o, code, err := envelope.Open(raw, im.InstallationID)
	if code != refusal.OK {
		return nil, refused(code, err)
	}
	if im.FleetCheck && o.Env.Ver >= 2 {
		old, err := OldClients(ctx, im.DB)
		if err != nil {
			return nil, err
		}
		if len(old) > 0 {
			return nil, fmt.Errorf("%s ver %d: not imported: these active devices run a client older than %s, which refuses envelope ver 2 (N362); update them first: %s",
				o.Env.Type, o.Env.Ver, MinClientForVer2, strings.Join(old, ", "))
		}
	}
	var res *Result
	err = db.Tx(ctx, im.DB, func(tx *sql.Tx) error {
		var err error
		switch o.Env.Type {
		case "POLICY":
			res, err = im.policy(ctx, tx, raw, o, actor)
		case "BASELINE":
			res, err = im.baseline(ctx, tx, raw, o, actor)
		case "TASK":
			res, err = im.task(ctx, tx, raw, o)
		case "CONFIG_ITEM":
			res, err = im.configItem(ctx, tx, raw, o)
		case "CATALOG":
			res, err = im.catalog(ctx, tx, raw, o, actor)
		case "DEVICE_RECORD":
			res, err = im.deviceRecord(ctx, tx, raw, o)
		case "REVOCATION":
			res, err = im.revocation(ctx, tx, raw, o, actor)
		default:
			// slice 5: CONFIG_ITEM; slice 3: SETTINGS is built by the server, never imported.
			return refusedf(refusal.Envelope, "import of %s is not implemented yet", o.Env.Type)
		}
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, actor, "import", res.Digest, map[string]any{"type": res.Type, "version": res.Version}); err != nil {
			return err
		}
		return nil
	})
	return res, err
}

func store(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, typ string, version int64, actor string, policyVersion int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO trust_objects (digest, type, version, envelope, imported_by, imported_at, policy_version)
		VALUES (?, ?, ?, ?, ?, NOW(6), ?)`, o.DigestString(), typ, version, raw, actor, policyVersion)
	if err != nil {
		return err
	}
	return db.Change(ctx, tx, "", "object:"+typ)
}

func (im *Importer) policy(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, actor string) (*Result, error) {
	cur, err := db.CurrentPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	var v *policy.Verified
	var code refusal.Code
	if cur == nil {
		v, code, err = policy.VerifyFirst(raw, im.InstallationID, im.TrustRoots)
	} else {
		v, code, err = policy.VerifyNext(cur, raw, im.InstallationID)
	}
	if code != refusal.OK {
		return nil, refused(code, err)
	}
	if err := anchor(ctx, tx, cur, v.Policy, im.InstallationID); err != nil {
		return nil, err
	}
	if err := store(ctx, tx, raw, o, "POLICY", v.Policy.PolicyVersion, actor, v.Policy.PolicyVersion); err != nil {
		return nil, err
	}
	// policy_approvers (4.1) and the login registry: a credential listed here is now an active approver (8.4 step 5).
	for _, ap := range v.Policy.Approvers {
		roles, _ := canon.Marshal(ap.Roles)
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_approvers (policy_version, key_id, user_id, roles, device_bound, aaguid)
			VALUES (?, ?, ?, ?, ?, NULLIF(?, ''))`, v.Policy.PolicyVersion, ap.KeyID, ap.UserID, string(roles), ap.DeviceBound, ap.AAGUID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET in_policy_version = ? WHERE key_id = ?", v.Policy.PolicyVersion, ap.KeyID); err != nil {
			return nil, err
		}
	}
	// A credential dropped from the policy is pending again: it may still sign in, it no longer approves.
	if _, err := tx.ExecContext(ctx, `UPDATE webauthn_credentials SET in_policy_version = NULL WHERE in_policy_version IS NOT NULL
		AND key_id NOT IN (SELECT key_id FROM policy_approvers WHERE policy_version = ?)`, v.Policy.PolicyVersion); err != nil {
		return nil, err
	}
	// D6 (min_job_policy_version re-signing): slice 3.
	return &Result{"POLICY", o.DigestString(), fmt.Sprint(v.Policy.PolicyVersion)}, nil
}

func current(ctx context.Context, tx *sql.Tx) (*payload.Policy, error) {
	p, err := db.CurrentPolicy(ctx, tx)
	if err == nil && p == nil {
		err = refusedf(refusal.SigThreshold, "no POLICY imported yet")
	}
	return p, err
}

func (im *Importer) baseline(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, actor string) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	if int64(len(o.ValidKeys(policy.RootKeys(pol)))) < pol.Roots.Threshold {
		return nil, refusedf(refusal.SigThreshold, "BASELINE not signed by the trust root threshold")
	}
	var b payload.Baseline
	if code, path, err := o.DecodeChecked(&b); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	v, _, err := db.Latest(ctx, tx, "BASELINE")
	if err != nil {
		return nil, err
	}
	if b.BaselineVersion <= v {
		return nil, refusedf(refusal.VersionRollback, "baseline_version %d not above %d", b.BaselineVersion, v)
	}
	// slice 3: re-validate current SETTINGS against the new baseline (6.2).
	if err := store(ctx, tx, raw, o, "BASELINE", b.BaselineVersion, actor, pol.PolicyVersion); err != nil {
		return nil, err
	}
	return &Result{"BASELINE", o.DigestString(), fmt.Sprint(b.BaselineVersion)}, nil
}

func (im *Importer) task(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	var t payload.Task
	if code, path, err := o.DecodeChecked(&t); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("TASK", v); code != refusal.OK {
		return nil, refusedf(code, "semantic check failed at %s", path)
	}
	// History: the highest effective risk any imported version of this task_id has (Common 7.1).
	var hist risk.Level
	rows, err := tx.QueryContext(ctx, "SELECT effective_risk FROM catalog_items WHERE item_id = ?", t.TaskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r string
		rows.Scan(&r)
		hist = risk.Higher(risk.Level(r), hist)
	}
	rows.Close()
	in := risk.Task{Kind: t.Kind, Action: t.Action, Declared: risk.Level(t.Risk), RunAs: t.RunAs, Network: t.Network,
		Reboot: t.Reboot, History: hist, SandboxRestricted: t.Sandbox != nil}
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
		return nil, refusedf(code, "effective risk")
	}
	if n := int64(len(o.ValidKeys(policy.CatalogKeys(pol)))); n < policy.CatalogThreshold(pol, string(eff)) || n < 1 {
		return nil, refusedf(refusal.CatalogSig, "%d catalog signatures, %s needs %d", n, eff, policy.CatalogThreshold(pol, string(eff)))
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO catalog_items (digest, kind, item_id, version, effective_risk, envelope)
		VALUES (?, 'TASK', ?, ?, ?, ?)`, o.DigestString(), t.TaskID, t.Version, string(eff), raw)
	if err != nil {
		return nil, err
	}
	return &Result{"TASK", o.DigestString(), t.TaskID + " " + t.Version + " (" + string(eff) + ")"}, nil
}

func (im *Importer) catalog(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, actor string) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	if len(o.ValidKeys(policy.CatalogKeys(pol))) < 1 {
		return nil, refusedf(refusal.SigThreshold, "CATALOG not signed by a catalog signer")
	}
	var c payload.Catalog
	if code, path, err := o.DecodeChecked(&c); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	gen, _, err := db.Latest(ctx, tx, "CATALOG")
	if err != nil {
		return nil, err
	}
	if c.Generation <= gen || c.Generation < pol.MinCatalogGeneration {
		return nil, refusedf(refusal.VersionRollback, "generation %d not above %d (or below min_catalog_generation)", c.Generation, gen)
	}
	egress := 0
	for _, d := range c.Active {
		var kind string
		var env []byte
		err := tx.QueryRowContext(ctx, "SELECT kind, envelope FROM catalog_items WHERE digest = ?", d).Scan(&kind, &env)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, refusedf(refusal.TaskUnknown, "active digest %s is not an imported item", d)
		}
		if err != nil {
			return nil, err
		}
		if kind == "CONFIG_ITEM" {
			if eo, code, _ := envelope.Open(env, im.InstallationID); code == refusal.OK {
				var ci payload.ConfigItem
				if eo.Decode(&ci); ci.Kind == "egress_rules" {
					egress++
				}
			}
		}
		if egress > 1 {
			return nil, refusedf(refusal.Schema, "the catalog activates more than one egress_rules item; at most one (N259)")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO catalog_active (generation, digest) VALUES (?, ?)", c.Generation, d); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE catalog_items SET first_generation = ? WHERE digest = ? AND first_generation IS NULL", c.Generation, d); err != nil {
			return nil, err
		}
	}
	if err := store(ctx, tx, raw, o, "CATALOG", c.Generation, actor, pol.PolicyVersion); err != nil {
		return nil, err
	}
	if err := recordReplaced(ctx, tx, gen, c.Generation, o.DigestString()); err != nil {
		return nil, err
	}
	return &Result{"CATALOG", o.DigestString(), fmt.Sprint(c.Generation)}, nil
}

// configItem imports a CONFIG_ITEM (Common 5.5, LLD Server 6.1 step 3): schema, the semantic checks (RE2, private
// CIDRs; R203), and the catalog threshold of its kind (log_filters change, egress_rules privileged) under the current
// POLICY. It is stored with the TASKs in catalog_items (kind CONFIG_ITEM, effective_risk = the threshold name) and
// becomes usable when a CATALOG activates it.
func (im *Importer) configItem(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	var ci payload.ConfigItem
	if code, path, err := o.DecodeChecked(&ci); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("CONFIG_ITEM", v); code != refusal.OK {
		return nil, refusedf(code, "semantic check failed at %s", path)
	}
	th := payload.ConfigThreshold(ci.Kind)
	if n := int64(len(o.ValidKeys(policy.CatalogKeys(pol)))); n < policy.CatalogThreshold(pol, th) || n < 1 {
		return nil, refusedf(refusal.CatalogSig, "%d catalog signatures, %s (%s) needs %d", n, ci.Kind, th, policy.CatalogThreshold(pol, th))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_items (digest, kind, item_id, version, effective_risk, envelope)
		VALUES (?, 'CONFIG_ITEM', ?, ?, ?, ?)`, o.DigestString(), ci.ItemID, ci.Version, th, raw); err != nil {
		return nil, err
	}
	return &Result{"CONFIG_ITEM", o.DigestString(), ci.Kind + " " + ci.ItemID + " " + ci.Version}, nil
}

// deviceRecord imports an approver-signed DEVICE_RECORD for a device created by an approved enrollment (LLD Server
// 5.1 step 4) or for its next version (re-enrollment, class change). The assertion is verified with
// the executor's rules (Common 6.2, kind device_record); the record must bind the stored executor key.
func (im *Importer) deviceRecord(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	var r payload.DeviceRecord
	if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("DEVICE_RECORD", v); code != refusal.OK {
		return nil, refusedf(code, "semantic check failed at %s", path)
	}
	// slice 4: central counters (credential_counters, 7.5); slice 1 passes none.
	out := o.VerifyWebAuthn(pol.Approvers, pol.ApprovalRules.WebAuthn(), map[string]uint32{})
	if len(out.ValidKeys) < 1 {
		code := refusal.SigThreshold
		for _, e := range out.Entries {
			code = e.Code
		}
		return nil, refusedf(code, "no valid device_record approver signature")
	}
	dev, err := db.GetDevice(ctx, tx, r.DeviceID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, refusedf(refusal.Device, "device %s unknown (approve its enrollment first: mmp-admin enroll approve)", r.DeviceID)
	}
	if err != nil {
		return nil, err
	}
	if dev.ExecutorKeyID != r.ExecutorKey.KeyID || dev.ExecutorPub != r.ExecutorKey.Pub || dev.ExecutorAlg != r.ExecutorKey.Alg {
		return nil, refusedf(refusal.Device, "record's executor key differs from the enrolled one")
	}
	if r.RecordVersion <= dev.RecordVersion {
		return nil, refusedf(refusal.VersionRollback, "record_version %d not above %d", r.RecordVersion, dev.RecordVersion)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO device_records (device_id, record_version, digest, envelope) VALUES (?, ?, ?, ?)",
		r.DeviceID, r.RecordVersion, o.DigestString(), raw); err != nil {
		return nil, err
	}
	classes, _ := canon.Marshal(r.Classes)
	state := dev.State
	if !slices.Contains([]string{"blocked", "retired"}, state) {
		state = "active"
	}
	if _, err := tx.ExecContext(ctx, "UPDATE devices SET classes = ?, record_version = ?, os_family = ?, state = ? WHERE device_id = ?",
		string(classes), r.RecordVersion, r.OSFamily, state, r.DeviceID); err != nil {
		return nil, err
	}
	if err := db.Change(ctx, tx, r.DeviceID, "record"); err != nil {
		return nil, err
	}
	return &Result{"DEVICE_RECORD", o.DigestString(), fmt.Sprintf("%s v%d", r.DeviceID, r.RecordVersion)}, nil
}

// revocation imports an ordinary REVOCATION (LLD Server 6.1 step 5): the C2 signer rule as an executor checks it
// (one catalog signer for task_digest/config_digest items only, else the privileged catalog threshold, or the trust
// root), revocation_seq = stored + 1, and prev_digest = the object digest of the stored revocation at seq − 1 (null
// for seq 1; E_REVOCATION_FORK, HLD R181). It records the current policy_version (4.1, HLD R178) and adds the items
// to the revoked union that job creation reads. After a passed recovery set the chain links to its head (revstore.Head).
func (im *Importer) revocation(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, actor string) (*Result, error) {
	pol, err := current(ctx, tx)
	if err != nil {
		return nil, err
	}
	var r payload.Revocation
	if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
		return nil, refusedf(code, "%v (%s)", err, path)
	}
	if r.Checkpoint {
		return im.checkpoint(ctx, tx, raw, o, &r, pol, actor)
	}
	doc := draft.RevocationDoc(&r, o.DigestString())
	by := draft.RevocationSigners(o, pol)
	seq, head, err := revstore.Head(ctx, tx)
	if err != nil {
		return nil, err
	}
	st := revocation.State{Held: seq, Head: head, Threshold: int(policy.CatalogThreshold(pol, "privileged"))}
	if code := st.Install(doc, by); code != refusal.OK {
		return nil, refusedf(code, "revocation_seq %d (stored %d, prev_digest %q, head %q)", r.RevocationSeq, seq, doc.PrevDigest, head)
	}
	if err := store(ctx, tx, raw, o, "REVOCATION", r.RevocationSeq, actor, pol.PolicyVersion); err != nil {
		return nil, err
	}
	for _, it := range r.Items {
		if err := addRevoked(ctx, tx, it.Kind, it.Ref, r.RevocationSeq); err != nil {
			return nil, err
		}
	}
	return &Result{"REVOCATION", o.DigestString(), fmt.Sprint(r.RevocationSeq)}, nil
}

// addRevoked records a revoked item with the lowest revocation_seq that revoked it. No ON DUPLICATE KEY UPDATE: that
// would need UPDATE on kind and ref, which the run-time account must not have (N154: it could un-revoke an item).
func addRevoked(ctx context.Context, tx *sql.Tx, kind, ref string, seq int64) error {
	var cur sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT revocation_seq FROM revoked WHERE kind = ? AND ref = ? FOR UPDATE", kind, ref).Scan(&cur); err != nil && err != sql.ErrNoRows {
		return err
	}
	if !cur.Valid {
		_, err := tx.ExecContext(ctx, "INSERT INTO revoked (kind, ref, revocation_seq) VALUES (?, ?, ?)", kind, ref, seq)
		return err
	}
	if seq < cur.Int64 {
		_, err := tx.ExecContext(ctx, "UPDATE revoked SET revocation_seq = ? WHERE kind = ? AND ref = ?", seq, kind, ref)
		return err
	}
	return nil
}

// recordReplaced notes, in the import's transaction, every TASK version the previous catalog (generation prev) had
// active and the new one (next) doesn't (N385): package replace follows each row up (schedules moved or left with an
// alert, the version's jobs that haven't started cancelled, moved schedules planned again). new_digest is the
// highest version of the same task_id active in the new catalog, if any.
func recordReplaced(ctx context.Context, tx *sql.Tx, prev, next int64, catalogDigest string) error {
	if prev == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT i.digest, i.item_id FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
		WHERE a.generation = ? AND i.kind = 'TASK' AND a.digest NOT IN (SELECT digest FROM catalog_active WHERE generation = ?) ORDER BY i.digest`, prev, next)
	if err != nil {
		return err
	}
	type gone struct{ digest, item string }
	var gs []gone
	for rows.Next() {
		var g gone
		if err := rows.Scan(&g.digest, &g.item); err != nil {
			rows.Close()
			return err
		}
		gs = append(gs, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range gs {
		vrows, err := tx.QueryContext(ctx, `SELECT i.digest, i.version FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
			WHERE a.generation = ? AND i.kind = 'TASK' AND i.item_id = ?`, next, g.item)
		if err != nil {
			return err
		}
		var best, bestV string
		for vrows.Next() {
			var d, v string
			if err := vrows.Scan(&d, &v); err != nil {
				vrows.Close()
				return err
			}
			if best == "" || authz.CompareVersions(v, bestV) > 0 {
				best, bestV = d, v
			}
		}
		vrows.Close()
		if err := vrows.Err(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_replacements (generation, old_digest, new_digest, catalog_digest, task_id, state, created_at)
			VALUES (?, ?, NULLIF(?, ''), ?, ?, 'pending', UTC_TIMESTAMP(6))`, next, g.digest, best, catalogDigest, g.item); err != nil {
			return err
		}
	}
	return nil
}
