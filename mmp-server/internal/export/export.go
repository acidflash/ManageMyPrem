// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package export builds the unsigned drafts of the mmp-sign round trip (LLD Server 6.1 step 1, mmp-admin export):
// the payload with the next version number, and the context mmp-sign needs for its checks and its diff (the POLICY
// chain, the previous signed version, a task's risk history, a catalog's items, the revocation history). The
// server never signs these objects; mmp-admin import verifies what comes back (package publish).
package export

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/risk"
	"mmp/common/webauthn"
	"mmp/server/internal/db"
	"mmp/server/internal/revstore"
)

// Exporter builds drafts from the database.
type Exporter struct {
	DB             *sql.DB
	InstallationID string
	Now            func() time.Time
	// Ver is the envelope version of the drafts (N362): 2 (the default, 0) signs the digest form; 1 the whole object,
	// for signers older than mmp-sign 0.14 during the migration.
	Ver int64
}

func (x *Exporter) newDraft(typ string, p any, c draft.Context) (*draft.Draft, error) {
	v := x.Ver
	if v == 0 {
		v = envelope.CurrentVer
	}
	return draft.NewVer(typ, x.InstallationID, v, p, c)
}

func (x *Exporter) now() int64 {
	if x.Now == nil {
		return time.Now().Unix()
	}
	return x.Now().Unix()
}

func (x *Exporter) all(ctx context.Context, typ string) ([]json.RawMessage, error) {
	rows, err := x.DB.QueryContext(ctx, "SELECT envelope FROM trust_objects WHERE type = ? ORDER BY version", typ)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (x *Exporter) context(ctx context.Context) (draft.Context, error) {
	p, err := x.all(ctx, "POLICY")
	return draft.Context{Policies: p}, err
}

// LabClass is a permissive lab class baseline: no window enforcement, no approval for change, 72 h advance, 24 h
// validity. mmp-admin export baseline uses it for --class NAME without a file.
func LabClass() payload.ClassBaseline {
	return payload.ClassBaseline{
		MaintenanceWindows: []payload.Window{{ID: "always", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
			Start: "00:00", End: "23:59", TZ: "UTC"}},
		RebootWindows:        []payload.Window{},
		MaxAdvanceS:          259200,
		MaxValidityS:         payload.MaxValidity{Default: 86400, Privileged: 86400},
		CollectorLimits:      map[string]payload.Interval{"inventory": {MinIntervalS: 300, MaxIntervalS: 86400}, "health": {MinIntervalS: 60, MaxIntervalS: 3600}, "logs": {MinIntervalS: 60, MaxIntervalS: 3600}},
		Buffer:               payload.Buffer{MaxBytes: 100 << 20, MaxAgeS: 604800},
		AllowedUpdateSources: []string{"respect"},
		StartMarginS:         map[string]int64{},
	}
}

// FirstPolicy is the template of a first, simple-mode POLICY for rpID: no keys yet (the caller adds the trust
// root, catalog signers, job key, CAs), thresholds 1, approvals only through mmp-approve.
func FirstPolicy(rpID string) *payload.Policy {
	return &payload.Policy{Mode: "simple", Roots: payload.Roots{Threshold: 1, Keys: []payload.RootKey{}},
		CatalogSigners:    []payload.CatalogSigner{},
		CatalogThresholds: map[string]int64{"read-only": 1, "change": 1, "privileged": 1},
		ServerJobKeys:     []payload.JobKey{}, ServerTLSCAs: []payload.TLSCA{}, DeviceCAs: []string{},
		Approvers: nil,
		ApprovalRules: payload.ApprovalRules{RPID: rpID,
			Origins:        map[string][]string{"browser": {"https://" + rpID}, "client": {"mmp-approve:"}},
			Allowed:        map[string][]string{"job": {"client"}, "batch": {"client"}, "standing_approval": {"client"}, "device_record": {"client"}},
			AllowedAAGUIDs: []string{}, ApprovalMaxAgeS: 86400},
		Time: payload.PolicyTime{ToleranceS: 300}}
}

// Policy drafts the next POLICY: the current one (or base when given, or FirstPolicy for an empty installation)
// with policy_version + 1, created_at now and downgrade_ack cleared, then edit applied.
func (x *Exporter) Policy(ctx context.Context, base *payload.Policy, rpID string, edit func(*payload.Policy) error) (*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	cur, err := db.CurrentPolicy(ctx, x.DB)
	if err != nil {
		return nil, err
	}
	p := base
	switch {
	case p == nil && cur != nil:
		p = cur
	case p == nil:
		p = FirstPolicy(rpID)
	}
	next := int64(1)
	if cur != nil {
		next = cur.PolicyVersion + 1
	}
	p.PolicyVersion = next
	p.CreatedAt = x.now()
	p.DowngradeAck = nil
	p.CheckpointAnchor = nil // set by PolicyRound when the round removes a signer (HLD R184)
	if p.Approvers == nil {
		p.Approvers = []webauthn.Approver{}
	}
	if edit != nil {
		if err := edit(p); err != nil {
			return nil, err
		}
	}
	return x.newDraft("POLICY", p, c)
}

// PolicyRound is Policy plus the companion drafts the same mmp-sign round needs (N167, decided 21 Nov):
// when the POLICY changes the trust root keys (or threshold), a BASELINE draft with the next version and the same
// content; when it removes a catalog signer, a CATALOG draft with the next generation and the same active list.
// Devices that install the new POLICY accept only a BASELINE or CATALOG its keys signed. All drafts carry the same
// draft.Round; the companions carry the POLICY payload and digest they are judged under.
func (x *Exporter) PolicyRound(ctx context.Context, base *payload.Policy, rpID string, edit func(*payload.Policy) error) (*draft.Draft, []*draft.Draft, error) {
	cur, err := db.CurrentPolicy(ctx, x.DB)
	if err != nil {
		return nil, nil, err
	}
	pd, err := x.Policy(ctx, base, rpID, edit)
	if err != nil || cur == nil {
		return pd, nil, err
	}
	pb, err := pd.PayloadBytes()
	if err != nil {
		return nil, nil, err
	}
	var next payload.Policy
	if err := canon.Decode(pb, &next); err != nil {
		return nil, nil, err
	}
	var comps []*draft.Draft
	var reasons []string
	if !sameRoots(cur.Roots, next.Roots) {
		if v, _, err := db.Latest(ctx, x.DB, "BASELINE"); err != nil {
			return nil, nil, err
		} else if v > 0 {
			bd, err := x.Baseline(ctx, nil, nil)
			if err != nil {
				return nil, nil, err
			}
			comps = append(comps, bd)
			reasons = append(reasons, "the trust root keys change: devices on the new POLICY install only a BASELINE the new roots signed")
		}
	}
	removed := false
	for _, k := range cur.CatalogSigners {
		if !slices.ContainsFunc(next.CatalogSigners, func(n payload.CatalogSigner) bool { return n.KeyID == k.KeyID && n.Pub == k.Pub }) {
			removed = true
		}
	}
	rootRemoved := false
	for _, k := range cur.Roots.Keys {
		if !slices.ContainsFunc(next.Roots.Keys, func(n payload.RootKey) bool { return n.KeyID == k.KeyID && n.Pub == k.Pub }) {
			rootRemoved = true
		}
	}
	// HLD R155, R184: a round that removes a catalog signer or trust root key carries a checkpoint set signed by the
	// keys that remain, and the POLICY names it as checkpoint_anchor. Import the set before the POLICY.
	var cps []*draft.Draft
	if seq, _, err := revstore.Head(ctx, x.DB); err != nil {
		return nil, nil, err
	} else if (removed || rootRemoved) && seq > 0 {
		if cps, err = x.Checkpoint(ctx, "signer removal: POLICY "+fmt.Sprint(next.PolicyVersion)); err != nil {
			return nil, nil, err
		}
		a, err := Anchor(x.InstallationID, cps)
		if err != nil {
			return nil, nil, err
		}
		if pd, err = x.Policy(ctx, base, rpID, func(p *payload.Policy) error {
			if edit != nil {
				if err := edit(p); err != nil {
					return err
				}
			}
			p.CheckpointAnchor = a
			return nil
		}); err != nil {
			return nil, nil, err
		}
		if pb, err = pd.PayloadBytes(); err != nil {
			return nil, nil, err
		}
		reasons = append(reasons, fmt.Sprintf("a signer is removed: checkpoint set %s (anchored in the POLICY) is signed by the keys that remain and imported before the POLICY", a.SetID))
	}
	if removed {
		if g, _, err := db.Latest(ctx, x.DB, "CATALOG"); err != nil {
			return nil, nil, err
		} else if g > 0 {
			cd, err := x.Catalog(ctx, nil, nil, nil)
			if err != nil {
				return nil, nil, err
			}
			comps = append(comps, cd)
			reasons = append(reasons, "a catalog signer is removed: devices on the new POLICY accept only a CATALOG a remaining signer signed")
		}
	}
	comps = append(cps, comps...)
	if len(comps) == 0 {
		return pd, nil, nil
	}
	dg, err := pd.Digest()
	if err != nil {
		return nil, nil, err
	}
	names := []string{fmt.Sprintf("POLICY %d", next.PolicyVersion)}
	for _, c := range comps {
		cb, _ := c.PayloadBytes()
		var v struct {
			BaselineVersion int64  `json:"baseline_version"`
			Generation      int64  `json:"generation"`
			Set             string `json:"checkpoint_set"`
			Part            int64  `json:"part"`
		}
		json.Unmarshal(cb, &v)
		if c.Type == "REVOCATION" {
			names = append(names, fmt.Sprintf("REVOCATION checkpoint %s/%d", v.Set, v.Part))
			continue
		}
		names = append(names, fmt.Sprintf("%s %d", c.Type, v.BaselineVersion+v.Generation))
	}
	id := ids.NewUUIDv7()
	reason := strings.Join(reasons, "; ")
	pd.Context.Round = &draft.Round{ID: id, Drafts: names, Reason: reason}
	for _, c := range comps {
		c.Context.Round = &draft.Round{ID: id, Drafts: names, Reason: reason, Policy: pb, PolicyDigest: dg}
	}
	return pd, comps, nil
}

func sameRoots(a, b payload.Roots) bool {
	if a.Threshold != b.Threshold || len(a.Keys) != len(b.Keys) {
		return false
	}
	m := map[string]string{}
	for _, k := range a.Keys {
		m[k.KeyID] = k.Pub
	}
	for _, k := range b.Keys {
		if m[k.KeyID] != k.Pub {
			return false
		}
	}
	return true
}

// Baseline drafts the next BASELINE: the current classes (none before the first), with set replacing or adding
// classes and remove dropping some.
func (x *Exporter) Baseline(ctx context.Context, set map[string]payload.ClassBaseline, remove []string) (*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	v, prev, err := db.Latest(ctx, x.DB, "BASELINE")
	if err != nil {
		return nil, err
	}
	b := payload.Baseline{BaselineVersion: v + 1, CreatedAt: x.now(), Classes: map[string]payload.ClassBaseline{}}
	if prev != nil {
		var old payload.Baseline
		if err := db.PayloadOf(prev, &old); err != nil {
			return nil, err
		}
		b.Classes = old.Classes
		c.Previous = prev
	}
	for n, cl := range set {
		b.Classes[n] = cl
	}
	for _, n := range remove {
		if _, ok := b.Classes[n]; !ok {
			return nil, fmt.Errorf("class %s isn't in the baseline", n)
		}
		delete(b.Classes, n)
	}
	return x.newDraft("BASELINE", b, c)
}

// Task drafts a TASK. The context carries the newest imported version of the same task_id (for the diff) and the
// highest effective risk any imported version had (the history input of risk.Effective, Common 7.1).
func (x *Exporter) Task(ctx context.Context, t payload.Task) (*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	if t.Params == nil {
		t.Params = map[string]payload.ParamSpec{}
	}
	rows, err := x.DB.QueryContext(ctx, "SELECT effective_risk, envelope FROM catalog_items WHERE item_id = ? AND kind = 'TASK'", t.TaskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hist risk.Level
	var newest string
	for rows.Next() {
		var r string
		var env []byte
		if err := rows.Scan(&r, &env); err != nil {
			return nil, err
		}
		hist = risk.Higher(risk.Level(r), hist)
		var old payload.Task
		if db.PayloadOf(env, &old) == nil && (newest == "" || versionLess(newest, old.Version)) {
			newest, c.Previous = old.Version, env
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	c.HistoryRisk = string(hist)
	return x.newDraft("TASK", t, c)
}

// versionLess orders dotted numeric versions ("1.10.0" after "1.9.0"); anything else compares as text.
func versionLess(a, b string) bool {
	var pa, pb [3]int
	na, _ := fmt.Sscanf(a, "%d.%d.%d", &pa[0], &pa[1], &pa[2])
	nb, _ := fmt.Sscanf(b, "%d.%d.%d", &pb[0], &pb[1], &pb[2])
	if na == 3 && nb == 3 {
		return slices.Compare(pa[:], pb[:]) < 0
	}
	return a < b
}

// Catalog drafts the next CATALOG generation (D1): generation = max + 1, created_at now, active = the current list
// (or replace when non-nil) plus add minus remove. Every digest must be an imported item. The context carries
// the items of the old and the new list, for the review.
func (x *Exporter) Catalog(ctx context.Context, replace, add, remove []string) (*draft.Draft, error) {
	return x.CatalogWith(ctx, replace, add, remove, nil)
}

// CatalogWith is Catalog for a signing request (package signreq): pending are digests of objects that are drafts of
// the same request, not imported yet. They may be in the active list; their envelopes can't be in the context, so
// mmp-sign adds them once it has signed them (signreq.Attach).
func (x *Exporter) CatalogWith(ctx context.Context, replace, add, remove, pending []string) (*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	gen, prev, err := db.Latest(ctx, x.DB, "CATALOG")
	if err != nil {
		return nil, err
	}
	var old payload.Catalog
	if prev != nil {
		if err := db.PayloadOf(prev, &old); err != nil {
			return nil, err
		}
		c.Previous = prev
	}
	active := old.Active
	if replace != nil {
		active = replace
	}
	active = append(slices.Clone(active), add...)
	active = slices.DeleteFunc(active, func(d string) bool { return slices.Contains(remove, d) })
	slices.Sort(active)
	active = slices.Compact(active)
	if active == nil {
		active = []string{}
	}
	for _, d := range append(slices.Clone(active), old.Active...) {
		if slices.Contains(pending, d) {
			continue
		}
		var env []byte
		err := x.DB.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", d).Scan(&env)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%s is not an imported catalog item", d)
		}
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(c.Items, func(r json.RawMessage) bool { return string(r) == string(env) }) {
			c.Items = append(c.Items, env)
		}
	}
	return x.newDraft("CATALOG", payload.Catalog{Generation: gen + 1, CreatedAt: x.now(), Active: active}, c)
}

// Revocation drafts the next ordinary REVOCATION: revocation_seq = stored + 1 and prev_digest = the object digest
// of the stored revocation at seq − 1 (null for seq 1; HLD R181). The context carries the whole stored history from
// seq 1, which mmp-sign checks link by link against its journal.
func (x *Exporter) Revocation(ctx context.Context, items []payload.RevItem, reason string) (*draft.Draft, error) {
	if len(items) == 0 {
		return nil, errors.New("a revocation needs at least one item")
	}
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	if c.Revocations, err = x.all(ctx, "REVOCATION"); err != nil {
		return nil, err
	}
	r := payload.Revocation{RevocationSeq: 1, Items: items, Reason: reason}
	var seq int64
	var digest string
	err = x.DB.QueryRowContext(ctx, "SELECT version, digest FROM trust_objects WHERE type = 'REVOCATION' ORDER BY version DESC LIMIT 1").Scan(&seq, &digest)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		r.RevocationSeq, r.PrevDigest = seq+1, &digest
	}
	return x.newDraft("REVOCATION", r, c)
}

// TLSCA is a POLICY.server_tls_cas entry for a CA certificate (DER): the SPKI SHA-256 pin and the certificate.
func TLSCA(der []byte) (payload.TLSCA, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return payload.TLSCA{}, err
	}
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return payload.TLSCA{SPKISHA256: ids.FormatDigest(h[:]), Cert: base64.RawURLEncoding.EncodeToString(der)}, nil
}

// ConfigItem drafts a CONFIG_ITEM (Common 5.5; bodies LLD Client 9) with the newest imported version of the same
// item_id as context.previous, for mmp-sign's diff.
func (x *Exporter) ConfigItem(ctx context.Context, ci payload.ConfigItem) (*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := x.DB.QueryContext(ctx, "SELECT envelope FROM catalog_items WHERE item_id = ? AND kind = 'CONFIG_ITEM'", ci.ItemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	newest := ""
	for rows.Next() {
		var env []byte
		if err := rows.Scan(&env); err != nil {
			return nil, err
		}
		var old payload.ConfigItem
		if db.PayloadOf(env, &old) == nil && old.Kind == ci.Kind && (newest == "" || versionLess(newest, old.Version)) {
			newest, c.Previous = old.Version, env
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return x.newDraft("CONFIG_ITEM", ci, c)
}
