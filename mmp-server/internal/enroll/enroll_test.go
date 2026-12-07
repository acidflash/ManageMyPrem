// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package enroll_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mmp/common/canon"
	"mmp/common/enrollproof"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/proto"
	"mmp/server/internal/ca"
	"mmp/server/internal/enroll"
	"mmp/server/internal/fixture"
)

type rig struct {
	t   *testing.T
	f   *fixture.Fixture
	svc *enroll.Service
	now int64
	ctx context.Context
}

func newRig(t *testing.T) *rig {
	f := fixture.New(t)
	dca, err := ca.LoadAuthority(filepath.Join(f.Dir, "pki"), "device-ca")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, f: f, now: time.Now().Unix(), ctx: context.Background()}
	r.svc = &enroll.Service{DB: f.DB, CA: dca, Now: func() time.Time { return time.Unix(r.now, 0) }, InstallationID: f.Installation}
	execPrivs.Store(ids.Ed25519KeyID(f.ExecutorPriv.Public().(ed25519.PublicKey)), f.ExecutorPriv) // re-enrollment of the fixture device
	return r
}

// execPrivs holds the private half of every test executor key, so request can sign the ENROLL_PROOF.
var execPrivs sync.Map

func execKey() (payload.ExecutorKey, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	ek := payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)}
	execPrivs.Store(ek.KeyID, priv)
	return ek, priv
}

func csrFor(t *testing.T, k any) string {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (r *rig) token(classes ...string) string {
	tok, _, err := r.svc.CreateToken(r.ctx, "admin:t", 0, classes, "")
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func (r *rig) request(tok string, ek payload.ExecutorKey) proto.EnrollRequest {
	_, csr := fixture.NewCSR(r.t)
	req := proto.EnrollRequest{Token: tok, CSRPEM: csr, ExecutorKey: ek, OSFamily: "ubuntu", Hostname: "host1"}
	if priv, ok := execPrivs.Load(ek.KeyID); ok {
		req.ExecutorProof = fixture.EnrollProof(r.t, r.f.Installation, priv.(ed25519.PrivateKey), csr, tok)
	}
	return req
}

// sign imports the approved record as an approver would (mmp-approve sign-record, 7.4).
func (r *rig) sign(dev string, version int64, ek payload.ExecutorKey) {
	rec, err := r.f.Keys.DeviceRecord(payload.DeviceRecord{DeviceID: dev, RecordVersion: version, Classes: []string{"lab"}, ExecutorKey: ek,
		OSFamily: "ubuntu", EnrolledAt: r.now})
	if err != nil {
		r.t.Fatal(err)
	}
	r.f.Import(r.t, rec)
}

// Tokens (5.1 step 1, 2): single use, stored hashed, revocable, expiring; a malformed request doesn't use the token;
// five failed attempts burn it; three failures from one address raise enrollment_failures (T28).
func TestTokens(t *testing.T) {
	r := newRig(t)
	tok := r.token("lab")
	var n int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM enrollment_tokens WHERE token_hash = ?", tok).Scan(&n)
	if n != 0 || len(tok) != 43 {
		t.Fatal("the token itself is stored, or isn't 32 bytes base64url")
	}
	ek, _ := execKey()
	// Not P-256: RSA and P-384 CSRs, and an Ed25519 one (D32). The token stays usable.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(nil)
	for _, k := range []any{rk, p384, edk} {
		req := r.request(tok, ek)
		req.CSRPEM = csrFor(t, k)
		var se *enroll.SchemaError
		if _, err := r.svc.Enroll(r.ctx, req, "10.0.0.9"); !errors.As(err, &se) {
			t.Fatalf("%T CSR: %v", k, err)
		}
	}
	bad := r.request(tok, ek)
	bad.ExecutorKey.KeyID = "ed25519:00000000000000000000000000000000"
	if _, err := r.svc.Enroll(r.ctx, bad, "10.0.0.9"); err == nil {
		t.Fatal("executor key_id not matching its key")
	}
	var alerts int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'enrollment_failures' AND object_ref = 'ip:10.0.0.9'").Scan(&alerts)
	if alerts != 1 {
		t.Fatal("no alert after repeated failures from one address (T28)")
	}
	if _, err := r.svc.Enroll(r.ctx, r.request(tok, ek), "10.0.0.1"); err != nil {
		t.Fatalf("valid request after malformed ones: %v", err)
	}
	if _, err := r.svc.Enroll(r.ctx, r.request(tok, ek), "10.0.0.1"); !errors.Is(err, enroll.ErrToken) {
		t.Fatalf("token used twice: %v", err)
	}
	// Expired and revoked tokens.
	exp, _, _ := r.svc.CreateToken(r.ctx, "admin:t", time.Minute, nil, "")
	r.now += 120
	if _, err := r.svc.Enroll(r.ctx, r.request(exp, ek), "10.0.0.2"); !errors.Is(err, enroll.ErrToken) {
		t.Fatalf("expired token: %v", err)
	}
	rev := r.token()
	h, err := r.svc.RevokeToken(r.ctx, enrollHash(rev)[:12], "admin:t")
	if err != nil || h != enrollHash(rev) {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := r.svc.Enroll(r.ctx, r.request(rev, ek), "10.0.0.2"); !errors.Is(err, enroll.ErrToken) {
		t.Fatalf("revoked token: %v", err)
	}
	// Five failed attempts burn a token even if a later request is good.
	burn := r.token()
	for range 5 {
		req := r.request(burn, ek)
		req.CSRPEM = "junk"
		r.svc.Enroll(r.ctx, req, "10.0.0.3")
	}
	if _, err := r.svc.Enroll(r.ctx, r.request(burn, ek), "10.0.0.3"); !errors.Is(err, enroll.ErrToken) {
		t.Fatalf("burned token: %v", err)
	}
	l, err := r.svc.ListTokens(r.ctx) // the fixture device's token is the second used one
	states := map[string]int{}
	for _, x := range l {
		states[x.State]++
	}
	if err != nil || states["used"] != 2 || states["expired"] != 1 || states["revoked"] != 2 {
		t.Fatalf("list: %v %v", err, states)
	}
}

func enrollHash(tok string) string { return enroll.HashToken(tok) }

// The flow (5.1 steps 2–5): pending, rejected, approved → record → certificate; a lost answer can be fetched again;
// a wrong poll secret is refused.
func TestFlow(t *testing.T) {
	r := newRig(t)
	ek, _ := execKey()
	er, err := r.svc.Enroll(r.ctx, r.request(r.token("lab"), ek), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret); c != nil || err != nil {
		t.Fatalf("pending: %v %v", c, err)
	}
	if _, err := r.svc.Poll(r.ctx, er.EnrollmentID, "wrong"); !errors.Is(err, enroll.ErrSecret) {
		t.Fatalf("wrong secret: %v", err)
	}
	pend, _ := r.svc.List(r.ctx, "pending")
	if len(pend) != 1 || pend[0].Hostname != "host1" || pend[0].SourceIP != "10.0.0.1" || pend[0].TokenCreator != "admin:t" || pend[0].Classes[0] != "lab" {
		t.Fatalf("pending view: %+v", pend)
	}
	ap, err := r.svc.Approve(r.ctx, er.EnrollmentID, nil, "admin:t")
	if err != nil || ap.RecordVersion != 1 || ap.Reenrollment {
		t.Fatalf("approve: %v %+v", err, ap)
	}
	if _, err := r.svc.Approve(r.ctx, er.EnrollmentID, nil, "admin:t"); !errors.Is(err, enroll.ErrState) {
		t.Fatalf("approved twice: %v", err)
	}
	if c, err := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret); c != nil || err != nil {
		t.Fatalf("approved, record not signed: %v %v", c, err)
	}
	r.sign(ap.DeviceID, 1, ek)
	c, err := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret)
	if err != nil || c == nil || c.DeviceID != ap.DeviceID {
		t.Fatalf("certificate: %v %+v", err, c)
	}
	blk, _ := pem.Decode([]byte(c.CertPEM))
	cert, _ := x509.ParseCertificate(blk.Bytes)
	if id, err := ca.DeviceID(cert); err != nil || id != ap.DeviceID {
		t.Fatalf("certificate SAN: %v %s", err, id)
	}
	again, _ := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret)
	if again == nil || again.CertPEM != c.CertPEM {
		t.Fatal("a repeated poll gets another certificate")
	}
	var state string
	r.f.DB.QueryRow("SELECT state FROM device_certs WHERE serial = ?", ca.SerialHex(cert)).Scan(&state)
	if state != "active" {
		t.Fatalf("device_certs %s", state)
	}
	// Rejected.
	ek2, _ := execKey()
	er2, _ := r.svc.Enroll(r.ctx, r.request(r.token("lab"), ek2), "10.0.0.1")
	if err := r.svc.Reject(r.ctx, er2.EnrollmentID, "admin:t"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Poll(r.ctx, er2.EnrollmentID, er2.PollSecret); !errors.Is(err, enroll.ErrRejected) {
		t.Fatalf("rejected: %v", err)
	}
	if _, err := r.svc.Approve(r.ctx, er2.EnrollmentID, nil, "admin:t"); !errors.Is(err, enroll.ErrState) {
		t.Fatalf("approve after reject: %v", err)
	}
	// Not approved in 7 days: expired.
	ek3, _ := execKey()
	er3, _ := r.svc.Enroll(r.ctx, r.request(r.token(), ek3), "10.0.0.1")
	if _, err := enroll.Sweep(r.ctx, r.f.DB, r.now+8*86400); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Poll(r.ctx, er3.EnrollmentID, er3.PollSecret); !errors.Is(err, enroll.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	// No classes on the token or the approval: refused.
	ek4, _ := execKey()
	er4, _ := r.svc.Enroll(r.ctx, r.request(r.token(), ek4), "10.0.0.1")
	if _, err := r.svc.Approve(r.ctx, er4.EnrollmentID, nil, "admin:t"); err == nil {
		t.Fatal("approved without classes")
	}
}

// Re-enrollment keeps the executor key (LLD Client 3): the same device, its next record version; when that is signed
// the new certificate is issued and the device's earlier ones are revoked.
func TestReenrollment(t *testing.T) {
	r := newRig(t)
	var kid, pub, alg string
	r.f.DB.QueryRow("SELECT executor_key_id, executor_pub, executor_alg FROM devices WHERE device_id = ?", r.f.DeviceID).Scan(&kid, &pub, &alg)
	ek := payload.ExecutorKey{KeyID: kid, Alg: alg, Pub: pub}
	er, err := r.svc.Enroll(r.ctx, r.request(r.token("lab"), ek), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := r.svc.Approve(r.ctx, er.EnrollmentID, nil, "admin:t")
	if err != nil || ap.DeviceID != r.f.DeviceID || ap.RecordVersion != 2 || !ap.Reenrollment {
		t.Fatalf("re-enrollment approve: %v %+v", err, ap)
	}
	if c, _ := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret); c != nil {
		t.Fatal("certificate before the new record is signed")
	}
	r.sign(r.f.DeviceID, 2, ek)
	c, err := r.svc.Poll(r.ctx, er.EnrollmentID, er.PollSecret)
	if err != nil || c == nil {
		t.Fatalf("poll: %v", err)
	}
	var active, revoked int
	r.f.DB.QueryRow("SELECT SUM(state = 'active'), SUM(state = 'revoked') FROM device_certs WHERE device_id = ?", r.f.DeviceID).Scan(&active, &revoked)
	if active != 1 || revoked != 1 {
		t.Fatalf("certs after re-enrollment: %d active, %d revoked", active, revoked)
	}
}

// Renewal (5.2, D5, D22): a new key only; pending until first use, then active and the old one revoked; a second
// renewal revokes an unused pending one; pending certificates unused for 48 h are revoked.
func TestRenewal(t *testing.T) {
	r := newRig(t)
	var old string
	r.f.DB.QueryRow("SELECT serial FROM device_certs WHERE device_id = ? AND state = 'active'", r.f.DeviceID).Scan(&old)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rr, err := r.svc.Renew(r.ctx, r.f.DeviceID, csrFor(t, k))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Renew(r.ctx, r.f.DeviceID, csrFor(t, k)); err == nil {
		t.Fatal("renewal with a key the device already had")
	}
	blk, _ := pem.Decode([]byte(rr.CertPEM))
	nc, _ := x509.ParseCertificate(blk.Bytes)
	states := func() map[string]string {
		out := map[string]string{}
		rows, _ := r.f.DB.Query("SELECT serial, state FROM device_certs WHERE device_id = ?", r.f.DeviceID)
		defer rows.Close()
		for rows.Next() {
			var s, st string
			rows.Scan(&s, &st)
			out[s] = st
		}
		return out
	}
	if s := states(); s[old] != "active" || s[ca.SerialHex(nc)] != "pending" {
		t.Fatalf("after renew: %v", s)
	}
	// A second renewal before the first is used: the unused pending one is revoked (at most one pending).
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rr2, _ := r.svc.Renew(r.ctx, r.f.DeviceID, csrFor(t, k2))
	blk, _ = pem.Decode([]byte(rr2.CertPEM))
	nc2, _ := x509.ParseCertificate(blk.Bytes)
	if s := states(); s[ca.SerialHex(nc)] != "revoked" || s[ca.SerialHex(nc2)] != "pending" || s[old] != "active" {
		t.Fatalf("second renew: %v", s)
	}
	// First use of the pending certificate: it becomes active, the old one revoked; a second use changes nothing.
	if moved, err := enroll.FirstUse(r.ctx, r.f.DB, r.f.DeviceID, ca.SerialHex(nc2)); err != nil || !moved {
		t.Fatalf("first use: %v %v", moved, err)
	}
	if moved, _ := enroll.FirstUse(r.ctx, r.f.DB, r.f.DeviceID, ca.SerialHex(nc2)); moved {
		t.Fatal("first use twice")
	}
	if s := states(); s[old] != "revoked" || s[ca.SerialHex(nc2)] != "active" {
		t.Fatalf("after first use: %v", s)
	}
	// A pending certificate never used within 48 h is revoked.
	k3, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rr3, _ := r.svc.Renew(r.ctx, r.f.DeviceID, csrFor(t, k3))
	blk, _ = pem.Decode([]byte(rr3.CertPEM))
	nc3, _ := x509.ParseCertificate(blk.Bytes)
	enroll.Sweep(r.ctx, r.f.DB, time.Now().Unix()+49*3600)
	if s := states(); s[ca.SerialHex(nc3)] != "revoked" || s[ca.SerialHex(nc2)] != "active" {
		t.Fatalf("after 48 h: %v", s)
	}
}

// A Windows device with an es256 executor key (TPM, LLD Client 2.2) enrolls like a Linux one; the record keeps the
// alg and the os_family, and an es256 signature by that key verifies through the device's stored key.
func TestEnrollWindowsES256(t *testing.T) {
	r := newRig(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdh, _ := k.PublicKey.ECDH()
	id, _ := ids.P256KeyID(&k.PublicKey)
	ek := payload.ExecutorKey{KeyID: id, Alg: "es256", Pub: envelope.B64.EncodeToString(ecdh.Bytes())}
	tok := r.token("lab")
	req := r.request(tok, ek)
	req.OSFamily, req.Hostname = "windows", "WS2025-HOST"
	// The ENROLL_PROOF signed with the es256 executor key, as the TPM key signs it (review finding #3).
	blk, _ := pem.Decode([]byte(req.CSRPEM))
	csr, err := enrollproof.ParseCSR(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pe, _ := envelope.New(enrollproof.Type, 1, r.f.Installation, enrollproof.For(csr, tok))
	if err := pe.SignES256(k); err != nil {
		t.Fatal(err)
	}
	req.ExecutorProof, _ = pe.JSON()
	er, err := r.svc.Enroll(r.ctx, req, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := r.svc.Approve(r.ctx, er.EnrollmentID, nil, "admin:t")
	if err != nil {
		t.Fatal(err)
	}
	var osf, alg, kid, pub string
	var draft []byte
	r.f.DB.QueryRow("SELECT os_family, executor_alg, executor_key_id, executor_pub FROM devices WHERE device_id = ?", ap.DeviceID).Scan(&osf, &alg, &kid, &pub)
	r.f.DB.QueryRow("SELECT payload FROM device_record_drafts WHERE device_id = ?", ap.DeviceID).Scan(&draft)
	if osf != "windows" || alg != "es256" || kid != id {
		t.Fatalf("device row: %s %s %s", osf, alg, kid)
	}
	var rec payload.DeviceRecord
	if err := canon.Decode(draft, &rec); err != nil || rec.OSFamily != "windows" || rec.ExecutorKey.Alg != "es256" {
		t.Fatalf("record draft: %v %+v", err, rec)
	}
	vk, ok := policy.KeyFor(kid, alg, pub)
	if !ok {
		t.Fatal("stored es256 key unusable")
	}
	env, _ := envelope.New("STATUS", 1, r.f.Installation, map[string]any{"x": int64(1)})
	if err := env.SignES256(k); err != nil {
		t.Fatal(err)
	}
	raw, _ := env.JSON()
	var v map[string]any
	if _, code, err := envelope.Verify(raw, r.f.Installation, map[string]envelope.Key{vk.ID: vk}, 1, &v); err != nil {
		t.Fatalf("%s %v", code, err)
	}
}

// TestEnrollProof (Common 10.1, security review finding #3): an executor key is accepted only with the executor's
// ENROLL_PROOF over this CSR and token. The attack: a token holder who knows an enrolled device's executor public key
// asks for a "re-enrollment" of it with a proof signed by a key of their own. Refused before the token is spent.
func TestEnrollProof(t *testing.T) {
	r := newRig(t)
	var kid, pub, alg string
	r.f.DB.QueryRow("SELECT executor_key_id, executor_pub, executor_alg FROM devices WHERE device_id = ?", r.f.DeviceID).Scan(&kid, &pub, &alg)
	victim := payload.ExecutorKey{KeyID: kid, Alg: alg, Pub: pub}
	_, attacker := execKey()
	var tok string
	spent := func() int {
		var n int
		r.f.DB.QueryRow("SELECT COUNT(*) FROM enrollment_tokens WHERE used_at IS NOT NULL").Scan(&n)
		return n
	}
	before := spent() // the fixture's own enrollment
	used := func() bool { return spent() > before }
	refused := func(name string, req proto.EnrollRequest) {
		t.Helper()
		var se *enroll.SchemaError
		if _, err := r.svc.Enroll(r.ctx, req, "10.0.0.9"); !errors.As(err, &se) {
			t.Fatalf("%s: got %v, want a schema refusal", name, err)
		}
		if used() {
			t.Fatalf("%s: token spent by a refused request", name)
		}
	}
	// Each refused case on its own token (five failures burn a token, 5.1 step 2).
	// No proof (a 0.15.0-alpha.1 agent).
	tok = r.token("lab")
	req := r.request(tok, victim)
	req.ExecutorProof = nil
	refused("no proof", req)
	// The victim's key with the attacker's proof.
	tok = r.token("lab")
	req = r.request(tok, victim)
	req.ExecutorProof = fixture.EnrollProof(t, r.f.Installation, attacker, req.CSRPEM, tok)
	refused("attacker's proof for the victim's key", req)
	// A real proof, but for another CSR, another token, another installation.
	tok = r.token("lab")
	req, other := r.request(tok, victim), r.request(tok, victim)
	req.ExecutorProof = other.ExecutorProof
	refused("proof for another CSR", req)
	tok = r.token("lab")
	req = r.request(tok, victim)
	req.ExecutorProof = fixture.EnrollProof(t, r.f.Installation, r.f.ExecutorPriv, req.CSRPEM, tok+"x")
	refused("proof for another token", req)
	tok = r.token("lab")
	req = r.request(tok, victim)
	req.ExecutorProof = fixture.EnrollProof(t, ids.NewUUIDv7(), r.f.ExecutorPriv, req.CSRPEM, tok)
	refused("proof for another installation", req)
	// A server without its installation ID refuses everything.
	tok = r.token("lab")
	noInst := &enroll.Service{DB: r.f.DB, CA: r.svc.CA}
	if _, err := noInst.Enroll(r.ctx, r.request(tok, victim), "10.0.0.9"); err == nil || used() {
		t.Fatalf("no installation ID: %v", err)
	}
	// The device itself, with its own proof: accepted, the token spent once.
	if _, err := r.svc.Enroll(r.ctx, r.request(tok, victim), "10.0.0.9"); err != nil {
		t.Fatal(err)
	}
	if !used() {
		t.Fatal("token not spent")
	}
	var audits int
	r.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'enroll.failed'").Scan(&audits)
	if audits != 5 {
		t.Fatalf("enroll.failed audit rows: %d, want 5", audits)
	}
}
