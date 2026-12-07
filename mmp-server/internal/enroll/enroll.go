// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package enroll is device enrollment and certificate renewal (LLD Server 5.1, 5.2, 3.2, 8.3; Common 10.1; D5, D21,
// D22, D32): single-use tokens stored as SHA-256, the enrollment request with an ECDSA P-256 CSR and the executor
// key, the pending view, approval (which queues the DEVICE_RECORD for an approver, mmp-approve sign-record) or
// rejection, the certificate issued once the record is signed, and renewal with a new key pair and the overlap rule.
package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"mmp/common/canon"
	"mmp/common/enrollproof"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/common/semantic"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/ca"
	"mmp/server/internal/db"
)

// Limits (5.1).
const (
	TokenTTL          = 24 * time.Hour
	MaxTokenFailures  = 5
	IPFailureAlert    = 3
	EnrollmentMaxAge  = 7 * 24 * time.Hour
	PendingCertMaxAge = 48 * time.Hour
	RenewAfter        = 20 * 24 * time.Hour
)

// Service runs enrollment. CA is the device CA; nil where no certificate is issued (mmp-admin's token commands).
type Service struct {
	DB  *sql.DB
	CA  *ca.Authority
	Now func() time.Time
	// InstallationID binds the executor's ENROLL_PROOF (Common 10.1, review finding #3); Enroll needs it.
	InstallationID string

	mu       sync.Mutex
	failures map[string]int // source IP → failed attempts (T28)
}

func (s *Service) now() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now().Unix()
}

// maxTrackedIPs bounds the per-address failure counts held in memory (T28).
const maxTrackedIPs = 10000

// Errors the enrollment listener maps to answers.
var (
	ErrToken    = errors.New("enroll: token unknown, used, revoked or expired")           // 403 E_ENROLL_TOKEN
	ErrRejected = errors.New("enroll: enrollment rejected")                               // 410 E_ENROLL_REJECTED
	ErrExpired  = errors.New("enroll: enrollment expired; enroll again with a new token") // 410 E_ENROLL_EXPIRED
	ErrSecret   = errors.New("enroll: unknown enrollment or wrong poll secret")           // 404
	ErrState    = errors.New("enroll: not allowed in this state")
)

// SchemaError is a malformed request (400 E_SCHEMA).
type SchemaError struct{ Msg string }

func (e *SchemaError) Error() string { return "enroll: " + e.Msg }

// HashToken is the stored form of a token (and of a poll secret): hex SHA-256.
func HashToken(tok string) string { return hashHex(tok) }

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---- tokens

// Token is one enrollment token as listed (never the token itself).
type Token struct {
	Hash      string   `json:"token_hash"`
	CreatedBy string   `json:"created_by"`
	CreatedAt int64    `json:"created_at"`
	ExpiresAt int64    `json:"expires_at"`
	UsedAt    *int64   `json:"used_at,omitempty"`
	RevokedAt *int64   `json:"revoked_at,omitempty"`
	Classes   []string `json:"proposed_classes"`
	Attempts  int64    `json:"attempts"`
	Note      string   `json:"note,omitempty"`
	State     string   `json:"state"` // valid / used / revoked / expired
}

// CreateToken makes a token (5.1 step 1): 32 random bytes, base64url, returned once and stored as SHA-256.
func (s *Service) CreateToken(ctx context.Context, actor string, ttl time.Duration, classes []string, note string) (string, *Token, error) {
	if ttl <= 0 {
		ttl = TokenTTL
	}
	if ttl > 30*24*time.Hour {
		return "", nil, errors.New("enroll: a token lives at most 30 days")
	}
	if classes == nil {
		classes = []string{}
	}
	tok := randomToken()
	now := s.now()
	t := &Token{Hash: hashHex(tok), CreatedBy: actor, CreatedAt: now, ExpiresAt: now + int64(ttl/time.Second), Classes: classes, Note: note, State: "valid"}
	cb, _ := json.Marshal(classes)
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO enrollment_tokens (token_hash, created_by, created_at, expires_at, proposed_classes, note)
			VALUES (?, ?, ?, ?, ?, ?)`, t.Hash, actor, now, t.ExpiresAt, string(cb), note); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "enroll.token_create", t.Hash[:16], map[string]any{"expires_at": t.ExpiresAt, "classes": classes})
	})
	if err != nil {
		return "", nil, err
	}
	return tok, t, nil
}

// ListTokens lists tokens, newest first.
func (s *Service) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT token_hash, created_by, created_at, expires_at, used_at, revoked_at, proposed_classes, attempts, note
		FROM enrollment_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.now()
	out := []Token{}
	for rows.Next() {
		var t Token
		var used, revoked sql.NullInt64
		var classes string
		if err := rows.Scan(&t.Hash, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &used, &revoked, &classes, &t.Attempts, &t.Note); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(classes), &t.Classes)
		t.State = "valid"
		switch {
		case revoked.Valid:
			t.RevokedAt, t.State = &revoked.Int64, "revoked"
		case used.Valid:
			t.UsedAt, t.State = &used.Int64, "used"
		case t.ExpiresAt <= now:
			t.State = "expired"
		}
		if used.Valid {
			t.UsedAt = &used.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken revokes an unused token by its hash or a unique prefix of it (at least 8 hex digits).
func (s *Service) RevokeToken(ctx context.Context, prefix, actor string) (string, error) {
	prefix = strings.ToLower(prefix)
	if len(prefix) < 8 {
		return "", errors.New("enroll: give at least 8 hex digits of the token hash")
	}
	var hash string
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT token_hash FROM enrollment_tokens WHERE token_hash LIKE ? FOR UPDATE", prefix+"%")
		if err != nil {
			return err
		}
		var hs []string
		for rows.Next() {
			var h string
			rows.Scan(&h)
			hs = append(hs, h)
		}
		rows.Close()
		if len(hs) != 1 {
			return fmt.Errorf("enroll: %d tokens match %q", len(hs), prefix)
		}
		hash = hs[0]
		res, err := tx.ExecContext(ctx, "UPDATE enrollment_tokens SET revoked_at = ?, revoked_by = ? WHERE token_hash = ? AND revoked_at IS NULL AND used_at IS NULL",
			s.now(), actor, hash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("%w: token already used or revoked", ErrState)
		}
		return audit.Append(ctx, tx, actor, "enroll.token_revoke", hash[:16], nil)
	})
	return hash, err
}

// ---- enrollment requests (enrollment listener)

// ParseCSR reads a PEM CSR, checks its self-signature (proof of possession) and requires ECDSA P-256 (D32).
func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, &SchemaError{"csr_pem is not a PEM CERTIFICATE REQUEST"}
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, &SchemaError{"csr: " + err.Error()}
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, &SchemaError{"csr signature: " + err.Error()}
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, &SchemaError{"csr key must be ECDSA P-256 (D32)"}
	}
	return csr, nil
}

// countFailure counts a failed attempt from ip and returns its count so far.
func (s *Service) countFailure(ip string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = map[string]int{}
	}
	if _, ok := s.failures[ip]; !ok && len(s.failures) >= maxTrackedIPs {
		// Bounded memory against many source addresses (an IPv6 prefix): forget the addresses below the alert
		// threshold, and everything if that isn't enough. The audit log keeps every failure.
		for k, v := range s.failures {
			if v < IPFailureAlert {
				delete(s.failures, k)
			}
		}
		if len(s.failures) >= maxTrackedIPs {
			clear(s.failures)
		}
	}
	s.failures[ip]++
	return s.failures[ip]
}

func (s *Service) failure(ctx context.Context, ip, tokenHash, why string) {
	n := s.countFailure(ip)
	db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if tokenHash != "" {
			// 5 failed attempts per token burn it (5.1 step 2).
			// MariaDB assigns left to right: the conditions see the incremented attempts.
			if _, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET attempts = attempts + 1,
				revoked_by = IF(attempts >= ? AND revoked_at IS NULL AND used_at IS NULL, 'burned', revoked_by),
				revoked_at = IF(attempts >= ? AND revoked_at IS NULL AND used_at IS NULL, ?, revoked_at)
				WHERE token_hash = ?`, MaxTokenFailures, MaxTokenFailures, s.now(), tokenHash); err != nil {
				return err
			}
		}
		if n >= IPFailureAlert { // T28
			if _, err := alerts.Raise(ctx, tx, "enrollment_failures", "warning", "", "ip:"+ip, map[string]any{"ip": ip, "failures": n}); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, "enroll:"+ip, "enroll.failed", ip, map[string]any{"reason": why, "token": short(tokenHash)})
	})
}

// keyID is the Common 4 key ID of a parsed executor key.
func keyID(k envelope.Key) string {
	if k.P256 != nil {
		id, _ := ids.P256KeyID(k.P256)
		return id
	}
	return ids.Ed25519KeyID(k.Ed)
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// Enroll handles POST /v1/enroll (5.1 step 2): the CSR and the executor key are checked before the token is used,
// so a malformed request doesn't consume it; the token is then used atomically (exactly one row) and the enrollment
// stored as pending. It returns the enrollment ID and the poll secret (stored hashed).
func (s *Service) Enroll(ctx context.Context, r proto.EnrollRequest, ip string) (*proto.EnrollResponse, error) {
	th := ""
	if r.Token != "" {
		th = hashHex(r.Token)
	}
	fail := func(err error) (*proto.EnrollResponse, error) {
		s.failure(ctx, ip, th, err.Error())
		return nil, err
	}
	if r.Token == "" || len(r.Token) > 128 {
		return fail(ErrToken)
	}
	host := strings.TrimSpace(r.Hostname)
	if host == "" || len(host) > 255 || r.OSFamily == "" || len(r.OSFamily) > 32 {
		return fail(&SchemaError{"hostname and os_family are required (at most 255 and 32 bytes)"})
	}
	csr, err := ParseCSR(r.CSRPEM)
	if err != nil {
		return fail(err)
	}
	k := r.ExecutorKey
	if k.Alg != "ed25519" && k.Alg != "es256" {
		return fail(&SchemaError{"executor_key.alg must be ed25519 or es256 (D3)"})
	}
	key, ok := policy.KeyFor(k.KeyID, k.Alg, k.Pub)
	if !ok || keyID(key) != k.KeyID {
		return fail(&SchemaError{"executor_key: key_id doesn't match the public key and alg"})
	}
	// Review finding #3: the requester must hold the executor key. Checked before the token is spent, so a client
	// without a valid proof doesn't burn it; a failure counts like a bad token (T28).
	if s.InstallationID == "" {
		return nil, errors.New("enroll: no installation ID configured")
	}
	if code, err := enrollproof.Verify(r.ExecutorProof, s.InstallationID, key, csr, r.Token); code != refusal.OK {
		return fail(&SchemaError{"executor_proof: " + string(code) + ": " + err.Error()})
	}
	id, secret := ids.NewUUIDv7(), randomToken()
	now := s.now()
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL
			AND expires_at > ?`, now, th, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrToken
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO enrollments (enrollment_id, token_hash, poll_secret_hash, csr_der, executor_key_id,
			executor_alg, executor_pub, os_family, hostname_reported, source_ip, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`, id, th, hashHex(secret), csr.Raw, k.KeyID, k.Alg, k.Pub,
			r.OSFamily, host, ip, now); err != nil {
			return err
		}
		return audit.Append(ctx, tx, "enroll:"+ip, "enroll.request", id, map[string]any{"hostname": host, "os_family": r.OSFamily,
			"executor_key_id": k.KeyID, "token": short(th)})
	})
	if err != nil {
		if errors.Is(err, ErrToken) {
			return fail(err)
		}
		return nil, err
	}
	return &proto.EnrollResponse{EnrollmentID: id, PollSecret: secret}, nil
}

// Poll handles GET /v1/enroll/{id} (5.1 step 5): pending, approved but its record not yet signed (nil, nil), the
// certificate once the device is active with the approved record (issued at the first such poll and kept, so a lost
// answer can be fetched again), or ErrRejected / ErrExpired.
func (s *Service) Poll(ctx context.Context, id, secret string) (*proto.EnrollCert, error) {
	var out *proto.EnrollCert
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		var sh, state string
		var csrDER, certDER []byte
		var dev sql.NullString
		var recVer sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT poll_secret_hash, state, csr_der, device_id, record_version, cert_der FROM enrollments
			WHERE enrollment_id = ? FOR UPDATE`, id).Scan(&sh, &state, &csrDER, &dev, &recVer, &certDER)
		if errors.Is(err, sql.ErrNoRows) || err == nil && subtle.ConstantTimeCompare([]byte(sh), []byte(hashHex(secret))) != 1 {
			return ErrSecret
		}
		if err != nil {
			return err
		}
		switch state {
		case "rejected":
			return ErrRejected
		case "expired":
			return ErrExpired
		case "pending":
			return nil
		case "issued":
			out = &proto.EnrollCert{DeviceID: dev.String, CertPEM: pemCert(certDER), ChainPEM: pemCert(s.CA.Cert.Raw)}
			return nil
		}
		// approved: the certificate waits for the signed record (the device active at the approved version).
		var dstate string
		var dver int64
		if err := tx.QueryRowContext(ctx, "SELECT state, record_version FROM devices WHERE device_id = ?", dev.String).Scan(&dstate, &dver); err != nil {
			return err
		}
		if dstate != "active" || dver < recVer.Int64 {
			return nil
		}
		if s.CA == nil {
			return errors.New("enroll: no device CA")
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			return err
		}
		cert, err := s.CA.IssueDevice(csr.PublicKey, dev.String)
		if err != nil {
			return err
		}
		// Re-enrollment (the executor key of an existing device): its earlier certificates belong to the old agent key.
		if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'revoked', revoked_at = NOW(6) WHERE device_id = ? AND state IN ('active', 'pending')",
			dev.String); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_certs (serial, device_id, spki_sha256, state, issued_at, not_after, source)
			VALUES (?, ?, ?, 'active', NOW(6), ?, 'enroll')`, ca.SerialHex(cert), dev.String, ca.SPKIDigest(cert), cert.NotAfter.UTC()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE enrollments SET state = 'issued', cert_serial = ?, cert_der = ? WHERE enrollment_id = ?",
			ca.SerialHex(cert), cert.Raw, id); err != nil {
			return err
		}
		if err := db.Change(ctx, tx, dev.String, "cert"); err != nil {
			return err
		}
		out = &proto.EnrollCert{DeviceID: dev.String, CertPEM: pemCert(cert.Raw), ChainPEM: pemCert(s.CA.Cert.Raw)}
		return audit.Append(ctx, tx, "enroll", "enroll.issued", id, map[string]any{"device_id": dev.String, "serial": ca.SerialHex(cert)})
	})
	return out, err
}

func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ---- the pending view and the admin decision

// Enrollment is one enrollment as the pending view shows it: everything the device reported is reported, not
// verified (5.1 step 3).
type Enrollment struct {
	ID            string   `json:"enrollment_id"`
	State         string   `json:"state"`
	Hostname      string   `json:"hostname_reported"`
	OSFamily      string   `json:"os_family_reported"`
	SourceIP      string   `json:"source_ip"`
	ExecutorKeyID string   `json:"executor_key_id"`
	ExecutorAlg   string   `json:"executor_alg"`
	CreatedAt     int64    `json:"created_at"`
	TokenCreator  string   `json:"token_created_by"`
	Classes       []string `json:"proposed_classes"`
	DeviceID      string   `json:"device_id,omitempty"`
	ExistingID    string   `json:"existing_device_id,omitempty"` // re-enrollment: the device that has this executor key
	DecidedBy     string   `json:"decided_by,omitempty"`
}

// List lists enrollments in a state ("" = all), oldest first.
func (s *Service) List(ctx context.Context, state string) ([]Enrollment, error) {
	q := `SELECT e.enrollment_id, e.state, e.hostname_reported, e.os_family, e.source_ip, e.executor_key_id, e.executor_alg, e.created_at,
		t.created_by, t.proposed_classes, COALESCE(e.device_id, ''), COALESCE(d.device_id, ''), COALESCE(e.decided_by, '')
		FROM enrollments e JOIN enrollment_tokens t ON t.token_hash = e.token_hash LEFT JOIN devices d ON d.executor_key_id = e.executor_key_id`
	args := []any{}
	if state != "" {
		q += " WHERE e.state = ?"
		args = append(args, state)
	}
	rows, err := s.DB.QueryContext(ctx, q+" ORDER BY e.created_at", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Enrollment{}
	for rows.Next() {
		var e Enrollment
		var classes string
		if err := rows.Scan(&e.ID, &e.State, &e.Hostname, &e.OSFamily, &e.SourceIP, &e.ExecutorKeyID, &e.ExecutorAlg, &e.CreatedAt,
			&e.TokenCreator, &classes, &e.DeviceID, &e.ExistingID, &e.DecidedBy); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(classes), &e.Classes)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Approval is the outcome of Approve.
type Approval struct {
	DeviceID      string   `json:"device_id"`
	RecordVersion int64    `json:"record_version"`
	Classes       []string `json:"classes"`
	Reenrollment  bool     `json:"reenrollment"`
}

// Approve decides a pending enrollment (5.1 step 4) with the authorization classes (default: the token's). A new
// executor key gets a new device (state pending) and DEVICE_RECORD version 1; the executor key of an existing device
// (re-enrollment keeps the executor key, LLD Client 3) gets that device's next record version. Either way the record
// waits for an approver (mmp-approve sign-record); the certificate follows its import.
func (s *Service) Approve(ctx context.Context, id string, classes []string, actor string) (*Approval, error) {
	var out *Approval
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		var state, kid, alg, pub, osf, host, tclasses string
		err := tx.QueryRowContext(ctx, `SELECT e.state, e.executor_key_id, e.executor_alg, e.executor_pub, e.os_family, e.hostname_reported,
			t.proposed_classes FROM enrollments e JOIN enrollment_tokens t ON t.token_hash = e.token_hash WHERE e.enrollment_id = ? FOR UPDATE`, id).
			Scan(&state, &kid, &alg, &pub, &osf, &host, &tclasses)
		if errors.Is(err, sql.ErrNoRows) {
			return db.ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != "pending" {
			return fmt.Errorf("%w: enrollment is %s", ErrState, state)
		}
		if len(classes) == 0 {
			json.Unmarshal([]byte(tclasses), &classes)
		}
		if len(classes) == 0 {
			return errors.New("enroll: no authorization classes (give --class, or create the token with proposed classes)")
		}
		rec := payload.DeviceRecord{RecordVersion: 1, Classes: classes, OSFamily: osf, EnrolledAt: s.now(),
			ExecutorKey: payload.ExecutorKey{KeyID: kid, Alg: alg, Pub: pub}}
		var existing, dstate string
		var dver int64
		err = tx.QueryRowContext(ctx, "SELECT device_id, state, record_version FROM devices WHERE executor_key_id = ? FOR UPDATE", kid).Scan(&existing, &dstate, &dver)
		switch {
		case err == nil:
			if dstate == "blocked" || dstate == "retired" {
				return fmt.Errorf("%w: the executor key belongs to %s device %s", ErrState, dstate, existing)
			}
			if dver == 0 {
				return fmt.Errorf("%w: device %s with this executor key still waits for its first record", ErrState, existing)
			}
			var env []byte
			if err := tx.QueryRowContext(ctx, "SELECT envelope FROM device_records WHERE device_id = ? ORDER BY record_version DESC LIMIT 1",
				existing).Scan(&env); err != nil {
				return err
			}
			var prev payload.DeviceRecord
			if err := db.PayloadOf(env, &prev); err != nil {
				return err
			}
			rec.DeviceID, rec.RecordVersion, rec.EnrolledAt = existing, prev.RecordVersion+1, prev.EnrolledAt
		case errors.Is(err, sql.ErrNoRows):
			rec.DeviceID = ids.NewUUIDv7()
			if _, err := tx.ExecContext(ctx, `INSERT INTO devices (device_id, state, executor_key_id, executor_alg, executor_pub, os_family,
				hostname_reported) VALUES (?, 'pending', ?, ?, ?, ?, ?)`, rec.DeviceID, kid, alg, pub, osf, host); err != nil {
				return err
			}
		default:
			return err
		}
		b, err := canon.Marshal(rec)
		if err != nil {
			return err
		}
		if err := checkRecord(b); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_record_drafts (device_id, record_version, payload, state, created_by, created_at)
			VALUES (?, ?, ?, 'pending', ?, NOW(6))`, rec.DeviceID, rec.RecordVersion, b, actor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE enrollments SET state = 'approved', device_id = ?, record_version = ?, decided_by = ?, decided_at = ?
			WHERE enrollment_id = ?`, rec.DeviceID, rec.RecordVersion, actor, s.now(), id); err != nil {
			return err
		}
		out = &Approval{DeviceID: rec.DeviceID, RecordVersion: rec.RecordVersion, Classes: classes, Reenrollment: existing != ""}
		return audit.Append(ctx, tx, actor, "enroll.approve", id, map[string]any{"device_id": rec.DeviceID, "record_version": rec.RecordVersion,
			"classes": classes, "reenrollment": existing != ""})
	})
	return out, err
}

// Reject rejects a pending enrollment; its agent's next poll gets 410 E_ENROLL_REJECTED.
func (s *Service) Reject(ctx context.Context, id, actor string) error {
	return db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE enrollments SET state = 'rejected', decided_by = ?, decided_at = ? WHERE enrollment_id = ? AND state = 'pending'",
			actor, s.now(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("%w: no pending enrollment %s", ErrState, id)
		}
		return audit.Append(ctx, tx, actor, "enroll.reject", id, nil)
	})
}

func checkRecord(b []byte) error {
	if code, path, err := semantic.Validate("DEVICE_RECORD", b); code != refusal.OK {
		return fmt.Errorf("enroll: record refused (%s at %s): %v", code, path, err)
	}
	return nil
}

// RecordDraft queues the next DEVICE_RECORD of an enrolled device for an approver (mmp-approve sign-record): the
// current record with record_version + 1 and, if given, new classes (a class change needs an approver signature,
// HLD 3.4.5, LLD Server 5.3).
func RecordDraft(ctx context.Context, d *sql.DB, deviceID string, classes []string, actor string) (*payload.DeviceRecord, error) {
	var env []byte
	if err := d.QueryRowContext(ctx, "SELECT envelope FROM device_records WHERE device_id = ? ORDER BY record_version DESC LIMIT 1",
		deviceID).Scan(&env); err != nil {
		return nil, fmt.Errorf("enroll: no signed record for %s: %w", deviceID, err)
	}
	var r payload.DeviceRecord
	if err := db.PayloadOf(env, &r); err != nil {
		return nil, err
	}
	r.RecordVersion++
	if len(classes) > 0 {
		r.Classes = classes
	}
	b, err := canon.Marshal(r)
	if err != nil {
		return nil, err
	}
	if err := checkRecord(b); err != nil {
		return nil, err
	}
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_record_drafts (device_id, record_version, payload, state, created_by, created_at)
			VALUES (?, ?, ?, 'pending', ?, NOW(6))`, r.DeviceID, r.RecordVersion, b, actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "device.record_draft", r.DeviceID, map[string]any{"record_version": r.RecordVersion, "classes": r.Classes})
	})
	return &r, err
}

// ---- renewal (5.2, D5, D22)

// Renew handles POST /v1/renew over the device's mTLS session: a new P-256 key (its SPKI differs from every
// certificate the device has had), a certificate stored as pending (an older unused pending one revoked first).
func (s *Service) Renew(ctx context.Context, deviceID, csrPEM string) (*proto.RenewResponse, error) {
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	spki := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	var out *proto.RenewResponse
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM device_certs WHERE device_id = ? AND spki_sha256 = ?", deviceID, ids.FormatDigest(spki[:])).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &SchemaError{"renewal needs a new key pair (D5)"}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'revoked', revoked_at = NOW(6) WHERE device_id = ? AND state = 'pending'", deviceID); err != nil {
			return err
		}
		cert, err := s.CA.IssueDevice(csr.PublicKey, deviceID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_certs (serial, device_id, spki_sha256, state, issued_at, not_after, source)
			VALUES (?, ?, ?, 'pending', NOW(6), ?, 'renew')`, ca.SerialHex(cert), deviceID, ca.SPKIDigest(cert), cert.NotAfter.UTC()); err != nil {
			return err
		}
		out = &proto.RenewResponse{CertPEM: pemCert(cert.Raw), ChainPEM: pemCert(s.CA.Cert.Raw)}
		return audit.Append(ctx, tx, "device:"+deviceID, "cert.renew", deviceID, map[string]any{"serial": ca.SerialHex(cert)})
	})
	return out, err
}

// FirstUse is the D22 step on the first successful mTLS request with a pending certificate: it becomes active and
// the device's previous active certificate is revoked (deny list), in one transaction. It reports whether it
// activated anything.
func FirstUse(ctx context.Context, d *sql.DB, deviceID, serial string) (bool, error) {
	var moved bool
	err := db.Tx(ctx, d, func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM device_certs WHERE serial = ? AND device_id = ? FOR UPDATE", serial, deviceID).Scan(&state); err != nil {
			return err
		}
		if state != "pending" {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'revoked', revoked_at = NOW(6) WHERE device_id = ? AND state = 'active'", deviceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'active', first_used_at = NOW(6) WHERE serial = ?", serial); err != nil {
			return err
		}
		moved = true
		return audit.Append(ctx, tx, "device:"+deviceID, "cert.activate", deviceID, map[string]any{"serial": serial})
	})
	return moved, err
}

// Sweep expires enrollments not approved within 7 days and revokes pending certificates unused for 48 h (5.1
// step 6, 5.2).
func Sweep(ctx context.Context, d *sql.DB, now int64) (int64, error) {
	var total int64
	err := db.Tx(ctx, d, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE enrollments SET state = 'expired' WHERE state IN ('pending', 'approved') AND created_at < ?",
			now-int64(EnrollmentMaxAge/time.Second))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		total += n
		res, err = tx.ExecContext(ctx, `UPDATE device_certs SET state = 'revoked', revoked_at = NOW(6) WHERE state = 'pending'
			AND issued_at < FROM_UNIXTIME(?)`, now-int64(PendingCertMaxAge/time.Second))
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		total += n
		return nil
	})
	return total, err
}
