// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package enrollproof is ENROLL_PROOF (Common 10.1): at enrollment the executor signs, with its own key, the SHA-256
// of the agent CSR's public key and of the enrollment token. The server accepts an executor key only with a valid
// proof, so a token holder who knows another device's executor public key can't enroll as that device (security
// review of 0.15.0-alpha.1, finding #3). The envelope binds the installation ID; the token binding makes a proof
// single-use, because the token is.
package enrollproof

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/refusal"
)

// Type is the envelope type.
const Type = "ENROLL_PROOF"

// MaxTokenBytes is the longest enrollment token the server accepts (and so the longest the executor signs over).
const MaxTokenBytes = 128

// Payload is ENROLL_PROOF's payload.
type Payload struct {
	CSRSPKISHA256 string `json:"csr_spki_sha256"`
	TokenSHA256   string `json:"token_sha256"`
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return ids.FormatDigest(h[:])
}

// For is the payload for a CSR (its signature already checked) and a token (as sent, without surrounding space).
func For(csr *x509.CertificateRequest, token string) Payload {
	return Payload{CSRSPKISHA256: digest(csr.RawSubjectPublicKeyInfo), TokenSHA256: digest([]byte(token))}
}

// ParseCSR parses a DER CSR and checks its self-signature: the executor signs only over a key the agent holds.
func ParseCSR(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	return csr, nil
}

// ErrMismatch: the proof is valid but for another CSR or token.
var ErrMismatch = errors.New("enrollproof: proof doesn't match the CSR and token")

// Verify checks raw as an ENROLL_PROOF for installationID signed by key, and that it covers csr and token.
func Verify(raw []byte, installationID string, key envelope.Key, csr *x509.CertificateRequest, token string) (refusal.Code, error) {
	if len(raw) == 0 {
		return refusal.Schema, errors.New("enrollproof: executor_proof is required")
	}
	o, code, err := envelope.Open(raw, installationID)
	if code != refusal.OK {
		return code, err
	}
	if o.Env.Type != Type { // checked first: no other executor-signed object passes as a proof
		return refusal.Schema, errors.New("enrollproof: not an ENROLL_PROOF")
	}
	if len(o.ValidKeys(map[string]envelope.Key{key.ID: key})) != 1 {
		return refusal.SigThreshold, errors.New("enrollproof: not signed by the executor key")
	}
	var p Payload
	if code, err := o.Decode(&p); code != refusal.OK {
		return code, err
	}
	want := For(csr, token)
	if subtle.ConstantTimeCompare([]byte(p.CSRSPKISHA256), []byte(want.CSRSPKISHA256)) != 1 ||
		subtle.ConstantTimeCompare([]byte(p.TokenSHA256), []byte(want.TokenSHA256)) != 1 {
		return refusal.Schema, ErrMismatch
	}
	return refusal.OK, nil
}
