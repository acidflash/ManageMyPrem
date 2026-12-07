// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package enrollproof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/refusal"
)

const inst = "01a20000-0000-7000-8000-000000000001"

func csr(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "a"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCSR(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func edKey(priv ed25519.PrivateKey) envelope.Key {
	pub := priv.Public().(ed25519.PublicKey)
	return envelope.Key{ID: ids.Ed25519KeyID(pub), Alg: "ed25519", Ed: pub}
}

func proof(t *testing.T, typ, installation string, p any, priv ed25519.PrivateKey) []byte {
	t.Helper()
	e, err := envelope.New(typ, 1, installation, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SignEd25519(priv); err != nil {
		t.Fatal(err)
	}
	b, err := e.JSON()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	c, c2 := csr(t), csr(t)
	good := proof(t, Type, inst, For(c, "tok"), priv)
	if code, err := Verify(good, inst, edKey(priv), c, "tok"); code != refusal.OK {
		t.Fatalf("good proof refused: %s %v", code, err)
	}
	cases := []struct {
		name string
		raw  []byte
		key  envelope.Key
		csr  *x509.CertificateRequest
		tok  string
		want refusal.Code
	}{
		{"missing", nil, edKey(priv), c, "tok", refusal.Schema},
		// The attack: the victim's executor public key, a proof signed by the attacker's own key.
		{"other key", proof(t, Type, inst, For(c, "tok"), other), edKey(priv), c, "tok", refusal.SigThreshold},
		{"other csr", good, edKey(priv), c2, "tok", refusal.Schema},
		{"other token", good, edKey(priv), c, "tok2", refusal.Schema},
		{"other installation", proof(t, Type, "01a20000-0000-7000-8000-000000000002", For(c, "tok"), priv), edKey(priv), c, "tok", refusal.Installation},
		{"other type", proof(t, "HEALTH", inst, map[string]any{"x": 1}, priv), edKey(priv), c, "tok", refusal.Schema},
		{"extra member", proof(t, Type, inst, map[string]any{"csr_spki_sha256": For(c, "tok").CSRSPKISHA256,
			"token_sha256": For(c, "tok").TokenSHA256, "x": 1}, priv), edKey(priv), c, "tok", refusal.Schema},
	}
	for _, tc := range cases {
		if code, _ := Verify(tc.raw, inst, tc.key, tc.csr, tc.tok); code != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, code, tc.want)
		}
	}
}

func TestParseCSRChecksSignature(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "a"}}, k)
	der[len(der)-3] ^= 1 // inside the signature
	if _, err := ParseCSR(der); err == nil {
		t.Fatal("tampered CSR accepted")
	}
}
