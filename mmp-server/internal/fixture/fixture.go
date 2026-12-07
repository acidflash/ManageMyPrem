// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package fixture builds a complete installation in a test database: PKI (mmp-admin pki init), job key,
// development trust objects (POLICY, BASELINE, TASKs, CATALOG) imported through publish, and one device enrolled
// through the enrollment flow and activated by its signed DEVICE_RECORD. Tests only.
package fixture

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/enrollproof"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/server/internal/ca"
	"mmp/server/internal/enroll"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keys"
	"mmp/server/internal/publish"
	"mmp/server/internal/testdb"
)

type Fixture struct {
	DB           *sql.DB
	DSN          string
	Dir          string
	Installation string
	Keys         *devtrust.Keys
	JobKey       keys.Signer
	Importer     *publish.Importer
	DeviceID     string
	ExecutorPriv ed25519.PrivateKey
	Tasks        map[string]string // task_id → digest
	Creator      *jobs.Creator
}

// Script is a read-only unprivileged bash task.
func Script(id, body, format string) payload.Task {
	return payload.Task{TaskID: id, Version: "1.0.0", Name: id, OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}},
		Kind: "script", Interpreter: "bash", Body: body, RunAs: "unprivileged", Risk: "read-only", Reboot: "never",
		Network: "none", TimeoutS: 60, Output: payload.TaskOutput{Format: format}, Params: map[string]payload.ParamSpec{}}
}

// New builds the fixture with the given extra tasks (lab.uptime, a json script, is always there).
func New(t *testing.T, extra ...payload.Task) *Fixture {
	t.Helper()
	d, dsn := testdb.New(t)
	dir := t.TempDir()
	f := &Fixture{DB: d, DSN: dsn, Dir: dir, Installation: ids.NewUUIDv7(), Tasks: map[string]string{}}
	var err error
	if f.Keys, err = devtrust.New(f.Installation, "mmp.example.test"); err != nil {
		t.Fatal(err)
	}
	if f.JobKey, err = keys.New(filepath.Join(dir, "job.key")); err != nil {
		t.Fatal(err)
	}
	if err := ca.InitPKI(filepath.Join(dir, "pki"), []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	tlsCA, _ := ca.ReadCert(filepath.Join(dir, "pki", "tls-ca.crt"))
	devCA, _ := ca.ReadCert(filepath.Join(dir, "pki", "device-ca.crt"))
	now := time.Now().Unix()
	f.Importer = &publish.Importer{DB: d, InstallationID: f.Installation, TrustRoots: []string{f.Keys.RootKeyID()}}
	pol, err := f.Keys.Policy(devtrust.PolicyOpts{Version: 1, CreatedAt: now - 60, JobKeys: []payload.JobKey{keys.PolicyEntry(f.JobKey, now-3600, now+86400)},
		ServerTLSCAs: [][]byte{tlsCA.Raw}, DeviceCAs: [][]byte{devCA.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	bl, _ := f.Keys.Baseline(1, now-60, map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()})
	f.Import(t, pol, bl)
	tasks := append([]payload.Task{Script("lab.uptime", `uptime; printf '{"summary":"ok"}' > "$MMP_RESULT"`, "json")}, extra...)
	var digests []string
	for _, tk := range tasks {
		env, dg, err := f.Keys.Task(tk)
		if err != nil {
			t.Fatal(err)
		}
		f.Import(t, env)
		f.Tasks[tk.TaskID] = dg
		digests = append(digests, dg)
	}
	cat, _ := f.Keys.Catalog(1, now-30, digests)
	f.Import(t, cat)
	// Device: executor key, dev enrollment, signed record.
	f.DeviceID, f.ExecutorPriv = f.AddDevice(t, "test", "ubuntu")
	f.Creator = &jobs.Creator{DB: d, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now}
	return f
}

// AddDevice enrolls and activates another device (class lab) through the enrollment flow of LLD Server 5.1 (token,
// CSR, approval, the record signed by the dev keys and imported, the certificate polled) and returns its ID and
// executor key. The first device's agent identity is written to <Dir>/agent, later ones to <Dir>/agent-<hostname>.
func (f *Fixture) AddDevice(t *testing.T, hostname, osFamily string) (string, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	_, priv, _ := ed25519.GenerateKey(nil)
	pub := priv.Public().(ed25519.PublicKey)
	ek := payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)}
	dca, err := ca.LoadAuthority(filepath.Join(f.Dir, "pki"), "device-ca")
	if err != nil {
		t.Fatal(err)
	}
	svc := &enroll.Service{DB: f.DB, CA: dca, InstallationID: f.Installation}
	tok, _, err := svc.CreateToken(ctx, "test", 0, []string{"lab"}, "")
	if err != nil {
		t.Fatal(err)
	}
	key, csrPEM := NewCSR(t)
	er, err := svc.Enroll(ctx, proto.EnrollRequest{Token: tok, CSRPEM: csrPEM, ExecutorKey: ek, OSFamily: osFamily, Hostname: hostname,
		ExecutorProof: EnrollProof(t, f.Installation, priv, csrPEM, tok)}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := svc.Approve(ctx, er.EnrollmentID, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := f.Keys.DeviceRecord(payload.DeviceRecord{DeviceID: ap.DeviceID, RecordVersion: 1, Classes: []string{"lab"},
		ExecutorKey: ek, OSFamily: osFamily, EnrolledAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	f.Import(t, rec)
	cert, err := svc.Poll(ctx, er.EnrollmentID, er.PollSecret)
	if err != nil || cert == nil {
		t.Fatalf("poll: %v %v", cert, err)
	}
	out := filepath.Join(f.Dir, "agent")
	if f.DeviceID != "" {
		out += "-" + hostname
	}
	os.MkdirAll(out, 0o700)
	agent, _ := json.Marshal(map[string]string{"device_id": ap.DeviceID})
	for _, err := range []error{ca.WriteKey(filepath.Join(out, "tls.key"), key), os.WriteFile(filepath.Join(out, "tls.crt"), []byte(cert.CertPEM), 0o644),
		os.WriteFile(filepath.Join(out, "chain.crt"), []byte(cert.ChainPEM), 0o644), os.WriteFile(filepath.Join(out, "agent.json"), agent, 0o600)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return ap.DeviceID, priv
}

// NewCSR makes an ECDSA P-256 key and its PEM CSR (D32).
func NewCSR(t testing.TB) (*ecdsa.PrivateKey, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "mmp-agent"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// EnrollProof is the executor's ENROLL_PROOF over a CSR (PEM) and token, signed with priv (review finding #3).
func EnrollProof(t testing.TB, installation string, priv ed25519.PrivateKey, csrPEM, token string) json.RawMessage {
	t.Helper()
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil {
		t.Fatal("fixture: no CSR PEM")
	}
	csr, err := enrollproof.ParseCSR(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	env, err := devtrust.Sign(enrollproof.Type, installation, enrollproof.For(csr, token), priv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// SignAs signs an executor-signed payload with the given executor key.
func (f *Fixture) SignAs(t *testing.T, priv ed25519.PrivateKey, typ string, p any) []byte {
	t.Helper()
	env, err := devtrust.Sign(typ, f.Installation, p, priv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// Import imports envelopes and fails the test on a refusal.
func (f *Fixture) Import(t *testing.T, envs ...[]byte) {
	t.Helper()
	for _, e := range envs {
		if _, err := f.Importer.Import(context.Background(), e, "test"); err != nil {
			t.Fatal(err)
		}
	}
}

// Sign signs an executor-signed payload with the device's executor key.
func (f *Fixture) Sign(t *testing.T, typ string, p any) []byte {
	t.Helper()
	env, err := devtrust.Sign(typ, f.Installation, p, f.ExecutorPriv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}
