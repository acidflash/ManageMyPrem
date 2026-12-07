// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/client/agent"
	"mmp/client/agent/tlsid"
	"mmp/client/trust"
	"mmp/common/devtrust"
	"mmp/common/enrollproof"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
)

type enrollHarness struct {
	e          *env
	tf         *trust.File
	enrollPort int
	approve    func(user string, args ...string) (string, error)
	ipc        *agent.IPC
	logger     *log.Logger
	ctx        context.Context
}

type enrolled struct {
	deviceID string
	id       *tlsid.Identity
	signedAt time.Time
}

func (h *enrollHarness) token(args ...string) string {
	out := h.e.run("mmp-admin", append([]string{"enroll", "token", "create", "--config", h.e.cfg}, args...)...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return lines[len(lines)-1]
}

// raw is the enrollment listener without the agent: (status, body).
func (h *enrollHarness) raw(t *testing.T, method, path string, body any, secret string) (int, string) {
	cfg, err := tlsid.BootstrapConfig(h.tf)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("https://localhost:%d/v1/%s", h.enrollPort, path), r)
	if secret != "" {
		req.Header.Set(proto.PollSecretHeader, secret)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func csrPEM(t *testing.T) (*ecdsa.PrivateKey, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "stub"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// enrollStub enrolls a stubbed device through the listener with its own executor key: token, request, approval, the
// record signed with mmp-approve, the certificate; it writes the agent identity to dir and returns the device ID.
func (h *enrollHarness) enrollStub(t *testing.T, host, osFamily string, priv ed25519.PrivateKey, dir string) string {
	pub := priv.Public().(ed25519.PublicKey)
	ek := payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)}
	k, csr := csrPEM(t)
	tok := h.token("--class", "lab")
	code, body := h.raw(t, "POST", "enroll", proto.EnrollRequest{Token: tok, CSRPEM: csr, ExecutorKey: ek,
		ExecutorProof: enrollProof(t, h.tf.InstallationID, priv, csr, tok), OSFamily: osFamily, Hostname: host}, "")
	var er proto.EnrollResponse
	if json.Unmarshal([]byte(body), &er); code != 202 {
		t.Fatalf("enroll %s: %d %s", host, code, body)
	}
	out := h.e.run("mmp-admin", "enroll", "approve", "--config", h.e.cfg, er.EnrollmentID)
	id := strings.TrimSuffix(strings.Fields(strings.SplitN(out, "new device", 2)[1])[0], ",")
	if out, err := h.approve("alice", "sign-record", "--yes", id); err != nil || !strings.Contains(out, "device record signed and imported") {
		t.Fatalf("sign-record %s: %v\n%s", host, err, out)
	}
	code, body = h.raw(t, "GET", "enroll/"+er.EnrollmentID+"?wait=5", nil, er.PollSecret)
	var c proto.EnrollCert
	if json.Unmarshal([]byte(body), &c); code != 200 || c.DeviceID != id {
		t.Fatalf("certificate %s: %d %s", host, code, body)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	os.MkdirAll(dir, 0o700)
	ab, _ := json.Marshal(map[string]string{"device_id": id})
	os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	os.WriteFile(filepath.Join(dir, "tls.crt"), []byte(c.CertPEM), 0o644)
	os.WriteFile(filepath.Join(dir, "chain.crt"), []byte(c.ChainPEM), 0o644)
	os.WriteFile(filepath.Join(dir, "agent.json"), ab, 0o600)
	return id
}

// enrollProof is a stub executor's ENROLL_PROOF (review finding #3).
func enrollProof(t *testing.T, installation string, priv ed25519.PrivateKey, csrPEM, tok string) json.RawMessage {
	t.Helper()
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := enrollproof.ParseCSR(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	env, err := devtrust.Sign(enrollproof.Type, installation, enrollproof.For(csr, tok), priv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func (h *enrollHarness) newEnrollRequest(t *testing.T, tok, host string) proto.EnrollRequest {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, csr := csrPEM(t)
	return proto.EnrollRequest{Token: tok, CSRPEM: csr, OSFamily: "ubuntu", Hostname: host,
		ExecutorKey:   payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)},
		ExecutorProof: enrollProof(t, h.tf.InstallationID, priv, csr, tok)}
}

// enrollE2E: the refusals (an expired and a revoked token, a server whose CA isn't the pinned one, a rejected
// device), then the in-process client enrolling for real: pending view, approval, the record signed with
// mmp-approve, the certificate within seconds of the signature (N183).
func enrollE2E(t *testing.T, h *enrollHarness) *enrolled {
	e := h.e
	// An expired and a revoked token: 403 E_ENROLL_TOKEN.
	exp := h.token("--expires", "1s")
	time.Sleep(1100 * time.Millisecond)
	if code, body := h.raw(t, "POST", "enroll", h.newEnrollRequest(t, exp, "late"), ""); code != 403 || !strings.Contains(body, proto.ErrEnrollToken) {
		t.Fatalf("expired token: %d %s", code, body)
	}
	rev := h.token("--class", "lab")
	var hash string
	for _, l := range strings.Split(e.run("mmp-admin", "enroll", "token", "list", "--config", e.cfg), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "valid" {
			hash = f[0]
		}
	}
	if out := e.run("mmp-admin", "enroll", "token", "revoke", "--config", e.cfg, hash); !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %s", out)
	}
	if code, body := h.raw(t, "POST", "enroll", h.newEnrollRequest(t, rev, "revoked"), ""); code != 403 || !strings.Contains(body, proto.ErrEnrollToken) {
		t.Fatalf("revoked token: %d %s", code, body)
	}
	// A server certificate from another CA than the pinned one: the agent never gets through, the token isn't used.
	e.run("mmp-admin", "pki", "init", "--out", e.p("other-pki"), "--name", "localhost")
	e.run("mmp-admin", "trust-file", "--config", e.cfg, "--server-tls-ca", e.p("other-pki/tls-ca.crt"), "--server-name", "localhost",
		"--enroll-url", fmt.Sprintf("https://localhost:%d/v1/", h.enrollPort), "--out", e.p("wrong-trust.json"))
	wrong, err := trust.Load(e.p("wrong-trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	wdir := e.p("agent-wrong-pin")
	os.MkdirAll(wdir, 0o700)
	pinTok := h.token("--class", "lab", "--note", "wrong-pin")
	os.WriteFile(filepath.Join(wdir, agent.TokenFile), []byte(pinTok), 0o600)
	var wlog bytes.Buffer
	wctx, wcancel := context.WithTimeout(h.ctx, 3*time.Second)
	(&agent.Enrollment{Trust: wrong, Dir: wdir, IPC: h.ipc, Log: log.New(&wlog, "", 0), Hostname: "wrong-pin", OSFamily: "ubuntu"}).Run(wctx)
	wcancel()
	if !strings.Contains(wlog.String(), "certificate signed by unknown authority") && !strings.Contains(wlog.String(), "x509") {
		t.Fatalf("wrong pin, agent log:\n%s", wlog.String())
	}
	if _, err := os.Stat(filepath.Join(wdir, agent.TokenFile)); err != nil {
		t.Fatal("the token was consumed though the server was never trusted")
	}
	if out := e.run("mmp-admin", "enroll", "list", "--config", e.cfg, "--state", "all"); strings.Contains(out, "wrong-pin") {
		t.Fatalf("an enrollment through an unpinned server:\n%s", out)
	}
	// A rejected device: its poll gets 410 E_ENROLL_REJECTED.
	code, body := h.raw(t, "POST", "enroll", h.newEnrollRequest(t, h.token("--class", "lab"), "rejected-host"), "")
	var er proto.EnrollResponse
	if json.Unmarshal([]byte(body), &er); code != 202 || er.EnrollmentID == "" {
		t.Fatalf("enroll: %d %s", code, body)
	}
	if out := e.run("mmp-admin", "enroll", "reject", "--config", e.cfg, er.EnrollmentID); !strings.Contains(out, "rejected") {
		t.Fatalf("reject: %s", out)
	}
	if code, body := h.raw(t, "GET", "enroll/"+er.EnrollmentID+"?wait=1", nil, er.PollSecret); code != 410 || !strings.Contains(body, proto.ErrEnrollRejected) {
		t.Fatalf("rejected poll: %d %s", code, body)
	}
	if code, _ := h.raw(t, "GET", "enroll/"+er.EnrollmentID, nil, "not the secret"); code != 404 {
		t.Fatalf("wrong poll secret: %d", code)
	}

	// The real client: token in the agent's directory, the agent enrolls and long-polls.
	dir := e.p("agent")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, agent.TokenFile), []byte(h.token("--class", "lab", "--note", "e2e-client")), 0o600)
	idc := make(chan *tlsid.Identity, 1)
	go func() {
		id, _ := (&agent.Enrollment{Trust: h.tf, Dir: dir, IPC: h.ipc, Log: h.logger, Hostname: "e2e-client", OSFamily: "ubuntu"}).Run(h.ctx)
		idc <- id
	}()
	var enr string
	deadline := time.Now().Add(30 * time.Second)
	for enr == "" && time.Now().Before(deadline) {
		out := e.run("mmp-admin", "device", "list", "--config", e.cfg, "--pending")
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "e2e-client") && strings.Contains(l, "pending") {
				enr = strings.Fields(l)[0]
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if enr == "" {
		t.Fatal("the enrollment never showed in device list --pending")
	}
	if _, err := os.Stat(filepath.Join(dir, agent.TokenFile)); err == nil {
		t.Fatal("the token file wasn't deleted after use")
	}
	out := e.run("mmp-admin", "enroll", "approve", "--config", e.cfg, enr)
	if !strings.Contains(out, "approved: new device") || !strings.Contains(out, "classes lab") {
		t.Fatalf("approve: %s", out)
	}
	deviceID := strings.TrimSuffix(strings.Fields(strings.SplitN(out, "new device", 2)[1])[0], ",")
	if out := e.run("mmp-admin", "device", "list", "--config", e.cfg, "--pending"); !strings.Contains(out, deviceID) || !strings.Contains(out, "e2e-client") {
		t.Fatalf("device list --pending after approval:\n%s", out)
	}
	// The device record is signed by a real approver through mmp-approve (LLD Server 7.4).
	if out, err := h.approve("alice", "sign-record", "--yes", deviceID); err != nil || !strings.Contains(out, "device record signed and imported") ||
		!strings.Contains(out, "classes       lab") {
		t.Fatalf("sign-record: %v\n%s", err, out)
	}
	signed := time.Now()
	var id *tlsid.Identity
	select {
	case id = <-idc:
	case <-time.After(20 * time.Second):
		t.Fatal("no certificate within 20 s of the signature")
	}
	t.Logf("certificate %s after the record's signature", time.Since(signed).Round(time.Millisecond))
	if id == nil || id.DeviceID != deviceID {
		t.Fatalf("identity: %+v", id)
	}
	if out := e.run("mmp-admin", "device", "list", "--config", e.cfg, "--pending"); strings.TrimSpace(out) != "no devices" {
		t.Fatalf("device list --pending after the signature:\n%s", out)
	}
	if out := e.run("mmp-admin", "device", "show", "--config", e.cfg, "--json", deviceID); !strings.Contains(out, `"state": "active"`) ||
		!strings.Contains(out, `"record_version": 1`) || !strings.Contains(out, `"source": "enroll"`) {
		t.Fatalf("device show:\n%s", out)
	}
	return &enrolled{deviceID: deviceID, id: id, signedAt: signed}
}
