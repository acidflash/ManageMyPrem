// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mmp/client/agent/tlsid"
	"mmp/client/internal/cngkey"
	"mmp/client/trust"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/proto"
)

// Files in the identity directory during enrollment (LLD Client 2.1, 3). The token and the poll secret are deleted
// once they are no longer needed.
const (
	TokenFile  = "enroll-token"
	stateFile  = "enroll.json"
	keyFile    = "tls.key"
	certFile   = "tls.crt"
	chainFile  = "chain.crt"
	agentFile  = "agent.json"
	retryFatal = 15 * time.Minute
)

// Enrollment gets the agent its identity (LLD Client 3): a new ECDSA P-256 key and CSR, POST /v1/enroll with the
// token, the executor key (IPC executor_key), the OS family and the host name, then GET /v1/enroll/{id} with the
// poll secret, long-polling until the certificate is issued (N183). Only the installer pin in trust.json is trusted
// (D21). A rejected or expired enrollment, or a refused token, waits for a new token file.
type Enrollment struct {
	Trust    *trust.File
	Dir      string
	IPC      *IPC
	Log      *log.Logger
	Hostname string
	OSFamily string
	PollWait int // seconds per long poll; default 55

	keyFails int // N358: tries without an answer from the executor for the CNG key
}

// keyRetries is how many enrollment tries wait for the executor to create a CNG key before a key file (N358).
const keyRetries = 6

type enrollState struct {
	EnrollmentID string `json:"enrollment_id"`
	PollSecret   string `json:"poll_secret"`
}

// Run returns the identity: the existing one, or a new one once enrolled. It returns an error only when ctx ends.
func (e *Enrollment) Run(ctx context.Context) (*tlsid.Identity, error) {
	if id, err := tlsid.Load(e.Dir); err == nil {
		return id, nil
	}
	if e.Trust.EnrollURL == "" {
		e.Log.Printf("enroll: trust.json has no enroll_url")
	}
	var bo backoff
	for ctx.Err() == nil {
		id, wait, err := e.step(ctx)
		if id != nil {
			return id, nil
		}
		if err != nil {
			e.Log.Printf("enroll: %v", err)
		}
		if wait == 0 {
			wait = bo.next()
		} else {
			bo.reset()
		}
		sleep(ctx, wait)
	}
	return nil, ctx.Err()
}

func (e *Enrollment) client() (*http.Client, error) {
	cfg, err := tlsid.BootstrapConfig(e.Trust)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: time.Duration(e.pollWait()+20) * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, Proxy: nil}}, nil
}

func (e *Enrollment) pollWait() int {
	if e.PollWait <= 0 || e.PollWait > 55 {
		return 55
	}
	return e.PollWait
}

func (e *Enrollment) url(path string) string {
	u := e.Trust.EnrollURL
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u + path
}

func (e *Enrollment) path(name string) string { return filepath.Join(e.Dir, name) }

// reset drops the enrollment state so the next token starts over.
func (e *Enrollment) reset() {
	os.Remove(e.path(stateFile))
	os.Remove(e.path(keyFile))
	if b, err := os.ReadFile(e.path(keyFile + "ref")); err == nil {
		if r, err := cngkey.ParseRef(b); err == nil {
			(&tlsKey{ref: r}).discard(e.IPC)
		}
		os.Remove(e.path(keyFile + "ref"))
	}
}

// step does one request; wait is how long to sleep before the next (0: backoff).
func (e *Enrollment) step(ctx context.Context) (*tlsid.Identity, time.Duration, error) {
	c, err := e.client()
	if err != nil {
		return nil, retryFatal, err
	}
	var st enrollState
	if b, err := os.ReadFile(e.path(stateFile)); err == nil && json.Unmarshal(b, &st) == nil && st.EnrollmentID != "" {
		return e.poll(ctx, c, st)
	}
	tok, err := os.ReadFile(e.path(TokenFile))
	if err != nil {
		return nil, time.Minute, fmt.Errorf("no identity and no enrollment token in %s: install with a token (mmp-admin enroll token create)", e.path(TokenFile))
	}
	var ek payload.ExecutorKey
	if err := e.IPC.Call(ipc.OpExecutorKey, map[string]any{}, &ek); err != nil {
		return nil, 5 * time.Second, fmt.Errorf("executor key: %w", err)
	}
	// N173: a CNG key on Windows. N358: an executor that doesn't answer is retried (each call already waits up to
	// 30 s for the pipe); after keyRetries tries the enrollment goes on with a key file, logged as such.
	key, err := newTLSKeyOpt(e.IPC, e.Log, e.keyFails >= keyRetries)
	if errors.Is(err, errNoExecutor) {
		e.keyFails++
		return nil, 5 * time.Second, fmt.Errorf("%v (try %d of %d before a key file)", err, e.keyFails, keyRetries)
	}
	if err != nil {
		return nil, 0, err
	}
	e.keyFails = 0
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "mmp-agent " + e.Hostname}}, key.signer)
	if err != nil {
		key.discard(e.IPC)
		return nil, 0, err
	}
	token := strings.TrimSpace(string(tok))
	// Review finding #3: the executor proves it holds the executor key, bound to this CSR and token.
	var proof ipc.EnrollProofResp
	if err := e.IPC.Call(ipc.OpEnrollProof, ipc.EnrollProofReq{CSR: envelope.B64.EncodeToString(der), Token: token}, &proof); err != nil {
		key.discard(e.IPC)
		return nil, 5 * time.Second, fmt.Errorf("executor enrollment proof: %w", err)
	}
	req := proto.EnrollRequest{Token: token, CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		ExecutorKey: ek, ExecutorProof: proof.Envelope, OSFamily: e.OSFamily, Hostname: e.Hostname}
	code, body, err := do(ctx, c, http.MethodPost, e.url("enroll"), req, nil)
	if err != nil {
		key.discard(e.IPC)
		return nil, 0, err
	}
	switch code {
	case http.StatusAccepted:
		var r proto.EnrollResponse
		if err := proto.Decode(body, &r); err != nil {
			return nil, 0, err
		}
		sb, _ := json.Marshal(enrollState{EnrollmentID: r.EnrollmentID, PollSecret: r.PollSecret})
		if err := key.save(e.Dir, "tls"); err != nil {
			return nil, 0, err
		}
		if err := os.WriteFile(e.path(stateFile), sb, 0o600); err != nil {
			return nil, 0, err
		}
		os.Remove(e.path(TokenFile)) // consumed (LLD Client 2.3)
		e.Log.Printf("enroll: enrollment %s waiting for approval (%s, %s)", r.EnrollmentID, e.Hostname, ek.KeyID)
		return nil, time.Millisecond, nil
	case http.StatusForbidden, http.StatusBadRequest:
		key.discard(e.IPC)
		os.Remove(e.path(TokenFile))
		return nil, retryFatal, fmt.Errorf("enrollment refused (HTTP %d %s): install again with a new token", code, bytes.TrimSpace(body))
	}
	key.discard(e.IPC)
	return nil, 0, fmt.Errorf("enroll: HTTP %d %s", code, bytes.TrimSpace(body))
}

func (e *Enrollment) poll(ctx context.Context, c *http.Client, st enrollState) (*tlsid.Identity, time.Duration, error) {
	code, body, err := do(ctx, c, http.MethodGet, fmt.Sprintf("%s?wait=%d", e.url("enroll/"+st.EnrollmentID), e.pollWait()), nil,
		map[string]string{proto.PollSecretHeader: st.PollSecret})
	if err != nil {
		return nil, 0, err
	}
	switch code {
	case http.StatusAccepted:
		return nil, time.Millisecond, nil // long poll: ask again at once
	case http.StatusOK:
		var r proto.EnrollCert
		if err := proto.Decode(body, &r); err != nil {
			return nil, 0, err
		}
		ab, _ := json.Marshal(map[string]string{"device_id": r.DeviceID})
		for _, w := range []struct {
			name string
			b    []byte
			mode os.FileMode
		}{{certFile, []byte(r.CertPEM), 0o644}, {chainFile, []byte(r.ChainPEM), 0o644}, {agentFile, ab, 0o600}} {
			if err := os.WriteFile(e.path(w.name), w.b, w.mode); err != nil {
				return nil, 0, err
			}
		}
		id, err := tlsid.Load(e.Dir)
		if err != nil {
			os.Remove(e.path(certFile))
			return nil, 0, fmt.Errorf("issued certificate unusable: %w", err)
		}
		os.Remove(e.path(stateFile))
		e.Log.Printf("enroll: enrolled as device %s", r.DeviceID)
		return id, 0, nil
	case http.StatusGone, http.StatusNotFound:
		e.reset()
		return nil, retryFatal, fmt.Errorf("enrollment %s ended (HTTP %d %s): install again with a new token", st.EnrollmentID, code, bytes.TrimSpace(body))
	}
	return nil, 0, fmt.Errorf("poll: HTTP %d %s", code, bytes.TrimSpace(body))
}

func do(ctx context.Context, c *http.Client, method, url string, body any, hdr map[string]string) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}
