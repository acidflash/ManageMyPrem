// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"mmp/client/actions/clientupdate"
	"mmp/client/executor/jobs"
	"mmp/client/executor/store"
	"mmp/client/run/stub"
	"mmp/client/update"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/webauthn"
)

// fakeUpdate is the OS side of client.update in tests: Install records the package and signals.
type fakeUpdate struct {
	mu          sync.Mutex
	installed   chan string
	reinstalled []string
	armed       bool
	watchdog    string // outside the state directory, as on Linux (N391)
}

func (f *fakeUpdate) Ext() string                    { return "deb" }
func (f *fakeUpdate) WatchdogPath(dir string) string { return f.watchdog }
func (f *fakeUpdate) Install(p string) error {
	f.installed <- p
	return nil
}
func (f *fakeUpdate) Reinstall(p string) error {
	f.mu.Lock()
	f.reinstalled = append(f.reinstalled, p)
	f.mu.Unlock()
	return nil
}
func (f *fakeUpdate) Arm(string) error { f.mu.Lock(); f.armed = true; f.mu.Unlock(); return nil }
func (f *fakeUpdate) Disarm() error    { f.mu.Lock(); f.armed = false; f.mu.Unlock(); return nil }

// fileFetcher "downloads" by writing the content into staging.
type fileFetcher struct {
	dir     string
	content []byte
}

func (f fileFetcher) Fetch(_ context.Context, jobID, _, _ string, _ *payload.ArtifactSpec) (string, error) {
	os.MkdirAll(f.dir, 0o700)
	p := filepath.Join(f.dir, jobID+".deb")
	return p, os.WriteFile(p, f.content, 0o600)
}

var newPkg = []byte("mmp-client 0.7.1 package bytes")

func pkgSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func updateTask(version string, sec int64) payload.Task {
	return payload.Task{TaskID: "mmp.client-update", Version: version, Name: "MMP client " + version,
		OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "1"}}, Kind: "builtin", Action: "client.update", Risk: "privileged",
		Reboot: "never", Network: "artifact", TimeoutS: 600, Output: payload.TaskOutput{Format: "text"}, Params: map[string]payload.ParamSpec{},
		Artifact:     &payload.ArtifactSpec{Origins: []string{"https://mmp.example.test:8446/v1/artifacts/"}, Identity: map[string]any{"type": "sha256", "value": "sha256:" + pkgSum(newPkg)}},
		ClientTarget: &payload.ClientTarget{Version: version, SecurityVersion: sec}}
}

// approvalPolicy installs POLICY 2: the software approver may also approve, and min_client_security_version.
func (r *rig) approvalPolicy(min int64) {
	r.t.Helper()
	now := time.Now().Unix()
	pub := r.jobKey.Public().(ed25519.PublicKey)
	p, err := r.keys.PolicyPayload(devtrust.PolicyOpts{Version: 2, CreatedAt: now - 30, ServerTLSCAs: [][]byte{},
		JobKeys: []payload.JobKey{{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: now - 3600, NotAfter: now + 86400}}})
	if err != nil {
		r.t.Fatal(err)
	}
	cur, _ := store.Policy(r.x.Store.DB)
	p.ServerTLSCAs = cur.ServerTLSCAs
	p.Approvers = []webauthn.Approver{r.keys.ApproverEntry("device_record", "approve")}
	p.MinClientSecurityVersion = min
	env, err := devtrust.Sign("POLICY", inst, p, r.keys.Root())
	if err != nil {
		r.t.Fatal(err)
	}
	if resp := r.install(env); !resp.Installed {
		r.t.Fatalf("policy 2: %+v", resp)
	}
}

// approved signs a job with an approve-role approval and submits it.
func (r *rig) approved(taskDigest string) (payload.Job, *ipc.SubmitJobResp) {
	r.t.Helper()
	env, j := r.job(taskDigest, func(j *payload.Job) { j.Authorization = payload.Authorization{Mode: "approval"}; j.PolicyVersion = 2 })
	o, _, _ := envelope.Open(env, inst)
	now := time.Now().Unix()
	ae, err := envelope.New("APPROVAL", 1, inst, payload.Approval{ApprovalID: ids.NewUUIDv7(), Role: "approve",
		Subject: payload.ApprovalSubject{JobDigest: o.DigestString()}, UserID: r.keys.ApproverUser, CreatedAt: now - 10, ExpiresAt: now + 3600})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.keys.Approver.SignEnvelope(ae, r.keys.RPID, devtrust.ApproverOrigin); err != nil {
		r.t.Fatal(err)
	}
	ab, _ := ae.JSON()
	body, _ := json.Marshal(ipc.SubmitJobReq{Job: env, Approvals: []json.RawMessage{ab}})
	out, err := r.x.Handle(r.ctx, ipc.OpSubmitJob, body)
	if err != nil {
		r.t.Fatal(err)
	}
	return j, out.(*ipc.SubmitJobResp)
}

func (r *rig) keepInstalled(version string, sec int64) {
	r.t.Helper()
	old := filepath.Join(r.dir, "old.deb")
	os.WriteFile(old, []byte("mmp-client "+version), 0o600)
	if err := update.KeepInstalled(r.x.Dir, old, "deb", version, sec, ""); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) withUpdate(f clientupdate.Fetcher) *fakeUpdate {
	sys := &fakeUpdate{installed: make(chan string, 1), watchdog: filepath.Join(r.dir, "usr-lib-mmp", "rollback", "mmp-watchdog")}
	r.x.Update = sys
	a := r.x.ClientUpdate(f)
	a.Self = func() (string, error) { return os.Args[0], nil }
	if r.x.Jobs.Actions == nil {
		r.x.Jobs.Actions = map[string]jobs.Action{}
	}
	r.x.Jobs.Actions["client.update"] = a
	r.x.Jobs.PendingPoll = 50 * time.Millisecond
	return sys
}

// TestClientUpdate (LLD Client 8.9, 4.4): the Windows path on this OS: the job stays queued until the artifact is
// handed over; authorize_artifact accepts only the manifest's content URL; provide_artifact verifies the executor's
// copy; then the installed package and the watchdog go to rollback/, the watchdog is armed before the installer
// starts, and the new executor confirms on the agent's status call and signs the finished RESULT.
func TestClientUpdate(t *testing.T) {
	r := newRig(t)
	r.approvalPolicy(1)
	r.keepInstalled("0.6.9", 1)
	sys := r.withUpdate(StagedFetcher{X: r.x})
	r.x.Jobs.Staged = r.x.Staged
	d := r.catalog(1, updateTask("0.7.1", 1))[0]
	j, resp := r.approved(d)
	if !resp.Accepted || resp.State != "queued" {
		t.Fatalf("intake: %+v", resp)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := r.x.AuthorizeArtifact(&ipc.AuthorizeArtifactReq{JobID: j.JobID, URL: "https://evil.example/x"}); err == nil {
		t.Fatal("authorized another URL")
	}
	url := "https://mmp.example.test:8446/v1/artifacts/" + pkgSum(newPkg)
	auth, err := r.x.AuthorizeArtifact(&ipc.AuthorizeArtifactReq{JobID: j.JobID, URL: url})
	if err != nil || auth.URL != url || auth.MaxBytes != MaxArtifactBytes || len(auth.AllowedOrigins) != 1 {
		t.Fatalf("authorize: %+v %v", auth, err)
	}
	r.x.AgentArtifactDir = filepath.Join(r.dir, "agent-artifacts")
	os.MkdirAll(r.x.AgentArtifactDir, 0o700)
	bad := filepath.Join(r.x.AgentArtifactDir, j.JobID+".bin")
	os.WriteFile(bad, []byte("tampered"), 0o600)
	if p, _ := r.x.ProvideArtifact(&ipc.ProvideArtifactReq{JobID: j.JobID, Path: bad}); p.Accepted || p.Refusal != "E_HASH_MISMATCH" {
		t.Fatalf("tampered file: %+v", p)
	}
	select {
	case <-sys.installed:
		t.Fatal("installed without a verified artifact")
	default:
	}
	os.WriteFile(bad, newPkg, 0o600)
	body, _ := json.Marshal(ipc.ProvideArtifactReq{JobID: j.JobID, Path: bad})
	if p, err := r.x.Handle(r.ctx, ipc.OpProvideArtifact, body); err != nil || !p.(*ipc.ProvideArtifactResp).Accepted {
		t.Fatalf("provide: %+v %v", p, err)
	}
	var pkg string
	select {
	case pkg = <-sys.installed:
	case <-time.After(10 * time.Second):
		t.Fatal("installer not started")
	}
	st, _ := update.Load(r.x.Dir)
	if st == nil || st.Phase != update.Armed || st.To != "0.7.1" || st.RollbackVer != "0.6.9" || !sys.armed || filepath.Base(pkg) != j.JobID+".deb" {
		t.Fatalf("armed: %+v %v", st, sys.armed)
	}
	if _, err := os.Stat(filepath.Join(r.x.Dir, "rollback/previous.deb")); err != nil {
		t.Fatal(err)
	}
	// N391: the watchdog goes where the System says (Linux: /usr/lib/mmp/rollback), executable by root only, and no
	// copy is left in the state directory.
	if fi, err := os.Stat(sys.watchdog); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("watchdog: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(r.x.Dir, "rollback/mmp-watchdog")); !os.IsNotExist(err) {
		t.Fatalf("watchdog copy in the state directory: %v", err)
	}
	// The installer replaces the executor: this one stops with the job started, the new version starts.
	r.cancel()
	time.Sleep(200 * time.Millisecond)
	r.x.Store.Close()
	old := Version
	Version = "0.7.1"
	defer func() { Version = old }()
	x2, err := New(filepath.Join(r.dir, "state"), filepath.Join(r.dir, "executor.key"), r.tf, &stub.Runner{Dir: filepath.Join(r.dir, "runs")}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer x2.Store.Close()
	x2.NoCollectors = true
	r2 := *r
	r2.x = x2
	r2.ctx, r2.cancel = context.WithCancel(context.Background())
	defer r2.cancel()
	sys2 := r2.withUpdate(StagedFetcher{X: x2})
	sys2.armed = true
	// N391: the new executor replaces the watchdog copy (the old version's) with itself once it has confirmed.
	x2.WatchdogSelf = filepath.Join(r.dir, "new-mmp-executor")
	os.WriteFile(x2.WatchdogSelf, []byte("executor 0.7.1"), 0o755)
	if err := x2.Start(r2.ctx); err != nil {
		t.Fatal(err)
	}
	r2.status() // the agent's round trip confirms
	res := r2.results(j.JobID, "finished")
	f := res[len(res)-1]
	if !strings.Contains(f.Stdout, "updated from 0.0.0-dev to 0.7.1") {
		t.Fatalf("finished RESULT: %+v", f)
	}
	if i, _ := update.LoadInstalled(x2.Dir); i == nil || i.Version != "0.7.1" || sys2.armed {
		t.Fatalf("after confirmation: %+v, armed %v", i, sys2.armed)
	}
	if b, err := os.ReadFile(sys2.watchdog); err != nil || string(b) != "executor 0.7.1" {
		t.Fatalf("watchdog after confirmation: %q %v", b, err)
	}
	if fi, _ := os.Stat(sys2.watchdog); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("watchdog mode after confirmation: %v", fi)
	}
}

// TestClientUpdateRollback: no confirmation by the deadline → the watchdog reinstalls the previous package and the
// job fails with the watchdog's note (8.9 step 6).
func TestClientUpdateRollback(t *testing.T) {
	r := newRig(t)
	r.approvalPolicy(1)
	r.keepInstalled("0.6.9", 1)
	sys := r.withUpdate(fileFetcher{dir: filepath.Join(r.dir, "state", "staging"), content: newPkg})
	d := r.catalog(1, updateTask("0.7.1", 1))[0]
	j, resp := r.approved(d)
	if !resp.Accepted {
		t.Fatalf("intake: %+v", resp)
	}
	<-sys.installed
	note, err := update.Watchdog(r.x.Dir, sys, time.Now().Unix()+clientupdate.DefaultCheckinS+1)
	if err != nil || len(sys.reinstalled) != 1 || !strings.Contains(note, "rolled back to 0.6.9") {
		t.Fatalf("watchdog: %q %v %+v", note, err, sys.reinstalled)
	}
	res := r.results(j.JobID, "failed")
	if f := res[len(res)-1]; !strings.Contains(f.Stderr, "rolled back to 0.6.9") {
		t.Fatalf("failed RESULT: %+v", f)
	}
}

// TestClientUpdateFailedState: the previous version is below the minimum → "update failed": W_UPDATE_FAILED, other
// privileged jobs refused with E_UPDATE_FAILED_STATE, and a client.update meeting the minimum still accepted (the
// recovery exception, D24); one below the minimum is refused (E_TASK_INVALID, 8.9 step 2).
func TestClientUpdateFailedState(t *testing.T) {
	r := newRig(t)
	r.approvalPolicy(2)
	r.keepInstalled("0.6.9", 1)
	sys := r.withUpdate(fileFetcher{dir: filepath.Join(r.dir, "state", "staging"), content: newPkg})
	priv := script("lab.priv", "true", "text", 10)
	priv.Risk, priv.RunAs = "privileged", "system"
	ds := r.catalog(1, updateTask("0.7.1", 2), priv, updateTask("0.7.2", 1))
	j, resp := r.approved(ds[0])
	if !resp.Accepted {
		t.Fatalf("intake: %+v", resp)
	}
	<-sys.installed
	if _, err := update.Watchdog(r.x.Dir, sys, time.Now().Unix()+clientupdate.DefaultCheckinS+1); err != nil || len(sys.reinstalled) != 0 || !update.Failed(r.x.Dir) {
		t.Fatalf("watchdog: %v %+v", err, sys.reinstalled)
	}
	r.results(j.JobID, "failed")
	if s := r.status(); !strings.Contains(strings.Join(s.Warnings, ","), "W_UPDATE_FAILED") {
		t.Fatalf("STATUS warnings %v", s.Warnings)
	}
	if _, resp := r.approved(ds[1]); resp.Accepted || resp.Refusal != "E_UPDATE_FAILED_STATE" {
		t.Fatalf("privileged job in update failed: %+v", resp)
	}
	if _, resp := r.approved(ds[2]); resp.Accepted || resp.Refusal != "E_TASK_INVALID" {
		t.Fatalf("client.update below the minimum: %+v", resp)
	}
	sys.installed = make(chan string, 1)
	if _, resp := r.approved(ds[0]); !resp.Accepted {
		t.Fatalf("recovery client.update: %+v", resp)
	}
	select {
	case <-sys.installed:
	case <-time.After(10 * time.Second):
		t.Fatal("recovery update not started")
	}
}

// TestProvideArtifactPath (security review finding #1): provide_artifact reads only <AgentArtifactDir>/<job_id>.bin,
// and only as a regular file with one link, reached without a symlink; nothing else is opened, so a named pipe or
// UNC path from the agent never reaches the SYSTEM executor. No directory: refused.
func TestProvideArtifactPath(t *testing.T) {
	r := newRig(t)
	r.approvalPolicy(1)
	r.keepInstalled("0.6.9", 1)
	sys := r.withUpdate(StagedFetcher{X: r.x})
	r.x.Jobs.Staged = r.x.Staged
	d := r.catalog(1, updateTask("0.7.1", 1))[0]
	j, resp := r.approved(d)
	if !resp.Accepted || resp.State != "queued" {
		t.Fatalf("intake: %+v", resp)
	}
	time.Sleep(300 * time.Millisecond)
	provide := func(path string) *ipc.ProvideArtifactResp {
		t.Helper()
		p, err := r.x.ProvideArtifact(&ipc.ProvideArtifactReq{JobID: j.JobID, Path: path})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	dir := filepath.Join(r.dir, "agent-artifacts")
	os.MkdirAll(dir, 0o700)
	want := filepath.Join(dir, j.JobID+".bin")
	os.WriteFile(want, newPkg, 0o600)
	if p := provide(want); p.Accepted || p.Refusal != "E_ARTIFACT" {
		t.Fatalf("no AgentArtifactDir: %+v", p)
	}
	r.x.AgentArtifactDir = dir
	elsewhere := filepath.Join(r.dir, "elsewhere.bin")
	os.WriteFile(elsewhere, newPkg, 0o600)
	for _, path := range []string{elsewhere, filepath.Join(dir, "other.bin"), filepath.Join(dir, "..", "elsewhere.bin"),
		`\\.\pipe\x`, `\\attacker\share\x.bin`} {
		if p := provide(path); p.Accepted || p.Refusal != "E_ARTIFACT" {
			t.Fatalf("%s: %+v", path, p)
		}
	}
	// The right name, but a symlink, a hard link or a FIFO: refused without reading.
	os.Remove(want)
	os.Symlink(elsewhere, want)
	if p := provide(want); p.Accepted {
		t.Fatalf("symlink accepted: %+v", p)
	}
	os.Remove(want)
	os.Link(elsewhere, want)
	if p := provide(want); p.Accepted {
		t.Fatalf("hard link accepted: %+v", p)
	}
	os.Remove(want)
	if err := syscall.Mkfifo(want, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan *ipc.ProvideArtifactResp, 1)
	go func() { done <- provide(want) }()
	select {
	case p := <-done:
		if p.Accepted {
			t.Fatalf("fifo accepted: %+v", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("provide_artifact blocked on a FIFO")
	}
	// A symlinked artifacts directory: refused.
	os.Remove(want)
	real := filepath.Join(r.dir, "real")
	os.MkdirAll(real, 0o700)
	os.WriteFile(filepath.Join(real, j.JobID+".bin"), newPkg, 0o600)
	link := filepath.Join(r.dir, "linked")
	os.Symlink(real, link)
	r.x.AgentArtifactDir = link
	if p := provide(filepath.Join(link, j.JobID+".bin")); p.Accepted {
		t.Fatalf("symlinked directory accepted: %+v", p)
	}
	select {
	case <-sys.installed:
		t.Fatal("installed from a refused artifact")
	default:
	}
	// The real thing still works.
	r.x.AgentArtifactDir = dir
	os.WriteFile(want, newPkg, 0o600)
	if p := provide(want); !p.Accepted {
		t.Fatalf("agent's file refused: %+v", p)
	}
}
