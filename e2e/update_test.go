// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/client/actions/clientupdate"
	"mmp/client/executor"
	"mmp/client/executor/jobs"
	"mmp/client/fetch"
	"mmp/client/trust"
	"mmp/client/update"
	"mmp/common/payload"
)

// directFetcher downloads from the artifact listener without mmp-egress (the egress proxy has its own tests).
type directFetcher struct {
	x  *executor.Executor
	tf *trust.File
}

func (f directFetcher) Fetch(ctx context.Context, jobID, url, _ string, spec *payload.ArtifactSpec) (string, error) {
	dir := filepath.Join(f.x.Dir, "staging")
	os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, jobID+".deb")
	return p, fetch.Get(ctx, url, p, "", f.tf, spec.Origins, executor.MaxArtifactBytes)
}

// stubInstall stands in for dpkg: "installing" makes this process the new version, as if the package manager had
// restarted the executor with the new binary.
type stubInstall struct {
	installed chan string
	a         *clientupdate.Action
}

func (s *stubInstall) Ext() string { return "deb" }
func (s *stubInstall) WatchdogPath(dir string) string {
	return filepath.Join(dir, update.RollbackDir, "mmp-watchdog")
}
func (s *stubInstall) Install(p string) error {
	executor.Version, s.a.Version = "0.14.1", "0.14.1"
	s.installed <- p
	return nil
}
func (s *stubInstall) Reinstall(string) error { return nil }
func (s *stubInstall) Arm(string) error       { return nil }
func (s *stubInstall) Disarm() error          { return nil }

// clientUpdateE2E (LLD Client 8.9, HLD 3.9): a client.update job for the in-process Linux client: approval, the
// package from the artifact listener checked against the catalog-signed hash, the watchdog armed, the stand-in
// install, confirmation on the agent's next status round trip, the finished RESULT and the new client_version.
func clientUpdateE2E(t *testing.T, e *env, x *executor.Executor, tf *trust.File, deviceID, digest, sum, pkg string,
	approve func(string, ...string) (string, error), waitState func(string, ...string) string) {
	old := executor.Version
	t.Cleanup(func() { executor.Version = old })
	executor.Version = "0.14.0"
	prev := e.p("mmp-client_0.14.0_amd64.deb")
	os.WriteFile(prev, []byte("e2e stand-in for the 0.14.0 deb"), 0o644)
	if err := update.KeepInstalled(x.Dir, prev, "deb", "0.14.0", 1, ""); err != nil {
		t.Fatal(err)
	}
	sys := &stubInstall{installed: make(chan string, 1)}
	x.Update = sys
	a := x.ClientUpdate(directFetcher{x: x, tf: tf})
	a.Version = "0.14.0"
	sys.a = a
	a.Self = func() (string, error) { return os.Args[0], nil }
	if x.Jobs.Actions == nil {
		x.Jobs.Actions = map[string]jobs.Action{}
	}
	x.Jobs.Actions["client.update"] = a
	x.Jobs.PendingPoll = 200 * time.Millisecond
	out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", digest)
	if !strings.Contains(out, "(awaiting_approval)") {
		t.Fatalf("client.update job (privileged): %s", out)
	}
	job := strings.Fields(out)[1]
	if o, err := approve("alice", "approve", "--yes", job); err != nil || !strings.Contains(o, "TASK mmp.client-update.linux 0.14.1") {
		t.Fatalf("approve: %v\n%s", err, o)
	}
	select {
	case p := <-sys.installed:
		if got, _ := os.ReadFile(p); string(got) != "e2e stand-in for the 0.14.1 deb" {
			t.Fatalf("staged package: %q", got)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("installer never started")
	}
	show := waitState(job, "finished", "failed", "refused")
	t.Logf("client.update job:\n%s", show)
	if !strings.Contains(show, "state finished") || !strings.Contains(show, "updated from 0.14.0 to 0.14.1") {
		t.Fatalf("client.update:\n%s", show)
	}
	if i, _ := update.LoadInstalled(x.Dir); i == nil || i.Version != "0.14.1" {
		t.Fatalf("installed after confirmation: %+v", i)
	}
	if out := e.run("mmp-admin", "device", "show", "--config", e.cfg, deviceID); !strings.Contains(out, "0.14.1") {
		t.Fatalf("device show after the update:\n%s", out)
	}
}
