// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package clientupdate is the client.update built-in (LLD Client 8.9, HLD 3.9; Common 5.4, D24): fetch the package
// the catalog-signed manifest names (Linux through mmp-egress, Windows from the agent with provide_artifact), check
// its hash and the minimum security version, keep the installed package and a copy of this executor as the
// watchdog, arm the watchdog, then start the installer. The RESULT is written once the update is confirmed by the
// new executor, rolled back or failed (package update).
package clientupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"mmp/client/actions"
	"mmp/client/update"
	"mmp/common/artifact"
	"mmp/common/payload"
)

// DefaultCheckinS is how long the new version has to confirm before the watchdog acts (checkin_timeout_s of
// SETTINGS, which aren't delivered yet).
const DefaultCheckinS = 900

// Fetcher puts the job's package in the executor's staging directory and returns its path (verified against sum).
type Fetcher interface {
	Fetch(ctx context.Context, jobID, url, sum string, spec *payload.ArtifactSpec) (string, error)
}

// Action is client.update.
type Action struct {
	Dir             string // the executor's state directory
	Sys             update.System
	Fetch           Fetcher
	Version         string
	SecurityVersion int64
	MinSec          func() int64 // POLICY.min_client_security_version
	Self            func() (string, error)
	CheckinS        int64
	Now             func() int64
}

func (a *Action) Declaration() actions.Declaration {
	return actions.Declaration{Params: map[string]payload.ParamSpec{}, Reboot: "never", Network: "artifact", Format: "text"}
}

func failed(format string, args ...any) actions.Outcome {
	return actions.Outcome{Failed: true, Exit: 1, Detail: fmt.Sprintf(format, args...)}
}

// SHA256File hashes a file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (a *Action) Run(ctx context.Context, req actions.Request) actions.Outcome {
	t := req.Task
	if t == nil || t.ClientTarget == nil {
		return failed("client.update without client_target")
	}
	url, err := artifact.ContentURL(t.Artifact)
	if err != nil {
		return failed("%v", err)
	}
	sum, _ := artifact.SHA256(t.Artifact)
	// Step 2: never below the minimum (authorization checked it too, at intake and start).
	min := a.MinSec()
	if t.ClientTarget.SecurityVersion < min {
		return failed("target security version %d below the minimum %d (E_TASK_INVALID)", t.ClientTarget.SecurityVersion, min)
	}
	if t.ClientTarget.Version == a.Version {
		return actions.Outcome{Stdout: fmt.Sprintf("already at %s\n", a.Version)}
	}
	// Step 1: the package, verified on the executor's own copy.
	pkg, err := a.Fetch.Fetch(ctx, req.JobID, url, sum, t.Artifact)
	if err != nil {
		return failed("artifact: %v", err)
	}
	if got, err := SHA256File(pkg); err != nil || got != sum {
		return failed("artifact: staged package sha256 %s, manifest %s (%v)", got, sum, err)
	}
	// Step 3: the installed package and this executor (the watchdog) go to rollback/.
	inst, err := update.LoadInstalled(a.Dir)
	if err != nil {
		return failed("installed package record: %v", err)
	}
	if inst == nil {
		// Backlog N237: without the package this client was installed from there is nothing to roll back to.
		return failed("no installed package kept in %s (install from a package first): no rollback, so no update", filepath.Join(a.Dir, update.PackagesDir))
	}
	rd := filepath.Join(a.Dir, update.RollbackDir)
	if err := os.MkdirAll(rd, 0o700); err != nil {
		return failed("%v", err)
	}
	rb := filepath.Join(rd, "previous."+a.Sys.Ext())
	if err := update.CopyFile(filepath.Join(a.Dir, update.PackagesDir, inst.File), rb); err != nil {
		return failed("keep the rollback package: %v", err)
	}
	self, err := a.Self()
	if err != nil {
		return failed("%v", err)
	}
	// Linux: under /usr/lib/mmp, where SELinux lets systemd execute it (N391); Windows: in rollback/.
	wd := a.Sys.WatchdogPath(a.Dir)
	if err := os.MkdirAll(filepath.Dir(wd), 0o700); err != nil {
		return failed("keep the watchdog: %v", err)
	}
	if err := update.CopyFile(self, wd); err != nil {
		return failed("keep the watchdog: %v", err)
	}
	checkin := a.CheckinS
	if checkin <= 0 {
		checkin = DefaultCheckinS
	}
	now := a.Now()
	st := &update.State{Phase: update.Armed, JobID: req.JobID, From: a.Version, To: t.ClientTarget.Version, ToSec: t.ClientTarget.SecurityVersion,
		Deadline: now + checkin, Package: pkg, Rollback: rb, RollbackVer: inst.Version, RollbackSec: inst.Sec, MinSec: min, UpdatedAt: now}
	// Step 4: the watchdog is armed and the state committed before anything is installed.
	if err := update.Save(a.Dir, st); err != nil {
		return failed("%v", err)
	}
	if err := a.Sys.Arm(wd); err != nil {
		os.Remove(filepath.Join(a.Dir, update.StateFile))
		return failed("arm the watchdog: %v", err)
	}
	// Step 5: the installer, outside the executor.
	if err := a.Sys.Install(pkg); err != nil {
		os.Remove(filepath.Join(a.Dir, update.StateFile))
		a.Sys.Disarm()
		return failed("start the installer: %v", err)
	}
	return actions.Outcome{Pending: true}
}

// Outcome is the job's final outcome once the update is over (Waiter): confirmed by the new version (finished),
// rolled back or failed (failed, the watchdog's note on stderr).
func (a *Action) Outcome(jobID string) (actions.Outcome, bool) {
	s, err := update.Load(a.Dir)
	if err != nil {
		return failed("update state: %v", err), true
	}
	if s == nil || s.JobID != jobID {
		return failed("update state lost"), true
	}
	switch s.Phase {
	case update.Confirmed:
		if a.Version != s.To {
			return actions.Outcome{}, false // confirmed by the new executor; it writes the RESULT
		}
		return actions.Outcome{Stdout: fmt.Sprintf("updated from %s to %s\n", s.From, s.To)}, true
	case update.RolledBack, update.UpdateFailed:
		return failed("%s", s.Note), true
	}
	return actions.Outcome{}, false
}
