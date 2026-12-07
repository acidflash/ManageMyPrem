// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeSys struct {
	reinstalled []string
	failReinst  bool
	armed       bool
	armedWith   string
	onDisarm    func() // runs inside Disarm (the race of TestWatchdogDisarmRace)
}

func (f *fakeSys) Ext() string                    { return "deb" }
func (f *fakeSys) Install(string) error           { return nil }
func (f *fakeSys) WatchdogPath(dir string) string { return filepath.Join(dir, "wd", "mmp-watchdog") }
func (f *fakeSys) Arm(w string) error             { f.armed, f.armedWith = true, w; return nil }
func (f *fakeSys) Disarm() error {
	f.armed = false
	if f.onDisarm != nil {
		f.onDisarm()
	}
	return nil
}
func (f *fakeSys) Reinstall(p string) error {
	if f.failReinst {
		return errors.New("dpkg failed")
	}
	f.reinstalled = append(f.reinstalled, p)
	return nil
}

func armed(t *testing.T, dir string, rollbackSec, minSec int64, keep bool) *State {
	rb := ""
	if keep {
		rb = filepath.Join(dir, RollbackDir, "previous.deb")
		os.MkdirAll(filepath.Dir(rb), 0o700)
		os.WriteFile(rb, []byte("old"), 0o600)
	}
	pkg := filepath.Join(dir, "staging.deb")
	os.WriteFile(pkg, []byte("new"), 0o600)
	s := &State{Phase: Armed, JobID: "j", From: "0.7.0", To: "0.7.1", ToSec: 2, Deadline: 1000, Package: pkg, Rollback: rb,
		RollbackVer: "0.7.0", RollbackSec: rollbackSec, MinSec: minSec}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestWatchdog: before the deadline nothing; confirmed → disarmed, the new package kept; not confirmed → rollback
// to a previous version that meets the minimum; below the minimum or no previous package → update failed, never a
// downgrade (LLD Client 8.9 step 6, HLD 3.9, T26).
func TestWatchdog(t *testing.T) {
	dir := t.TempDir()
	sys := &fakeSys{armed: true}
	armed(t, dir, 1, 1, true)
	if _, err := Watchdog(dir, sys, 999); err != nil || !sys.armed || len(sys.reinstalled) != 0 {
		t.Fatalf("before the deadline: %v %+v", err, sys)
	}
	if ok, err := Confirm(dir, "0.7.0", sys, 500); ok || err != nil {
		t.Fatal("confirmed by the old version")
	}
	if ok, err := Confirm(dir, "0.7.1", sys, 500); !ok || err != nil || sys.armed {
		t.Fatalf("confirm: %v %v", ok, err)
	}
	if i, _ := LoadInstalled(dir); i == nil || i.Version != "0.7.1" || i.Sec != 2 {
		t.Fatalf("installed after confirm: %+v", i)
	}
	if note, _ := Watchdog(dir, sys, 2000); note != "update confirmed" || len(sys.reinstalled) != 0 {
		t.Fatalf("after confirm: %s", note)
	}

	dir = t.TempDir()
	sys = &fakeSys{armed: true}
	s := armed(t, dir, 1, 1, true)
	if _, err := Watchdog(dir, sys, 1000); err != nil || len(sys.reinstalled) != 1 || sys.reinstalled[0] != s.Rollback || sys.armed {
		t.Fatalf("rollback: %v %+v", err, sys)
	}
	if st, _ := Load(dir); st.Phase != RolledBack || Failed(dir) {
		t.Fatalf("after rollback: %+v", st)
	}

	for _, c := range []struct {
		name string
		sec  int64
		keep bool
	}{{"below the minimum", 1, true}, {"no previous package", 5, false}} {
		dir = t.TempDir()
		sys = &fakeSys{armed: true}
		armed(t, dir, c.sec, 2, c.keep)
		if _, err := Watchdog(dir, sys, 1001); err != nil || len(sys.reinstalled) != 0 || !Failed(dir) || sys.armed {
			t.Fatalf("%s: %v %+v", c.name, err, sys)
		}
	}

	// A rollback that fails stays rolling_back and is retried by the next run (a crash or reboot mid-rollback too).
	dir = t.TempDir()
	sys = &fakeSys{armed: true, failReinst: true}
	armed(t, dir, 1, 1, true)
	if _, err := Watchdog(dir, sys, 1000); err == nil {
		t.Fatal("failed reinstall not reported")
	}
	if st, _ := Load(dir); st.Phase != RollingBack || !sys.armed {
		t.Fatalf("after a failed reinstall: %+v", st)
	}
	sys.failReinst = false
	if _, err := Watchdog(dir, sys, 1060); err != nil || len(sys.reinstalled) != 1 {
		t.Fatalf("retry: %v %+v", err, sys)
	}
	if st, _ := Load(dir); st.Phase != RolledBack {
		t.Fatalf("after the retry: %+v", st)
	}
}

// TestWatchdogDisarmRace (N391): a run that found nothing to do disarms, but an update armed meanwhile (its
// update.json saved and the timer started between this run's Load and its Disarm) is armed again.
func TestWatchdogDisarmRace(t *testing.T) {
	dir := t.TempDir()
	sys := &fakeSys{armed: true}
	sys.onDisarm = func() { sys.onDisarm = nil; armed(t, dir, 1, 1, true) }
	note, err := Watchdog(dir, sys, 10)
	if err != nil || note != "no update" || !sys.armed || sys.armedWith != sys.WatchdogPath(dir) {
		t.Fatalf("race: %q %v %+v", note, err, sys)
	}
	// Without an update in between it stays disarmed.
	dir = t.TempDir()
	sys = &fakeSys{armed: true}
	if note, err := Watchdog(dir, sys, 10); err != nil || note != "no update" || sys.armed {
		t.Fatalf("no update: %q %v %+v", note, err, sys)
	}
}
