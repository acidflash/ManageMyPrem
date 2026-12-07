// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package update is the client's self-update state and its watchdog (LLD Client 8.9, HLD 3.9, R44, R137). The
// executor's client.update action arms an update (step 3–5); the watchdog, a copy of the previous executor binary
// run by a systemd timer or a SYSTEM scheduled task, either sees it confirmed or, after the deadline, reinstalls the
// previous package (when that one still meets the minimum security version) or leaves the device in "update
// failed" (step 6). The state is one JSON file in the executor's state directory, so the watchdog needs neither the
// database nor the new binary.
package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Phases of an update.
const (
	Armed        = "armed"         // installer launched, new version not confirmed yet
	Confirmed    = "confirmed"     // the new version runs and talked to the agent (step 6, first branch)
	RollingBack  = "rolling_back"  // the watchdog is reinstalling the previous package
	RolledBack   = "rolled_back"   // the previous package is back (step 6, second branch)
	UpdateFailed = "update_failed" // no rollback below the minimum: privileged jobs refused (step 6, third branch)
)

// File names in the state directory.
const (
	StateFile     = "update.json"
	PackagesDir   = "packages" // installed.<ext> + installed.json: the package the client was installed from
	RollbackDir   = "rollback" // the previous package (and on Windows the watchdog, a copy of the previous executor)
	InstalledInfo = "installed.json"
)

// State is update.json.
type State struct {
	Phase    string `json:"phase"`
	JobID    string `json:"job_id"`
	From     string `json:"from_version"`
	To       string `json:"to_version"`
	ToSec    int64  `json:"to_security_version"`
	Deadline int64  `json:"deadline"`
	// Package is the staged new package; Rollback the previous one (empty: none kept).
	Package     string `json:"package"`
	Rollback    string `json:"rollback_package,omitempty"`
	RollbackVer string `json:"rollback_version,omitempty"`
	RollbackSec int64  `json:"rollback_security_version"`
	MinSec      int64  `json:"min_security_version"`
	Note        string `json:"note,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

// Final reports whether the update is over (nothing left for the watchdog).
func (s *State) Final() bool { return s.Phase != Armed && s.Phase != RollingBack }

// Load reads update.json; nil, nil when there is none.
func Load(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("update: %s: %w", StateFile, err)
	}
	return &s, nil
}

// Save writes update.json atomically (temp file, fsync, rename).
func Save(dir string, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, StateFile), b)
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Installed is packages/installed.json: the package the running client came from.
type Installed struct {
	File    string `json:"file"` // base name in packages/
	Version string `json:"version"`
	Sec     int64  `json:"security_version"`
	SHA256  string `json:"sha256,omitempty"`
}

// LoadInstalled reads packages/installed.json; nil, nil when the client wasn't installed from a kept package.
func LoadInstalled(dir string) (*Installed, error) {
	b, err := os.ReadFile(filepath.Join(dir, PackagesDir, InstalledInfo))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var i Installed
	if err := json.Unmarshal(b, &i); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, PackagesDir, i.File)); err != nil {
		return nil, nil // the record without its file: nothing to roll back to
	}
	return &i, nil
}

// KeepInstalled copies pkg into packages/ as installed.<ext> and records it (the installers do this at install time,
// the executor when an update is confirmed).
func KeepInstalled(dir, pkg, ext, version string, sec int64, sum string) error {
	pd := filepath.Join(dir, PackagesDir)
	if err := os.MkdirAll(pd, 0o700); err != nil {
		return err
	}
	name := "installed." + ext
	if err := CopyFile(pkg, filepath.Join(pd, name)); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(Installed{File: name, Version: version, Sec: sec, SHA256: sum}, "", "  ")
	return writeFile(filepath.Join(pd, InstalledInfo), b)
}

// CopyFile copies src to dst (0600 for packages, 0700 for the watchdog binary), fsynced, through a temp file.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	mode := os.FileMode(0o600)
	if filepath.Ext(dst) == ".exe" || filepath.Base(dst) == "mmp-watchdog" {
		mode = 0o700
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// System is the OS side of an update.
type System interface {
	// Ext is the package type: deb, rpm or msi.
	Ext() string
	// Install starts the installer for pkg so that it outlives the executor (the installer stops and restarts it).
	Install(pkg string) error
	// Reinstall installs pkg and waits for it (the watchdog's rollback); an older version than the installed one
	// must be accepted.
	Reinstall(pkg string) error
	// WatchdogPath is where client.update keeps the copy of the running executor that serves as the watchdog
	// (Windows: rollback\mmp-watchdog.exe in the state directory; Linux: LinuxWatchdog, N391).
	WatchdogPath(stateDir string) string
	// Arm makes the watchdog run until Disarm (Windows: the scheduled task; Linux: mmp-watchdog.timer).
	Arm(watchdog string) error
	Disarm() error
}

// disarm stops the watchdog once there is nothing left for it, then looks at update.json again: an update armed
// between this run's Load and its Disarm is armed again, so it never runs unguarded.
func disarm(dir string, sys System) error {
	err := sys.Disarm()
	if s, lerr := Load(dir); lerr == nil && s != nil && !s.Final() {
		return sys.Arm(sys.WatchdogPath(dir))
	}
	return err
}

// Watchdog is one watchdog run (step 6) at time now. It returns what it did, for the log.
func Watchdog(dir string, sys System, now int64) (string, error) {
	s, err := Load(dir)
	if err != nil {
		return "", err
	}
	if s == nil {
		return "no update", disarm(dir, sys)
	}
	if s.Final() {
		return "update " + s.Phase, disarm(dir, sys)
	}
	if s.Phase == Armed && now < s.Deadline {
		return fmt.Sprintf("waiting for %s to confirm (%d s left)", s.To, s.Deadline-now), nil
	}
	// Deadline passed without confirmation (or a rollback interrupted by a crash or reboot: retried).
	if s.Rollback != "" && s.RollbackSec >= s.MinSec {
		if _, err := os.Stat(s.Rollback); err == nil {
			s.Phase, s.Note, s.UpdatedAt = RollingBack, fmt.Sprintf("%s didn't confirm by the deadline: reinstalling %s", s.To, s.RollbackVer), now
			if err := Save(dir, s); err != nil {
				return "", err
			}
			if err := sys.Reinstall(s.Rollback); err != nil {
				s.Note = "rollback failed: " + err.Error()
				Save(dir, s)
				return "", fmt.Errorf("update: reinstall %s: %w", s.Rollback, err)
			}
			// The previous package is the installed one again (the next update keeps it for its rollback).
			if err := KeepInstalled(dir, s.Rollback, sys.Ext(), s.RollbackVer, s.RollbackSec, ""); err != nil {
				return "", err
			}
			s.Phase, s.Note, s.UpdatedAt = RolledBack, fmt.Sprintf("%s didn't confirm; rolled back to %s", s.To, s.RollbackVer), now
			if err := Save(dir, s); err != nil {
				return "", err
			}
			return s.Note, disarm(dir, sys)
		}
	}
	why := "no previous package kept"
	if s.Rollback != "" {
		why = fmt.Sprintf("previous version %s has security version %d, below the minimum %d", s.RollbackVer, s.RollbackSec, s.MinSec)
	}
	s.Phase, s.Note, s.UpdatedAt = UpdateFailed, fmt.Sprintf("%s didn't confirm and there is no rollback (%s): update failed", s.To, why), now
	if err := Save(dir, s); err != nil {
		return "", err
	}
	return s.Note, disarm(dir, sys)
}

// Confirm is step 6's first branch, run by the executor when it runs version and has had an IPC round trip with
// the agent: an armed update to that version becomes confirmed, the new package is kept as the installed one and the
// watchdog is disarmed. It reports whether it confirmed anything; a failed disarm is reported with ok true (the
// update is confirmed all the same, and the watchdog disarms itself on its next run).
func Confirm(dir, version string, sys System, now int64) (bool, error) {
	s, err := Load(dir)
	if err != nil || s == nil || s.Phase != Armed || s.To != version {
		return false, err
	}
	if s.Package != "" {
		if err := KeepInstalled(dir, s.Package, sys.Ext(), s.To, s.ToSec, ""); err != nil {
			return false, err
		}
	}
	s.Phase, s.Note, s.UpdatedAt = Confirmed, "", now
	if err := Save(dir, s); err != nil {
		return false, err
	}
	return true, sys.Disarm()
}

// Failed reports whether the device is in "update failed" (LLD Client 8.9 step 6; Common 8.1 D10).
func Failed(dir string) bool {
	s, _ := Load(dir)
	return s != nil && s.Phase == UpdateFailed
}
