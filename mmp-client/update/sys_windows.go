// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Windows installs MSI packages. msiexec runs as a detached process outside the executor's process tree and job
// (it stops MMPExecutor and starts it again); the watchdog is a SYSTEM scheduled task that runs every minute while an
// update is armed (LLD Client 8.9 steps 4–6).
type Windows struct {
	LogDir string // msiexec logs
}

// TaskName is the watchdog's scheduled task.
const TaskName = `\MMP\Watchdog`

func (w *Windows) Ext() string { return "msi" }

// WatchdogPath is rollback\mmp-watchdog.exe in the executor's state directory (unchanged by N391).
func (w *Windows) WatchdogPath(stateDir string) string {
	return filepath.Join(stateDir, RollbackDir, "mmp-watchdog.exe")
}

func (w *Windows) msiArgs(pkg string) []string {
	return []string{"/i", pkg, "/qn", "/norestart", "/l*v", filepath.Join(w.LogDir, "msiexec-"+strings.TrimSuffix(filepath.Base(pkg), ".msi")+".log")}
}

func (w *Windows) Install(pkg string) error {
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe"), w.msiArgs(pkg)...)
	// DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000008 | 0x00000200 | 0x01000000}
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}

func (w *Windows) Reinstall(pkg string) error {
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe"), w.msiArgs(pkg)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("msiexec: %v: %s", err, out)
	}
	return nil
}

func (w *Windows) Arm(watchdog string) error {
	tr := `"` + watchdog + `" watchdog`
	out, err := exec.Command("schtasks.exe", "/Create", "/TN", TaskName, "/RU", "SYSTEM", "/SC", "MINUTE", "/MO", "1", "/RL", "HIGHEST",
		"/F", "/TR", tr).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Create: %v: %s", err, out)
	}
	return nil
}

func (w *Windows) Disarm() error {
	out, err := exec.Command("schtasks.exe", "/Query", "/TN", TaskName).CombinedOutput()
	if err != nil {
		return nil // no task
	}
	_ = out
	if out, err := exec.Command("schtasks.exe", "/Delete", "/TN", TaskName, "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks /Delete: %v: %s", err, out)
	}
	return nil
}
