// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Linux installs deb or rpm packages. The install runs as a transient systemd unit, so it survives the executor's
// restart (LLD Client 8.9 step 5). The watchdog is mmp-watchdog.service, run every minute by the packaged
// mmp-watchdog.timer: Arm starts the timer, Disarm stops it (N391). The timer is enabled, so it starts at every boot
// and a watchdog run with nothing to do stops it again: an update interrupted by a reboot stays covered.
type Linux struct {
	Pkg string // deb or rpm; empty: dpkg if present, else rpm
	// Systemctl runs systemctl (tests replace it); nil: /usr/bin/systemctl.
	Systemctl func(args ...string) error
}

// LinuxWatchdog is the watchdog copy on Linux (N391). It lives under /usr/lib/mmp, so the rpm's SELinux rule
// "/usr/lib/mmp(/.*)?" gives it bin_t and systemd may execute it; in the state directory it got var_lib_t and the
// unit failed with 203/EXEC under enforcing. The packages don't own rollback/: an upgrade or the watchdog's own
// rollback (rpm -U, dpkg -i) leaves it in place, and only a removal deletes it (prerm). The executor writes it
// through ReadWritePaths= in mmp-executor.service.
const LinuxWatchdog = "/usr/lib/mmp/rollback/mmp-watchdog"

// WatchdogTimer is the unit Arm and Disarm start and stop.
const WatchdogTimer = "mmp-watchdog.timer"

func (l *Linux) WatchdogPath(string) string { return LinuxWatchdog }

func (l *Linux) systemctl(args ...string) error {
	if l.Systemctl != nil {
		return l.Systemctl(args...)
	}
	out, err := exec.Command("/usr/bin/systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %v: %v: %s", args, err, out)
	}
	return nil
}

// Detect picks deb or rpm by the package manager present.
func Detect() *Linux {
	if _, err := exec.LookPath("dpkg"); err == nil {
		return &Linux{Pkg: "deb"}
	}
	return &Linux{Pkg: "rpm"}
}

func (l *Linux) Ext() string { return l.Pkg }

func (l *Linux) cmd(pkg string) []string {
	if l.Pkg == "deb" {
		return []string{"/usr/bin/dpkg", "-i", "--force-confold", pkg}
	}
	return []string{"/usr/bin/rpm", "-U", "--replacepkgs", "--oldpackage", pkg}
}

func (l *Linux) Install(pkg string) error {
	args := append([]string{"--unit", "mmp-update-" + filepath.Base(filepath.Dir(pkg)) + "-" + randSuffix(), "--collect", "--no-block",
		"--property=KillMode=process"}, l.cmd(pkg)...)
	out, err := exec.Command("/usr/bin/systemd-run", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, out)
	}
	return nil
}

func (l *Linux) Reinstall(pkg string) error {
	c := l.cmd(pkg)
	out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", c[0], err, out)
	}
	return nil
}

// Arm starts the timer (and waits for it: an update whose watchdog can't be armed isn't installed).
func (l *Linux) Arm(string) error { return l.systemctl("start", WatchdogTimer) }

// Disarm stops the timer without waiting: the watchdog disarms from inside the service the timer started.
func (l *Linux) Disarm() error { return l.systemctl("stop", "--no-block", WatchdogTimer) }

func randSuffix() string {
	b := make([]byte, 4)
	f, err := os.Open("/dev/urandom")
	if err == nil {
		f.Read(b)
		f.Close()
	}
	return fmt.Sprintf("%x", b)
}
