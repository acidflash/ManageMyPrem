// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package update

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestLinuxArmDisarm (N391): Arm starts mmp-watchdog.timer, Disarm stops it without waiting (it runs inside the
// service the timer started).
func TestLinuxArmDisarm(t *testing.T) {
	var calls []string
	l := &Linux{Pkg: "rpm", Systemctl: func(a ...string) error { calls = append(calls, strings.Join(a, " ")); return nil }}
	if err := l.Arm(l.WatchdogPath("/var/lib/mmp-executor")); err != nil {
		t.Fatal(err)
	}
	if err := l.Disarm(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, "; ") != "start mmp-watchdog.timer; stop --no-block mmp-watchdog.timer" {
		t.Fatalf("systemctl calls: %q", calls)
	}
}

func readPkg(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestLinuxWatchdogPathAndLabel (N391): the watchdog copy is outside the state directory, under /usr/lib/mmp where
// the rpm's SELinux file-context rule (bin_t) matches it, and the units and scripts agree on that path: the
// watchdog unit runs it, the executor unit may write its directory under ProtectSystem=strict, postinst creates
// that directory, moves a copy left at the old path there and labels it, starts the timer before the executor
// restarts, and prerm removes the directory only on removal.
func TestLinuxWatchdogPathAndLabel(t *testing.T) {
	l := &Linux{}
	wd := l.WatchdogPath("/var/lib/mmp-executor")
	dir := filepath.Dir(wd)
	if wd != LinuxWatchdog || strings.HasPrefix(wd, "/var/") || filepath.Base(wd) != "mmp-watchdog" {
		t.Fatalf("watchdog path %s", wd)
	}
	post := readPkg(t, "postinst.sh")
	m := regexp.MustCompile(`semanage fcontext -a -t bin_t '([^']+)'`).FindStringSubmatch(post)
	if m == nil {
		t.Fatal("postinst: no bin_t file-context rule")
	}
	rule := regexp.MustCompile("^" + m[1] + "$")
	for _, p := range []string{wd, dir, wd + ".tmp"} {
		if !rule.MatchString(p) {
			t.Errorf("%s not covered by the bin_t rule %s", p, m[1])
		}
	}
	unit := readPkg(t, "mmp-watchdog.service")
	if !strings.Contains(unit, "ExecCondition=/usr/bin/test -x "+wd+"\n") || !strings.Contains(unit, "ExecStart="+wd+" watchdog --state /var/lib/mmp-executor\n") {
		t.Errorf("mmp-watchdog.service doesn't run %s:\n%s", wd, unit)
	}
	if strings.Contains(unit, "/var/lib/mmp-executor/rollback") {
		t.Error("mmp-watchdog.service still runs the copy in the state directory")
	}
	ex := readPkg(t, "mmp-executor.service")
	rw := regexp.MustCompile(`(?m)^ReadWritePaths=(.*)$`).FindStringSubmatch(ex)
	if rw == nil || !strings.Contains(" "+rw[1]+" ", " -"+dir+" ") || !strings.Contains(ex, "ProtectSystem=strict") {
		t.Errorf("mmp-executor.service can't write %s: %v", dir, rw)
	}
	if !regexp.MustCompile(`ExecStartPre=\+.*mkdir -p -m 0700 ` + regexp.QuoteMeta(dir)).MatchString(ex) {
		t.Errorf("mmp-executor.service doesn't create %s before the sandbox", dir)
	}
	old := "/var/lib/mmp-executor/" + RollbackDir + "/mmp-watchdog"
	iMk, iMv, iLabel := strings.Index(post, "install -d -m 0700 "+dir), strings.Index(post, "mv -f "+old+" "+wd), strings.Index(post, "restorecon -R /usr/lib/mmp")
	if iMk < 0 || iMv < iMk || iLabel < iMv {
		t.Errorf("postinst: create %s, move the old copy, then label (%d %d %d)", dir, iMk, iMv, iLabel)
	}
	// The timer is started before the services restart: the new executor's confirmation stops it and must come last.
	if iT, iR := strings.Index(post, "systemctl start mmp-watchdog.timer"), strings.Index(post, "systemctl restart mmp-egress.service mmp-executor.service"); iT < 0 || iR < iT {
		t.Errorf("postinst: start the timer before restarting the executor (%d %d)", iT, iR)
	}
	pre := readPkg(t, "prerm.sh")
	rm := strings.Index(pre, "rm -rf "+dir)
	if rm < 0 || rm < strings.Index(pre, "remove|purge|0)") || rm > strings.Index(pre, "esac") {
		t.Error("prerm doesn't remove the watchdog directory on removal")
	}
}
