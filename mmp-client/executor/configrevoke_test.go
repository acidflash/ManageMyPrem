// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"mmp/client/executor/store"
	"mmp/common/devtrust"
	"mmp/common/payload"
)

// A REVOCATION of a CONFIG_ITEM's digest takes the item out of use at once, and a later CATALOG that still lists
// it doesn't bring it back.
func TestConfigItemRevoked(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.a", "true", "text", 30))
	eg, egd := r.configItem("egress_rules", "lab.egress", `{"internal_repos":[{"host":"mmp.example.test","cidrs":["192.168.77.0/24"],"ports":[443]}]}`)
	lf, lfd := r.configItem("log_filters", "lab.logs", logFilters)
	for _, e := range [][]byte{eg, lf} {
		if resp := r.install(e); !resp.Installed {
			t.Fatalf("config item: %+v", resp)
		}
	}
	cat, _ := r.keys.Catalog(2, time.Now().Unix()-10, []string{ds[0], egd, lfd})
	if resp := r.install(cat); !resp.Installed {
		t.Fatalf("catalog 2: %+v", resp)
	}
	if d, _, _ := store.ActiveConfig(r.x.Store.DB, "egress_rules"); len(d) != 1 {
		t.Fatalf("egress rules before the revocation: %v", d)
	}
	rev, _ := r.revoke(payload.Revocation{RevocationSeq: 1, Items: []payload.RevItem{{Kind: "config_digest", Ref: egd}}})
	if resp := r.install(rev); !resp.Installed {
		t.Fatalf("revocation: %+v", resp)
	}
	if d, _, _ := store.ActiveConfig(r.x.Store.DB, "egress_rules"); len(d) != 0 {
		t.Fatalf("revoked egress rules still active: %v", d)
	}
	if d, _, _ := store.ActiveConfig(r.x.Store.DB, "log_filters"); len(d) != 1 || d[0] != lfd {
		t.Fatalf("the log filter went too: %v", d)
	}
	cat3, _ := r.keys.Catalog(3, time.Now().Unix()-5, []string{ds[0], egd, lfd})
	r.install(cat3)
	if d, _, _ := store.ActiveConfig(r.x.Store.DB, "egress_rules"); len(d) != 0 {
		t.Fatalf("a later catalog brought the revoked egress rules back: %v", d)
	}
}

// provide_artifact reads only a regular file: a FIFO with no writer would block the IPC server, a symlink could
// point anywhere the executor can read.
func TestCopyLimitedRefusesSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { done <- copyLimited(fifo, filepath.Join(dir, "out1"), 1<<20) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("copied from a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("copyLimited blocked on a FIFO")
	}
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("key"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(secret, link)
	if err := copyLimited(link, filepath.Join(dir, "out2"), 1<<20); err == nil {
		t.Fatal("followed a symlink")
	}
	if err := copyLimited(secret, filepath.Join(dir, "out3"), 1<<20); err != nil {
		t.Fatalf("regular file: %v", err)
	}
	if err := copyLimited(secret, filepath.Join(dir, "out4"), 2); err == nil {
		t.Fatal("size limit")
	}
}

// A newer BASELINE that forbids what the held SETTINGS select takes them out of use at once (log filter, update
// source), without new SETTINGS from the server.
func TestSettingsUnderNewBaseline(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.a", "true", "text", 30))
	lf, lfd := r.configItem("log_filters", "lab.logs", logFilters)
	if resp := r.install(lf); !resp.Installed {
		t.Fatalf("config item: %+v", resp)
	}
	cat, _ := r.keys.Catalog(2, time.Now().Unix()-10, []string{ds[0], lfd})
	if resp := r.install(cat); !resp.Installed {
		t.Fatalf("catalog 2: %+v", resp)
	}
	cls := devtrust.DefaultClass()
	cls.AllowedUpdateSources = append(cls.AllowedUpdateSources, "mmp")
	bl, _ := r.keys.Baseline(2, time.Now().Unix()-8, map[string]payload.ClassBaseline{"lab": cls})
	if resp := r.install(bl); !resp.Installed {
		t.Fatalf("baseline 2: %+v", resp)
	}
	if got := r.settings(payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"always"}, LogFilterSet: lfd, ScanIntervalS: 3600, UpdateSource: "mmp"}); !got.Installed {
		t.Fatalf("settings 1: %+v", got)
	}
	if s, _ := store.ValidSettings(r.x.Store.DB); s == nil || r.x.UpdateSource() != "mmp" {
		t.Fatalf("valid settings not in use: %+v %s", s, r.x.UpdateSource())
	}
	// Baseline 3: the log filter set and the update source are no longer allowed.
	cls3 := devtrust.DefaultClass()
	cls3.AllowedLogFilterSets = []string{"sha256:" + strings.Repeat("0", 64)}
	bl3, _ := r.keys.Baseline(3, time.Now().Unix()-5, map[string]payload.ClassBaseline{"lab": cls3})
	if resp := r.install(bl3); !resp.Installed {
		t.Fatalf("baseline 3: %+v", resp)
	}
	if s, _ := store.ValidSettings(r.x.Store.DB); s != nil {
		t.Fatalf("settings forbidden by the new baseline still in use: %+v", s)
	}
	if u := r.x.UpdateSource(); u != "respect" {
		t.Fatalf("update source %q after the baseline forbade it", u)
	}
	if v, _ := r.x.Versions(); v.Settings != 1 {
		t.Fatalf("held settings version %d: the envelope stays held", v.Settings)
	}
}
