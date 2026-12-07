// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

// mmp-executor (LLD Client 1, 5), slice 1, Linux:
//
//	mmp-executor run  [--trust /etc/mmp/trust.json] [--state /var/lib/mmp-executor] [--socket /run/mmp/executor.sock] [--agent-user mmp-agent]
//	mmp-executor key  [--trust …] [--state …]      prints the executor key {key_id, alg, pub}, creating it at first use
//	mmp-executor sandbox-run --profile unprivileged -- <command>   (the unit's ExecStart wrapper, 6.1)
//	mmp-executor fetch --url U --out F --proxy-file P --trust T --allow PREFIX... --max-bytes N   (the download unit, 8.9)
//	mmp-executor watchdog [--state …]               (the update watchdog, run from /usr/lib/mmp/rollback by mmp-watchdog.timer, 8.9)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"mmp/client/actions/reboot"
	"mmp/client/executor"
	"mmp/client/executor/collect"
	"mmp/client/executor/ipcsrv"
	"mmp/client/executor/jobs"
	"mmp/client/executor/sign"
	"mmp/client/fetch"
	"mmp/client/run/linux"
	"mmp/client/trust"
	"mmp/client/update"
	"mmp/common/payload"
)

func main() {
	// 5.1 step 0: not dumpable, before anything else (R161).
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	if len(os.Args) > 1 && os.Args[1] == "sandbox-run" {
		linux.SandboxRun(os.Args[2:])
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mmp-executor run|key|sandbox-run")
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "fetch":
		os.Exit(fetchCmd(os.Args[2:]))
	case "watchdog":
		os.Exit(watchdog(os.Args[2:]))
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	trustPath := fs.String("trust", "/etc/mmp/trust.json", "trust file")
	state := fs.String("state", "/var/lib/mmp-executor", "state directory")
	socket := fs.String("socket", "/run/mmp/executor.sock", "IPC socket")
	agentUser := fs.String("agent-user", "mmp-agent", "the only account allowed on the IPC socket")
	fs.Parse(os.Args[2:])
	logger := log.New(os.Stderr, "mmp-executor: ", log.LstdFlags|log.LUTC)
	tf, err := trust.Load(*trustPath)
	if err != nil {
		logger.Fatal(err)
	}
	keyPath := filepath.Join(*state, "executor.key")
	switch cmd {
	case "key":
		if err := os.MkdirAll(*state, 0o700); err != nil {
			logger.Fatal(err)
		}
		k, err := sign.LoadOrCreate(keyPath, tf.InstallationID)
		if err != nil {
			logger.Fatal(err)
		}
		b, _ := json.MarshalIndent(k.Public(), "", "  ")
		fmt.Println(string(b))
		return
	case "run":
	default:
		logger.Fatalf("unknown command %s", cmd)
	}
	if executor.Broken == "1" {
		logger.Fatalf("executor %s is a deliberately broken LAB build: stopping (the update watchdog rolls it back)", executor.Version)
	}
	u, err := user.Lookup(*agentUser)
	if err != nil {
		logger.Fatalf("agent account: %v", err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	x, err := executor.New(*state, keyPath, tf, &linux.Systemd{}, logger)
	if err != nil {
		// 5.1 step 1: fail closed on a corrupt state (W_STATE_CORRUPT); systemd restarts us, nothing runs.
		logger.Fatal(err)
	}
	x.Jobs.Actions = map[string]jobs.Action{ // built-ins (LLD Client 8)
		"system.reboot": &reboot.Action{OS: reboot.Systemd{}, Boot: x.Boot, Settings: x.RebootSettings, // 8.8
			Services: func() []payload.ServiceActive {
				return collect.ServiceStates(x.RequiredServices(collect.DefaultServices))
			}},
	}
	// client.update (8.9): the package comes through mmp-egress (artifact mode) in a download unit.
	x.Update = update.Detect()
	x.EgressControl = "/run/mmp-egress/ctl.sock"          // the signed egress_rules go to mmp-egress (7.2 set_rules)
	x.Collect.Extra = x.RepoSection                       // INVENTORY repos (7.4)
	for name, a := range x.PkgActions("127.0.0.1:8458") { // pkg.list_updates, pkg.upgrade (8.4) through repo-egress
		x.Jobs.Actions[name] = a
	}
	self, _ := os.Executable()
	x.WatchdogSelf = self // N391: a confirmed update leaves a watchdog that disarms
	x.Jobs.Actions["client.update"] = x.ClientUpdate(&executor.EgressFetcher{X: x, Self: self, TrustPath: *trustPath,
		Control: "/run/mmp-egress/ctl.sock", Proxy: "127.0.0.1:8458"})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := x.Start(ctx); err != nil {
		logger.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*socket), 0o750); err == nil {
		os.Chown(filepath.Dir(*socket), 0, gid)
	}
	srv := &ipcsrv.Server{Path: *socket, AgentUID: uid, GID: gid, Handle: x.Handle, Rejected: x.IPCRejected, Log: logger}
	logger.Printf("executor %s, key %s, socket %s", executor.Version, x.Key.Public().KeyID, *socket)
	if err := srv.Serve(ctx); err != nil {
		logger.Fatal(err)
	}
}

// fetchCmd is the download unit's command (8.9 step 1): one GET through mmp-egress into the executor's staging file.
func fetchCmd(args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	u := fs.String("url", "", "URL")
	out := fs.String("out", "", "output file")
	proxyFile := fs.String("proxy-file", "", "file with the proxy URL and credentials (0600)")
	trustPath := fs.String("trust", "/etc/mmp/trust.json", "trust file (the MMP server TLS CA)")
	max := fs.Int64("max-bytes", executor.MaxArtifactBytes, "size cap")
	var allow multi
	fs.Var(&allow, "allow", "allowed URL prefix (repeat)")
	fs.Parse(args)
	proxy, err := os.ReadFile(*proxyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fetch:", err)
		return 1
	}
	tf, _ := trust.Load(*trustPath)
	if err := fetch.Get(context.Background(), *u, *out, strings.TrimSpace(string(proxy)), tf, allow, *max); err != nil {
		fmt.Fprintln(os.Stderr, "fetch:", err)
		return 1
	}
	return 0
}

// watchdog is one run of the update watchdog (8.9 step 6), started by mmp-watchdog.timer from the copy in
// /usr/lib/mmp/rollback (N391).
func watchdog(args []string) int {
	fs := flag.NewFlagSet("watchdog", flag.ExitOnError)
	state := fs.String("state", "/var/lib/mmp-executor", "state directory")
	fs.Parse(args)
	note, err := update.Watchdog(*state, update.Detect(), time.Now().Unix())
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmp-watchdog:", err)
		return 1
	}
	if note != "no update" {
		fmt.Println("mmp-watchdog:", note)
	}
	return 0
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }
