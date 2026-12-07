// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// mmp-executor on Windows (LLD Client 2.2, 5, 6.2–6.4), service MMPExecutor as LocalSystem:
//
//	mmp-executor run [--trust C:\ProgramData\MMP\trust.json] [--data C:\ProgramData\MMP]   (the service; foreground for tests)
//	mmp-executor key-delete                                   deletes the TPM key (uninstall, as SYSTEM)
//	mmp-executor lsa-rights --account mmp-ro (--grant R)... | --revoke-all
//	mmp-executor selftest-probe victim|attack DIR PID         (internal: the run_separation check, 6.4)
//	mmp-executor wua-helper                                   (internal: the WUA helper of wua.scan/wua.install, 8.5)
//	mmp-executor setup --mode install|stop|uninstall ...      (the MSI's custom actions, slice 7)
//	mmp-executor watchdog [--data …]                          (the update watchdog, run from executor\rollback, 8.9)
//
// It logs to <data>\logs\executor.log (SYSTEM writes, Administrators read; the installer sets the ACL). At start
// the executor opens (or creates) its es256 key in the TPM (no TPM: it stops, D3) and writes the public key
// to <data>\executor-key.json for the installer's enrollment step.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"mmp/client/actions/reboot"
	"mmp/client/actions/wua"
	"mmp/client/executor"
	"mmp/client/executor/collect"
	"mmp/client/executor/ipcsrv"
	"mmp/client/executor/jobs"
	"mmp/client/executor/sign"
	"mmp/client/internal/winpipe"
	"mmp/client/internal/winsvc"
	winrun "mmp/client/run/windows"
	"mmp/client/trust"
	"mmp/client/update"
	"mmp/common/payload"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mmp-executor run|key-delete|lsa-rights|selftest-probe|wua-helper")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "selftest-probe":
		winrun.Probe(os.Args[2:])
		return
	case "wua-helper":
		os.Exit(wua.HelperMain(os.Stdin, os.Stdout))
	case "key-delete":
		if err := sign.DeleteTPMKey(); err != nil {
			fmt.Fprintln(os.Stderr, "mmp-executor:", err)
			os.Exit(1)
		}
		fmt.Println("executor TPM key deleted")
		return
	case "lsa-rights":
		lsaRights(os.Args[2:])
		return
	case "setup":
		os.Exit(setup(os.Args[2:]))
	case "watchdog":
		os.Exit(watchdog(os.Args[2:]))
	case "run":
	default:
		fmt.Fprintln(os.Stderr, "mmp-executor: unknown command", os.Args[1])
		os.Exit(2)
	}
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	trustPath := fs.String("trust", `C:\ProgramData\MMP\trust.json`, "trust file")
	data := fs.String("data", `C:\ProgramData\MMP`, "data directory (executor\\ inside it is SYSTEM only)")
	fs.Parse(os.Args[2:])
	state := filepath.Join(*data, "executor")
	logDir := filepath.Join(*data, "logs")
	os.MkdirAll(logDir, 0o700)
	logger := log.New(winsvc.LogFile(logDir, "executor.log"), "mmp-executor: ", log.LstdFlags|log.LUTC)
	log.SetOutput(logger.Writer())
	err := winsvc.Run("MMPExecutor", func(ctx context.Context) error { return run(ctx, logger, *trustPath, *data, state) })
	if err != nil {
		logger.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *log.Logger, trustPath, data, state string) error {
	if executor.Broken == "1" {
		return fmt.Errorf("executor %s is a deliberately broken LAB build: stopping (the update watchdog rolls it back)", executor.Version)
	}
	tf, err := trust.Load(trustPath)
	if err != nil {
		return err
	}
	// 5.1 step 3: the executor key, es256 in the TPM (decided in slice 3a: no software fallback).
	key, err := sign.LoadOrCreateTPM(tf.InstallationID)
	if err != nil {
		return err
	}
	pub, _ := json.MarshalIndent(key.Public(), "", "  ")
	if err := os.WriteFile(filepath.Join(data, "executor-key.json"), append(pub, '\n'), 0o644); err != nil {
		return err
	}
	agentSID, err := winpipe.ServiceSID("MMPAgent")
	if err != nil {
		return err
	}
	execSID, err := winpipe.ServiceSID("MMPExecutor")
	if err != nil {
		return err
	}
	exe, _ := os.Executable()
	tasks := filepath.Join(state, "tasks")
	if err := os.MkdirAll(tasks, 0o700); err != nil {
		return err
	}
	runner := &winrun.Runner{TasksDir: tasks, ROUser: "mmp-ro", ServerAddr: serverAddr(tf.AgentURL), ProbeExe: exe, Log: logger}
	x, err := executor.NewWithKey(state, key, tf, runner, logger)
	if err != nil {
		return err // 5.1 step 1: fail closed on a corrupt state (W_STATE_CORRUPT); the SCM restarts us, nothing runs
	}
	defer x.Store.Close()
	// Built-ins (LLD Client 8.5). update_source comes from the held SETTINGS (slice 9a, N188).
	x.Jobs.Actions = map[string]jobs.Action{
		"wua.scan":    &wua.Action{Name: "wua.scan", Exe: exe, Log: logger, Mode: x.UpdateSource},
		"wua.install": &wua.Action{Name: "wua.install", Exe: exe, Log: logger, Mode: x.UpdateSource},
		"system.reboot": &reboot.Action{OS: reboot.Windows{}, Boot: x.Boot, Settings: x.RebootSettings, // LLD Client 8.8
			Services: func() []payload.ServiceActive {
				return collect.ServiceStates(x.RequiredServices(collect.DefaultServices))
			}},
	}
	// client.update (8.9): the MSI comes from the agent (provide_artifact, 4.4); the job starts once it is staged.
	x.Update = &update.Windows{LogDir: logDir(data)}
	// Review finding #1: provide_artifact reads only the agent's download file, <data>\agent\artifacts\<job_id>.bin
	// (the agent's default --identity is <data>\agent).
	x.AgentArtifactDir = filepath.Join(data, "agent", "artifacts")
	x.Jobs.Staged = x.Staged
	x.Jobs.Actions["client.update"] = x.ClientUpdate(executor.StagedFetcher{X: x})
	if err := x.Start(ctx); err != nil {
		return err
	}
	runner.RunSelfTest(ctx) // 5.1 step 5, before the IPC server (step 6); pipe_owner follows from step 6
	x.AgentSID = agentSID   // N173: the agent's CNG TLS keys
	srv := &ipcsrv.Server{Path: ipcsrv.PipeName, AgentSID: agentSID, ExecutorSID: execSID, Handle: x.Handle,
		Rejected: x.IPCRejected, PipeOwner: runner.SetPipeOwner, Log: logger}
	logger.Printf("executor %s, key %s (es256, TPM), pipe %s, agent %s", executor.Version, key.Public().KeyID, ipcsrv.PipeName, agentSID)
	go func() { // hourly re-runs (6.4); the start-up run is done above
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
		runner.SelfTestLoop(ctx)
	}()
	return srv.Serve(ctx)
}

func logDir(data string) string { return filepath.Join(data, "logs") }

// serverAddr is host:port of the agent API URL in trust.json (default port 8445).
func serverAddr(agentURL string) string {
	u, err := url.Parse(agentURL)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Port() == "" {
		return net.JoinHostPort(u.Hostname(), "8445")
	}
	return u.Host
}
