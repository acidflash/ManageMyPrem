// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"mmp/client/agent/tlsid"
	"mmp/client/trust"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/common/wua"
	"sort"
)

// stubDev is a stubbed Windows device for the rollout run (slice 4): its own executor key and agent identity, enrolled
// through the enrollment listener (token, approval) and signed with mmp-approve; it speaks the agent API directly (GET /v1/work, POST
// /v1/results, /v1/heartbeat, /v1/health, /v1/inventory) and answers each job with the RESULT its plan says.
type stubDev struct {
	t                *testing.T
	id, host, url    string
	inst             string
	priv             ed25519.PrivateKey
	c                *http.Client
	boot             payload.Boot
	sseq, hseq, iseq int64
	qfe              []string
	tasks            []string          // task digests of the jobs answered, in order
	outcomes         map[string]string // job ID → final state, or a wua.install's install outcome (after_job, N232)
	expire           map[string]bool   // task digests whose jobs this device lets expire (E_EXPIRED at start, N233)
}

func (s *stubDev) do(method, path string, body any) (int, []byte) {
	s.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.url+path, r)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.c.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", s.host, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (s *stubDev) sign(typ string, p any) json.RawMessage {
	env, err := devtrust.Sign(typ, s.inst, p, s.priv)
	if err != nil {
		s.t.Fatal(err)
	}
	return env
}

// work fetches deliverable jobs (held versions high, so no objects).
func (s *stubDev) work() []proto.WorkJob {
	code, b := s.do("GET", "work?wait=0&policy=999&baseline=999&record=999&catalog=999&revocation=999", nil)
	if code == http.StatusNoContent {
		return nil
	}
	var wr proto.WorkResponse
	if code != 200 || json.Unmarshal(b, &wr) != nil {
		s.t.Fatalf("%s work: %d %s", s.host, code, b)
	}
	return wr.Jobs
}

type plan struct {
	counts       [4]int64 // installed, failed, not_applicable, staged_by_os
	reboot       bool     // reboot_required, proven by a STATUS in a new boot
	rebootBefore bool     // RESULT signed after the reboot (C3)
	silent       bool     // acknowledges (queued) and goes silent
	staleHealth  bool     // no HEALTH after the job
	sysReboot    bool     // system.reboot: the RESULT signed after the restart (Client 8.8)
	rebootFails  bool     // system.reboot: no restart; failed not_rebooted with its reason (N224)
}

func (s *stubDev) answer(wj proto.WorkJob, p plan) {
	s.t.Helper()
	o, _, err := envelope.Open(wj.Job, s.inst)
	if err != nil {
		s.t.Fatal(err)
	}
	var j payload.Job
	json.Unmarshal(o.PayloadBytes, &j)
	if s.outcomes == nil {
		s.outcomes = map[string]string{}
	}
	if j.AfterJob != nil { // N232: as the executor, by the journal (Common 8 step 7a)
		switch s.outcomes[j.AfterJob.JobID] {
		case "":
			return // waits: answered again when re-delivered
		case "ok", "finished":
		default:
			base := payload.Result{JobID: j.JobID, RunID: ids.NewUUIDv7(), DeviceID: s.id, TaskDigest: j.TaskDigest, JobDigest: o.DigestString(), Boot: s.boot}
			q, r := base, base
			q.State, r.State, r.RefusalCode = "queued", "refused", string(refusal.AfterJob)
			s.outcomes[j.JobID] = "refused"
			s.do("POST", "results", proto.ResultsRequest{Items: []json.RawMessage{s.sign("RESULT", q), s.sign("RESULT", r)}})
			return
		}
	}
	if s.expire[j.TaskDigest] { // as an executor that couldn't start it before not_after
		base := payload.Result{JobID: j.JobID, RunID: ids.NewUUIDv7(), DeviceID: s.id, TaskDigest: j.TaskDigest, JobDigest: o.DigestString(), Boot: s.boot}
		q, r := base, base
		q.State, r.State, r.RefusalCode = "queued", "expired", string(refusal.Expired)
		s.outcomes[j.JobID] = "expired"
		s.do("POST", "results", proto.ResultsRequest{Items: []json.RawMessage{s.sign("RESULT", q), s.sign("RESULT", r)}})
		return
	}
	s.tasks = append(s.tasks, j.TaskDigest)
	now := time.Now().Unix()
	started := s.boot
	base := payload.Result{JobID: j.JobID, RunID: ids.NewUUIDv7(), DeviceID: s.id, TaskDigest: j.TaskDigest, JobDigest: o.DigestString(), Boot: s.boot}
	q := base
	q.State = "queued"
	items := []json.RawMessage{s.sign("RESULT", q)}
	if !p.silent {
		r := base
		r.State, r.StartedBoot, r.RebootRequired = "finished", &started, &p.reboot
		exit := int64(0)
		t0, t1 := now-2, now-1 // the job ran before the reboot that follows it
		r.ExitCode, r.StartedAt, r.FinishedAt = &exit, &t0, &t1
		if p.rebootBefore || p.sysReboot && !p.rebootFails {
			s.reboot()
			r.Boot = s.boot
		}
		r.Structured = installResult(p)
		if p.sysReboot {
			f := false
			r.RebootRequired = &f
			r.Structured = map[string]any{"boot_before": map[string]any{"id": started.ID, "time": started.Time},
				"boot_after": map[string]any{"id": s.boot.ID, "time": s.boot.Time}, "requested_at": t0,
				"post_reboot_services": []any{map[string]any{"name": "MMPAgent", "active": true}}}
			if p.rebootFails {
				one := int64(1)
				r.State, r.ExitCode, r.RebootRequired, r.Stderr = "failed", &one, nil, "not_rebooted: the boot ID didn't change"
				r.Structured = map[string]any{"boot_before": map[string]any{"id": started.ID, "time": started.Time}, "requested_at": t0,
					"reason": "not_rebooted"}
			}
		}
		items = append(items, s.sign("RESULT", r))
		s.outcomes[j.JobID] = r.State
		if m, ok := r.Structured.(map[string]any); ok && r.State == "finished" && !p.sysReboot {
			s.outcomes[j.JobID] = wua.InstallOutcome(m)
		}
	}
	code, b := s.do("POST", "results", proto.ResultsRequest{Items: items})
	var rr proto.ResultsResponse
	if json.Unmarshal(b, &rr); code != 200 || len(rr.Acked) != len(items) {
		s.t.Fatalf("%s results: %d %s", s.host, code, b)
	}
}

func installResult(p plan) map[string]any {
	ups := []any{}
	kinds := []string{"installed", "failed", "not_applicable", "staged_by_os"}
	for k, n := range p.counts {
		for i := range n {
			row := map[string]any{"kb": fmt.Sprintf("KB50%05d", k*100+int(i)), "update_id": fmt.Sprintf("%08x-0000-4000-8000-%012d", k, i), "result": kinds[k]}
			if kinds[k] == "failed" {
				row["hresult"], row["reason"] = "0x80246007", "download_failed"
			}
			ups = append(ups, row)
		}
	}
	return map[string]any{"source_used": "wu", "source_endpoint": nil, "reboot_required": p.reboot, "truncated": false, "updates": ups,
		"counts": map[string]any{"installed": p.counts[0], "failed": p.counts[1], "not_applicable": p.counts[2], "staged_by_os": p.counts[3]}}
}

func (s *stubDev) reboot() {
	s.boot = payload.Boot{ID: fmt.Sprintf("%s-boot-%d", s.host, time.Now().UnixNano()), Time: time.Now().Unix()}
}

func (s *stubDev) heartbeat() {
	s.t.Helper()
	s.sseq++
	pub := s.priv.Public().(ed25519.PublicKey)
	now := time.Now().Unix()
	st := s.sign("STATUS", payload.Status{DeviceID: s.id, Seq: s.sseq, ClientVersion: "e2e-stub", ExecutorKey: payload.StatusKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519"},
		QueuedJobs: payload.QueuedJobs{IDs: []string{}}, ExecutorTime: now, TimeSync: payload.TimeSync{Source: "w32time", Synchronized: true},
		Boot: s.boot, Warnings: []string{}, KeyStorage: "tpm"})
	if code, b := s.do("POST", "heartbeat", proto.HeartbeatRequest{AgentVersion: "e2e", Protocol: 1, AgentTime: now, Status: st}); code != 200 {
		s.t.Fatalf("%s heartbeat: %d %s", s.host, code, b)
	}
}

func (s *stubDev) health() {
	s.t.Helper()
	s.hseq++
	cpu := int64(4)
	now := time.Now().Unix()
	h := payload.Health{DeviceID: s.id, Seq: s.hseq, CollectedAt: now, Boot: s.boot, CPUPercent: &cpu,
		Memory: payload.Memory{TotalBytes: 8 << 30, AvailableBytes: 3 << 30}, Disks: []payload.Disk{{Mount: "C:", TotalBytes: 100 << 30, FreeBytes: 40 << 30}},
		UptimeS: now - s.boot.Time, Services: []payload.ServiceActive{{Name: "MMPAgent", Active: true}, {Name: "MMPExecutor", Active: true}},
		TimeSync: payload.TimeSync{Source: "w32time", Synchronized: true}}
	code, b := s.do("POST", "health", proto.HealthRequest{Samples: []json.RawMessage{s.sign("HEALTH", h)}})
	var hr proto.HealthResponse
	if json.Unmarshal(b, &hr); code != 200 || len(hr.AckedSeqs) != 1 {
		s.t.Fatalf("%s health: %d %s", s.host, code, b)
	}
}

func (s *stubDev) inventory() {
	s.t.Helper()
	s.iseq++
	inv := payload.Inventory{DeviceID: s.id, Seq: s.iseq, Kind: "full", CollectedAt: time.Now().Unix(), Boot: s.boot,
		Sections: map[string]any{"os": map[string]any{"family": "windows", "build": map[string]any{"major": 10, "minor": 0, "build": 26100, "ubr": 7171}},
			"updates": map[string]any{"qfe": append([]string{}, s.qfe...)}}}
	if code, b := s.do("POST", "inventory", s.sign("INVENTORY", inv)); code != 200 {
		s.t.Fatalf("%s inventory: %d %s", s.host, code, b)
	}
}

type rolloutHarness struct {
	e       *env
	tf      *trust.File
	inst    string
	port    int
	db      *sql.DB
	approve func(user string, args ...string) (string, error)
	// rebootDigest: a job of this task is answered as system.reboot whatever the device's plan (N222's second job).
	rebootDigest string
	// updateDigest, updateSum: the Windows client.update task and its package (slice 7).
	updateDigest, updateSum string
	approved                map[string]bool
	admin                   func(method, path string, body []byte) (int, string) // admin API with alice's mmp-approve session
	enroll                  *enrollHarness
}

func (h *rolloutHarness) newStub(t *testing.T, host string) *stubDev {
	_, priv, _ := ed25519.GenerateKey(nil)
	dir := h.e.p("stub-" + host)
	id := h.enroll.enrollStub(t, host, "windows", priv, dir)
	tid, err := tlsid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsid.Config(tid, h.tf, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &stubDev{t: t, id: id, host: host, inst: h.inst, priv: priv, url: fmt.Sprintf("https://localhost:%d/v1/", h.port),
		c: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}}
	s.boot = payload.Boot{ID: host + "-boot-0", Time: time.Now().Unix() - 3600}
	s.heartbeat()
	s.health()
	s.inventory()
	return s
}

type rview struct {
	State       string `json:"state"`
	CurrentRing int    `json:"current_ring"`
	Rings       []struct {
		Ring                       int
		State                      string `json:"state"`
		BatchID                    string `json:"batch_id"`
		EndEvaluated               bool   `json:"end_evaluated"`
		Size, Bad, Pending, Passed int64
	} `json:"rings"`
	Devices []struct {
		DeviceID string   `json:"device_id"`
		Ring     int      `json:"ring"`
		Class    string   `json:"class"`
		JobState string   `json:"job_state"`
		Reasons  []string `json:"reasons"`
	} `json:"devices"`
}

func (h *rolloutHarness) show(t *testing.T, id string) rview {
	var v rview
	if err := json.Unmarshal([]byte(h.e.run("mmp-admin", "rollout", "show", "--config", h.e.cfg, "--json", id)), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// drive runs a rollout: it approves each ring's batch with mmp-approve as it appears, lets each stub answer its job
// with plans[device], sends the reboot STATUS and fresh HEALTH/INVENTORY, until stop(view) or the timeout.
func (h *rolloutHarness) drive(t *testing.T, id string, stubs map[string]*stubDev, plans func(v rview, dev string) plan, stop func(v rview) bool) rview {
	if h.approved == nil {
		h.approved = map[string]bool{} // across drive calls: a batch is approved once
	}
	approved := h.approved
	deadline := time.Now().Add(150 * time.Second)
	var v rview
	for time.Now().Before(deadline) {
		v = h.show(t, id)
		if stop(v) {
			return v
		}
		for _, r := range v.Rings {
			if r.State == "awaiting_approval" && r.BatchID != "" && !approved[r.BatchID] {
				if out, err := h.approve("alice", "approve", "--yes", r.BatchID); err != nil || !strings.Contains(out, "approvals complete") {
					t.Fatalf("approve ring %d batch %s: %v\n%s", r.Ring, r.BatchID, err, out)
				}
				approved[r.BatchID] = true
			}
		}
		for dev, s := range stubs {
			work := s.work()
			// Jobs that follow another (after_job) last, as the executor starts them only after that one finished.
			sort.SliceStable(work, func(a, b int) bool { return !hasAfter(s.inst, work[a]) && hasAfter(s.inst, work[b]) })
			for _, wj := range work {
				p := plans(v, dev)
				if o, _, err := envelope.Open(wj.Job, s.inst); err == nil {
					var j payload.Job
					json.Unmarshal(o.PayloadBytes, &j)
					if j.TaskDigest == h.rebootDigest {
						p = plan{sysReboot: true, rebootFails: p.rebootFails}
					}
				}
				s.answer(wj, p)
				if p.reboot && !p.rebootBefore {
					s.reboot()
					s.heartbeat() // the signed STATUS in the new boot (R130)
				}
				if p.sysReboot && !p.rebootFails {
					s.heartbeat() // the first STATUS of the new boot (9.2 system.reboot proof)
				}
				s.inventory()
			}
			if p := plans(v, dev); !p.staleHealth && !p.silent {
				s.health()
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("rollout %s didn't get there: %+v", id, v)
	return v
}

func ringOf(v rview, dev string) int {
	for _, d := range v.Devices {
		if d.DeviceID == dev {
			return d.Ring
		}
	}
	return -1
}

// rolloutE2E: a 3-ring rollout that passes, and a ring of 10 that stops (T140), with the reboot proof, N196 and a
// device that is pending, then lost.
func rolloutE2E(t *testing.T, h *rolloutHarness, wuaDigest, rebootDigest string) {
	e := h.e
	h.rebootDigest = rebootDigest
	stubs := map[string]*stubDev{}
	var order []string
	for i := range 11 {
		s := h.newStub(t, fmt.Sprintf("stub%02d", i))
		stubs[s.id] = s
		order = append(order, s.id)
	}
	// Rollout A: 8 devices, rings 2 / 2 / 4, all_security. Ring 0: a reboot-required install proven by STATUS, and
	// nothing to do (N196); ring 1: installs; ring 2: one install outcome failed (1 bad ≤ threshold 1), the rest pass.
	args := []string{"rollout", "create", "--config", e.cfg, "--name", "e2e A", "--task", wuaDigest, "--param", "all_security=true",
		"--ring-percent", "15,25", "--wait", "4,4", "--checkin-timeout", "120", "--validity", "3600", "--require-service", "MMPAgent"}
	for _, id := range order[:8] {
		args = append(args, "--device-id", id)
	}
	out := e.run("mmp-admin", args...)
	if !strings.Contains(out, "ring 0 batch") {
		t.Fatalf("rollout create:\n%s", out)
	}
	ra := strings.Fields(out)[1]
	v := h.show(t, ra)
	if len(v.Rings) != 3 || v.Rings[0].Size != 2 || v.Rings[1].Size != 2 || v.Rings[2].Size != 4 || v.Rings[1].BatchID != "" {
		t.Fatalf("rollout A rings: %+v", v.Rings)
	}
	idx := map[int]int{}
	planA := map[string]plan{}
	for _, id := range order[:8] {
		r := ringOf(v, id)
		switch {
		case r == 0 && idx[0] == 0:
			planA[id] = plan{counts: [4]int64{1, 0, 0, 0}, reboot: true}
		case r == 0:
			planA[id] = plan{} // nothing to do, all_security (N196)
		case r == 2 && idx[2] == 0:
			planA[id] = plan{counts: [4]int64{1, 1, 0, 0}}
		default:
			planA[id] = plan{counts: [4]int64{2, 0, 0, 0}}
		}
		idx[r]++
	}
	sub := map[string]*stubDev{}
	for _, id := range order[:8] {
		sub[id] = stubs[id]
	}
	v = h.drive(t, ra, sub, func(_ rview, dev string) plan { return planA[dev] }, func(v rview) bool { return v.State == "completed" || v.State == "stopped" })
	t.Logf("rollout A:\n%s", e.run("mmp-admin", "rollout", "show", "--config", e.cfg, ra))
	if v.State != "completed" || v.Rings[0].Passed != 2 || v.Rings[1].Passed != 2 || v.Rings[2].Bad != 1 || v.Rings[2].Passed != 3 {
		t.Fatalf("rollout A: %+v", v)
	}

	// Rollout B (T140): 10 canaries (threshold 1) and 1 more device; explicit KB list. Device 0: install outcome
	// failed and no HEALTH after the job (one device, two reasons); device 1: nothing to do, the KB shows in the
	// inventory after the job (N196); device 2: the RESULT is written after the reboot (C3); device 9 acknowledges
	// its job and goes silent: pending at the end of the wait, ring 1 not created, then lost (R237): the second bad
	// device stops the rollout.
	for _, id := range order[:10] {
		e.run("mmp-admin", "device", "tag", "--config", e.cfg, id, "canary")
	}
	args = []string{"rollout", "create", "--config", e.cfg, "--name", "e2e B", "--task", wuaDigest, "--param", "kbs=KB5070001",
		"--wait", "4,4", "--checkin-timeout", "120", "--validity", "3600"}
	for _, id := range order {
		args = append(args, "--device-id", id)
	}
	rb := strings.Fields(e.run("mmp-admin", args...))[1]
	stubs[order[1]].qfe = []string{"KB5070001"}
	planB := map[string]plan{order[0]: {counts: [4]int64{0, 1, 0, 0}, staleHealth: true}, order[1]: {},
		order[2]: {counts: [4]int64{1, 0, 0, 0}, reboot: true, rebootBefore: true}, order[9]: {silent: true}}
	pb := func(_ rview, dev string) plan {
		if p, ok := planB[dev]; ok {
			return p
		}
		return plan{counts: [4]int64{1, 0, 0, 0}}
	}
	v = h.drive(t, rb, stubs, pb, func(v rview) bool {
		return len(v.Rings) > 0 && v.Rings[0].EndEvaluated && v.Rings[0].Pending == 1 && v.Rings[0].Passed == 8
	})
	if v.State != "active" || v.Rings[0].Bad != 1 || v.Rings[1].State != "planned" {
		t.Fatalf("rollout B before the lost device: %+v", v)
	}
	for _, d := range v.Devices {
		if d.DeviceID == order[0] && (d.Class != "bad" || len(d.Reasons) < 2) {
			t.Fatalf("device 0 of B: %+v", d)
		}
	}
	// The silent device's job reaches lost through the worker's sweep (its window moved to the past).
	if _, err := h.db.Exec("UPDATE jobs SET not_after = UNIX_TIMESTAMP() - timeout_s - 90000 WHERE origin_ref = ? AND device_id = ?",
		"rollout:"+rb+":ring:0", order[9]); err != nil {
		t.Fatal(err)
	}
	v = h.drive(t, rb, stubs, pb, func(v rview) bool { return v.State == "stopped" })
	t.Logf("rollout B:\n%s", e.run("mmp-admin", "rollout", "show", "--config", e.cfg, rb))
	var alerts int
	h.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'rollout_stopped' AND object_ref = ?", "rollout:"+rb+":ring:0").Scan(&alerts)
	if v.Rings[0].Bad != 2 || v.Rings[1].State != "planned" || alerts != 1 {
		t.Fatalf("rollout B stopped: %+v, %d alerts", v, alerts)
	}
	if out := e.run("mmp-admin", "rollout", "abort", "--config", e.cfg, "--yes", rb); !strings.Contains(out, "aborted") {
		t.Fatalf("abort: %s", out)
	}
	// The admin API (12.1): alice (operator: run) reads the rollouts; an aborted rollout can't be paused.
	if code, body := h.admin("GET", "rollouts", nil); code != 200 || !strings.Contains(body, ra) || !strings.Contains(body, rb) {
		t.Fatalf("GET rollouts: %d %s", code, body)
	}
	if code, body := h.admin("GET", "rollouts/"+ra, nil); code != 200 || !strings.Contains(body, `"state":"completed"`) {
		t.Fatalf("GET rollout: %d %s", code, body)
	}
	if code, body := h.admin("POST", "rollouts/"+rb+"/pause", nil); code != 409 || !strings.Contains(body, "E_STATE") {
		t.Fatalf("pause an aborted rollout: %d %s", code, body)
	}
	// Rollout C: a 2-ring system.reboot rollout (Client 8.8, Server 9.2 R143) over a canary and one more device; each
	// stub reboots (a new boot ID), signs the finished RESULT in the new boot and sends its first STATUS there.
	args = []string{"rollout", "create", "--config", e.cfg, "--name", "e2e C reboot", "--task", rebootDigest, "--ring-percent", "50,50",
		"--wait", "3,3", "--checkin-timeout", "120", "--validity", "3600", "--device-id", order[0], "--device-id", order[10]}
	rc := strings.Fields(e.run("mmp-admin", args...))[1]
	bootsBefore := map[string]string{order[0]: stubs[order[0]].boot.ID, order[10]: stubs[order[10]].boot.ID}
	sub = map[string]*stubDev{order[0]: stubs[order[0]], order[10]: stubs[order[10]]}
	v = h.drive(t, rc, sub, func(rview, string) plan { return plan{sysReboot: true} }, func(v rview) bool { return v.State == "completed" || v.State == "stopped" })
	t.Logf("rollout C:\n%s", e.run("mmp-admin", "rollout", "show", "--config", e.cfg, rc))
	if v.State != "completed" || len(v.Rings) != 2 || v.Rings[0].Passed != 1 || v.Rings[1].Passed != 1 {
		t.Fatalf("rollout C: %+v", v)
	}
	for id, b := range bootsBefore {
		var boot string
		h.db.QueryRow("SELECT boot_id FROM devices WHERE device_id = ?", id).Scan(&boot)
		if boot == b || boot != stubs[id].boot.ID {
			t.Fatalf("device %s: boot %s (before %s)", id, boot, b)
		}
	}
	// Rollout D (N222): wua.install with --reboot after-install over three canaries, one batch of six jobs. order[3]
	// installs and restarts; order[4] has nothing to do (its reboot is skipped); order[1] installs, its restart fails
	// not_rebooted (N224: bad, alert reboot_failed). No reboot job is delivered before its install finished.
	args = []string{"rollout", "create", "--config", e.cfg, "--name", "e2e D install+reboot", "--task", wuaDigest, "--param", "all_security=true",
		"--reboot", "after-install", "--wait", "3,3", "--checkin-timeout", "120", "--validity", "3600", "--stop-percent", "100",
		"--device-id", order[1], "--device-id", order[3], "--device-id", order[4]}
	out = e.run("mmp-admin", args...)
	rd := strings.Fields(out)[1]
	v = h.show(t, rd)
	var count int
	h.db.QueryRow("SELECT count FROM batches WHERE batch_id = ?", v.Rings[0].BatchID).Scan(&count)
	if len(v.Rings) != 1 || count != 6 || !strings.Contains(out, "REBOOT JOB") {
		t.Fatalf("rollout D create (batch of %d):\n%s", count, out)
	}
	sub = map[string]*stubDev{order[1]: stubs[order[1]], order[3]: stubs[order[3]], order[4]: stubs[order[4]]}
	for _, s := range sub {
		s.tasks = nil
	}
	bootsBefore = map[string]string{order[1]: stubs[order[1]].boot.ID, order[3]: stubs[order[3]].boot.ID, order[4]: stubs[order[4]].boot.ID}
	planD := map[string]plan{order[1]: {counts: [4]int64{1, 0, 0, 0}, rebootFails: true}, order[3]: {counts: [4]int64{1, 0, 0, 0}}, order[4]: {}}
	v = h.drive(t, rd, sub, func(_ rview, dev string) plan { return planD[dev] }, func(v rview) bool { return v.State == "completed" || v.State == "stopped" })
	out = e.run("mmp-admin", "rollout", "show", "--config", e.cfg, rd)
	t.Logf("rollout D:\n%s", out)
	if v.State != "completed" || v.Rings[0].Passed != 2 || v.Rings[0].Bad != 1 || !strings.Contains(out, "skipped: nothing_to_do") {
		t.Fatalf("rollout D: %+v", v)
	}
	for dev, want := range map[string][]string{order[1]: {wuaDigest, rebootDigest}, order[3]: {wuaDigest, rebootDigest}, order[4]: {wuaDigest}} {
		if got := stubs[dev].tasks; strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("rollout D, %s answered %v, want %v", dev, got, want)
		}
	}
	for dev, b := range bootsBefore {
		var boot string
		h.db.QueryRow("SELECT boot_id FROM devices WHERE device_id = ?", dev).Scan(&boot)
		if (boot != b) != (dev == order[3]) {
			t.Fatalf("rollout D, device %s: boot %s (before %s)", dev, boot, b)
		}
	}
	h.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'reboot_failed' AND device_id = ?", order[1]).Scan(&alerts)
	if alerts != 1 {
		t.Fatalf("rollout D: %d reboot_failed alerts", alerts)
	}
	// Rollout E (N233): the install of order[5] succeeds but its reboot job expires on the device (since N234 it is
	// delivered with the install and the executor couldn't start it before not_after): the device is
	// reboot_outstanding (alert reboot_outstanding), the admin sends a fresh reboot with `mmp-admin rollout reboot`,
	// approved with mmp-approve when its classes need it, and the device passes on its proof.
	dev5 := order[5]
	out = e.run("mmp-admin", "rollout", "create", "--config", e.cfg, "--name", "e2e E outstanding", "--task", wuaDigest, "--param", "all_security=true",
		"--reboot", "after-install", "--wait", "3,3", "--checkin-timeout", "300", "--validity", "3600", "--device-id", dev5)
	re := strings.Fields(out)[1]
	sub = map[string]*stubDev{dev5: stubs[dev5]}
	stubs[dev5].expire = map[string]bool{rebootDigest: true}
	v = h.drive(t, re, sub, func(rview, string) plan { return plan{counts: [4]int64{1, 0, 0, 0}} },
		func(v rview) bool { return v.Devices[0].Class == "reboot_outstanding" })
	stubs[dev5].expire = nil
	if v.State != "active" || v.Rings[0].Pending != 1 || v.Rings[0].Bad != 0 {
		t.Fatalf("rollout E outstanding: %+v", v)
	}
	out = e.run("mmp-admin", "rollout", "reboot", "--config", e.cfg, re, dev5)
	job := strings.Fields(out)[2]
	if strings.Contains(out, "awaiting_approval") {
		if o, err := h.approve("alice", "approve", "--yes", job); err != nil || !strings.Contains(o, "approvals complete") {
			t.Fatalf("approve the admin reboot %s: %v\n%s", job, err, o)
		}
	}
	v = h.drive(t, re, sub, func(rview, string) plan { return plan{} }, func(v rview) bool { return v.State == "completed" || v.State == "stopped" })
	t.Logf("rollout E:\n%s", e.run("mmp-admin", "rollout", "show", "--config", e.cfg, re))
	h.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'reboot_outstanding' AND device_id = ?", dev5).Scan(&alerts)
	if v.State != "completed" || v.Rings[0].Passed != 1 || alerts != 1 || stubs[dev5].tasks[len(stubs[dev5].tasks)-1] != rebootDigest {
		t.Fatalf("rollout E: %+v, %d alerts, tasks %v", v, alerts, stubs[dev5].tasks)
	}
	// Slice 7, LLD Client 4.4: a Windows device's client.update job comes with an artifact offer: the content URL of
	// its manifest, served by the artifact listener without a client certificate; offered with the job, not again
	// within 10 minutes.
	if h.updateDigest != "" {
		s := stubs[order[2]]
		out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", s.id, "--task", h.updateDigest)
		uj := strings.Fields(out)[1]
		if o, err := h.approve("alice", "approve", "--yes", uj); err != nil || !strings.Contains(o, "approvals complete") {
			t.Fatalf("approve the client.update job: %v\n%s", err, o)
		}
		code, b := s.do("GET", "work?wait=0&policy=999&baseline=999&record=999&catalog=999&revocation=999", nil)
		var wr proto.WorkResponse
		json.Unmarshal(b, &wr)
		if code != 200 || len(wr.Jobs) != 1 || len(wr.Artifacts) != 1 || wr.Artifacts[0].JobID != uj ||
			!strings.HasSuffix(wr.Artifacts[0].URL, "/v1/artifacts/"+h.updateSum) {
			t.Fatalf("work with the client.update job: %d %s", code, b)
		}
		pool := x509.NewCertPool()
		pem, _ := os.ReadFile(e.p("pki/tls-ca.crt"))
		pool.AppendCertsFromPEM(pem)
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		resp, err := hc.Get(wr.Artifacts[0].URL)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		sum := sha256.Sum256(body)
		if resp.StatusCode != 200 || hex.EncodeToString(sum[:]) != h.updateSum {
			t.Fatalf("artifact download: %d, sha256 %x", resp.StatusCode, sum)
		}
		if code, b := s.do("GET", "work?wait=0&policy=999&baseline=999&record=999&catalog=999&revocation=999", nil); code == 200 && strings.Contains(string(b), uj) {
			t.Fatalf("offered again at once: %s", b)
		}
	}
	if out := e.run("mmp-admin", "rollout", "list", "--config", e.cfg); !strings.Contains(out, ra) || !strings.Contains(out, "completed") || !strings.Contains(out, "aborted") {
		t.Fatalf("rollout list:\n%s", out)
	}
}

func hasAfter(inst string, wj proto.WorkJob) bool {
	o, _, err := envelope.Open(wj.Job, inst)
	if err != nil {
		return false
	}
	var j payload.Job
	json.Unmarshal(o.PayloadBytes, &j)
	return j.AfterJob != nil
}
