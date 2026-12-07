// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package replace

import (
	"strings"
	"testing"

	"mmp/common/payload"
	"mmp/server/internal/scheduler"
)

func ptr[T any](v T) *T { return &v }

// The can-move rules of N385: parameters against the new spec, and a standing approval's coverage and constraints.
func TestDecide(t *testing.T) {
	const newD = "sha256:" + "bb00000000000000000000000000000000000000000000000000000000000000"
	const oldD = "sha256:" + "aa00000000000000000000000000000000000000000000000000000000000000"
	path := payload.ParamSpec{Type: "string", MaxLen: ptr(int64(200)), Pattern: ptr(`[A-Za-z]:\\.*`), Default: `C:\`}
	v2 := &payload.Task{TaskID: "lab.win.listdir", Version: "1.0.1", Params: map[string]payload.ParamSpec{"path": path}}
	v2req := &payload.Task{TaskID: "lab.win.listdir", Version: "1.0.2", Params: map[string]payload.ParamSpec{"path": path,
		"depth": {Type: "int", Min: ptr(int64(0)), Max: ptr(int64(5)), Required: ptr(true)}}}
	v2int := &payload.Task{TaskID: "lab.win.listdir", Version: "1.0.3", Params: map[string]payload.ParamSpec{
		"path": {Type: "int", Min: ptr(int64(0)), Max: ptr(int64(9))}}}
	sched := func(params map[string]any, standing string) scheduler.Schedule {
		return scheduler.Schedule{ID: "01900000-0000-7000-8000-000000000001", Name: "nightly-list", TaskDigest: oldD, Params: params, StandingID: standing}
	}
	sa := func(digests []string, cs map[string]payload.Constraint) *payload.StandingApproval {
		return &payload.StandingApproval{StandingID: "s1", Purpose: "nightly listing", Tasks: []payload.StandingTask{{TaskID: "lab.win.listdir",
			TaskDigests: digests, ParamConstraints: cs}}}
	}
	cases := []struct {
		name   string
		s      scheduler.Schedule
		sa     *payload.StandingApproval
		task   *payload.Task
		digest string
		ok     bool
		reason string // part of the reason
		fix    string // part of the fix
	}{
		{"approval mode, same params", sched(map[string]any{"path": `D:\data`}, ""), nil, v2, newD, true, "", ""},
		{"approval mode, defaults only", sched(nil, ""), nil, v2, newD, true, "", ""},
		{"no new version", sched(nil, ""), nil, nil, "", false, "no other version", "mmp-admin schedule delete nightly-list"},
		{"unknown parameter", sched(map[string]any{"folder": `D:\`}, ""), nil, v2, newD, false, `unknown parameter "folder"`, "mmp-admin schedule put --name nightly-list --task " + newD},
		{"value outside the new pattern", sched(map[string]any{"path": "/srv"}, ""), nil, v2, newD, false, "doesn't match pattern", "--param"},
		{"new required parameter", sched(map[string]any{"path": `D:\`}, ""), nil, v2req, newD, false, `required parameter "depth" missing`, "--param"},
		{"new type", sched(map[string]any{"path": `D:\`}, ""), nil, v2int, newD, false, "1.0.3", "--param"},
		{"standing: any version", sched(nil, "s1"), sa(nil, nil), v2, newD, true, "", ""},
		{"standing: lists the new digest", sched(nil, "s1"), sa([]string{oldD, newD}, nil), v2, newD, true, "", ""},
		{"standing: only the old digest", sched(nil, "s1"), sa([]string{oldD}, nil), v2, newD, false, "lists only the old version's digest", "mmp-admin standing create"},
		{"standing: another task", sched(nil, "s1"), &payload.StandingApproval{Purpose: "x", Tasks: []payload.StandingTask{{TaskID: "lab.other"}}}, v2, newD, false, "doesn't cover task lab.win.listdir", "mmp-approve"},
		{"standing: not on this server", sched(nil, "s1"), nil, v2, newD, false, "isn't on this server", "mmp-admin standing create"},
		{"standing: constraint doesn't narrow the new spec", sched(nil, "s1"), sa(nil, map[string]payload.Constraint{"path": {MaxLen: ptr(int64(500))}}), v2, newD, false, "param_constraints", "standing create"},
		{"standing: constraint on a parameter the new version lacks", sched(nil, "s1"), sa(nil, map[string]payload.Constraint{"folder": {MaxLen: ptr(int64(10))}}), v2, newD, false, "param_constraints", "standing create"},
		{"standing: params outside the constraint", sched(map[string]any{"path": `D:\data`}, "s1"), sa(nil, map[string]payload.Constraint{"path": {Enum: []string{`C:\`}}}), v2, newD, false, "outside the standing approval", "--param"},
		{"standing: default inside the constraint", sched(nil, "s1"), sa(nil, map[string]payload.Constraint{"path": {Enum: []string{`C:\`}}}), v2, newD, true, "", ""},
	}
	for _, c := range cases {
		v := Decide(c.s, c.sa, c.digest, c.task)
		if v.OK != c.ok || !strings.Contains(v.Reason, c.reason) || !strings.Contains(v.Fix, c.fix) {
			t.Errorf("%s: got %+v", c.name, v)
		}
		if !v.OK && (v.Reason == "" || v.Fix == "") {
			t.Errorf("%s: a schedule that can't move needs a reason and a fix: %+v", c.name, v)
		}
	}
}

func TestSentence(t *testing.T) {
	if (&Outcome{}).Sentence() != "" {
		t.Fatal("an empty outcome says something")
	}
	s := (&Outcome{Moved: []string{"a"}, Planned: 2, Kept: []string{"b (why)"}, Cancelled: 3, Rollouts: []string{"r"}}).Sentence()
	for _, w := range []string{"Moved to the new version: a (2 job(s) planned again)", "b (why)", "3 job(s)", "Paused"} {
		if !strings.Contains(s, w) {
			t.Fatalf("sentence lacks %q: %s", w, s)
		}
	}
}
