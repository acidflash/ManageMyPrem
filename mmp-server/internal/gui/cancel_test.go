// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/server/internal/jobs"
)

var resumeLink = regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`)

// N301, N357: cancelling a job or a whole batch in the GUI needs a step-up when the sign-in is older than 5 minutes.
// The refused cancel is kept as a pending action (N336): after the step-up the resume page names it, and its button
// cancels (audited). The batch button is on the job page of a batch job.
func TestCancelStepUp(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	bt, err := w.f.Creator.CreateBatch(w.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"},
		DeviceIDs: []string{w.f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	batchJob := bt.JobIDs[0]
	job, _, err := w.f.Creator.Create(w.ctx, jobs.Request{TaskDigest: w.f.Tasks["lab.uptime"], DeviceID: w.f.DeviceID, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, body := b.get("/jobs/" + batchJob); !strings.Contains(body, `action="/batches/`+bt.ID+`/cancel"`) {
		t.Fatal("no batch cancel button on the job page")
	}
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", admin.id)
	pending := map[string]string{}
	for _, p := range []string{"/jobs/" + job + "/cancel", "/batches/" + bt.ID + "/cancel"} {
		resp, body := b.post(p, url.Values{"reason": {"stale"}, "job": {batchJob}}, nil, false)
		m := resumeLink.FindStringSubmatch(body)
		if resp.StatusCode != 403 || !strings.Contains(body, "Confirm it") || m == nil {
			t.Fatalf("%s with a stale sign-in: %d, pending action %v\n%s", p, resp.StatusCode, m, body)
		}
		if !strings.Contains(body, "your last sign-in was 10 min ago (limit 5 min)") || !strings.Contains(body, "you confirm the action once more") {
			t.Fatalf("%s: step-up page wording\n%s", p, body)
		}
		pending[p] = m[1]
	}
	state := func(id string) (st string) {
		w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&st)
		return
	}
	if state(job) == "cancelled" || state(batchJob) == "cancelled" {
		t.Fatalf("cancelled without step-up: %s %s", state(job), state(batchJob))
	}
	if c := b.stepUp(admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	// The job: the resume page says what it does; its button cancels.
	id := pending["/jobs/"+job+"/cancel"]
	if r, body := b.get("/resume/" + id); r.StatusCode != 200 || !strings.Contains(body, "Cancel job "+job+" (lab.uptime") {
		t.Fatalf("resume page of the job cancel: %d\n%s", r.StatusCode, body)
	}
	b.post("/resume/"+id, nil, nil, false)
	if state(job) != "cancelled" {
		t.Fatalf("job after resume: %s", state(job))
	}
	var n int
	w.f.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'job.state' AND object_ref = ? AND actor = ?
		AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.to')) = 'cancelled'`, job, "user:"+admin.id).Scan(&n)
	if n != 1 {
		t.Fatalf("job cancel audited %d times", n)
	}
	if r, _ := b.post("/resume/"+id, nil, nil, false); r.StatusCode != 410 {
		t.Fatalf("second resume: %d", r.StatusCode)
	}
	// The batch.
	id = pending["/batches/"+bt.ID+"/cancel"]
	if r, body := b.get("/resume/" + id); r.StatusCode != 200 || !strings.Contains(body, "Cancel batch "+bt.ID) {
		t.Fatalf("resume page of the batch cancel: %d\n%s", r.StatusCode, body)
	}
	b.post("/resume/"+id, nil, nil, false)
	var bs string
	w.f.DB.QueryRow("SELECT state FROM batches WHERE batch_id = ?", bt.ID).Scan(&bs)
	if state(batchJob) != "cancelled" || bs != "cancelled" {
		t.Fatalf("after batch cancel: job %s, batch %s", state(batchJob), bs)
	}
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'batch.cancel' AND actor = ?", "user:"+admin.id).Scan(&n)
	if n != 1 {
		t.Fatalf("batch.cancel audited %d times", n)
	}
}

// N382: a pending request can be cancelled where it is (the approval card and the review page), a batch has a page
// of its own with its jobs and the cancel of the whole batch, and a page says why when it doesn't offer the cancel.
func TestCancelWhereTheRequestIs(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange = true
	be, _ := w.f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	w.f.Import(t, be)
	w.policy(admin, false)
	b := w.signedIn(admin)
	job, _, st, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "user:" + admin.id})
	if err != nil || st != "awaiting_approval" {
		t.Fatal(st, err)
	}
	bt, err := w.f.Creator.CreateBatch(w.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "user:" + admin.id,
		Label: "Change night"}, DeviceIDs: []string{w.f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	// The cards and the review pages carry the cancel forms, going back to the Approvals page.
	_, list := b.get("/approvals")
	for _, want := range []string{`action="/jobs/` + job + `/cancel"`, `action="/batches/` + bt.ID + `/cancel"`, `name="back" value="approvals"`,
		`href="/batches/` + bt.ID + `"`, "Change night"} {
		if !strings.Contains(list, want) {
			t.Fatalf("approvals page lacks %s\n%s", want, list)
		}
	}
	if _, body := b.get("/approvals/" + bt.ID); !strings.Contains(body, `action="/batches/`+bt.ID+`/cancel"`) || !strings.Contains(body, "· not signed</span>") {
		t.Fatalf("batch review page: no cancel or no label mark\n%s", body)
	}
	// The batch page: the label as heading (marked), the jobs, the cancel.
	r, page := b.get("/batches/" + bt.ID)
	for _, want := range []string{"<h1>Change night</h1>", "· not signed</span>", `href="/jobs/` + bt.JobIDs[0] + `"`, `action="/batches/` + bt.ID + `/cancel"`,
		`name="back" value="batch"`, "Its 1 jobs"} {
		if r.StatusCode != 200 || !strings.Contains(page, want) {
			t.Fatalf("batch page (%d) lacks %s\n%s", r.StatusCode, want, page)
		}
	}
	if r, _ := b.get("/batches/01a00000-0000-7000-8000-000000000000"); r.StatusCode != 404 {
		t.Fatalf("unknown batch: %d", r.StatusCode)
	}
	state := func(id string) (st string) {
		w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&st)
		return
	}
	// Cancel the job from its card, the batch from its page.
	resp, _ := b.post("/jobs/"+job+"/cancel", url.Values{"reason": {"not tonight"}, "back": {"approvals"}}, nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/approvals?") || state(job) != "cancelled" {
		t.Fatalf("cancel from the card: %d %s, job %s", resp.StatusCode, resp.Header.Get("Location"), state(job))
	}
	resp, _ = b.post("/batches/"+bt.ID+"/cancel", url.Values{"reason": {"not tonight"}, "back": {"batch"}}, nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/batches/"+bt.ID) || state(bt.JobIDs[0]) != "cancelled" {
		t.Fatalf("cancel from the batch page: %d %s, job %s", resp.StatusCode, resp.Header.Get("Location"), state(bt.JobIDs[0]))
	}
	// Nothing left: the pages say so instead of dropping the form without a word.
	if _, page = b.get("/batches/" + bt.ID); strings.Contains(page, `action="/batches/`) || !strings.Contains(page, "nothing left to cancel") {
		t.Fatalf("cancelled batch page still offers the cancel or doesn't say why not\n%s", page)
	}
	if _, page = b.get("/jobs/" + job); strings.Contains(page, `/cancel"`) || !strings.Contains(page, "nothing left to cancel") {
		t.Fatalf("cancelled job page still offers the cancel or doesn't say why not\n%s", page)
	}
	// An approver without the run permission sees the request and why they can't cancel it.
	job2, _, _, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "user:" + admin.id})
	if err != nil {
		t.Fatal(err)
	}
	ap := w.signedIn(w.user("vera", "both", "approver"))
	if _, body := ap.get("/approvals"); !strings.Contains(body, job2) || strings.Contains(body, `/cancel"`) || !strings.Contains(body, "Cancelling needs the run permission") {
		t.Fatalf("approver's approvals page\n%s", body)
	}
	if r, _ := ap.post("/jobs/"+job2+"/cancel", url.Values{"back": {"approvals"}}, nil, false); r.StatusCode != 403 || state(job2) != "awaiting_approval" {
		t.Fatalf("an approver cancelled: %d, job %s", r.StatusCode, state(job2))
	}
}
