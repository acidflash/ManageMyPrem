# GUI: names first, IDs second

Decided on 29 Nov 2026 from a mockup. This note says what the GUI does since then and where it lives in the code. No N-numbers are assigned yet.

## What changed

- **Frame.** A grouped sidebar (Operate, Approve, Set up, Follow up, Administration) replaces the row of links, with counts on Approvals, Enrollment and Alerts. The top bar has one search box (`GET /search`): devices, rollouts, schedules, standing approvals and tasks by name, jobs by label, and any of them by ID or the start of an ID. A whole ID with one hit goes straight to its page.
- **Names.** Lists lead with the task's name, the host name, the rollout or schedule name and the user's display name. An ID or digest is a short chip (start and end) with a Copy button; the whole value is in the tooltip. Detail pages collect IDs and digests in a "Technical details" box.
- **States** are shown as a phrase ("Needs approval", "Refused by the device") with a reason line under it. The stored state word is the tooltip. Common refusal codes get a sentence; the code is always shown with it.
- **Part of** replaces Origin: the rollout and ring, the schedule, or the batch.
- **Job page:** steps (created, approved, delivered, started, result), the updates of a `wua.*` result as a table, facts in a side panel.
- **Approvals:** one card per request with What, Where, When and Why, and a list of recent approvals. The review page is unchanged in substance: it shows the verified review text.
- **Times** are written by the server as `<time>` elements in UTC. `static/mmp.js` rewrites them to the browser's time zone; hovering or focusing one shows the UTC value with the word UTC in front. Without script the page shows UTC. A time field of a form is local time; the script sends its UTC value in `<name>_utc`. Schedules keep showing "When" and "Next" in the schedule's own time zone.

## Cancel where the request is, and the batch page (N382)

- A pending job or batch request can be cancelled on its card on the Approvals page ("Cancel this request instead") and on its review page, with an audited reason. Both use the existing `POST /jobs/{id}/cancel` and `POST /batches/{id}/cancel` (step-up, resumable) and go back to the Approvals page.
- A batch has a page, `GET /batches/{id}`: its label or generated name, task, requester, approvals, its jobs with their states, and the cancel of the whole batch. Creating a batch on the New job form lands there; "Part of" on a job, the approval card and search link to it.
- Where a page doesn't offer the cancel it says why: no `run` permission, no job key in this server process, a cancel already sent, or nothing left to cancel.

## The job label

`jobs.label` and `batches.label` (migration 0019): optional text of at most 120 characters, one line, set on the New job form (`jobs.Request.Label`, checked by `jobs.CleanLabel`).

- A job with a label is listed by it. Without one it is listed by its task and device, a batch by its task and device count, and a rollout's batch by the rollout name and ring.
- **The label is unsigned.** It is in no envelope: no device sees it, no approver's key covers it. It is stored in the server's database only, and in the `job.create` / `batch.create` audit rows.
- Wherever the GUI shows a label next to verified content (the job page, the Approvals page, the review page) it is marked "Label by <user> · not signed".
- **`mmp-approve` never shows the label.** `approvals.Request` and the request bundle don't carry it, and the admin API doesn't return it. Keep it that way: the workstation tool shows verified information only.

## Where it is

- `internal/gui/names.go`: times, short IDs, state phrases, refusal texts, name lookups.
- `internal/gui/pages_names.go`: the job, approval, rollout, schedule, standing approval, alert, audit, catalog and search pages.
- `internal/gui/templates/base.html`: the frame and the shared `pill`, `id` and `jobtable` templates.
- Tests: `TestFlows` (label, search), `TestCleanLabel`, `TestCancelWhereTheRequestIs` (N382), and `TestBrowser` (local times, UTC on hover, ID chips, the label preview, search), which also takes the screenshots.

## Not done

- No `--label` in `mmp-admin job create`, and the admin API can't set a label.
- The audit log's filters still match the stored actor and object ID, not names.
- The lists show the newest 200 rows without paging, as before.
