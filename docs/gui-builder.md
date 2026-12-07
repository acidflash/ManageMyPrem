# The builder: tasks written in the GUI, signed with mmp-sign

Decided on 1 Dec 2026 from a mockup; steps 1 and 2 of the plan are built (the task form and the signing round, N384), and step 3 (replacing a task version: schedules move, old jobs are cancelled, N385, with the re-planning of N389; N386 and N387 to confirm, N388 backlog). All three steps are in 0.15.0-alpha.7.

Before the builder a new task took a manifest file, a script file, a copy to the server and two rounds of `mmp-admin export`, `mmp-sign sign` and `mmp-admin import` (the TASK, then the CATALOG). That route still works. The builder is the same round with a form in front and one file each way.

## What it does

1. **Catalog › New task** opens a form: name, task ID, version, operating systems, the script, parameters, risk, account, network, restart, timeout, result format. A parameter has a kind (text, Windows path, Linux path, number, one of a list, yes or no, own pattern); the kind writes the spec, so nobody writes a pattern unless they pick "own pattern". **New version from this** on a script task's page starts from that task with the next version.
2. The draft is saved on the server (`builder_drafts`, migration 0020). It is checked on every save: the TASK schema and semantic rules, that the version isn't imported, and the check `mmp-sign` runs on a draft (`draft.Check`), which also gives the effective risk and the signatures the task needs.
3. **Save and continue** shows what the signers will be asked to sign. **Create signing request** (step-up) fixes the draft and builds the request: the TASK draft and, when "Add it to the catalog in the same signing round" is ticked (the default), the CATALOG draft that adds the task and takes its older active version out.
4. The request page offers one file, `<task>-<version>.mmpreq`. On the signing workstation: `mmp-sign sign --key KEY FILE.mmpreq`. Each object gets its own review and its own prompt (`Type yes to sign the task:`, then `Type yes to sign the catalog:`). A no to the catalog leaves the task signed but not offered to devices. `mmp-sign` writes `FILE.mmpsigned`.
5. The signed file is handed back on the request page (step-up). The server imports it with the checks of `mmp-admin import`.

A task that was signed without the catalog is imported as "Not active". **Add to the catalog** on its page creates a request with only the CATALOG draft.

## Trust

- The GUI holds no key and signs nothing. A draft is the author's text; a request is what the server made of it. A server that was tampered with could build something else, as it could with `mmp-admin export`: the review in `mmp-sign`, on the signer's workstation, is where a person sees what the keys sign. It shows the whole script.
- `mmp-sign` treats each draft of a request exactly as a draft file: the same check, review and journal entry. The request's title is shown as "named by the server (not signed, not verified)".
- An upload can import only the objects its request was built for, by digest (`object_digest`, `catalog_digest`), and only with signatures that verify. Anything else in the file refuses the whole upload before anything is imported. POLICY, BASELINE, REVOCATION and DEVICE_RECORD can't come in this way.
- A CATALOG draft of a request lists an item that isn't signed yet. The server can't put that item's envelope into the draft's context, so `mmp-sign` adds it right after it signed the item (`signreq.Attach`); the catalog's review then shows the item as ADDED. The context is not part of what is signed. A catalog whose new item didn't get all its signatures in the run isn't offered.
- Permission `author` (new; the default `admin` role holds it, `operator` and `approver` don't). It needs a webauthn-level session, like `approve`, `manage-users` and `manage-devices`. Creating a request and handing a signed file back need a step-up; a step-up doesn't lose the uploaded file (it travels in the pending action, N336).
- Audit: `builder.draft`, `builder.request`, `builder.request_cancel`, `builder.discard`, `builder.upload`, and the usual `import` rows with the user as actor.

## A request that is out of date

A request's CATALOG draft has the next generation number. If another catalog is imported first, the number is taken and the import would refuse the request's catalog. The request page says so; "Cancel the request and edit the draft" turns it back into a draft, and a new request is built on the newest catalog. If the signed file of an out-of-date request is uploaded anyway, the task is imported and the catalog refused; the task can then be added to the catalog from its page.

## A new version replaces the old one (step 3, N385)

With the box ticked, the request's catalog takes the task's other active versions out (decided 1 Dec). Devices refuse a task that isn't in their newest catalog when a job starts (E_TASK_UNKNOWN), and schedules create jobs up to a device's `max_advance_s` ahead, so the import of such a catalog is followed up by the server (decided 4 Dec).

### The summary page

For each version the request replaces, the summary page ("Create signing request") shows:

- every schedule that uses it, with a tick box "move to the new version when the catalog is imported", ticked by default, and how many of its jobs haven't started;
- a schedule that can't move with its box unticked and greyed out, the reason and what to do. It can't move when its parameters don't validate against the new version's parameter spec (an unknown or missing required parameter, a value outside the new rule), or, with a standing approval, when the approval lists only the old version's digest (or doesn't name the task), its `param_constraints` don't narrow the new version's spec, or the schedule's parameters are outside them. The fix is a new standing approval (`mmp-admin standing create`, signed with mmp-approve) or new parameters (`mmp-admin schedule put`), then `schedule put` onto the new version;
- the standing approvals that cover the old version, and whether they cover the new one;
- the old version's other jobs that haven't started (one-off jobs, batches): they are cancelled, so they can be created again;
- rollouts of the old version that haven't ended (a warning, see below).

The choices are posted with "Create signing request" and kept with the request (`builder_drafts.schedule_moves`); they survive a step-up. They are server-side data: nothing that is signed changes. A forged tick for a schedule that can't move is ignored. The request page lists the choices. A catalog-only request ("Add to the catalog") has no summary page: every schedule that can move, moves.

### At the import

The import of a CATALOG notes, in its own transaction, every TASK version the previous catalog had active and the new one doesn't (`task_replacements`, migration 0021), whatever path imported it: the builder's upload, `mmp-admin import`, the admin API. The follow-up (package `replace`) runs right after the import where the job key is at hand (the builder's upload in the GUI, `mmp-admin import`) and otherwise on the worker's next tick, one transaction per replaced version:

1. Ticked schedules that still can move get the new task digest (`schedule.move`). Any other schedule of the old version keeps it, gets the reason in its last problems and raises the alert `schedule_task_inactive` (audit `schedule.task_inactive`). The Schedules page marks it "Task not in the catalog"; `mmp-admin schedule put` onto an active version resolves the alert.
2. Every job of the old version that hasn't started is cancelled with the existing cancel machinery, reason "task version replaced by <new digest>": draft, awaiting approval and ready at once; delivered and queued with a CANCEL signed with the job key (they wait in cancel_pending for the device). A batch waiting for its approval with nothing left to approve leaves the inbox. Jobs that started run on.
3. A rollout of the old version that hasn't ended is paused (audited, with the reason in its last error) and its jobs that haven't started are cancelled, reboot follow-ups included. The rollout engine counts a cancelled job's device as excluded, not bad, so nothing stops; a paused rollout creates no next ring, and resume is refused while its task is out of the catalog. Abort it and start a rollout of the new version.
4. After the commit the moved schedules plan at once with the new version (`schedule.replan`, the jobs' own `job.create` rows): standing-mode schedules get ready jobs if the standing approval covers the new version, the others jobs that wait for approval as usual. An occurrence whose jobs were all cancelled this way is planned under `schedule:<id>:<time>:<12 hex digits of the new digest>` (one job per origin_ref), also while the device hasn't confirmed the CANCEL yet (cancel_pending: the device refuses the old version anyway). The follow-up lists the jobs it cancelled (`task_replacement_jobs`, migration 0022, N389); the scheduler's tick, which looks at every occurrence inside the horizon, re-plans the same way when the follow-up ran without it. A job of the schedule's current version, a job cancelled for another reason, or one that ran ("came too late") ends the occurrence, so one occurrence and device never get two jobs of the same version. (An earlier build re-planned only occurrences whose old job was already cancelled, so queued jobs that were cancel_pending at the import got nothing: N389.)
5. `catalog.replace` records the whole follow-up.

Decided while building, to be confirmed: N386 (a rollout of the replaced version is paused, not aborted) and N387 (a catalog not made by the builder moves no schedule; a catalog-only request moves every schedule that can move; ticks are fixed when the request is built). Backlog: N388 (a schedule left on a version that is out of the catalog still records one problem per occurrence on every tick).

A declined catalog (the task signed, the catalog not) imports no CATALOG, so nothing moves or is cancelled. An out-of-date request's catalog is refused at import: the same. A catalog not made by the builder (`mmp-admin import`) moves no schedule: nobody ticked one. Its schedules keep the old version and raise `schedule_task_inactive`; the old version's jobs are cancelled and its rollouts paused as above.

## Files

- `mmp-request/v1` (`.mmpreq`): `request_id`, `installation_id`, `title` (display text), `objects` (drafts in signing order, at most 8). `mmp-sign` saves the signatures collected back into it after every object, for the next signer of an M-of-N rule.
- `mmp-signed/v1` (`.mmpsigned`): `request_id`, `installation_id`, `envelopes` (the objects that have all their signatures). At most 640 KiB at upload.

## Where it is

- `mmp-server/internal/builder`: the form (`form.go`), drafts, checks, requests and the upload (`builder.go`).
- `mmp-server/internal/replace`: step 3: can a schedule move (`Decide`), the summary page's preview (`Inspect`), the follow-up of an import (`Applier`). `internal/publish` notes replaced versions at import; the worker (`cmd/mmp-server`) and `mmp-admin import` run the follow-up.
- `mmp-server/internal/signreq`: the two file formats and `Attach`.
- `mmp-server/cmd/mmp-sign/request.go`: `mmp-sign review|sign` on a request file.
- `mmp-server/internal/export`: `CatalogWith` (a catalog draft that lists an item of the same request).
- `mmp-server/internal/gui/builder.go` and the templates `taskdraft`, `taskconfirm`, `sigrequest`, `sigrequests`; the Catalog page and the task page have the buttons.
- Tests: `internal/builder` (the round with the real `mmp-sign` binary: two prompts, a declined catalog that moves nothing, replace, the catalog-only request that moves a schedule, refused uploads, an out-of-date request), `internal/replace` (`TestDecide`, and `TestApply` on MariaDB: moved, kept and can't-move schedules, cancelled jobs with a signed CANCEL, re-planned jobs, a paused rollout whose device is excluded, audit rows, a catalog not made by the builder; `TestReplanCancelPending`: jobs on the device at the import, re-planned at once or by the tick, an ordinary cancel ending its occurrence), `internal/gui` `TestBuilderFlow`, `TestBuilderCSRF` and `TestBuilderReplace`, and `TestBrowser` (the form in Chromium up to the request file, and the summary page of a replacing version).

## Not done

- Configuration items in the builder (step 4); `mmp-admin export config-item` is the route for them.
- `mmp-sign` fetching open requests from the server (step B).
- Built-in tasks, artifact tasks, a sandbox profile and list parameters can't be written in the form. A copy keeps a sandbox profile and list parameters as they are.
- After the upgrade, re-apply the database grants (`mmp-admin db grants`): the run-time account needs its grants on `builder_drafts` (with `schedule_moves`), `task_replacements` and `task_replacement_jobs` (migrations 0020 to 0022).
- The tick boxes are fixed when the request is built; to change them, cancel the request and build it again. A schedule created after the request was built isn't ticked: it keeps the old version with the alert.
