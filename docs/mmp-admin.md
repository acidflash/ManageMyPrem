# mmp-admin commands

The server-side admin CLI (LLD Server 2.1), run as root on the server. Every command takes `--config` (default `/etc/mmp/server.json`). Commands that change something are audited with the actor `admin:$USER`. The source comment of `mmp-server/cmd/mmp-admin/main.go` has the full flag lists.

| Command | What it does | Since |
|---|---|---|
| `version` | The product version (N300; also `mmp-server version`, `mmp-sign version`, `mmp-approve version`) | 11a |
| `new-id` | A new UUIDv7 (e.g. an installation ID) | 1 |
| `keys new-job-key --out FILE [--policy-entry FILE]` | The server job key (JOB, SETTINGS, CANCEL) and its POLICY entry | 1 |
| `pki init --out DIR --name HOST...` | Server TLS CA, server certificate, device CA | 5 |
| `trust-file …` | The client's `trust.json` | 2a |
| `export policy\|baseline\|task\|catalog\|revocation\|checkpoint\|client-update …` | A draft for `mmp-sign`. `export policy --browser-origin URL --browser-approvals KIND --downgrade-ack` allows approvals in the GUI for KIND (simple mode only; refused in hardened mode, Common 6.4) | 2a, 7, 8, 11a |
| `import FILE...` / `import-history [--accept-tail] FILE` | Signed objects from `mmp-sign` / its history export. A CATALOG that takes a task version out is followed up at once (N385, `docs/gui-builder.md`): the old version's jobs that haven't started are cancelled, its rollouts paused, and its schedules keep it with the alert `schedule_task_inactive` (only a builder request moves schedules). Without the job key the worker does it | 2a, 8, 0.15.0-alpha.4 |
| `user add\|role\|registration-code\|list` | Local users, roles, approver key registration codes | 2b |
| `role list [--json]` / `role bind\|unbind --name USER --role ROLE` | Roles with their permissions and every binding with its source (`direct`, `oidc_group`); add or remove a direct binding. `bind` (and `user role`) refuse a role with approve, manage-users, manage-devices or author for a totp-level OIDC user (8.1). Audited | 11b |
| `oidc list [--json]` | The configured providers (level, sync, redirect URI), the group mappings, the OIDC users with their groups, last sign-in and review flag | 11b |
| `oidc map\|unmap --provider P --group G --role R` | A group → role mapping (Entra: the group's object ID; Keycloak: the group name). A totp-level provider can't map a role with a step-up action. The bindings of the provider's users change at once, from their last groups. Audited | 11b |
| `oidc sync` | The 6-hourly directory sync now (Graph for Entra, the admin API for Keycloak) and the 90-day disable of unseen OIDC users; it decrypts the client secret with `systemd-creds` (root) | 11b |
| `oidc purge --provider P` | A provider removed from the config: its group mappings and its users (bindings, sessions, codes, credentials); audit rows stay | 11b (N330) |
| `user codes` / `user revoke-code PREFIX` | Open registration codes (hash prefix, user, purpose, creator, expiry) / end one, audited | 11b (N339) |
| `enroll token create\|list\|revoke`, `enroll list\|approve\|reject` | Enrollment tokens and decisions | 5 |
| `device list\|show\|tag\|untag\|record-draft` | Devices, canary tags, the next DEVICE_RECORD draft | 3, 4, 5 |
| `group put\|list\|delete`, `settings show\|publish` | Static groups and the SETTINGS they produce | 9 |
| `artifact upload\|list` | Packages served to `client.update` | 7 |
| `job create … [--standing ID]` / `job show JOB_ID` | One job; its state, RESULTs, cancel status | 1, 10 |
| `job cancel [--reason TEXT] JOB_ID...` | Server 7.7: draft/awaiting_approval/ready → `cancelled` at once; delivered/queued → a CANCEL signed with the job key, the job `cancel_pending` until the executor's RESULT (`cancelled`, or its own final RESULT when it had started: "came too late") | 10 (N296) |
| `batch create …` / `batch cancel [--reason TEXT] BATCH_ID` | An approval batch / cancel all its jobs and the batch (a rollout ring's batch: `rollout abort`) | 2b, 10 (N296) |
| `rollout create\|list\|show\|pause\|resume\|abort\|reboot` | Rollouts in rings (`--authorization standing --standing ID`: no ring click) | 4, 6b, 10 |
| `standing create --file PAYLOAD.json [--days N]` | A standing approval draft for `mmp-approve` | 10 |
| `standing list [--state pending\|active\|not_yet_valid\|expired\|revoked] [--json]` | ID, state, signatures collected/required, today's quota use/limit, validity, tasks, scope, creator, purpose | 10 (N298) |
| `standing show [--json] ID` | The row plus param_constraints, windows, who signed and when, schedules and rollouts using it, recent jobs, usage per UTC day (14 days) | 10 (N298) |
| `standing revoke ID` | No new jobs on the server (devices: a REVOCATION kind standing_id) | 10 |
| `schedule put …` / `schedule delete NAME` / `schedule run` | Create or replace a schedule / remove it / plan jobs now | 10 |
| `schedule list [--json]` | Name, ID, task, targets, the RRULE in words, window, standing approval and its state, next occurrence, last job, problem count; a summary line per schedule with problems | 10 (N298) |
| `schedule show [--json] NAME\|ID` | The row plus all last problems (50 at most, each cut at 300 characters), the next five occurrences, the jobs it created | 10 (N298) |
| `logs query …` / `logs gaps --device ID\|HOST` | Collected log entries / missing log batches | 10 |
| `restore [--note TEXT]`, `recovery status\|reconcile\|finish` | Recovery after a database restore | 10 |

Admin API (`/admin/v1`, a signed-in session): `GET standing-approvals[?state=]`, `GET standing-approvals/{id}`, `GET schedules` and `GET schedules/{id or name}` return the same views as JSON (N298). `POST /admin/v1/jobs/{id}/cancel` and `POST /admin/v1/batches/{id}/cancel` cancel with a step-up (N301).

The web GUI (slice 11a) runs on the same listener as the admin API (`https://SERVER:9443/`) and covers these views and most actions in the browser; signing stays in `mmp-sign` and `mmp-approve`. A task can be written in the GUI and sent to `mmp-sign` as one signing request (`docs/gui-builder.md`).

