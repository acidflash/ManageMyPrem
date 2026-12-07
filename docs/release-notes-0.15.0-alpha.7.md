# ManageMyPrem 0.15.0-alpha.7

**Alpha, for testing only: not for production.** Interfaces, the wire contract and the database schema may still change without a migration path between alpha releases.

This release follows 0.15.0-alpha.1. The versions in between were internal builds and were never published; 0.15.0-alpha.2 was prepared but skipped, because its Linux client still had the update-watchdog bug fixed here. What ManageMyPrem is and what works is described in the 0.15.0-alpha.1 notes (`docs/release-notes-0.15.0-alpha.1.md`); everything there still applies unless this page says otherwise.

## Security fixes

- **Windows: the agent account could get SYSTEM rights.** When a client update was handed over, the executor (SYSTEM) opened a file path chosen by the agent without checking it. A compromised agent account could name a pipe or network path it serves and impersonate the executor. The executor now builds the path itself and opens only a regular local file, without following links, with identification-only impersonation. The installer also limits the agent service to `SeChangeNotifyPrivilege`; until now it had the default set, including `SeImpersonatePrivilege`. Affects the Windows client of 0.15.0-alpha.1.
- **Enrollment didn't prove possession of the executor key.** Someone holding an enrollment token who knew an enrolled device's executor public key could request a re-enrollment of that device. After an admin approved it and an approver signed the device record, they got that device's agent certificate, with access to its job contents, and the real device's certificates were revoked. Running code or forging results was never possible: both need the executor's private key. The enrollment request now carries an `ENROLL_PROOF`, the executor's signature over the agent's certificate request and the token. The server checks it before the token counts as used, and a failed proof counts toward the five failures that burn a token.

## Client updates on SELinux hosts

- **On RHEL with SELinux enforcing, the update watchdog couldn't run.** The executor kept the watchdog (a copy of the previous executor) in `/var/lib/mmp-executor/rollback/`, where it is labelled `var_lib_t`, and systemd may not execute such a file: `mmp-watchdog.service` failed with status 203/EXEC every minute after the first client update, and setroubleshoot logged each failure. A client update that never confirmed would not have been rolled back. Ubuntu and Windows weren't affected.
- The Linux watchdog now lives in `/usr/lib/mmp/rollback/mmp-watchdog`, where the rpm's existing SELinux rule gives it `bin_t`; a relabel keeps that. The packages don't own the directory, so an upgrade or the watchdog's own rollback leaves it in place; removing the package deletes it. The executor may write that one directory under `/usr` (`ReadWritePaths=`). The package moves a copy an older executor left at the old place, so an update from 0.15.0-alpha.1 is guarded too.
- `mmp-watchdog.timer` no longer fires every minute forever: a client update starts it, the new version's confirmation (or a watchdog run with nothing left to do) stops it, and it stays enabled, so after a boot it runs once and stops.
- **The rollback on RHEL is now tested:** on RHEL 9 with SELinux enforcing, a deliberately broken client build that never confirms was rolled back to the previous version by the watchdog, the job failed with the watchdog's note, and SELinux logged no denial. The Windows rollback was tested before.

## Breaking change: upgrade the server first

A 0.15.0-alpha.1 client can't **enroll** against a 0.15.0-alpha.7 server: it sends no `ENROLL_PROOF`, and the server refuses the request (HTTP 400) without using up the token. Clients that are already enrolled keep working with the new server.

1. **Server:** stop `mmp-serve` and `mmp-worker`, replace `mmp-server` and `mmp-admin` from the new tarball, run `mmp-server migrate --config /etc/mmp/migrate.json` (migrations 0019 to 0022: the optional job label, builder drafts and the follow-up of replaced task versions), re-apply the grants if the run-time account is restricted (`mmp-admin db grants … | mariadb`), start both services.
2. **Admin tools:** replace `mmp-sign` and `mmp-approve` with the 0.15.0-alpha.7 builds. They share the contract library with the server, and `mmp-sign` needs this version to sign the GUI builder's request files.
3. **Clients:** update them with a signed `client.update` TASK for the alpha.7 package (`mmp-admin artifact upload`, `mmp-admin export client-update --task-id … --artifact … --version 0.15.0-alpha.7`), or reinstall. The Windows security fix and the Linux watchdog fix take effect only on clients running alpha.7. The update to alpha.7 was tested from the internal build before it on Ubuntu, RHEL 9 and Windows, not from 0.15.0-alpha.1 as such. Both MSIs carry ProductVersion 0.15.0, and the installer's upgrade rule replaces an installed version of any number while keeping its state (the same rule the update rollback uses). If an update fails, reinstall the client.

## Web GUI

- **Names first, IDs second.** Lists and pages lead with task names, host names, rollouts, schedules and users. IDs and digests are short chips with a Copy button, and full values sit in a "Technical details" box. States read as phrases with a reason line. "Part of" names the rollout (with ring) or schedule a job belongs to.
- A grouped sidebar with waiting counts, and one search box that takes a name, a label or an ID.
- **Optional job and batch label.** It is display text on the server only, in no signed object. The GUI marks it as the requester's label and "not signed", and `mmp-approve` never shows it: approvers decide on verified content only.
- Times are shown in the browser's time zone, with UTC (marked as UTC) on hover. Form times are entered locally and sent as UTC.
- Approvals as cards. Pending jobs and batches can be **cancelled from the approval card and the review page**, and a new **batch page** lists a batch's jobs and cancels the whole batch. Where cancel isn't offered, the page says why.

## The task builder (`docs/gui-builder.md`)

- **Catalog › New task** writes a script task in a form: parameters have a kind (text, path, number, list, yes or no, own pattern) that writes the spec. **New version from this** starts from an existing task. Drafts are kept on the server and checked on every save with the same checks `mmp-sign` runs.
- **One signing round.** The GUI builds a request file (`.mmpreq`) with the TASK and, by default, the CATALOG that adds it and takes the older version out. `mmp-sign sign` shows each object's own review and prompt; the signed file (`.mmpsigned`) is handed back in the GUI and imported with the checks of `mmp-admin import`. The GUI holds no key and signs nothing.
- **Replacing a task version.** The request's summary page lists the schedules of the old version with a tick box to move them, and says why a schedule can't move (its parameters or its standing approval don't fit the new version). When the catalog is imported, by any path, ticked schedules move and plan again at once, the old version's jobs that haven't started are cancelled (with a signed CANCEL when they are on a device), and its rollouts are paused. Schedules left on the old version raise the alert `schedule_task_inactive`.
- New permission `author` (in the default `admin` role), at the webauthn session level; creating a request and uploading a signed file need a step-up.

## Known gaps

All known gaps of 0.15.0-alpha.1 still apply, including:

- The server runs as root without systemd sandboxing (`INSTALL.md` 1.5) while it holds the device CA key and the job key. Run it on a host of its own. The server TLS CA has no name constraints, so trust it in a browser only on the machines you administer from.
- Version ordering of pre-releases (`-alpha.N`) isn't SemVer-correct against final versions yet: `0.15.0-alpha.7` sorts above `0.15.0-alpha.1`, but also above a later `0.15.0`.
- The MSI is built with wixl and signed with a self-signed certificate, so Windows warns about the publisher.
- The job label can be set in the GUI only: `mmp-admin job create` has no `--label`, and the admin API can't set one.
- GUI lists show the newest 200 rows without paging, and the audit log's filters match stored IDs, not names.
- The builder writes script tasks only: configuration items, built-in and artifact tasks still go through `mmp-admin export`. `mmp-sign` doesn't fetch open requests from the server; the request file is carried by hand.
- A schedule left on a task version that is out of the catalog records one problem per occurrence on every scheduler tick until it is moved.

## Verifying the downloads

As for 0.15.0-alpha.1: the release page lists the fingerprints of the GPG release key (`ManageMyPrem-release.asc`) and of the code-signing certificate (`ManageMyPrem-codesign.cer`). Both are the same keys as for alpha.1. Compare them with a second channel before trusting either.

1. `gpg --import ManageMyPrem-release.asc`, then `gpg --fingerprint`: compare.
2. `gpg --verify SHA256SUMS.asc SHA256SUMS`, then `sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 FILE` and compare).
3. Each artifact also has a detached signature, for example `gpg --verify mmp-client_0.15.0-alpha.7_amd64.deb.asc mmp-client_0.15.0-alpha.7_amd64.deb`. The deb and rpm carry no embedded package signature in this alpha.
4. MSI (Windows): `Get-AuthenticodeSignature .\mmp-client-0.15.0-alpha.7-x64.msi`.

## Licence

AGPL-3.0-only, except the brand assets (`TRADEMARKS.md`). Contributions need the CLA (`CLA.md`, `CONTRIBUTING.md`).
