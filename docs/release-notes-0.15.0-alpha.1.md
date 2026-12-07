# ManageMyPrem 0.15.0-alpha.1

**Alpha, for testing only: not for production.** The first public build. Interfaces, the wire contract and the database schema may still change without a migration path between alpha releases.

## What it is

Security-focused, role-based remote management of Linux and Windows machines. Clients pull work over mTLS and run only what is signed:

- trust objects (POLICY, BASELINE, CATALOG, TASK) are signed offline with `mmp-sign`;
- jobs are signed by the server;
- change and privileged jobs also need an approver's FIDO2 signature.

The client checks every signature itself.

## What works in this alpha

- **Server** (Debian, MariaDB):
  - agent, enrollment, admin API and web GUI;
  - job signing, batches with Merkle proofs, rollouts in rings with health gates, standing approvals and schedules;
  - maintenance windows, cancel, log collection, client updates;
  - restore and recovery mode after a database restore;
  - least-privilege database accounts and append-only audit tables;
  - keys sealed with systemd-creds.
- **Clients:**
  - Ubuntu and RHEL: script tasks in sandboxed transient systemd units, `pkg.list_updates`/`pkg.upgrade` through a filtering egress proxy, `system.reboot`;
  - Windows: PowerShell tasks as a low-integrity S4U user in a Job Object, Windows Update scan and install (`wua.*`), reboot. The executor key is in the TPM, and so is the agent's TLS key when the TPM can hold it.
- **Signing** (`mmp-sign`): passphrase key files, YubiKey PIV (firmware 5.7+) and OpenPGP cards (Ed25519). Every signature covers a 127-byte digest form, whatever the object's size. M-of-N rounds, a signer journal with an OS key store copy, revocations and checkpoints.
- **Approvals** (`mmp-approve`, or the GUI): FIDO2 security keys on Windows (webauthn.dll) and Linux (libfido2). OIDC sign-in (Entra ID, Keycloak) for the GUI, with group-based roles.

## Known gaps

- One server; no clustering, and no packages for the server (install from the tarball, see `INSTALL.md`).
- Client updates name packages by SHA-256 only; Authenticode publisher and winget identities aren't checked yet.
- On Linux the agent's TLS key is a file (0600), not in a TPM.
- The server's and the clients' own signatures still use the old (ver 1) form; old-form acceptance stays until before 1.0.
- The GUI has no read-only role, no browser registration of security keys, and groups, schedules, standing approvals and roles are read-only there (`mmp-admin` changes them).
- Version ordering of pre-releases (`-alpha.N`) isn't SemVer-correct yet. Install 0.15.0-alpha.1 fresh, and expect to reinstall for the next alpha.
- The MSI is built with wixl and signed with a self-signed certificate (below), so Windows warns about the publisher.
- Smart-card backends were tested on a few cards only: YubiKey PIV, one SmartPGP card and recorded YubiKey OpenPGP exchanges.
- The design documents aren't published yet.
- The server runs as root without systemd sandboxing (`INSTALL.md` 1.5) while it holds the device CA key and the job key and serves the enrollment, agent, package and admin listeners. Run it on a host of its own. The server TLS CA has no name constraints and its key stays on the server, so a browser that trusts it for the GUI trusts it for any name: trust it only on the machines you administer from.

## Verifying the downloads

The release page lists the fingerprints of the GPG release key (`ManageMyPrem-release.asc`) and of the self-signed code-signing certificate (`ManageMyPrem-codesign.cer`). Compare them with a second channel before trusting either.

1. `gpg --import ManageMyPrem-release.asc`, then `gpg --fingerprint`: compare.
2. `gpg --verify SHA256SUMS.asc SHA256SUMS`, then `sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 FILE` and compare).
3. Each artifact also has a detached signature, for example `gpg --verify mmp-client_0.15.0-alpha.1_amd64.deb.asc mmp-client_0.15.0-alpha.1_amd64.deb`. The deb and rpm carry no embedded package signature in this alpha.
4. MSI (Windows): `Get-AuthenticodeSignature .\mmp-client-0.15.0-alpha.1-x64.msi`. The signer is the self-signed certificate. Windows reports it as untrusted unless you import `ManageMyPrem-codesign.cer` as a trusted publisher on test machines.

## Licence

AGPL-3.0-only, except the brand assets (`TRADEMARKS.md`). Contributions need the CLA (`CLA.md`, `CONTRIBUTING.md`).
