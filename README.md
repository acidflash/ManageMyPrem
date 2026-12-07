# ManageMyPrem

ManageMyPrem (MMP) manages Linux and Windows machines remotely: it runs scripts and built-in tasks, installs Windows updates and Linux packages in staged rollouts, reboots within maintenance windows, and collects inventory, health and logs. It is built for environments where the management server itself must not be able to take over the machines it manages.

Website: [myprem.eu/managemyprem](https://myprem.eu/managemyprem/)

Get started with the GUI: [myprem.eu/managemyprem/get-started-gui](https://myprem.eu/managemyprem/get-started-gui/)

- **Nothing runs unless it is signed.** Tasks and the trust policy are signed offline with keys that never touch the server: a key file, or a hardware key (YubiKey PIV or an OpenPGP card). Each client checks every signature against the trust root it was installed with. The server proposes; the client enforces.
- **People approve changes.** Jobs that change a machine need an approval made with a FIDO2 security key, in the web GUI or with `mmp-approve`. Standing approvals and schedules cover routine work, within limits you sign.
- **Clients pull, never listen.** The agent polls the server over mutual TLS. A separate executor runs the work in a sandbox, under maintenance windows, quotas and egress rules.
- **Roles and audit.** Role-based access with local or OIDC sign-in (Entra ID, Keycloak), and a hash-chained audit log.

## Prerequisites

- **Server:** Debian 13 with MariaDB, a DNS name the clients can reach, and inbound TCP 8444 (enrollment), 8445 (agents) and 9443 (admin API and web GUI). A TPM 2.0 is optional; with one, the server's keys are sealed to it.
- **Clients:** Ubuntu 24.04, RHEL 9, Windows Server 2019/2022/2025 or Windows 11 (with a TPM), able to reach the server outbound.
- **Signer:** a workstation (Windows or Linux) for `mmp-sign`, with the trust root key as a passphrase-protected key file, a YubiKey with firmware 5.7 or newer (PIV, Ed25519) or an OpenPGP card that does Ed25519 on the card. Two hardware keys are recommended, so losing one doesn't lock you out.
- **Approvers:** a FIDO2 security key (or Windows Hello) each, and a current browser.
- **Optional:** an OIDC provider for sign-in.

`INSTALL.md` walks through a first installation.

## Status

**Alpha (0.15.0-alpha.7), for testing only.** See `docs/release-notes-0.15.0-alpha.7.md` and `INSTALL.md`. Vulnerabilities: `SECURITY.md`.

The design documents are kept outside this repository for now.

| Path | Contents |
|---|---|
| `mmp-common/` | The shared contract library (Go, standard library only): canonical JSON, signed envelopes, schemas, semantic checks, WebAuthn, Merkle, revocation, Windows Update results |
| `ContractVectors/` | Language-neutral test vectors and the Python reference implementation that generates them |
| `mmp-server/` | Server (Go module `mmp/server`): agent, enrollment and admin APIs, web GUI, MariaDB schema, job signing, rollouts; the admin CLI `mmp-admin`; the offline signer `mmp-sign` and the approver tool `mmp-approve` |
| `mmp-client/` | Client (Go module `mmp/client`): `mmp-agent`, `mmp-executor` and `mmp-egress` for Linux and Windows |
| `e2e/` | End-to-end test of server, signer, approver and stub clients against MariaDB |
| `packaging/` | Client packages (deb, rpm, MSI with wixl), server and release builds |
| `docs/` | `mmp-admin.md` (admin commands), `dependencies.md` (third-party modules and licences), release notes |

License: AGPL-3.0-only (see `LICENSE`), except the brand assets (see `TRADEMARKS.md`). Contributions: see `CONTRIBUTING.md`.
