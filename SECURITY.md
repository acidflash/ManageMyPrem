# Security policy

ManageMyPrem is in **alpha** (0.15.0-alpha.7). It is published for testing and review; don't use it to manage production machines yet.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability** (under Advisories). Don't open a public issue. Include what you found, the version (`mmp-server version`, `mmp-sign version`, the client's version), and how to reproduce it if you can. You will get an acknowledgement, and a fix or a decision, before anything is published. Reports in English or Swedish are welcome.

## Scope

Everything in this repository: the server, the clients, `mmp-sign`, `mmp-approve`, the contract library and the release artifacts. Of particular interest:

- anything that lets a client run, or a server deliver, an object that wasn't signed as the trust rules require (POLICY, BASELINE, CATALOG, TASK, JOB, approvals);
- the executor's isolation of tasks (systemd units on Linux, low-integrity S4U runs on Windows);
- the admin API and the web GUI (authentication, step-up, CSRF, escaping);
- key handling in `mmp-sign` (key files, YubiKey PIV, OpenPGP cards) and the signer journal.

## Verifying a release

Each release has `SHA256SUMS`, signed with the project's GPG release key (`SHA256SUMS.asc`), and a detached signature per package. The Windows MSI is signed with Authenticode. The release page gives the fingerprints of the GPG key and the code-signing certificate.
