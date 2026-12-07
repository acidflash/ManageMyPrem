# Installing ManageMyPrem 0.15.0-alpha.7

**Alpha, for testing only. Not for production.** The release notes (`docs/release-notes-0.15.0-alpha.7.md`) list what works and the known gaps.

An installation has four parts:

- **one server**: `mmp-server` with MariaDB, on Debian;
- **clients**: the agent and executor, on Ubuntu, RHEL or Windows;
- **an offline signer**: `mmp-sign` on a workstation that holds the trust root key, as a key file, a YubiKey PIV key or an OpenPGP card key;
- **approvers**: people with a FIDO2 security key, who use `mmp-approve` or the web GUI.

Nothing a client runs is trusted unless it is signed. The server proposes; the client checks every signature against the trust root it was installed with.

Tested for this alpha:

| Role | Systems |
|---|---|
| Server | Debian 13 (systemd 257, MariaDB 11.8) |
| Clients | Ubuntu 24.04, RHEL 9 (SELinux enforcing), Windows Server 2019/2022/2025, Windows 11 (a TPM is required) |
| Signer and approver | Windows 11 (`mmp-sign.exe`, `mmp-approve.exe`); Linux builds of both are in the release |

Commands below run as root on the server unless they say otherwise. `SERVER` is the server's DNS name, for example `mmp.example.test`.

## 1. Server

### 1.1 Binaries and database

```sh
apt install mariadb-server
tar xzf mmp-server-0.15.0-alpha.7-linux-amd64.tar.gz -C /usr/local/bin mmp-server mmp-admin
mkdir -p /etc/mmp /var/lib/mmp/artifacts && chmod 700 /etc/mmp
```

Three database accounts with their own passwords, kept in files only root can read:

- `mmp_migrate` creates the schema;
- `mmp_app` is the run-time account, with column-level grants;
- `mmp_retention` prunes logs.

```sh
for a in app migrate retention; do
  umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > /etc/mmp/db-$a-password
done
mariadb -e "CREATE DATABASE mmp CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
for a in app migrate retention; do
  mariadb -e "CREATE USER 'mmp_$a'@'localhost' IDENTIFIED BY '$(cat /etc/mmp/db-$a-password)'"
done
```

### 1.2 Keys and certificates

```sh
mmp-admin new-id                                   # the installation ID: note it
mmp-admin pki init --out /etc/mmp/pki --name SERVER
mmp-admin keys new-job-key --out /etc/mmp/job.key --policy-entry /etc/mmp/job-entry.json
```

`pki init` prints the server TLS CA's SHA-256 pin. Give it to the client installers out of band.

### 1.3 Configuration

`/etc/mmp/server.json` (0600). The trust root key IDs come from the signer, in step 3.1:

```json
{
  "installation_id": "<from mmp-admin new-id>",
  "public_names": ["SERVER"],
  "listen": {"agent": ":8445", "enroll": ":8444", "admin": ":9443", "artifacts": ":8446"},
  "artifacts": {"dir": "/var/lib/mmp/artifacts"},
  "admin": {"rp_id": "SERVER", "server_name": "SERVER", "origins": ["https://SERVER:9443"]},
  "db": {
    "dsn": "mmp_app@tcp(127.0.0.1:3306)/mmp", "password_file": "/etc/mmp/db-app-password",
    "migrate_dsn": "mmp_migrate@tcp(127.0.0.1:3306)/mmp", "migrate_password_file": "/etc/mmp/db-migrate-password",
    "retention_dsn": "mmp_retention@tcp(127.0.0.1:3306)/mmp", "retention_password_file": "/etc/mmp/db-retention-password"
  },
  "keys": {"job": "/etc/mmp/job.key"},
  "tls": {"cert": "/etc/mmp/pki/server.crt", "key": "/etc/mmp/pki/server.key",
          "device_ca": "/etc/mmp/pki/device-ca.crt", "pki_dir": "/etc/mmp/pki"},
  "trust_root_key_ids": ["<ed25519:… from mmp-sign>"]
}
```

Then the schema and the grants. Run the grants again after every upgrade that migrates:

```sh
mariadb -e "GRANT ALL PRIVILEGES ON mmp.* TO 'mmp_migrate'@'localhost'"
mmp-server migrate --config /etc/mmp/server.json
mmp-admin db grants --config /etc/mmp/server.json | mariadb
```

`audit_log` and `job_results` are append-only: triggers refuse UPDATE and DELETE for every account.

### 1.4 Keys in systemd credentials (recommended)

Seal the job key and the device CA key with systemd-creds, using TPM2 plus the host key when the TPM is usable. There is no PCR binding, so a firmware update doesn't lock the server out.

```sh
mmp-admin keys seal --config /etc/mmp/server.json --job /etc/mmp/job.key --device-ca /etc/mmp/pki/device-ca.key
```

The command prints the configuration change and the `LoadCredentialEncrypted=` drop-in for both units. Keep an offline copy of the plain key files before you remove them. A sealed credential can't be moved to another host.

### 1.5 Services

`/etc/systemd/system/mmp-serve.service`:

```ini
[Unit]
Description=ManageMyPrem server (serve)
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mmp-server serve --config /etc/mmp/server.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

`mmp-worker.service` is the same with `worker` instead of `serve`. Both run as root without sandboxing in this alpha (a known gap): give the server a host of its own. Then:

```sh
systemctl daemon-reload && systemctl enable --now mmp-serve mmp-worker
mmp-admin version
```

Open TCP 8444 (enrollment), 8445 (agents), 8446 (packages for `client.update`) and 9443 (admin API and GUI) to the networks that need them.

## 2. Signer workstation

Unpack `mmp-sign` and `mmp-approve` for Windows or Linux. Each verifies against `SHA256SUMS`.

### 2.1 The trust root key

Choose one:

- **Key file** (simplest): `mmp-sign key new --out root1.key --label "root 1" --policy-entry root1.entry.json`. It is encrypted with a passphrase (Argon2id and XChaCha20-Poly1305). Keep it offline.
- **YubiKey PIV** (firmware 5.7 or later): set the PIV PIN, PUK and management key with `ykman`, then `mmp-sign key generate --yubikey --slot 9c --management-key pin-protected --label "root 1" --policy-entry root1.entry.json`. The key is generated on the YubiKey with PIN and touch policy `always`, and its attestation is checked.
- **OpenPGP card** (Ed25519 in the signature slot, for example a YubiKey 5.2.3 or later, or a SmartPGP card): change the PINs with `mmp-sign card pin --openpgp --admin` and `mmp-sign card pin --openpgp`, then `mmp-sign key generate --openpgp --label "root 1" --policy-entry root1.entry.json`. The key is generated on the card. `mmp-sign card test-sign --key openpgp` checks that the card signs correctly.

Enrol a second root (another card or key file) as a backup before you depend on the first. The catalog signer key, which signs tasks and catalogs, is made the same way. It may be a key file.

### 2.2 Initialise the signer

```powershell
mmp-sign init --installation <installation ID> --trust-root-key-id <root key ID>
```

`mmp-sign` keeps a journal of everything it signs, and a copy of the journal head in the OS key store (Windows Credential Manager, Secret Service, Keychain). `mmp-sign journal verify` checks both.

## 3. Trust objects

Every signed object goes through one round: on the server, `mmp-admin export … --out X.draft.json`; on the signer, copy the draft over, then `mmp-sign review X.draft.json` and `mmp-sign sign --key … X.draft.json`; copy `X.env` back; on the server, `mmp-admin import X.env`.

### 3.1 The first POLICY, BASELINE and CATALOG

1. Copy `root1.entry.json` and the catalog signer's entry to the server. Put the root key ID into `trust_root_key_ids` in `server.json`.
2. Export the first POLICY, sign it with `--key file:root1.key` (or `--key yubikey` or `--key openpgp`), import it:

   ```sh
   mmp-admin export policy --root-key root1.entry.json --catalog-signer cat1.entry.json --job-key /etc/mmp/job-entry.json \
     --server-tls-ca /etc/mmp/pki/tls-ca.crt --device-ca /etc/mmp/pki/device-ca.crt --out policy-1.draft.json
   ```

3. Do the same for a BASELINE (`mmp-admin export baseline --class NAME=class.json`, signed by a root) and the first TASKs and CATALOG (`export task --manifest …`, `export catalog --add sha256:…`, signed by the catalog signer).

   Later tasks can be written in the web GUI instead (Catalog › New task): it builds one signing request file for `mmp-sign` with the task and the catalog, and takes the signed file back (`docs/gui-builder.md`).

### 3.2 Approvers

On the server:

- `mmp-admin user add --name NAME`;
- `mmp-admin user role --name NAME --role admin`;
- `mmp-admin user registration-code --name NAME`.

On the approver's workstation, `mmp-approve register` with that code and the security key. A POLICY round then adds the credential: `export policy --approver-credential KEY_ID=approve,request,device_record`. The web GUI at `https://SERVER:9443/` signs in with the same key. OIDC providers (Entra ID, Keycloak) can be added for sign-in and group-based roles; see `docs/mmp-admin.md`.

## 4. Clients

The server writes the client's trust file, and an enrollment token per batch of installs:

```sh
mmp-admin trust-file --config /etc/mmp/server.json --server-tls-ca /etc/mmp/pki/tls-ca.crt --server-name SERVER --out trust.json
mmp-admin enroll token create --config /etc/mmp/server.json --class NAME --expires 24h
```

**Ubuntu and RHEL:**

```sh
mmp-client-setup --trust trust.json --token TOKEN --ca-fingerprint sha256:<pin> --package mmp-client_0.15.0-alpha.7_amd64.deb
```

Use the `.rpm` on RHEL. The agent enrolls at its first start.

**Windows** (elevated). `MMPKEEPSTATE=1` on uninstall keeps the identity.

```bat
msiexec /i mmp-client-0.15.0-alpha.7-x64.msi TRUSTFILE=C:\path\trust.json ENROLLTOKEN=TOKEN CAFINGERPRINT=sha256:<pin> /qn
```

Then, on the server:

- `mmp-admin enroll list` shows the pending device;
- `mmp-admin enroll approve ID` approves it;
- an approver signs its first device record: `mmp-approve sign-record`, or the GUI.

The device's certificate is issued within seconds.

## 5. First job

```sh
mmp-admin job create --config /etc/mmp/server.json --device DEVICE_ID --task sha256:<task digest>
mmp-admin job show --config /etc/mmp/server.json JOB_ID
```

Read-only tasks run at once. Change and privileged tasks wait for an approval (`mmp-approve approve JOB_ID`, or the GUI) and for a maintenance window of the device's classes.

## Updating

Clients update through `client.update` jobs: upload the package (`mmp-admin artifact upload`), export a `client-update` TASK, sign it and add it to a CATALOG, then approve a job, a batch or a rollout. The server updates by replacing the binaries and running `mmp-server migrate` and `mmp-admin db grants` again.
