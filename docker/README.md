# ManageMyPrem server in Docker

The server, its worker and MariaDB with Docker Compose. It does what [INSTALL.md](../INSTALL.md) section 1 does by hand; the signer, the trust objects and the clients (sections 2–5) are as there.

## Start

```sh
cd docker
./install.sh        # asks for the server name and the trust root key ID, writes .env, builds, starts and waits
```

`./install.sh --server-name mmp.lab.example --trust-root ed25519:… --yes` does the same without questions. Run it again after `git pull` to update: it keeps `.env`, `signer/` and the volumes.

### The first admin

When the server has no users yet, `install.sh` asks for the first admin's name (or `--admin-user NAME`; again for a new code). It creates the user with the admin role and prints a one-time registration code (24 h) with the `mmp-approve` commands, and puts `mmp-approve.exe`, `trust.json` and `tls-ca.crt` in `docker/admin/`. On the admin's machine, with a FIDO2 security key: `mmp-approve.exe init …`, `mmp-approve.exe register --code …`, then sign in at `https://SERVER_NAME:9443/` with the key. The admin's machine must reach the admin port (`--admin-external`) and resolve the server name.

### The signer (lab setup)

Without `--trust-root` (and without `--no-signer`), `install.sh` also does INSTALL.md 2.1 and 2.2 in `docker/signer/`: it builds `mmp-sign` (key files only), makes the trust root key file `root1.key` with a passphrase you type, and runs `mmp-sign init` for the installation (key store `file`, the lab fallback). It copies `job-entry.json`, `tls-ca.crt` and `device-ca.crt` there for the first POLICY. Run `mmp-sign` with `./mmp-sign.sh …`; paths are relative to `docker/signer/`:

```sh
./mmp-sign.sh key new --out cat1.key --label "catalog 1" --policy-entry cat1.entry.json
./mmp-sign.sh review policy-1.draft.json
./mmp-sign.sh sign --key file:root1.key policy-1.draft.json
```

The trust root key is then on the Docker host. INSTALL.md keeps it offline on a signer workstation: for real use, move `docker/signer/` there, or make the key there and give `install.sh --trust-root`.

By hand:

```sh
cd docker
cp .env.example .env && chmod 600 .env    # fill in MMP_SERVER_NAME, MMP_TRUST_ROOT_KEY_IDS, MARIADB_ROOT_PASSWORD
docker compose up -d --build
docker compose logs mmp-init              # the server TLS CA pin, the job key's POLICY entry
```

`MMP_TRUST_ROOT_KEY_IDS` is the trust root key ID from `mmp-sign` (INSTALL.md 2.2). Changing it later in `.env` and running `docker compose up -d` again rewrites `server.json`.

## What runs

| Service | Does |
|---|---|
| `db` | MariaDB 11.4, data in the volume `db-data` |
| `mmp-init` | Runs once at every `up`: makes the installation ID, the three database passwords, the PKI and the job key the first time (volume `mmp-etc`, mounted at `/etc/mmp`); writes `server.json` from `.env`; creates the database and the accounts `mmp_app`, `mmp_migrate` and `mmp_retention`; migrates and applies the grants |
| `mmp-serve` | `mmp-server serve`: ports 8444 (enrollment), 8445 (agents), 8446 (packages), 9443 (admin API and GUI) |
| `mmp-worker` | `mmp-server worker` |

## mmp-admin

```sh
docker compose exec mmp-serve mmp-admin device list
docker compose exec mmp-serve mmp-admin enroll token create --class lab --expires 24h
docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt .     # files for mmp-admin export policy and trust-file
```

## Differences from a host install

- The job key and the device CA key are plain 0600 files in the `mmp-etc` volume: systemd credentials (INSTALL.md 1.4) aren't available in a container. Protect the Docker host and back the volume up.
- The admin API and GUI are published on 127.0.0.1 only; set `MMP_ADMIN_BIND` to the admin network's address to reach them from there. Docker's published ports bypass ufw.
- The MariaDB root password reaches the containers as a Compose secret (`/run/secrets/mariadb_root`), not in their environment.
- The database accounts are `'mmp_…'@'%'` (they connect from another container), not `@'localhost'`. The database isn't published to the host.
- Back up the volumes `mmp-etc`, `mmp-data` and `db-data` together.

## Update

```sh
git pull && docker compose up -d --build    # mmp-init migrates and re-applies the grants
```
