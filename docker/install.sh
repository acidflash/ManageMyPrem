#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Installs or updates the ManageMyPrem server with Docker Compose (docker/README.md):
# checks Docker, writes docker/.env (asks for what is missing, makes the MariaDB root password), builds and starts the
# stack, waits for the init step and the server, and prints what comes next.
# Without --trust-root it also sets up a signer in docker/signer/ (mmp-sign.sh): a passphrase-protected trust root key
# file root1.key (INSTALL.md 2.1) and mmp-sign init for the installation (2.2). LAB SETUP: the key is then on this host.
#
#   ./install.sh                         ask for what is missing
#   ./install.sh --server-name mmp.lab.example [--trust-root ed25519:… | --no-signer] [--extra-names "a b"]
#                [--bind ADDR] [--admin-external | --admin-bind ADDR] [--admin-port PORT] [--admin-user NAME] [--yes]
#
# The first admin: asked for when the server has no users yet, or --admin-user NAME (also to get a new code for one).
# It gets the admin role and a one-time registration code; docker/admin/ gets trust.json, tls-ca.crt and
# mmp-approve.exe, with which the admin registers a security key and then signs in to the GUI.
#
# The admin GUI is on 127.0.0.1 only unless --admin-external (all addresses) or --admin-bind ADDR; browsers reach it
# by the server name (WebAuthn takes no IP address), so that name must resolve to this host from where they are.
#
# Run it again to update after git pull: it keeps .env, docker/signer/ and the volumes. --reconfigure asks for the
# names again. The MariaDB root password is never changed: the database volume keeps the old one.
set -euf
umask 077

cd "$(dirname "$0")"
ENV=.env
VERSION_DEFAULT=0.15.0-alpha.1

die() { echo "install: $*" >&2; exit 1; }
say() { echo "==> $*"; }
usage() { sed -n '5,24p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

server_name="" extra_names="" extra_set=0 trust_root="" bind="" admin_bind="" admin_port="" yes=0 reconf=0 nosigner=0 newkey=0 admin_user=""
SIGNER=signer
while [ $# -gt 0 ]; do
	case "$1" in
		--server-name) server_name=${2:?}; shift ;;
		--extra-names) extra_names=${2-}; extra_set=1; shift ;;
		--trust-root) trust_root=${2:?}; shift ;;
		--bind) bind=${2:?}; shift ;;
		--admin-bind) admin_bind=${2:?}; shift ;;
		--admin-external) admin_bind=0.0.0.0 ;;
		--admin-user) admin_user=${2:?}; shift ;;
		--admin-port) admin_port=${2:?}; shift ;;
		--yes | -y) yes=1 ;;
		--reconfigure) reconf=1 ;;
		--no-signer) nosigner=1 ;;
		-h | --help) usage 0 ;;
		*) echo "install: unknown option $1" >&2; usage 2 ;;
	esac
	shift
done

# --- Docker -----------------------------------------------------------------------------------------------------------
command -v docker > /dev/null || die "Docker is not installed: https://docs.docker.com/engine/install/"
docker compose version > /dev/null 2>&1 || die "the Docker Compose plugin (docker compose) is missing"
docker info > /dev/null 2>&1 || die "cannot reach the Docker daemon: start it, or add $(id -un) to the docker group"
cv=$(docker compose version --short 2>/dev/null | sed 's/^v//')
case "$cv" in
	1.* | 2.[0-9].* | 2.1[0-9].* | 2.2[0-2].*) die "Docker Compose $cv is too old: 2.23 or later is needed (secrets from the environment)" ;;
esac

# --- .env -------------------------------------------------------------------------------------------------------------
get() { [ -f $ENV ] && sed -n "s/^$1=//p" $ENV | tail -n 1 || true; }
ask() { # ask VAR "question" default
	[ $yes -eq 1 ] && { eval "$1=\$3"; return; }
	printf '%s [%s]: ' "$2" "$3" > /dev/tty
	read -r ans < /dev/tty || ans=""
	eval "$1=\${ans:-\$3}"
}
# Every value goes into .env one per line: a value with a line break would add lines of its own (COMPOSE_FILE=…).
NL='
'
CR=$(printf '\r')
TAB=$(printf '\t')
oneline() { case "$1" in *"$NL"* | *"$CR"* | *"$TAB"*) return 1 ;; esac; }
valid_names() { for n in $1; do case "$n" in *[!A-Za-z0-9.-]* | .* | -*) return 1 ;; esac; done; }
valid_roots() {
	[ -n "$1" ] || return 1
	for k in $(echo "$1" | tr ',' ' '); do
		echo "$k" | grep -Eq '^(ed25519|p256):[0-9a-f]{32}$' || return 1
	done
}
valid_addr() { echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^\[[0-9a-fA-F:]+\]$'; }

if [ -f $ENV ]; then
	[ "$(stat -c %a $ENV)" = 600 ] || chmod 600 $ENV
	say "using the existing $ENV"
fi
[ -n "$server_name" ] || server_name=$(get MMP_SERVER_NAME)
[ $extra_set -eq 1 ] || extra_names=$(get MMP_EXTRA_NAMES)
[ -n "$trust_root" ] || trust_root=$(get MMP_TRUST_ROOT_KEY_IDS)
[ -n "$bind" ] || bind=$(get MMP_BIND)
[ -n "$admin_bind" ] || admin_bind=$(get MMP_ADMIN_BIND)
[ -n "$admin_port" ] || admin_port=$(get MMP_ADMIN_PORT)
root_pw=$(get MARIADB_ROOT_PASSWORD)
version=$(get MMP_VERSION)

if [ -z "$server_name" ] || [ $reconf -eq 1 ]; then
	ask server_name "DNS name clients and browsers use for the server" "${server_name:-$(hostname -f 2>/dev/null || hostname)}"
	[ $extra_set -eq 1 ] || ask extra_names "More names for the certificate, space-separated (empty: none)" "$extra_names"
fi
valid_names "$server_name $extra_names" && [ -n "$server_name" ] || die "bad server name: '$server_name $extra_names'"

# The trust root: given, in .env, the signer's from an earlier run, or a new key file made after the confirmation.
entry_id() { sed -n 's/.*"key_id": *"\([^"]*\)".*/\1/p' "$1" | head -n 1; }
if ! valid_roots "$trust_root" && [ -s $SIGNER/root1.entry.json ]; then
	trust_root=$(entry_id $SIGNER/root1.entry.json)
fi
if ! valid_roots "$trust_root"; then
	if [ $nosigner -eq 0 ] && [ -z "$trust_root" ]; then
		newkey=1
		trust_root=ed25519:00000000000000000000000000000000 # placeholder for the checks below; replaced after the confirmation
		if [ $yes -eq 1 ] && [ -z "${MMP_SIGN_PASSPHRASE:-}" ] && ! [ -t 0 ]; then
			die "a new trust root key needs its passphrase typed on a terminal: run interactively, or give --trust-root"
		fi
	else
		if [ $yes -eq 0 ]; then
			echo "The trust root key ID comes from mmp-sign on the signer workstation (INSTALL.md 2.1):"
			echo "  mmp-sign key new --out root1.key --label \"root 1\" --policy-entry root1.entry.json"
			echo "It looks like ed25519:0123456789abcdef0123456789abcdef. Several: comma-separated."
		fi
		ask trust_root "Trust root key ID(s)" "$trust_root"
	fi
fi
valid_roots "$trust_root" || die "bad trust root key ID(s): '$trust_root' (ed25519:<32 hex>, comma-separated)"

if { [ -z "$admin_bind" ] || [ $reconf -eq 1 ]; } && [ $yes -eq 0 ]; then
	cur=n ext=""
	[ -n "$admin_bind" ] && [ "$admin_bind" != 127.0.0.1 ] && cur=y
	ask ext "Reach the admin GUI from other machines (https://$server_name:${admin_port:-9443})? y/n" "$cur"
	case "$ext" in [yY]*) [ "$cur" = y ] || admin_bind=0.0.0.0 ;; *) admin_bind=127.0.0.1 ;; esac
fi
bind=${bind:-0.0.0.0}
admin_bind=${admin_bind:-127.0.0.1}
admin_port=${admin_port:-9443}
version=${version:-$VERSION_DEFAULT}
valid_addr "$bind" || die "bad --bind address: $bind"
valid_addr "$admin_bind" || die "bad --admin-bind address: $admin_bind"
case "$admin_port" in "" | *[!0-9]*) die "bad --admin-port: $admin_port" ;; esac
case "$version" in "" | *[!A-Za-z0-9.-]*) die "bad MMP_VERSION in $ENV: $version" ;; esac
case "$admin_user" in *[!A-Za-z0-9._@-]*) die "bad --admin-user: letters, digits and . _ @ -" ;; esac
for v in "$server_name" "$extra_names" "$trust_root" "$bind" "$admin_bind" "$admin_port" "$version"; do
	oneline "$v" || die "a value contains a line break or a tab"
done

if [ -z "$root_pw" ] || [ "$root_pw" = change-me ]; then
	if docker volume inspect mmp_db-data > /dev/null 2>&1; then
		die "the database volume mmp_db-data exists but $ENV has no MariaDB root password: restore $ENV from a backup"
	fi
	root_pw=$(head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-32)
	say "made a new MariaDB root password (in $ENV)"
fi

# The certificate is made once, for the names of the first install (the init step refuses others): check before the
# running server is stopped for a config it would refuse.
img=managemyprem/server:$version
if docker volume inspect mmp_mmp-etc > /dev/null 2>&1 && docker image inspect "$img" > /dev/null 2>&1; then
	have=$(docker run --rm -v mmp_mmp-etc:/etc/mmp:ro "$img" cert-names 2>/dev/null || true)
	# shellcheck disable=SC2086 # one name per word (set -f: no globbing)
	want=$(printf '%s\n' $server_name $extra_names | sort -u | tr '\n' ' ' | sed 's/ $//')
	[ -z "$have" ] || [ "$have" = "$want" ] ||
		die "the server certificate is for '$have', not '$want': install.sh does not rename an installed server"
fi

if [ $yes -eq 0 ]; then
	echo
	echo "  server name   $server_name${extra_names:+ ($extra_names)}"
	if [ $newkey -eq 1 ]; then
		echo "  trust root    a new key file docker/signer/root1.key (you choose its passphrase; LAB SETUP: kept on this host)"
	else
		echo "  trust root    $trust_root"
	fi
	echo "  client ports  $bind:8444-8446"
	echo "  admin GUI     $admin_bind:$admin_port$( [ "$admin_bind" = 127.0.0.1 ] && echo " (this host only)" || echo " (from other machines: https://$server_name:$admin_port)")"
	printf 'Build and start the stack? [Y/n] ' > /dev/tty
	read -r ans < /dev/tty || ans=""
	case "$ans" in [nN]*) echo "nothing changed"; exit 0 ;; esac
fi

if [ $newkey -eq 1 ]; then
	say "building mmp-sign and making the trust root key (choose a passphrase; it protects the key file)"
	[ -e $SIGNER/root1.key ] && die "$SIGNER/root1.key exists but $SIGNER/root1.entry.json doesn't: restore it, or give --trust-root"
	MMP_SIGNER_BUILD=1 ./mmp-sign.sh key new --out root1.key --label "root 1" --policy-entry root1.entry.json
	trust_root=$(entry_id $SIGNER/root1.entry.json)
	valid_roots "$trust_root" || die "no key ID in $SIGNER/root1.entry.json"
	say "trust root key $trust_root"
fi

cat > $ENV.new <<EOF
# Written by install.sh. Secrets: keep this file 0600, out of git, and in the backup with the volumes.
MMP_SERVER_NAME=$server_name
MMP_EXTRA_NAMES=$extra_names
MMP_TRUST_ROOT_KEY_IDS=$trust_root
MARIADB_ROOT_PASSWORD=$root_pw
MMP_BIND=$bind
MMP_ADMIN_BIND=$admin_bind
MMP_ADMIN_PORT=$admin_port
MMP_VERSION=$version
EOF
mv $ENV.new $ENV

# --- Start ------------------------------------------------------------------------------------------------------------

say "building and starting (the first build takes a few minutes)"
docker compose build
say "starting"
timeout 600 docker compose up -d --remove-orphans || { docker compose logs --tail 30 mmp-init >&2; die "the stack did not start (log above)"; }

say "waiting for the init step"
i=0
while :; do
	cid=$(docker compose ps -a -q mmp-init)
	state=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$cid" 2>/dev/null || echo "unknown 0")
	case "$state" in
		"exited 0") break ;;
		exited*) docker compose logs mmp-init >&2; die "the init step failed (log above)" ;;
	esac
	i=$((i + 1)); [ $i -lt 120 ] || die "the init step did not finish in 4 minutes: docker compose logs mmp-init"
	sleep 2
done

say "waiting for the server"
url="https://127.0.0.1:$admin_port/"
[ "$admin_bind" = 127.0.0.1 ] || [ "$admin_bind" = 0.0.0.0 ] || url="https://$admin_bind:$admin_port/"
i=0
until curl -ksfo /dev/null --connect-timeout 3 --max-time 5 "$url" 2>/dev/null; do
	if [ "$(docker inspect -f '{{.State.Running}}' "$(docker compose ps -q mmp-serve)" 2>/dev/null)" != true ]; then
		docker compose logs --tail 50 mmp-serve >&2; die "mmp-serve is not running (log above)"
	fi
	i=$((i + 1)); [ $i -lt 60 ] || { echo "install: the GUI did not answer at $url; check: docker compose logs mmp-serve" >&2; break; }
	sleep 2
done

# --- Next steps -------------------------------------------------------------------------------------------------------
id=$(docker compose exec -T mmp-serve cat /etc/mmp/installation-id)
signer=0
if [ -s $SIGNER/root1.entry.json ]; then
	signer=1
	if [ -s $SIGNER/home/config.json ] && ! grep -q "\"$id\"" $SIGNER/home/config.json; then
		echo "install: WARNING: docker/signer/ is set up for another installation (a new server, after down -v?)." >&2
		echo "  Sign nothing for this server until: ./mmp-sign.sh init --installation $id --keystore file --trust-root-key-id …" >&2
	elif [ ! -s $SIGNER/home/config.json ]; then
		set --
		for k in $(echo "$trust_root" | tr ',' ' '); do set -- "$@" --trust-root-key-id "$k"; done
		# keystore=file: no OS key store in a container (mmp-sign warns that this is the lab fallback).
		MMP_SIGNER_BUILD=1 ./mmp-sign.sh init --installation "$id" --keystore file "$@"
	fi
	docker compose cp mmp-serve:/etc/mmp/job-entry.json $SIGNER/job-entry.json > /dev/null 2>&1
	docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt $SIGNER/tls-ca.crt > /dev/null 2>&1
	docker compose cp mmp-serve:/etc/mmp/pki/device-ca.crt $SIGNER/device-ca.crt > /dev/null 2>&1
fi
# --- The first admin --------------------------------------------------------------------------------------------------
admin() { docker compose exec -T mmp-serve mmp-admin "$@"; }
users=$(admin user list | grep -cE '^[0-9a-f]{8}-[0-9a-f]{4}-' || true)
if [ -z "$admin_user" ] && [ "$users" -eq 0 ] && [ $yes -eq 0 ]; then
	ask admin_user "Name of the first admin user (empty: skip)" admin
	case "$admin_user" in *[!A-Za-z0-9._@-]*) die "bad admin user name: letters, digits and . _ @ -" ;; esac
fi
regcode="" reguid=""
if [ -n "$admin_user" ]; then
	if admin user list | grep -qE "^[0-9a-f-]{36}  $admin_user "; then
		say "admin user $admin_user exists: a new registration code for it"
	else
		admin user add --name "$admin_user" --role admin
	fi
	out=$(admin user registration-code --name "$admin_user" --purpose both)
	reguid=$(echo "$out" | sed -n 's/.*(user \([0-9a-f-]*\),.*/\1/p')
	regcode=$(echo "$out" | tail -n 1)
	[ -n "$reguid" ] && [ -n "$regcode" ] || die "no registration code from mmp-admin: $out"
	mkdir -p admin && chmod 700 admin
	admin trust-file --server-tls-ca /etc/mmp/pki/tls-ca.crt --server-name "$server_name" --out /var/lib/mmp/trust.json > /dev/null
	docker compose cp mmp-serve:/var/lib/mmp/trust.json admin/trust.json > /dev/null 2>&1
	docker compose exec -T mmp-serve rm -f /var/lib/mmp/trust.json
	docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt admin/tls-ca.crt > /dev/null 2>&1
	simg=managemyprem/signer:$version
	docker build -q --target signer --build-arg VERSION="$version" -t "$simg" -f server/Dockerfile .. > /dev/null
	docker run --rm --network none --entrypoint cat "$simg" /usr/share/mmp/mmp-approve.exe > admin/mmp-approve.exe
fi

echo
docker compose logs --no-log-prefix mmp-init | grep -v '^mmp-entrypoint: init done' || true
cat <<EOF

ManageMyPrem is running.
  Installation ID  $id
$(if [ "$admin_bind" = 127.0.0.1 ]; then
	echo "  Admin GUI        https://127.0.0.1:$admin_port (this host only; ./install.sh --admin-external opens it)"
else cat <<EOT
  Admin GUI        https://$server_name:$admin_port   (published on $admin_bind)
                   Browse to that name, not an IP: it must resolve to this host (DNS, or the hosts file of the
                   admin's machine). The certificate is from the server's own CA: import docker/signer/tls-ca.crt
                   (or docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt .) in the browser.
                   Docker's published ports bypass ufw: limit who reaches port $admin_port in the network.
EOT
fi)
  Status           docker compose ps
$(if [ -n "$regcode" ]; then
	where="NOTE: the admin port is on this host only, so mmp-approve and the browser must run here (with $server_name
     resolving to 127.0.0.1), or run ./install.sh --admin-external first."
	# shellcheck disable=SC2034 # used in the here-document below
	[ "$admin_bind" = 127.0.0.1 ] || where="The admin's machine must reach $server_name:$admin_port."
	cat <<EOT

First sign-in for $admin_user (the code is shown only here, valid 24 h; a new one: ./install.sh --admin-user $admin_user):
  $where
  1. Copy docker/admin/ (mmp-approve.exe, trust.json, tls-ca.crt) to the admin's Windows machine. $server_name must
     resolve to this host there (DNS or hosts file); import tls-ca.crt in the browser.
  2. With the security key (FIDO2, e.g. a YubiKey) plugged in, in that folder:
       mmp-approve.exe init --server https://$server_name:$admin_port --server-name $server_name --tls-ca tls-ca.crt --trust trust.json --user $admin_user
       mmp-approve.exe register --code $regcode --user-id $reguid
     (Linux: mmp-approve built with -tags fido2 and libfido2; the same commands.)
  3. Sign in at https://$server_name:$admin_port/ with the key (by that name: WebAuthn takes no IP address).
  It approves jobs once a POLICY lists the credential (INSTALL.md 3.2: --approver-credential).
EOT
fi)

$(if [ $signer -eq 1 ]; then cat <<EOT
Signer (LAB SETUP, docker/signer/; run it as ./mmp-sign.sh …, paths relative to docker/signer/):
  trust root key   root1.key  ($(entry_id $SIGNER/root1.entry.json)), initialised for this installation
  also there       root1.entry.json, job-entry.json, tls-ca.crt, device-ca.crt
  For real use move docker/signer/ to an offline signer workstation: the trust root key should not stay on the server.

Next (INSTALL.md 2.1 and 3):
  1. The catalog signer key:  ./mmp-sign.sh key new --out cat1.key --label "catalog 1" --policy-entry cat1.entry.json
  2. The first POLICY, BASELINE and CATALOG (INSTALL.md 3.1): export with
       docker compose exec mmp-serve mmp-admin export …
     sign with ./mmp-sign.sh review / sign --key file:root1.key, import with mmp-admin import.
EOT
else cat <<EOT
Next (INSTALL.md sections 2-5):
  1. On the signer:  mmp-sign init --installation $id --trust-root-key-id $(echo "$trust_root" | cut -d, -f1)
  2. Copy the files for the trust objects from the server:
       docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt .
       docker compose cp mmp-serve:/etc/mmp/job-entry.json .
  3. Sign the first POLICY, BASELINE and CATALOG (INSTALL.md 3.1); run mmp-admin as:
       docker compose exec mmp-serve mmp-admin …
EOT
fi)
  Back up docker/.env$( [ $signer -eq 1 ] && echo ", docker/signer/") and the volumes mmp_mmp-etc, mmp_mmp-data and mmp_db-data together.
EOF
