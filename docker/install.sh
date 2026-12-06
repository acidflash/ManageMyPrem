#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Installs or updates the ManageMyPrem server with Docker Compose (docker/README.md):
# checks Docker, writes docker/.env (asks for what is missing, makes the MariaDB root password), builds and starts the
# stack, waits for the init step and the server, and prints what comes next.
#
#   ./install.sh                         ask for what is missing
#   ./install.sh --server-name mmp.lab.example --trust-root ed25519:… [--extra-names "a b"] [--bind ADDR]
#                [--admin-bind ADDR] [--admin-port PORT] [--yes]
#
# Run it again to update after git pull: it keeps .env and the volumes. --reconfigure asks for the names and the trust
# root again. The MariaDB root password is never changed: the database volume keeps the old one.
set -euf
umask 077

cd "$(dirname "$0")"
ENV=.env
VERSION_DEFAULT=0.15.0-alpha.1

die() { echo "install: $*" >&2; exit 1; }
say() { echo "==> $*"; }
usage() { sed -n '5,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

server_name="" extra_names="" extra_set=0 trust_root="" bind="" admin_bind="" admin_port="" yes=0 reconf=0
while [ $# -gt 0 ]; do
	case "$1" in
		--server-name) server_name=${2:?}; shift ;;
		--extra-names) extra_names=${2-}; extra_set=1; shift ;;
		--trust-root) trust_root=${2:?}; shift ;;
		--bind) bind=${2:?}; shift ;;
		--admin-bind) admin_bind=${2:?}; shift ;;
		--admin-port) admin_port=${2:?}; shift ;;
		--yes | -y) yes=1 ;;
		--reconfigure) reconf=1 ;;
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

if ! valid_roots "$trust_root" || [ $reconf -eq 1 ]; then
	if [ $yes -eq 0 ]; then
		echo "The trust root key ID comes from mmp-sign on the signer workstation (INSTALL.md 2.1):"
		echo "  mmp-sign key new --out root1.key --label \"root 1\" --policy-entry root1.entry.json"
		echo "It looks like ed25519:0123456789abcdef0123456789abcdef. Several: comma-separated."
	fi
	ask trust_root "Trust root key ID(s)" "$trust_root"
fi
valid_roots "$trust_root" || die "bad trust root key ID(s): '$trust_root' (ed25519:<32 hex>, comma-separated)"

bind=${bind:-0.0.0.0}
admin_bind=${admin_bind:-127.0.0.1}
admin_port=${admin_port:-9443}
version=${version:-$VERSION_DEFAULT}
valid_addr "$bind" || die "bad --bind address: $bind"
valid_addr "$admin_bind" || die "bad --admin-bind address: $admin_bind"
case "$admin_port" in "" | *[!0-9]*) die "bad --admin-port: $admin_port" ;; esac
case "$version" in "" | *[!A-Za-z0-9.-]*) die "bad MMP_VERSION in $ENV: $version" ;; esac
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
	echo "  trust root    $trust_root"
	echo "  client ports  $bind:8444-8446    admin GUI  https://$admin_bind:$admin_port"
	printf 'Build and start the stack? [Y/n] ' > /dev/tty
	read -r ans < /dev/tty || ans=""
	case "$ans" in [nN]*) echo "nothing changed"; exit 0 ;; esac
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
echo
docker compose logs --no-log-prefix mmp-init | grep -v '^mmp-entrypoint: init done' || true
cat <<EOF

ManageMyPrem is running.
  Installation ID  $id
  Admin GUI        https://$admin_bind:$admin_port   (127.0.0.1: only from this host)
  Status           docker compose ps

Next (INSTALL.md sections 2-5):
  1. On the signer:  mmp-sign init --installation $id --trust-root-key-id $(echo "$trust_root" | cut -d, -f1)
  2. Copy the files for the trust objects from the server:
       docker compose cp mmp-serve:/etc/mmp/pki/tls-ca.crt .
       docker compose cp mmp-serve:/etc/mmp/job-entry.json .
  3. Sign the first POLICY, BASELINE and CATALOG (INSTALL.md 3.1); run mmp-admin as:
       docker compose exec mmp-serve mmp-admin …
  4. Back up docker/.env and the volumes mmp_mmp-etc, mmp_mmp-data and mmp_db-data together.
EOF
