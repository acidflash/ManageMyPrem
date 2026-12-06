#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Entry point of the server image (docker/compose.yaml).
#
#   init          INSTALL.md 1.1-1.3 in a container: installation ID, the three database passwords, the PKI and the job
#                 key (each made once, kept in /etc/mmp), server.json written from the environment, the database and
#                 its accounts, the schema and the grants. Safe to run again: it runs at every start of the stack.
#   serve|worker  mmp-server serve|worker --config /etc/mmp/server.json
#   admin ARGS    mmp-admin ARGS (the default --config is /etc/mmp/server.json)
#   cert-names    the names in the server certificate (install.sh checks them before a change)
#   anything else is run as given.
set -euf
umask 077
ETC=/etc/mmp
CFG=$ETC/server.json

die() { echo "mmp-entrypoint: $*" >&2; exit 1; }

sql_root() { MYSQL_PWD=$(cat "$MARIADB_ROOT_PASSWORD_FILE") mariadb -h "$DB_HOST" -P "$DB_PORT" -u root --protocol=tcp "$@"; }

# names N…: the names sorted and space-separated. cert_names: the DNS and IP names of the server certificate, so.
names() { printf '%s\n' "$@" | sort -u | tr '\n' ' ' | sed 's/ $//'; echo; }
cert_names() {
	# shellcheck disable=SC2046 # one name per word
	names $(openssl x509 -in $ETC/pki/server.crt -noout -ext subjectAltName | sed 1d | tr ',' '\n' |
		sed -n 's/^ *DNS://p; s/^ *IP Address://p')
}

init() {
	: "${MMP_SERVER_NAME:?set MMP_SERVER_NAME in .env (the DNS name clients and browsers use)}"
	: "${MMP_TRUST_ROOT_KEY_IDS:?set MMP_TRUST_ROOT_KEY_IDS in .env (ed25519:… from mmp-sign, comma-separated)}"
	: "${MARIADB_ROOT_PASSWORD_FILE:=/run/secrets/mariadb_root}"
	[ -s "$MARIADB_ROOT_PASSWORD_FILE" ] || die "no MariaDB root password in $MARIADB_ROOT_PASSWORD_FILE (MARIADB_ROOT_PASSWORD in .env)"
	DB_HOST=${MMP_DB_HOST:-db}
	DB_PORT=${MMP_DB_PORT:-3306}
	DB_NAME=${MMP_DB_NAME:-mmp}
	case "$DB_NAME" in *[!A-Za-z0-9_]* | "") die "MMP_DB_NAME must be letters, digits and _" ;; esac
	ADMIN_PORT=${MMP_ADMIN_PORT:-9443}

	[ -s $ETC/installation-id ] || mmp-admin new-id > $ETC/installation-id
	for a in app migrate retention; do
		[ -s $ETC/db-$a-password ] || head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > $ETC/db-$a-password
	done
	# PKI and job key are made in a scratch place and moved in whole: an interrupted init leaves nothing half-made.
	if [ ! -d $ETC/pki ]; then
		rm -rf $ETC/pki.tmp
		set -- --out $ETC/pki.tmp
		for n in $MMP_SERVER_NAME ${MMP_EXTRA_NAMES:-}; do set -- "$@" --name "$n"; done
		mmp-admin pki init "$@"
		mv $ETC/pki.tmp $ETC/pki
	fi
	if [ ! -e $ETC/job.key ]; then
		rm -f $ETC/job.key.tmp $ETC/job-entry.json.tmp
		mmp-admin keys new-job-key --out $ETC/job.key.tmp --policy-entry $ETC/job-entry.json.tmp
		mv $ETC/job-entry.json.tmp $ETC/job-entry.json
		mv $ETC/job.key.tmp $ETC/job.key
	fi
	# The server certificate is made once, for the names at that time: refuse a config whose names differ from them.
	# shellcheck disable=SC2086 # one name per word (set -f: no globbing)
	want=$(names $MMP_SERVER_NAME ${MMP_EXTRA_NAMES:-})
	have=$(cert_names)
	[ "$have" = "$want" ] || die "the server certificate is for '$have', not '$want': set those names in .env again"
	for f in $ETC/pki/tls-ca.crt $ETC/pki/server.crt $ETC/pki/server.key $ETC/pki/device-ca.crt $ETC/pki/device-ca.key $ETC/job.key; do
		[ -s "$f" ] || die "$f is missing or empty: restore /etc/mmp from a backup"
	done

	roots=""
	for k in $(echo "$MMP_TRUST_ROOT_KEY_IDS" | tr ',' ' '); do
		case "$k" in *[!A-Za-z0-9:_-]*) die "bad trust root key ID: $k" ;; esac
		roots="$roots${roots:+, }\"$k\""
	done
	[ -n "$roots" ] || die "MMP_TRUST_ROOT_KEY_IDS is empty"
	names=""
	for n in $MMP_SERVER_NAME ${MMP_EXTRA_NAMES:-}; do
		case "$n" in *[!A-Za-z0-9.-]*) die "bad server name: $n" ;; esac
		names="$names${names:+, }\"$n\""
	done
	dsn() { echo "mmp_$1@tcp($DB_HOST:$DB_PORT)/$DB_NAME"; }
	cat > $CFG.new <<EOF
{
  "installation_id": "$(cat $ETC/installation-id)",
  "public_names": [$names],
  "listen": {"agent": ":8445", "enroll": ":8444", "admin": ":9443", "artifacts": ":8446"},
  "artifacts": {"dir": "/var/lib/mmp/artifacts"},
  "admin": {"rp_id": "$MMP_SERVER_NAME", "server_name": "$MMP_SERVER_NAME", "origins": ["https://$MMP_SERVER_NAME:$ADMIN_PORT"]},
  "db": {
    "dsn": "$(dsn app)", "password_file": "$ETC/db-app-password",
    "migrate_dsn": "$(dsn migrate)", "migrate_password_file": "$ETC/db-migrate-password",
    "retention_dsn": "$(dsn retention)", "retention_password_file": "$ETC/db-retention-password"
  },
  "keys": {"job": "$ETC/job.key"},
  "tls": {"cert": "$ETC/pki/server.crt", "key": "$ETC/pki/server.key", "device_ca": "$ETC/pki/device-ca.crt", "pki_dir": "$ETC/pki"},
  "trust_root_key_ids": [$roots]
}
EOF
	mv $CFG.new $CFG

	i=0
	until sql_root -e "SELECT 1" > /dev/null 2>&1; do
		i=$((i + 1)); [ $i -lt 60 ] || die "MariaDB at $DB_HOST:$DB_PORT not reachable"
		sleep 2
	done
	# The accounts connect from other containers: host '%'. The passwords go into SQL run as root: only [A-Za-z0-9].
	for a in app migrate retention; do
		case "$(cat $ETC/db-$a-password)" in "" | *[!A-Za-z0-9]*) die "$ETC/db-$a-password must be [A-Za-z0-9]+" ;; esac
	done
	{
		echo "CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;"
		for a in app migrate retention; do
			p=$(cat $ETC/db-$a-password)
			echo "CREATE USER IF NOT EXISTS 'mmp_$a'@'%' IDENTIFIED BY '$p';"
			echo "ALTER USER 'mmp_$a'@'%' IDENTIFIED BY '$p';"
		done
		echo "GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO 'mmp_migrate'@'%';"
	} | sql_root
	mmp-server migrate --config $CFG
	mmp-admin db grants --config $CFG --app 'mmp_app@%' --retention 'mmp_retention@%' --migrate 'mmp_migrate@%' | sql_root "$DB_NAME"
	echo "mmp-entrypoint: init done (installation $(cat $ETC/installation-id), server name $MMP_SERVER_NAME)"
}

cmd=${1:-serve}
[ $# -gt 0 ] && shift
case "$cmd" in
	init) init ;;
	serve | worker) exec mmp-server "$cmd" --config $CFG "$@" ;;
	admin) exec mmp-admin "$@" ;;
	cert-names) cert_names ;;
	*) exec "$cmd" "$@" ;;
esac
