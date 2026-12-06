#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Runs mmp-sign (key files only, no PC/SC) in a container, on the files in docker/signer/: paths are relative to it.
#   ./mmp-sign.sh key new --out cat1.key --label "catalog 1" --policy-entry cat1.entry.json
#   ./mmp-sign.sh review policy-1.draft.json && ./mmp-sign.sh sign --key file:root1.key policy-1.draft.json
# The mmp-sign home (config, journal) is docker/signer/home. The passphrase is asked for on the terminal.
#
# LAB SETUP: the trust root key then lives on this host. INSTALL.md wants it offline on a signer workstation: for real
# use, move docker/signer/ there (or make the keys there from the start) and keep it off the server.
set -eu
cd "$(dirname "$0")"
v=$(sed -n 's/^MMP_VERSION=//p' .env 2>/dev/null | tail -n 1)
v=${v:-0.15.0-alpha.1}
img=managemyprem/signer:$v
if [ "${MMP_SIGNER_BUILD:-}" = 1 ] || ! docker image inspect "$img" > /dev/null 2>&1; then
	docker build -q --target signer --build-arg VERSION="$v" -t "$img" -f server/Dockerfile .. > /dev/null
fi
umask 077
mkdir -p signer
chmod 700 signer
tty=""
[ -t 0 ] && [ -t 1 ] && tty=-it
# MMP_SIGN_PASSPHRASE goes in by name only (not on the command line); mmp-sign calls it tests-only.
# shellcheck disable=SC2086 # $tty is empty or one word
exec docker run --rm $tty --network none --user "$(id -u):$(id -g)" ${MMP_SIGN_PASSPHRASE:+-e MMP_SIGN_PASSPHRASE} \
	-v "$PWD/signer:/signer" "$img" "$@"
