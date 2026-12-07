#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Builds the release artifacts of one product version (N300, N368), unsigned: signing is a separate step on the
# release manager's machine (detached GPG signatures, Authenticode for the MSI).
#
#   VERSION=0.15.0-alpha.7 OUT=dist-release packaging/release.sh
#
#   mmp-server-<v>-linux-amd64.tar.gz       mmp-server, mmp-admin (Debian; CGO_ENABLED=0)
#   mmp-admin-tools-<v>-windows-amd64.zip   mmp-sign.exe, mmp-approve.exe (Windows PC/SC and webauthn.dll, no cgo)
#   mmp-admin-tools-<v>-linux-amd64.tar.gz  mmp-sign (cgo, libpcsclite: -tags pcsc), mmp-approve (cgo, libfido2: -tags fido2)
#   mmp-client_<v>_amd64.deb, mmp-client-<v>-1.x86_64.rpm, mmp-client-<v>-x64.msi   (packaging/build.sh)
#   SHA256SUMS
set -eu
V=${VERSION:?VERSION}
OUT=${OUT:?OUT}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
LD="-buildid= -X mmp/common/version.Product=$V"
DOCS="$ROOT/LICENSE $ROOT/TRADEMARKS.md $ROOT/INSTALL.md"

echo "== server"
mkdir -p "$W/server"
(cd "$ROOT/mmp-server" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$LD" -o "$W/server/" ./cmd/mmp-server ./cmd/mmp-admin)
cp $DOCS "$W/server/"
tar czf "$OUT/mmp-server-$V-linux-amd64.tar.gz" --owner=0 --group=0 -C "$W/server" .

echo "== admin tools, Windows"
mkdir -p "$W/win"
(cd "$ROOT/mmp-server" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$LD" -o "$W/win/" ./cmd/mmp-sign ./cmd/mmp-approve)
cp $DOCS "$W/win/"
(cd "$W/win" && zip -q -X "$OUT/mmp-admin-tools-$V-windows-amd64.zip" ./*)

echo "== admin tools, Linux"
mkdir -p "$W/lin"
(cd "$ROOT/mmp-server" && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags "$LD" -tags pcsc -o "$W/lin/mmp-sign" ./cmd/mmp-sign)
(cd "$ROOT/mmp-server" && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags "$LD" -tags fido2 -o "$W/lin/mmp-approve" ./cmd/mmp-approve)
cp $DOCS "$W/lin/"
tar czf "$OUT/mmp-admin-tools-$V-linux-amd64.tar.gz" --owner=0 --group=0 -C "$W/lin" .

echo "== client packages"
rm -f "$OUT/SHA256SUMS"
VERSION="$V" OUT="$OUT" GPG_KEY= CODESIGN_CERT= sh "$ROOT/packaging/build.sh" >/dev/null
rm -f "$OUT/SHA256SUMS"

(cd "$OUT" && sha256sum *.tar.gz *.zip *.deb *.rpm *.msi > SHA256SUMS)
echo "== done: $OUT"
cat "$OUT/SHA256SUMS"
