#!/bin/bash
# 公開用のパッケージを、git のタグの中身だけから作る。手元の作業中のファイルを混ぜない。
# 使い方: packaging/release.sh v0.3.1   出力先: dist/
set -euo pipefail
cd "$(dirname "$0")/.."
TAG=$1; T=$(mktemp -d "$PWD/.release.XXXX"); trap 'rm -rf "$T"' EXIT
git archive "$TAG" | tar x -C "$T"
[ "v$(sed -n 's/^Version: *//p' "$T/packaging/vpngate_secure.spec")" = "$TAG" ] || { echo "spec の版がタグと違います"; exit 1; }
"$T/packaging/build-rpm.sh" & "$T/packaging/build-deb.sh"; wait $!
mkdir -p dist; cp "$T"/dist/* dist/
cd dist; sha256sum ./*"${TAG#v}"*
