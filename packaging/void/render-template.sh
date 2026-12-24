#!/usr/bin/env bash
# render-template.sh <version> <SHA256SUMS> <out-dir> [base-url]
#
# Writes the Void Linux xbps-src package for a release to <out-dir>/yip
# (template, INSTALL and REMOVE), ready to copy into void-packages' srcpkgs/.
# Checksums come from the release's SHA256SUMS; base-url defaults to the
# GitHub release downloads.
set -euo pipefail

if [ $# -lt 3 ] || [ $# -gt 4 ]; then
    echo "usage: $0 <version> <SHA256SUMS> <out-dir> [base-url]" >&2
    exit 2
fi
version=${1#v}
sums=$2
out=$3
base=${4-https://github.com/femboyisp/yip/releases/download/v${version}/}
here=$(cd "$(dirname "$0")" && pwd)

sum_for() {
    local file="yip-v${version}-$1.tar.gz" sum
    sum=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$sums")
    if [ -z "$sum" ]; then
        echo "no checksum for $file in $sums" >&2
        exit 1
    fi
    echo "$sum"
}

x86_64=$(sum_for x86_64-unknown-linux-musl)
aarch64=$(sum_for aarch64-unknown-linux-musl)
armv7=$(sum_for armv7-unknown-linux-musleabihf)

pkgver=$(sh "$here/../scripts/pkg-version.sh" void "$version")

mkdir -p "$out/yip"
sed -e "s|@VERSION@|${version}|" \
    -e "s|@PKGVER@|${pkgver}|" \
    -e "s|@BASE@|${base}|g" \
    -e "s|@SHA256_X86_64@|${x86_64}|" \
    -e "s|@SHA256_AARCH64@|${aarch64}|" \
    -e "s|@SHA256_ARMV7@|${armv7}|" \
    "$here/srcpkgs/yip/template.in" >"$out/yip/template"
cp "$here/srcpkgs/yip/INSTALL" "$here/srcpkgs/yip/REMOVE" "$out/yip/"
