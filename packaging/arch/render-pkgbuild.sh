#!/usr/bin/env bash
# render-pkgbuild.sh <version> <SHA256SUMS> [base-url]
#
# Prints the AUR yip-bin PKGBUILD for a release. Checksums come from the
# release's SHA256SUMS; base-url defaults to the GitHub release downloads, and
# an empty string makes the sources local files (for testing).
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "usage: $0 <version> <SHA256SUMS> [base-url]" >&2
    exit 2
fi
version=${1#v}
sums=$2
base=${3-https://github.com/femboyisp/yip/releases/download/v${version}/}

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
armv7h=$(sum_for armv7-unknown-linux-musleabihf)

pkgver=$(sh "$(dirname "$0")/../scripts/pkg-version.sh" arch "$version")

sed -e "s|@VERSION@|${version}|" \
    -e "s|@PKGVER@|${pkgver}|" \
    -e "s|@BASE@|${base}|g" \
    -e "s|@SHA256_X86_64@|${x86_64}|" \
    -e "s|@SHA256_AARCH64@|${aarch64}|" \
    -e "s|@SHA256_ARMV7H@|${armv7h}|" \
    "$(dirname "$0")/PKGBUILD.in"
