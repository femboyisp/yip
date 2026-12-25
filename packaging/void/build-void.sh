#!/usr/bin/env bash
# build-void.sh <dist-dir> <version> <out-dir>
#
# Builds the Void Linux package from the x86_64 release tarball in <dist-dir>
# with xbps-src, in a throwaway Void container, through the template rendered
# by render-template.sh. The x86_64 (glibc) package and its repository index
# go to <out-dir>. Needs docker and network (void-packages and the bootstrap
# packages are fetched).
#
# xbps-src uses the ethereal chroot style: the throwaway container is the
# build root (masterdir is a link to /), so the container needs no
# privileges.
set -euo pipefail

if [ $# -ne 3 ]; then
    echo "usage: $0 <dist-dir> <version> <out-dir>" >&2
    exit 2
fi
dist=$(cd "$1" && pwd)
version=${2#v}
mkdir -p "$3"
out=$(cd "$3" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
image=$(sh "$here/../scripts/pinned-image.sh" "${VOID_IMAGE:-ghcr.io/void-linux/void-glibc-full:latest}")
tarball="yip-v${version}-x86_64-unknown-linux-musl.tar.gz"
pkgver=$(sh "$here/../scripts/pkg-version.sh" void "$version")

work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
# Only x86_64 is built here; the other checksums are placeholders.
{
    (cd "$dist" && sha256sum "$tarball")
    echo "0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-aarch64-unknown-linux-musl.tar.gz"
    echo "0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-armv7-unknown-linux-musleabihf.tar.gz"
} >"$work/SHA256SUMS"
bash "$here/render-template.sh" "$version" "$work/SHA256SUMS" "$work/srcpkgs"

# No TTY, stdin closed, own session: nothing in the container can reach the
# caller's terminal.
setsid -w docker run --rm \
    -v "$work/srcpkgs/yip:/yip-srcpkg:ro" \
    -v "$dist/$tarball:/dist/$tarball:ro" \
    -v "$out:/out" \
    -e XBPS_CHROOT_CMD=ethereal -e XBPS_ALLOW_CHROOT_BREAKOUT=yes \
    "$image" sh -euc "
        xbps-install -Syu xbps >/dev/null
        xbps-install -yu >/dev/null
        xbps-install -y git bash >/dev/null
        git clone -q --depth 1 https://github.com/void-linux/void-packages.git /vp
        cp -r /yip-srcpkg /vp/srcpkgs/yip
        # The tarball is local: put it where xbps-src would have fetched it.
        mkdir -p /vp/hostdir/sources/yip-${pkgver}
        cp /dist/$tarball /vp/hostdir/sources/yip-${pkgver}/
        cd /vp
        ln -s / masterdir
        ./xbps-src binary-bootstrap >/dev/null
        ./xbps-src pkg yip
        cp hostdir/binpkgs/yip-${pkgver}_1.x86_64.xbps /out/
        xbps-rindex -a /out/*.xbps
        chown -R $(id -u):$(id -g) /out
    " </dev/null
ls -1 "$out"
