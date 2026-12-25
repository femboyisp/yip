#!/usr/bin/env bash
# build-packages.sh <rust-target> <version> <bin-dir> <out-dir>
#
# Builds every release artifact for one target from its static binaries:
#   yip-v<version>-<target>.tar.gz   the release tarball (install.sh, AUR)
#   .deb, .rpm and Alpine .apk       through nFPM (packaging/nfpm.yaml)
#
# The units and init scripts in contrib/ point at /usr/local/bin, where
# install.sh puts the binaries. Packages install to /usr/bin, so they get a
# copy with that path rewritten.
#
# nFPM is taken from $NFPM, else from PATH.
set -euo pipefail

if [ $# -ne 4 ]; then
    echo "usage: $0 <rust-target> <version> <bin-dir> <out-dir>" >&2
    exit 2
fi
target=$1
version=${2#v}
bindir=$3
out=$4
nfpm=${NFPM:-nfpm}

case "$target" in
    x86_64-unknown-linux-musl) arch=amd64 ;;
    aarch64-unknown-linux-musl) arch=arm64 ;;
    armv7-unknown-linux-musleabihf) arch=arm7 ;;
    *)
        echo "unsupported target: $target" >&2
        exit 2
        ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
mkdir -p "$out"
out=$(cd "$out" && pwd)

# Release tarball: binaries, example config, docs and the contrib/ units.
name="yip-v${version}-${target}"
mkdir "$work/$name"
for bin in yipd yip-ca yip-rendezvous yip-ctrl; do
    install -m 0755 "$bindir/$bin" "$work/$name/$bin"
done
cp "$root/example.config" "$root/LICENSE" "$root/README.md" "$work/$name/"
cp -r "$root/contrib" "$work/$name/"
tar -czf "$out/$name.tar.gz" -C "$work" "$name"

# Package staging: the same binaries, with units rewritten to /usr/bin.
stage="$work/stage"
mkdir -p "$stage/systemd" "$stage/openrc" "$stage/default" "$stage/sysusers" "$stage/tmpfiles"
cp "$root/contrib/default/yip-rendezvous" "$root/contrib/default/yip-ctrl" "$stage/default/"
cp "$root/contrib/sysusers/yip.conf" "$root/contrib/sysusers/yip-ctrl.conf" "$stage/sysusers/"
cp "$root/contrib/tmpfiles/yip-ctrl.conf" "$stage/tmpfiles/"
cp "$work/$name"/yipd "$work/$name"/yip-ca "$work/$name"/yip-rendezvous "$work/$name"/yip-ctrl "$stage/"
cp "$root/example.config" "$root/LICENSE" "$root/README.md" "$stage/"
for unit in "$root"/contrib/systemd/*.service; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "$unit" >"$stage/systemd/$(basename "$unit")"
done
for script in "$root"/contrib/openrc/*; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "$script" >"$stage/openrc/$(basename "$script")"
done

cp "$root/packaging/scripts/postinstall.sh" "$root/packaging/scripts/preremove.sh" "$stage/"
for packager in deb rpm apk; do
    (cd "$stage" && YIP_VERSION="$version" YIP_ARCH="$arch" \
        "$nfpm" package --config "$root/packaging/nfpm.yaml" --packager "$packager" --target "$out/")
done

ls -1 "$out"
