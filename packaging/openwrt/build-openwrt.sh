#!/usr/bin/env bash
# Build the yip and yip-rendezvous OpenWrt packages in an OpenWrt SDK container.
#
#   build-openwrt.sh <sdk-image> <version> <bin-dir> <out-dir>
#
#   sdk-image  e.g. openwrt/sdk:x86-64-24.10.5 (24.10 makes .ipk, 25.12 .apk)
#   bin-dir    static musl binaries for the SDK's architecture
#              (yipd, yip-ca, yip-rendezvous) plus example.config
#
# The SDK image downloads and GPG-verifies its SDK tarball on start
# (/builder/setup.sh). Rust is not built inside the SDK; the package wraps the
# release binaries.
set -euo pipefail

if [ $# -ne 4 ]; then
	echo "usage: $0 <sdk-image> <version> <bin-dir> <out-dir>" >&2
	exit 2
fi
image=$1 version=$2 bin=$(realpath "$3") out=$4
root=$(cd "$(dirname "$0")/../.." && pwd)
# 24.10 packages are .ipk (opkg), later ones .apk: each spells a
# pre-release (0.3.0-rc1) its own way (packaging/scripts/pkg-version.sh). File
# names keep the release version as tagged.
case "$image" in
*-24.10.*) format=openwrt-ipk ;;
*) format=openwrt-apk ;;
esac
pkgver=$(sh "$root/packaging/scripts/pkg-version.sh" "$format" "$version")
# By digest (packaging/images.lock): the SDK builds the published packages.
image=$(sh "$root/packaging/scripts/pinned-image.sh" "$image")

for f in yipd yip-ca yip-rendezvous example.config; do
	[ -e "$bin/$f" ] || { echo "missing $bin/$f" >&2; exit 1; }
done
mkdir -p "$out"
out=$(realpath "$out")

# The SDK runs as buildbot (uid 1000); give it a writable output dir.
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
chmod 0777 "$work"

# A registry that refuses or drops a pull now and then: up to five tries,
# 10, 20, 30 and 40 s apart.
for try in 1 2 3 4 5; do
	setsid -w docker pull -q "$image" </dev/null >/dev/null && break
	if [ "$try" -eq 5 ]; then
		echo "docker pull $image failed five times" >&2
		exit 1
	fi
	sleep $((try * 10))
done

# The images default to an infra mirror that is not always reachable. No
# TTY, stdin closed, own session: nothing in the container can reach the
# caller's terminal.
setsid -w docker run --rm \
	-e UPSTREAM_URL="${OPENWRT_MIRROR:-https://downloads.openwrt.org}" \
	-v "$root/packaging/openwrt/yip:/pkgsrc:ro" \
	-v "$bin:/yipbin:ro" \
	-v "$work:/out" \
	"$image" bash -euc '
		# The mirror sometimes answers 503 or stalls mid-download: let wget
		# resume and retry on its own, and rerun the setup from a clean
		# directory if that is not enough.
		printf "%s\n" "read_timeout = 60" "tries = 10" "waitretry = 15" \
			"retry_on_http_error = 429,500,502,503,504" "continue = on" >/tmp/wgetrc
		export WGETRC=/tmp/wgetrc
		for try in 1 2 3; do
			bash /builder/setup.sh >/dev/null && break
			[ "$try" = 3 ] && { echo "SDK setup failed 3 times" >&2; exit 1; }
			echo "SDK setup failed (try $try); retrying in 60 s" >&2
			rm -f /builder/sha256sums* /builder/openwrt-sdk-*
			sleep 60
		done
		cp -r /pkgsrc /builder/package/yip
		make defconfig >/dev/null
		make package/yip/compile V=s YIP_VERSION="'"$pkgver"'" YIP_BIN_DIR=/yipbin
		# bin/packages/<package arch>/base/<file>: keep the arch for the name.
		for f in $(find /builder/bin/packages -name "yip*" \( -name "*.ipk" -o -name "*.apk" \)); do
			arch=$(basename "$(dirname "$(dirname "$f")")")
			echo "$arch" > "/out/$(basename "$f").arch"
			cp "$f" /out/
		done
	' </dev/null

# Release names: openwrt-<package>_<version>_<arch>.<ipk|apk>. The 25.12 SDK
# leaves the arch out of .apk names, and Alpine's .apk sits in the same release.
found=0
for p in "$work"/*.ipk "$work"/*.apk; do
	[ -e "$p" ] || continue
	f=$(basename "$p") arch=$(cat "$p.arch") ext=${p##*.}
	case "$f" in
		yip-rendezvous*) pkg=yip-rendezvous ;;
		*) pkg=yip ;;
	esac
	dest="$out/openwrt-${pkg}_${version}-r1_${arch}.${ext}"
	cp "$p" "$dest"
	echo "built $dest"
	found=1
done
[ "$found" = 1 ] || { echo "no packages produced" >&2; exit 1; }
