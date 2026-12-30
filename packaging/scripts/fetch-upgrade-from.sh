#!/bin/sh
# fetch-upgrade-from.sh <out-dir> [asset...]
#
# Downloads the release assets listed in packaging/upgrade-from.lock (all of
# them, or the ones named) into <out-dir> and checks each against its sum
# there. Fails on any mismatch or missing asset.
set -eu

if [ $# -lt 1 ]; then
    echo "usage: $0 <out-dir> [asset...]" >&2
    exit 2
fi
out=$1
shift
lock=$(dirname "$0")/../upgrade-from.lock
tag=$(awk '$1 == "tag" { print $2; exit }' "$lock")
[ -n "$tag" ] || { echo "no tag in $lock" >&2; exit 1; }
mkdir -p "$out"

awk '$1 ~ /^[0-9a-f]{64}$/ { print $1, $2 }' "$lock" | while read -r sum asset; do
    if [ $# -gt 0 ]; then
        want=0
        for a in "$@"; do [ "$a" = "$asset" ] && want=1; done
        [ "$want" = 1 ] || continue
    fi
    if [ ! -f "$out/$asset" ]; then
        curl -fsSL --retry 3 --retry-connrefused -o "$out/$asset.part" \
            "https://github.com/femboyisp/yip/releases/download/$tag/$asset"
        mv "$out/$asset.part" "$out/$asset"
    fi
    echo "$sum  $out/$asset" | sha256sum -c - >/dev/null || {
        echo "$asset: checksum mismatch against packaging/upgrade-from.lock" >&2
        exit 1
    }
    echo "$tag $asset: OK"
done
