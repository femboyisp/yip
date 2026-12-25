#!/bin/sh
# pinned-image.sh <name:tag>: prints name:tag@sha256:... from
# packaging/images.lock, or fails if the image is not listed there. An image
# already given as name@sha256:... is printed as it is.
set -eu
image=${1:?usage: pinned-image.sh <name:tag>}
case $image in
*@sha256:*)
    printf '%s\n' "$image"
    exit 0
    ;;
esac
lock="$(cd "$(dirname "$0")/.." && pwd)/images.lock"
digest=$(awk -v img="$image" '$1 == img && $2 ~ /^sha256:[0-9a-f]{64}$/ { print $2; exit }' "$lock")
if [ -z "$digest" ]; then
    echo "pinned-image.sh: $image is not pinned in packaging/images.lock" >&2
    exit 1
fi
printf '%s@%s\n' "$image" "$digest"
