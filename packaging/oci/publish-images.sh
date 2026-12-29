#!/usr/bin/env bash
# publish-images.sh <archive-dir> <version> <move-minor> <move-latest>
#
# Publishes the release images that the release workflow's read-only oci job
# built and tested, as they are: <archive-dir>/<image>.tar are OCI archives
# (linux/amd64 and linux/arm64, with their SBOM and provenance) of yipd,
# yip-rendezvous and yip-ctrl. In this order, so nothing points at an image
# before it is signed and latest moves last:
#
#   1. push each by digest only (no tag), and check the registry has that
#      digest;
#   2. sign each digest with cosign (keyless) and verify the signature;
#   3. tag each <version>;
#   4. tag each <major>.<minor>, if <move-minor> is true;
#   5. tag each latest, if <move-latest> is true.
#
# A tag is copied from the digest with skopeo --preserve-digests and read
# back: it must name the signed digest. <move-minor> and <move-latest> come
# from packaging/scripts/release-channel.py.
#
#   IMAGE_PREFIX     e.g. ghcr.io/femboyisp
#   DIGEST_<image>   the digest the oci job recorded for each archive (image
#                    name with _ for -): the archive must still hold it
#   COSIGN_IDENTITY  the certificate identity cosign verify requires
#   SKOPEO, COSIGN   the commands (default: skopeo, cosign)
set -euo pipefail

if [ $# -ne 4 ]; then
    echo "usage: $0 <archive-dir> <version> <move-minor> <move-latest>" >&2
    exit 2
fi
dir=$(cd "$1" && pwd)
version=${2#v}
move_minor=$3
move_latest=$4
prefix=${IMAGE_PREFIX:?set IMAGE_PREFIX}
skopeo=${SKOPEO:-skopeo}
cosign=${COSIGN:-cosign}
images=(yipd yip-rendezvous yip-ctrl)
declare -A digest

case "$version" in
*-*) minor= ;;
*) minor=${version%.*} ;;
esac

# The digest a tag or digest reference resolves to now.
resolved() {
    $skopeo inspect --raw "docker://$1" | sha256sum | awk '{ print "sha256:" $1 }'
}

tag_all() {
    local tag=$1 image ref
    for image in "${images[@]}"; do
        ref="$prefix/$image"
        $skopeo copy --all --preserve-digests --quiet \
            "docker://$ref@${digest[$image]}" "docker://$ref:$tag"
        if [ "$(resolved "$ref:$tag")" != "${digest[$image]}" ]; then
            echo "$ref:$tag does not name ${digest[$image]}" >&2
            exit 1
        fi
        echo "$ref:$tag -> ${digest[$image]}"
    done
}

# 1. By digest only.
for image in "${images[@]}"; do
    archive="$dir/$image.tar"
    d=$(tar -xOf "$archive" index.json | python3 -c '
import json, sys
m = json.load(sys.stdin)["manifests"]
if len(m) != 1:
    sys.exit("expected one manifest in index.json, found %d" % len(m))
print(m[0]["digest"])')
    var="DIGEST_${image//-/_}"
    if [ "$d" != "${!var:-}" ]; then
        echo "$archive holds $d, not ${!var:-nothing} as the oci job recorded" >&2
        exit 1
    fi
    digest[$image]=$d
    $skopeo copy --all --preserve-digests --quiet \
        "oci-archive:$archive" "docker://$prefix/$image@$d"
    if [ "$(resolved "$prefix/$image@$d")" != "$d" ]; then
        echo "the registry does not hold $prefix/$image@$d" >&2
        exit 1
    fi
    echo "pushed $prefix/$image@$d"
done

# 2. Signed, then checked, before any tag points at them.
for image in "${images[@]}"; do
    ref="$prefix/$image@${digest[$image]}"
    $cosign sign --yes "$ref"
    if [ -n "${COSIGN_IDENTITY:-}" ]; then
        $cosign verify "$ref" \
            --certificate-identity "$COSIGN_IDENTITY" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
        echo "verified the signature on $ref"
    fi
done

# 3 to 5. The tags, latest last.
tag_all "$version"
if [ -z "$minor" ]; then
    echo "::notice::$version is a pre-release: no <major>.<minor> tag"
elif [ "$move_minor" = true ]; then
    tag_all "$minor"
else
    echo "::notice::$version is not the highest $minor release: the images' $minor tag stays where it is"
fi
if [ "$move_latest" = true ]; then
    tag_all latest
else
    echo "::notice::$version is not the highest release (or is a pre-release): the images' latest tag stays where it is"
fi
