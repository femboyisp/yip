#!/bin/sh
# skopeo from the pinned image (packaging/images.lock), not the runner's
# package, for publish-images.sh. It gets the registry login that
# docker/login-action wrote, read-only, and SKOPEO_DIR (the OCI archives) at
# the same path. No TTY, stdin closed, own session.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=$(sh "$here/../scripts/pinned-image.sh" quay.io/skopeo/stable:v1.25.1-immutable)
auth=${DOCKER_CONFIG:-$HOME/.docker}/config.json
[ -f "$auth" ] || { echo "no registry login at $auth" >&2; exit 1; }
[ $# -gt 0 ] || { echo "usage: $0 <skopeo command> [args]" >&2; exit 2; }
cmd=$1
shift
exec setsid -w docker run --rm \
    -v "$auth:/run/auth.json:ro" \
    -v "${SKOPEO_DIR:?set SKOPEO_DIR}:${SKOPEO_DIR}:ro" \
    "$image" "$cmd" --authfile /run/auth.json "$@" </dev/null
