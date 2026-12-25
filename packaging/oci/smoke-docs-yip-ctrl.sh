#!/usr/bin/env bash
# smoke-docs-yip-ctrl.sh <image>
#
# Runs the yip-ctrl container commands from docs/01-getting-started.md (the
# sh block after the "smoke-test: yip-ctrl container" marker) as written,
# with only the image name swapped for <image>, then checks that the
# container came up as uid 10001 and accepts the token it was given: an
# authenticated admin request must get past authentication (400 for an
# empty body) and a wrong token must get 403. Needs docker, sudo (the
# commands use it), curl and a free 127.0.0.1:8080.
#
# The block runs in its own session with stdin closed, so nothing it starts
# can reach the caller's terminal. Afterwards the container (started with
# --rm), its volume and the token are removed.
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 <image>" >&2
    exit 2
fi
image=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
doc=$root/docs/01-getting-started.md
documented=ghcr.io/femboyisp/yip-ctrl:latest

block=$(awk '
    /<!-- smoke-test: yip-ctrl container/ { armed = 1; next }
    armed && /^```sh$/ { inside = 1; next }
    inside && /^```$/ { exit }
    inside { print }
' "$doc")
[ -n "$block" ] || { echo "no yip-ctrl smoke-test block in $doc" >&2; exit 1; }
if [ "$(grep -cF "$documented" <<<"$block")" != 1 ]; then
    echo "the block must name $documented exactly once" >&2
    exit 1
fi
block=${block//"$documented"/"$image"}
printf 'Running, from %s:\n%s\n' "${doc#"$root"/}" "$block"

cleanup() {
    # The documented command uses --restart unless-stopped, not --rm.
    setsid -w docker rm -f yip-ctrl </dev/null >/dev/null 2>&1 || true
    setsid -w docker volume rm yip-ctrl </dev/null >/dev/null 2>&1 || true
    sudo rm -f /etc/yip-ctrl-container/admin-token
    sudo rmdir /etc/yip-ctrl-container 2>/dev/null || true
}
trap cleanup EXIT

setsid -w bash -euo pipefail -c "$block" </dev/null

up=0
for _ in $(seq 30); do
    if curl -fsS -o /dev/null http://127.0.0.1:8080/healthz; then
        up=1
        break
    fi
    sleep 1
done
if [ "$up" != 1 ]; then
    echo "yip-ctrl did not answer /healthz:" >&2
    setsid -w docker logs yip-ctrl </dev/null >&2 || true
    exit 1
fi
uid=$(setsid -w docker exec yip-ctrl id -u </dev/null)
[ "$uid" = 10001 ] || { echo "yip-ctrl runs as uid $uid, not 10001" >&2; exit 1; }

token=$(sudo cat /etc/yip-ctrl-container/admin-token)
status() {
    curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $1" \
        -H 'Content-Type: application/json' --data '{}' http://127.0.0.1:8080/v1/admin/meshes
}
good=$(status "$token")
bad=$(status "not-the-token-0123456789")
echo "admin request with the token: $good; with a wrong token: $bad"
[ "$bad" = 403 ] || { echo "a wrong token got $bad, not 403" >&2; exit 1; }
[ "$good" = 400 ] || { echo "the documented token got $good, not 400 (past authentication)" >&2; exit 1; }
echo "PASS the documented yip-ctrl container command"
