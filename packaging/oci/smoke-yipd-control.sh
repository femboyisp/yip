#!/usr/bin/env bash
# smoke-yipd-control.sh <image> <config>
#
# Runs the yipd image with its default command and the given config, and
# checks the control socket it opens by default: /run/yipd/yip.sock, root
# only in the image (0600), and `docker exec <container> yipctl status`
# answers. The container gets its TUN device and capabilities, nothing more;
# no TTY, stdin closed, its own session; removed by the exit trap.
set -euo pipefail

image=${1:?usage: $0 <image> <config>}
config=$(realpath "${2:?usage: $0 <image> <config>}")
name=smoke-yipd-control

cleanup() {
    setsid -w docker rm -f "$name" </dev/null >/dev/null 2>&1 || true
}
trap cleanup EXIT

# No --rm: if yipd exits early, docker logs still has its output.
setsid -w docker run -d --name "$name" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add BPF --cap-add IPC_LOCK \
    --ulimit memlock=-1:-1 \
    -v "$config:/etc/yip/yipd.conf:ro" "$image" </dev/null >/dev/null

ex() { setsid -w docker exec "$name" "$@" </dev/null; }

i=0
until ex test -S /run/yipd/yip.sock 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
        echo "FAIL: yipd opened no control socket at /run/yipd/yip.sock" >&2
        setsid -w docker logs "$name" </dev/null >&2 || true
        exit 1
    fi
    sleep 1
done
perm=$(ex stat -c '%a %U' /run/yipd/yip.sock)
[ "$perm" = "600 root" ] || { echo "FAIL: control socket is $perm, expected 600 root" >&2; exit 1; }
if ! out=$(ex yipctl status 2>&1); then
    echo "FAIL: docker exec yipctl status:" >&2
    echo "$out" >&2
    exit 1
fi
echo "PASS the yipd image's control socket: docker exec yipctl status answers"
