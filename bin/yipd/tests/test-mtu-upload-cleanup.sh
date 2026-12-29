#!/usr/bin/env bash
# Run without root. Each timeout must outlive its TERM-resistant child.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/run-netns-mtu-blackhole.sh"

NS_A=a NS_B=b NS_R=r NS_S=s
ip() { :; }  # No namespaces in this test.
tmp=$(mktemp -d)
trap 'cleanup; rm -rf "$tmp"' EXIT

for role in client server; do
    timeout -k 1 5 bash -c 'trap "" TERM; echo "$$" >"$1"; exec sleep 8' _ "$tmp/$role" &
    if [[ $role == client ]]; then TCP_CLIENT=$!; else TCP_SERVER=$!; fi
done
for _ in {1..100}; do
    if [[ -s $tmp/client && -s $tmp/server ]]; then break; fi
    sleep 0.02
done
client=$(<"$tmp/client")
server=$(<"$tmp/server")
kill -0 "$client" "$server"
cleanup
[[ -z $TCP_CLIENT && -z $TCP_SERVER ]]
# timeout sends KILL to its own process group. The wrapper can exit before
# the kernel finishes stopping its child. Allow up to 500 ms for that race.
wait_for_exit() {
    local pid=$1 state
    for _ in {1..25}; do
        read -r _ _ state _ 2>/dev/null <"/proc/$pid/stat" || return 0
        [[ $state == Z ]] && return 0
        sleep 0.02
    done
    return 1
}
for pid in "$client" "$server"; do
    if ! wait_for_exit "$pid"; then
        echo "iperf stand-in $pid survived cleanup" >&2
        exit 1
    fi
done
echo "[PASS] MTU cleanup stopped both stalled uploads"
