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
# A killed child may briefly be a zombie until the system reaps it.
for pid in "$client" "$server"; do
    if [[ -r /proc/$pid/stat ]] && read -r _ _ state _ <"/proc/$pid/stat" && [[ $state != Z ]]; then
        echo "iperf stand-in $pid survived cleanup" >&2
        exit 1
    fi
done
echo "[PASS] MTU cleanup stopped both stalled uploads"
