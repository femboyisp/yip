#!/usr/bin/env bash
# netem-check.sh — measure netem specs on the loopback of a throwaway user
# network namespace: no root, nothing outside the namespace changes.
#
# Usage: netem-check.sh "<stated loss %>|<stated reorder %>|<netem spec>" ...
#   ("-" for nothing stated). For each spec: the loss netem dropped (qdisc
#   counters, N_LOSS packets) and the share of packets reordered (netem_probe.py,
#   N_REORDER packets at PPS), each checked against the stated rate
#   (netem-lib.sh); reorder is measured for every spec with a delay. Exit
#   status 1 if any check is INVALID.
#   N_LOSS=300000 N_REORDER=20000 PPS=4000
set -euo pipefail
TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "${NETEM_CHECK_INSIDE:-}" != 1 ]; then
    NETEM_CHECK_INSIDE=1 exec unshare -Urn bash "$0" "$@"
fi
# shellcheck source=./netem-lib.sh
source "$TESTS_DIR/netem-lib.sh"
N_LOSS="${N_LOSS:-300000}"; N_REORDER="${N_REORDER:-20000}"; PPS="${PPS:-4000}"
ip link set lo up
bad=0
echo "| netem spec | stated loss % | measured loss % | packets | loss check | stated reorder % | measured reorder % | packets | reorder check |"
echo "|---|---|---|---|---|---|---|---|---|"
for arg in "$@"; do
    IFS='|' read -r s_loss s_reo spec <<<"$arg"
    loss="N/A"; n=0; reo="N/A"; rn=0
    if [ "$s_loss" != "-" ]; then
        # Loss alone, without delay, so a fast blast does not fill the queue.
        loss_only="$(grep -oP '(loss .*?)(?=( (delay|reorder|duplicate|corrupt|rate|limit) |$))' <<<"$spec" || true)"
        # shellcheck disable=SC2086 # tc argument list
        tc qdisc replace dev lo root netem $loss_only limit 100000
        c0="$(qdisc_counts tc -s qdisc show dev lo)"
        python3 -I -c '
import socket, sys
n = int(sys.argv[1]); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind(("127.0.0.1", 0)); r.setblocking(False)
dst = r.getsockname()
for i in range(n):
    s.sendto(b"x" * 16, dst)
    try:
        while True: r.recv(64)
    except BlockingIOError: pass
' "$N_LOSS"
        c1="$(qdisc_counts tc -s qdisc show dev lo)"
        read -r loss n <<<"$(counted_loss "$c0" "$c1")"
        tc qdisc del dev lo root
    fi
    # Reorder is measured wherever packets are delayed, checked where stated.
    if [ "$s_reo" != "-" ] || grep -qE '(^| )(delay|reorder) ' <<<"$spec"; then
        # The whole spec but its loss, as the probe measures order, not loss.
        no_loss="$(sed -E 's/loss (gemodel [^a-z]*|[0-9.]+%( [0-9.]+%)?)//' <<<"$spec")"
        # shellcheck disable=SC2086
        tc qdisc replace dev lo root netem $no_loss limit 100000
        line="$(python3 "$TESTS_DIR/netem_probe.py" loop "$N_REORDER" "$PPS")"
        reo="$(probe_field "$line" reordered_pct)"; rn="$(probe_field "$line" received | cut -d' ' -f1)"
        tc qdisc del dev lo root
    fi
    lc="$(netem_check "$s_loss" "$loss" "$n")"; rc="$(netem_check "$s_reo" "$reo" "$rn")"
    [ "$lc" != INVALID ] && [ "$rc" != INVALID ] || bad=1
    echo "| \`$spec\` | $s_loss | $loss | $n | $lc | $s_reo | $reo | $rn | $rc |"
done
exit "$bad"
