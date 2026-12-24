#!/usr/bin/env bash
# netem-check.sh — measure netem specs on a real wire (netem_wire_link in
# netem-lib.sh) between two throwaway namespaces. As root it uses ordinary
# network namespaces and removes them on exit; otherwise it runs inside
# `unshare -Urnm`, where nothing outside changes.
#
# Usage:
#   netem-check.sh --profiles
#       every profile of run-chaos-compare.sh, from its --list-profiles
#   netem-check.sh "<stated loss %>|<stated reorder %>|<netem spec>[|<tbf>]" ...
#       ("-" for nothing stated, or no tbf)
#   netem-check.sh --gso-control
#       the batch check's positive control: UDP GSO batches through the wire
#       with the sender's offloads on must fail it, also batches of 60-byte
#       segments whose mean size is under one frame (the packet counts catch
#       those), and single packets with the offloads off must pass
#   netem-check.sh --can-run
#       exit 0 if netem on a wire works here, else 1
#
# For each spec, applied with its tbf as run-chaos-compare.sh does: the loss
# of N_LOSS packets sent at BLAST_PPS (qdisc counters, the tbf's own drops
# left out), the batch check, drops on the path outside netem (any voids the
# spec), the offloads read back, and the share of N_REORDER probe packets at PPS reordered
# (netem_probe.py, for every spec with a delay). Each is checked against the
# stated rate (netem-lib.sh). Exit status 1 if any check is INVALID.
#   N_LOSS=300000 BLAST_PPS=50000 N_REORDER=20000 PPS=4000
set -euo pipefail
TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$(id -u)" -ne 0 ] && [ "${NETEM_CHECK_INSIDE:-}" != 1 ]; then
    NETEM_CHECK_INSIDE=1 exec unshare -Urnm bash "$0" "$@"
fi
if [ "${NETEM_CHECK_INSIDE:-}" = 1 ]; then
    # Our own /run, for `ip netns`, in our own mount namespace.
    mount -t tmpfs none /run
fi
# shellcheck source=./netem-lib.sh
source "$TESTS_DIR/netem-lib.sh"
N_LOSS="${N_LOSS:-300000}"; BLAST_PPS="${BLAST_PPS:-50000}"
N_REORDER="${N_REORDER:-20000}"; PPS="${PPS:-4000}"
NS_A="nck$$a"; NS_B="nck$$b"; VA=nca; VB=ncb; IP_A=10.252.0.1; IP_B=10.252.0.2
TMPDIR_TEST="$(mktemp -d)"
cleanup() {
    ip netns pids "$NS_A" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns pids "$NS_B" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip netns del "$(netem_wire_ns "$NS_A")" 2>/dev/null || true
    rm -rf -- "$TMPDIR_TEST"
}
trap cleanup EXIT

build_wire() {
    ip netns add "$NS_A" && ip netns add "$NS_B" || return 1
    netem_wire_link "$NS_A" "$VA" "$NS_B" "$VB" || return 1
    ip netns exec "$NS_A" ip addr add "$IP_A/24" dev "$VA"
    ip netns exec "$NS_B" ip addr add "$IP_B/24" dev "$VB"
    local ns
    for ns in "$NS_A" "$NS_B"; do ip netns exec "$ns" ip link set lo up; done
    ip netns exec "$NS_A" ip link set "$VA" up
    ip netns exec "$NS_B" ip link set "$VB" up
}

# shape <netem spec> <tbf or ->: on the wire's port towards B
shape() {
    local ns dev
    read -r ns dev <<<"$(netem_where "$NS_A" "$VA")"
    ip netns exec "$ns" tc qdisc del dev "$dev" root 2>/dev/null || true
    # shellcheck disable=SC2086 # tc argument lists
    ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: netem $1 limit 100000 || return 1
    if [ "$2" != - ]; then
        # shellcheck disable=SC2086
        ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:1 handle 10: tbf $2 || return 1
    fi
}

# blast <packets> <pps> <payload bytes> [<gso segment size>]: UDP from A to a
# draining receiver in B. With a segment size, each send is a UDP GSO batch
# of 10 segments.
blast() {
    ip netns exec "$NS_B" python3 -I -c '
import socket, sys, time
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind((sys.argv[1], 7798)); r.settimeout(1.0)
try:
    while True: r.recv(65536)
except socket.timeout: pass
' "$IP_B" &
    local rx=$!
    sleep 0.3
    ip netns exec "$NS_A" python3 -I -c '
import socket, sys, time
n, pps, size, seg = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if seg:
    s.setsockopt(socket.SOL_UDP, 103, seg)  # UDP_SEGMENT
    data = b"x" * (seg * 10); n //= 10; pps = max(1, pps // 10)
else:
    data = b"x" * size
dst = (sys.argv[1], 7798); t0 = time.monotonic()
for i in range(n):
    s.sendto(data, dst)
    if i % 100 == 0:
        ahead = t0 + i / pps - time.monotonic()
        if ahead > 0: time.sleep(ahead)
' "$IP_B" "$1" "$2" "$3" "${4:-0}"
    wait "$rx" || true
}

if [ "${1:-}" = "--can-run" ]; then
    build_wire >/dev/null 2>&1 && shape "delay 1ms" - >/dev/null 2>&1
    exit
fi
build_wire

if [ "${1:-}" = "--gso-control" ]; then
    bad=0
    echo "| sender offloads | GSO segment bytes | bytes/skb at netem | skbs in | packets netem saw | batch check | offloads read back |"
    echo "|---|---|---|---|---|---|---|"
    for c in "on 1200" "on 60" "off 1200"; do
        read -r off seg <<<"$c"
        ip netns exec "$NS_A" ethtool -K "$VA" gso "$off" tx-udp-segmentation "$off" >/dev/null 2>&1 || true
        shape "loss 1%" -
        sleep 0.2
        netem_cell_begin g "$NS_A" "$VA"
        blast 50000 20000 0 "$seg"
        sleep 0.3
        netem_cell_end g "$NS_A" "$VA" - "loss 1%" 2>/dev/null
        echo "| $off | $seg | $NETEM_CELL_SKB | $NETEM_CELL_IN | $NETEM_CELL_PACKETS | $NETEM_CELL_SKB_CHECK | $NETEM_CELL_OFFLOAD_CHECK |"
        want=ok; [ "$off" = on ] && want=INVALID
        [ "$NETEM_CELL_SKB_CHECK" = "$want" ] || bad=1
    done
    exit "$bad"
fi

specs=()
if [ "${1:-}" = "--profiles" ]; then
    while IFS=$'\t' read -r name s_loss s_reo netem tbf; do
        specs+=("$s_loss|$s_reo|$netem|$tbf|$name")
    done < <(bash "$TESTS_DIR/run-chaos-compare.sh" --list-profiles)
else
    specs=("$@")
fi

bad=0
echo "| profile | netem spec | tbf | loss stated % | measured % | packets | check | bytes/skb | check | dropped outside netem | reorder stated % | measured % | packets | check | INVALID because |"
echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
for arg in "${specs[@]}"; do
    IFS='|' read -r s_loss s_reo spec tbf name <<<"$arg"
    tbf="${tbf:--}"; name="${name:--}"
    loss="N/A"; n=0; lc=n/a; skb=N/A; sc=n/a; drops=N/A; why=-
    if [ "$s_loss" != "-" ]; then
        shape "$spec" "$tbf"
        sleep 0.2
        netem_cell_begin l "$NS_A" "$VA"
        blast "$N_LOSS" "$BLAST_PPS" 16
        # Let the delay line and the tbf drain.
        sleep 1
        netem_cell_end l "$NS_A" "$VA" "$s_loss" "$spec"
        loss="$NETEM_CELL_LOSS"; n="$NETEM_CELL_PACKETS"; lc="$NETEM_CELL_LOSS_CHECK"
        skb="$NETEM_CELL_SKB"; sc="$NETEM_CELL_SKB_CHECK"; drops="$NETEM_CELL_DROPS"; why="$NETEM_CELL_WHY"
    fi
    reo="N/A"; rn=0
    # Reorder is measured wherever packets are delayed, checked where stated.
    if [ "$s_reo" != "-" ] || grep -qE '(^| )(delay|reorder) ' <<<"$spec"; then
        shape "$spec" "$tbf"
        sleep 0.2
        line="$(PROBE_N="$N_REORDER" PROBE_PPS="$PPS" netem_probe_dir "$NS_A" "$NS_B" "$IP_B")"
        reo="$(probe_field "$line" reordered_pct)"; rn="$(probe_field "$line" received)"
    fi
    rc="$(netem_check "$s_reo" "$reo" "$rn")"
    if [ "$rc" = INVALID ]; then
        if [ "$why" = - ]; then why=reorder; else why+=" reorder"; fi
    fi
    [ "$why" = - ] || bad=1
    echo "| $name | \`$spec\` | $tbf | $s_loss | $loss | $n | $lc | $skb | $sc | $drops | $s_reo | $reo | $rn | $rc | $why |"
done
exit "$bad"
