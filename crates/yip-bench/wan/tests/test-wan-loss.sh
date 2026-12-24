#!/usr/bin/env bash
# Loss injection of the WAN matrix (loss-lib.sh), with two network namespaces
# as the hosts and a veth pair as the link. The sender's veth has its
# segmentation offloads off, so like a real NIC it cuts a GSO skb into frames
# only after its qdisc. Senders use UDP GSO (10 segments per send).
#
#   1. Old placement (netem on the sender's egress): netem counts about a
#      tenth of the datagrams it really drops (whole batches).
#   2. New placement (netem on the receiver's ifb): every frame drawn on its
#      own; 1% stated, about 1% measured, the batch check passes.
#   3. gemodel: the probe measures the mean burst length.
#   4. A receive offload switched back on, or a drop outside netem, voids.
#   5. AF_XDP contenders are refused.
#   6. With yipd (YIPD, default the 0.2.1 build if present): its own traffic
#      through a tunnel, 1% stated.
# As root it uses ordinary namespaces; otherwise it re-runs itself in
# `unshare -Urnm`. WAN_LOSS_REAL=1 makes a missing netem/ifb a failure.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$(id -u)" -ne 0 ] && [ "${WL_INSIDE:-}" != 1 ]; then
    WL_INSIDE=1 exec unshare -Urnm bash "$0" "$@"
fi
[ "${WL_INSIDE:-}" = 1 ] && mount -t tmpfs none /run
# shellcheck source=../loss-lib.sh
. "$HERE/../loss-lib.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
NSA="wla$$" NSB="wlb$$" IPA=10.66.0.1 IPB=10.66.0.2
TMP="$(mktemp -d)"
WL_PROBE_OUT="$TMP/probe.out"
cleanup() {
    ip netns pids "$NSA" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns pids "$NSB" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$NSA" 2>/dev/null || true; ip netns del "$NSB" 2>/dev/null || true
    rm -rf -- "$TMP"
}
trap cleanup EXIT
A()  { ip netns exec "$NSA" bash -c "$*"; }
B()  { ip netns exec "$NSB" bash -c "$*"; }
Aq() { A "$@" || true; }
Bq() { B "$@" || true; }

if ! { ip netns add "$NSA" && ip netns add "$NSB" \
       && ip link add va netns "$NSA" type veth peer name vb netns "$NSB" \
       && B "ip link add yb-probe type ifb && ip link del yb-probe" \
       && B "tc qdisc add dev lo root netem loss 0% && tc qdisc del dev lo root"; } 2>/dev/null; then
    [ "${WAN_LOSS_REAL:-0}" = 1 ] && fail "netns, veth, ifb or netem unavailable here"
    echo "SKIP: netns, veth, ifb or netem unavailable here (WAN_LOSS_REAL=1 makes this a failure)"; exit 0
fi
A "ip addr add $IPA/24 dev va && ip link set va up && ip link set lo up && ethtool -K va gso off tso off tx-udp-segmentation off >/dev/null"
B "ip addr add $IPB/24 dev vb && ip link set vb up && ip link set lo up"

# blast <packets> <pps>: UDP GSO sends of 10 x 1200-byte segments from A to B.
blast() {
    B "timeout 30 python3 -c '
import socket
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind((\"$IPB\", 7798)); r.settimeout(1.0)
try:
    while True: r.recv(65536)
except socket.timeout: pass
'" &
    local rx=$!; sleep 0.3
    A "python3 -c '
import socket, time
n, pps = $1 // 10, max(1, $2 // 10)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_UDP, 103, 1200)
data = b\"x\" * 12000; t0 = time.monotonic()
for i in range(n):
    s.sendto(data, (\"$IPB\", 7798))
    if i % 20 == 0:
        ahead = t0 + i / pps - time.monotonic()
        if ahead > 0: time.sleep(ahead)
'"
    wait "$rx" || true
}

echo "==> 1. old placement: netem on the sender's egress"
wl_setup B "$IPA"            # the ifb at 0% only counts what arrives
A "tc qdisc add dev va root netem limit 100000 loss 1%"
r0="$(wl_read B)"; q0="$(A "tc -s qdisc show dev va" | awk '/Sent/ { match($0, /dropped [0-9]+/); print $4, substr($0, RSTART + 8, RLENGTH - 8) }')"
blast 300000 50000; sleep 1
r1="$(wl_read B)"; q1="$(A "tc -s qdisc show dev va" | awk '/Sent/ { match($0, /dropped [0-9]+/); print $4, substr($0, RSTART + 8, RLENGTH - 8) }')"
A "tc qdisc del dev va root"
read -r s0 d0 <<<"$q0"; read -r s1 d1 <<<"$q1"
counted="$(awk -v s=$((s1 - s0)) -v d=$((d1 - d0)) 'BEGIN { printf "%.3f", 100 * d / (s + d) }')"
arrived=$(( $(cut -d' ' -f4 <<<"${r1%%|*}") - $(cut -d' ' -f4 <<<"${r0%%|*}") ))
real="$(awk -v a="$arrived" 'BEGIN { printf "%.3f", 100 * (300000 - a) / 300000 }')"
echo "    netem counted ${counted}% lost; ${real}% of 300000 datagrams did not arrive"
awk -v c="$counted" -v r="$real" 'BEGIN { exit !(r > 0.6 && c < r / 3) }' || fail "old placement: expected batch drops (counted $counted, real $real)"

echo "==> 2. new placement: netem on the receiver's ifb"
wl_shape B 1%
r0="$(wl_read B)"; blast 300000 50000; sleep 1; r1="$(wl_read B)"
wl_check "$r0" "$r1" 1 "1%"
echo "    loss ${WL_LOSS}% of $WL_PACKETS, $WL_IN in, $WL_SKB bytes/packet, $WL_DROPS dropped outside netem, offloads $WL_OFFLOADS -> $WL_WHY"
[ "$WL_VALID" = true ] || fail "new placement: $WL_WHY"
awk -v l="$WL_LOSS" 'BEGIN { exit !(l >= 0.95 && l <= 1.05) }' || fail "new placement: loss $WL_LOSS"
p="$(wl_probe A B "$IPB" 20000 4000)"; echo "    probe: $p"

echo "==> 3. gemodel bursts: 1% in bursts of 4"
wl_shape B "gemodel 0.2525% 25% 100% 0%"
p="$(wl_probe A B "$IPB" 40000 4000)"; echo "    probe: $p"
mb="$(grep -oP 'mean_burst=\K[0-9.]+' <<<"$p")"
awk -v m="$mb" 'BEGIN { exit !(m >= 3.4 && m <= 4.6) }' || fail "gemodel mean burst $mb, expected about 4"
r0="$(wl_read B)"; blast 300000 50000; sleep 1; r1="$(wl_read B)"
wl_check "$r0" "$r1" 1 "gemodel 0.2525% 25% 100% 0%"
echo "    loss ${WL_LOSS}% of $WL_PACKETS -> $WL_WHY"
[ "$WL_VALID" = true ] || fail "gemodel cell: $WL_WHY"

echo "==> 4. voids: an offload back on, a drop outside netem"
wl_shape B 0%
r0="$(wl_read B)"; B "ethtool -K vb gro on >/dev/null 2>&1" || true
blast 20000 20000; sleep 0.5; r1="$(wl_read B)"
if grep -q 'generic-receive-offload=on' <<<"$r1"; then
    wl_check "$r0" "$r1" 0 "0%"; [[ " $WL_WHY " == *" offloads "* ]] || fail "gro on not voided: $WL_WHY"
    echo "    gro on -> $WL_WHY"
else
    echo "    (this kernel keeps gro off on veth; offload void checked with a fake line)"
    wl_check "0 0 0 100 100000 0 0 0 NA-not-ena|generic-receive-offload=off" "100 0 0 200 200000 0 0 0 NA-not-ena|generic-receive-offload=on" 0 "0%"
    [[ " $WL_WHY " == *" offloads "* ]] || fail "offload on not voided: $WL_WHY"
fi
B "ethtool -K vb gro off >/dev/null 2>&1" || true
wl_check "0 0 0 100 100000 0 0 0 7|generic-receive-offload=off" "100 0 0 200 200000 3 0 0 9|generic-receive-offload=off" 0 "0%"
[[ " $WL_WHY " == *" drops-outside-netem "* ]] && [ "$WL_DROPS" = 5 ] || fail "drops outside netem: $WL_DROPS $WL_WHY"
wl_check "0 0 0 100 100000 0 0 0 NA|x=off" "100 0 0 200 200000 0 0 0 NA|x=off" 0 "0%"
[[ " $WL_WHY " == *" counters "* ]] || fail "unreadable ENA counter on an ENA NIC not voided: $WL_WHY"
wl_check "0 0 0 100 1500000 0 0 0 NA-not-ena|x=off" "1000 0 0 200 1600000 0 0 0 NA-not-ena|x=off" 0 "0%"
[[ " $WL_WHY " == *" batches "* ]] || fail "netem seeing 10 packets per frame in not voided: $WL_WHY"
[ "$(wl_min_packets 1)" = 1585 ] || fail "wl_min_packets 1: $(wl_min_packets 1)"

echo "==> 5. AF_XDP contenders are refused"
wl_loss_capable yip-xdp && fail "yip-xdp accepted"
wl_loss_capable yip "driver=xdp" && fail "driver=xdp accepted"
wl_loss_capable yip "mtu=1380" || fail "plain yip refused"

echo "==> 6. yipd's own traffic"
Y="${YIPD:-/nix/store/d4vd5c1i3w6c279ahnl1pw17y1jjxm7y-yip-0.2.1/bin/yipd}"
if [ -x "$Y" ] && command -v iperf3 >/dev/null; then
    field() { grep "^$2=" <<<"$1" | cut -d= -f2; }
    KA="$("$Y" --genkey)"; KB="$("$Y" --genkey)"
    cfg() { printf 'local_private=%s\nlocal_public=%s\npeer_public=%s\npq_public_key=%s\nlisten=%s:443\npeer_endpoint=%s:443\ndevice=yip0\ninitiate=%s\n' \
        "$(field "$2" private)" "$(field "$2" public)" "$(field "$3" public)" "$(field "$3" pq_public)" "$4" "$5" "$6" >"$TMP/$1"; }
    cfg a.conf "$KA" "$KB" "$IPA" "$IPB" false; cfg b.conf "$KB" "$KA" "$IPB" "$IPA" true
    wl_shape B 1%
    A "$Y $TMP/a.conf >$TMP/a.log 2>&1 &"; B "$Y $TMP/b.conf >$TMP/b.log 2>&1 &"; sleep 1.5
    A "ip addr add 10.9.0.1/24 dev yip0 && ip link set yip0 up"; B "ip addr add 10.9.0.2/24 dev yip0 && ip link set yip0 up"; sleep 2
    B "iperf3 -s -1 -D -B 10.9.0.2 >/dev/null 2>&1"; sleep 0.5
    r0="$(wl_read B)"; A "iperf3 -c 10.9.0.2 -t 5 >/dev/null 2>&1" || true; sleep 1; r1="$(wl_read B)"
    wl_check "$r0" "$r1" 1 "1%"
    echo "    yipd: loss ${WL_LOSS}% of $WL_PACKETS, $WL_SKB bytes/packet -> $WL_WHY"
    [ "$WL_VALID" = true ] || fail "yipd cell: $WL_WHY"
else
    echo "    SKIP: no yipd at $Y or no iperf3"
fi

wl_teardown B
B "tc qdisc show dev vb" | grep -q ingress && fail "teardown left the ingress qdisc"
echo "test-wan-loss: ok"
