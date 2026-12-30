#!/usr/bin/env bash
# Loss injection of the WAN matrix (loss-lib.sh), with two network namespaces
# as the hosts and a veth pair as the link. The sender's veth has its
# segmentation offloads off, so like a real NIC it cuts a GSO skb into frames
# only after its qdisc. Senders use UDP GSO (10 segments per send).
#
#   1. Old placement (netem on the sender's egress): netem counts about a
#      tenth of the datagrams it really drops (whole GSO sends).
#   2. New placement (netem on the receiver's ifb): every frame drawn on its
#      own; 1% stated, about 1% measured, every check passes.
#   3. gemodel: the probe measures the mean burst length; wl_probe_check.
#   4. GRO really on (TCP through the receiver, which joins its frames):
#      netem counts the joined frames' segments, the ifb one per skb, and the
#      step is void ("batches") on the counts alone.
#   5. Voids, each on its own: offloads not explicitly off (on, unreadable,
#      missing), drops outside netem, packets netem never saw, unreadable or
#      missing driver counters (ethtool -i gone), sender drops, too few
#      packets; and wl_setup refuses offloads it can't read.
#   6. Probe traffic during a step (wl_fill_start) reaches netem.
#   7. Teardown: restores the offloads (gro on before, on after), removes
#      filter and ifb, and fails when it can't confirm that.
#   8. AF_XDP contenders are refused.
#   9. With yipd (YIPD=<path to yipd>): its own traffic through a tunnel,
#      1% stated. Without YIPD the block is skipped, and the last line says so.
# As root it uses ordinary namespaces; otherwise it re-runs itself in
# `unshare -Urnm`. WAN_LOSS_REAL=1 makes a missing netem/ifb a failure.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$(id -u)" -ne 0 ] && [ "${WL_INSIDE:-}" != 1 ]; then
    WL_INSIDE=1 exec unshare -Urnm bash "$0" "$@"
fi
[ "${WL_INSIDE:-}" = 1 ] && mount -t tmpfs none /run
# What this log was made with (the raw log is committed: #530).
echo "kernel $(uname -r); tree $(git -C "$HERE" rev-parse HEAD 2>/dev/null || echo unknown)$(git -C "$HERE" diff --quiet HEAD -- . ../loss-lib.sh 2>/dev/null || echo ' with uncommitted changes to these files'); loss-lib.sh sha256 $(sha256sum "$HERE/../loss-lib.sh" | cut -c1-16); test sha256 $(sha256sum "$0" | cut -c1-16)"
# shellcheck source=../loss-lib.sh
. "$HERE/../loss-lib.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
NSA="wla$$" NSB="wlb$$" IPA=10.66.0.1 IPB=10.66.0.2
TMP="$(mktemp -d)"
WL_PROBE_OUT="$TMP/probe.out"
WL_STATE="$TMP/wl-state"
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
# Teardown must put back what was there: start with gro ON on the receiver.
B "ethtool -K vb gro on >/dev/null"
[ "$(wl_offloads B vb | grep -o 'generic-receive-offload=[a-zA-Z]*')" = generic-receive-offload=on ] || fail "can't switch gro on on veth here"

OFF="generic-receive-offload=off|rx-gro-list=off|rx-udp-gro-forwarding=off|rx-gro-hw=off|large-receive-offload=off"
# fake <sent> <drop> <in> <ifb pkts> <ifb bytes> <rx drops> <ena> [<offloads>]: a wl_read line
fake() { echo "$1 $2 0 $3 $(($3 * 1200)) $4 $5 $6 0 0 $7|${8:-$OFF}"; }
Z="$(fake 0 0 0 0 0 0 NA-not-ena)"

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
# tcp_blast <seconds>: one TCP stream from A to B (the receiver's GRO joins it).
tcp_blast() {
    B "timeout $(($1 + 5)) python3 -c '
import socket
s = socket.create_server((\"$IPB\", 7799)); c, _ = s.accept()
while c.recv(1 << 20): pass
'" &
    local rx=$!; sleep 0.3
    A "timeout $(($1 + 3)) python3 -c '
import socket, time
c = socket.create_connection((\"$IPB\", 7799)); b = b\"x\" * 65536; t = time.monotonic() + $1
while time.monotonic() < t: c.sendall(b)
c.close()
'" || true
    wait "$rx" || true
}

echo "==> 1. old placement: netem on the sender's egress"
wl_setup B "$IPA" || fail "wl_setup"
grep -q 'generic-receive-offload=on' "$WL_STATE.vb" || fail "wl_setup did not record gro=on as the default: $(cat "$WL_STATE.vb" 2>/dev/null)"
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
awk -v c="$counted" -v r="$real" 'BEGIN { exit !(r > 0.6 && c < r / 3) }' || fail "old placement: expected whole GSO sends dropped (counted $counted, real $real)"

echo "==> 2. new placement: netem on the receiver's ifb"
wl_shape B 1%
r0="$(wl_read B)"; t0="$(wl_read_tx A "$IPB")"; blast 300000 50000; sleep 1; r1="$(wl_read B)"; t1="$(wl_read_tx A "$IPB")"
wl_check "$r0" "$r1" 1 "1%" "$t0" "$t1"
echo "    loss ${WL_LOSS}% of $WL_PACKETS, $WL_IN in, $WL_SKB bytes/packet, $WL_DROPS dropped outside netem, $WL_TXDROPS by the sender, offloads $WL_OFFLOADS, checked $WL_CHECKED -> $WL_WHY"
[ "$WL_VALID" = true ] || fail "new placement: $WL_WHY"
# 4-sigma band on 300k Binomial(0.01) draws (SE = 0.0182%): [0.92%, 1.08%].
awk -v l="$WL_LOSS" 'BEGIN { exit !(l >= 0.92 && l <= 1.08) }' || fail "new placement: loss $WL_LOSS"
[[ ",$WL_CHECKED," == *",tx-drops,"* && ",$WL_CHECKED," == *",not-seen-by-netem,"* ]] || fail "checked list: $WL_CHECKED"
p="$(wl_probe A B "$IPB" 20000 4000)"; echo "    probe: $p -> $(wl_probe_check "$p" 1 "1%" -)"
[ "$(wl_probe_check "$p" 1 "1%" -)" = ok ] || fail "probe at 1%: $p"

echo "==> 3. gemodel bursts: 1% in bursts of 4"
wl_shape B "gemodel 0.2525% 25% 100% 0%"
p="$(wl_probe A B "$IPB" 40000 4000)"; c="$(wl_probe_check "$p" 1 "gemodel 0.2525% 25% 100% 0%" 4)"; echo "    probe: $p -> $c"
[ "$c" = ok ] || fail "gemodel calibration: $c"
mb="$(grep -oP 'mean_burst=\K[0-9.]+' <<<"$p")"
# 4-sigma band on ~100 geometric(r=0.25) bursts (mean 4, SE ~ 0.346): [2.6, 5.4].
awk -v m="$mb" 'BEGIN { exit !(m >= 2.6 && m <= 5.4) }' || fail "gemodel mean burst $mb, expected about 4"
r0="$(wl_read B)"; blast 300000 50000; sleep 1; r1="$(wl_read B)"
wl_check "$r0" "$r1" 1 "gemodel 0.2525% 25% 100% 0%"
echo "    loss ${WL_LOSS}% of $WL_PACKETS -> $WL_WHY"
[ "$WL_VALID" = true ] || fail "gemodel cell: $WL_WHY"
[ "$(wl_probe_check "lost_pct=1.000 bursts=200 mean_burst=1.00 received=39600" 1 "gemodel 0.2525% 25% 100% 0%" 4)" = INVALID:burst-length ] || fail "a mean burst of 1 not caught"
[ "$(wl_probe_check "lost_pct=3.000 bursts=600 mean_burst=1.00 received=19400" 1 "1%" -)" = INVALID:loss ] || fail "3% for 1% not caught"
[ "$(wl_probe_check "lost_pct=0.100 bursts=20 mean_burst=1.00 received=19980" 0 "0%" -)" = INVALID:loss ] || fail "path loss of 0.1% at 0% not caught"
[ "$(wl_probe_check "lost_pct=0.010 bursts=2 mean_burst=1.00 received=19998" 0 "0%" -)" = ok ] || fail "2 of 20,000 lost at 0% voided (limit ${WL_PATH_LIMIT_PCT}%)"
[ "$(wl_probe_check "" 1 "1%" -)" = INVALID:no-probe-result ] || fail "missing probe result not caught"

echo "==> 4. GRO really on: joined frames are seen on the counts"
wl_shape B 0%
B "ethtool -K vb gro on >/dev/null"
r0="$(wl_read B)"; tcp_blast 2; sleep 0.5; r1="$(wl_read B)"
B "ethtool -K vb gro off >/dev/null"
read -r -a x0 <<<"${r0%%|*}"; read -r -a x1 <<<"${r1%%|*}"
segs=$((x1[0] - x0[0])); skbs=$((x1[5] - x0[5])); mir=$((x1[3] - x0[3]))
echo "    netem sent $segs packets, the ifb passed $skbs skbs, the filter redirected $mir"
[ "$skbs" -gt 0 ] && [ "$segs" -gt $((2 * skbs)) ] || fail "GRO joined nothing here (netem $segs, ifb $skbs); the test needs it"
# The old check (netem against the mirred counter) can't see it: both count segments.
[ "$segs" -le $((mir + mir / 200 + 64)) ] || fail "mirred no longer counts segments? ($mir vs $segs)"
# Judged on the counts alone (offloads line forced off): batches.
wl_check "${r0%%|*}|$OFF" "${r1%%|*}|$OFF" 0 "0%"
echo "    -> $WL_WHY"
[[ " $WL_WHY " == *" batches "* ]] || fail "joined frames not voided: $WL_WHY"
wl_check "$r0" "$r1" 0 "0%"
[[ " $WL_WHY " == *" offloads "* ]] || fail "gro on at the end not voided: $WL_WHY"

echo "==> 5. voids, each on its own"
ok() { local d="$1"; shift; wl_check "$@"; [ "$WL_VALID" = true ] || fail "$d: expected valid, got $WL_WHY"; }
void() { local want="$1"; shift; wl_check "$@"; [[ " $WL_WHY " == *" $want "* ]] || fail "expected '$want', got '$WL_WHY' for: $*"; }
ok "a clean step" "$Z" "$(fake 20000 0 20000 20000 24000000 0 NA-not-ena)" 0 "0%" "0 0 NA-not-ena" "0 0 NA-not-ena"
void offloads "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena "generic-receive-offload=on|rx-gro-list=off|rx-udp-gro-forwarding=off|rx-gro-hw=off|large-receive-offload=off")" 0 "0%"
void offloads "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena "generic-receive-offload=NA|rx-gro-list=off|rx-udp-gro-forwarding=off|rx-gro-hw=off|large-receive-offload=off")" 0 "0%"
void offloads "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena "generic-receive-offload=off|rx-gro-list=off")" 0 "0%"
[ "$(printf 'generic-receive-offload: off\nrx-gro-list: off\n' | { F() { cat; }; wl_offloads F x; })" = \
  "generic-receive-offload=off rx-gro-list=off rx-udp-gro-forwarding=NA rx-gro-hw=NA large-receive-offload=NA" ] || fail "missing features must read NA"
void drops-outside-netem "$(fake 0 0 0 0 0 0 7)" "$(fake 2000 0 2000 2000 2400000 3 9)" 0 "0%"
void not-seen-by-netem "$Z" "$(fake 1000 0 5000 1000 1200000 0 NA-not-ena)" 0 "0%"
void batches "$Z" "$(fake 10000 0 10000 1000 1200000 0 NA-not-ena)" 0 "0%"
void counters "$(fake 0 0 0 0 0 0 NA)" "$(fake 2000 0 2000 2000 2400000 0 NA)" 0 "0%"
void counters "$Z" "2000 0 0 2000 NA 2000 2400000 0 0 0 NA-not-ena|$OFF" 0 "0%"
void sender-drops "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena)" 0 "0%" "0 0 NA-not-ena" "4 0 NA-not-ena"
void sender-drops "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena)" 0 "0%" "0 0 10" "0 0 12"
void counters "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena)" 0 "0%" "0 0 NA" "0 0 NA"
void counters "$Z" "$(fake 2000 0 2000 2000 2400000 0 NA-not-ena)" 0 "0%" "NA 0 NA-not-ena" "NA 0 NA-not-ena"
void loss "$Z" "$(fake 1000 10 1010 1000 1200000 0 NA-not-ena)" 1 "1%"      # 1010 < 1585 packets
# Drops outside netem: published, and void only above the limit fixed in
# loss-lib.sh (10% of the stated loss, at least 0.01% of the packets), for
# the receiver's and the sender's together; a sender skb counts as 64.
[ "$(wl_drop_limit 1 100000)" = 100 ] && [ "$(wl_drop_limit 0 100000)" = 10 ] && [ "$(wl_drop_limit 0 2000)" = 1 ] || fail "wl_drop_limit"
P1="$(fake 99000 1000 100000 99000 118800000 0 NA-not-ena)"
ok "one sender skb (64 packets) within the limit of 100" "$Z" "$P1" 1 "1%" "0 0 NA-not-ena" "1 0 NA-not-ena"
[ "$WL_TXSKBS" = 1 ] && [ "$WL_TXDROPS" = 64 ] && [ "$WL_DROP_LIMIT" = 100 ] || fail "published counts: skbs $WL_TXSKBS counted $WL_TXDROPS limit $WL_DROP_LIMIT"
void sender-drops "$Z" "$P1" 1 "1%" "0 0 NA-not-ena" "1 1 NA-not-ena"       # 2 skbs = 128 > 100
ok "ENA allowance drops count as packets" "$Z" "$P1" 1 "1%" "0 0 5" "0 0 105"
void sender-drops "$Z" "$P1" 1 "1%" "0 0 5" "0 0 106"
ok "receiver drops within the limit" "$Z" "$(fake 99000 1000 100000 99000 118800000 100 NA-not-ena)" 1 "1%"
void drops-outside-netem "$Z" "$(fake 99000 1000 100000 99000 118800000 101 NA-not-ena)" 1 "1%"
# Together: 36 on the receiver + one sender skb (64) = 100 passes, 37 + 64 voids (both named).
ok "receiver and sender together at the limit" "$Z" "$(fake 99000 1000 100000 99000 118800000 36 NA-not-ena)" 1 "1%" "0 0 NA-not-ena" "1 0 NA-not-ena"
void drops-outside-netem "$Z" "$(fake 99000 1000 100000 99000 118800000 37 NA-not-ena)" 1 "1%" "0 0 NA-not-ena" "1 0 NA-not-ena"
[[ " $WL_WHY " == *" sender-drops "* ]] || fail "summed limit: $WL_WHY"
[ "$(wl_min_packets 1)" = 1585 ] || fail "wl_min_packets 1: $(wl_min_packets 1)"
# A host where ethtool -i fails: the driver counter reads NA, which voids.
Bnoeth()  { B "ethtool() { if [ \"\$1\" = -i ]; then return 1; fi; command ethtool \"\$@\"; }; $*"; }
Bnoethq() { Bnoeth "$@" || true; }
# shellcheck disable=SC2034  # read by wl_read (loss-lib.sh)
WL_NIC["Bnoeth"]=vb
[ "$(wl_read Bnoeth | cut -d'|' -f1 | awk '{ print $11 }')" = NA ] || fail "no ethtool -i must read NA: $(wl_read Bnoeth)"
[ "$(wl_read B | cut -d'|' -f1 | awk '{ print $11 }')" = NA-not-ena ] || fail "veth must read NA-not-ena: $(wl_read B)"
# wl_setup refuses a NIC whose offloads it can't read (nothing to restore to).
Bnok()  { B "ethtool() { if [ \"\$1\" = -k ]; then return 1; fi; command ethtool \"\$@\"; }; $*"; }
Bnokq() { Bnok "$@" || true; }
WL_STATE="$TMP/wl-state-nok" wl_setup Bnok "$IPA" 2>/dev/null && fail "wl_setup accepted unreadable offloads"
[ ! -e "$TMP/wl-state-nok.vb" ] || fail "wl_setup recorded unreadable offloads"
# wl_preflight: a host without ifb (or netem) is refused before anything runs.
wl_preflight B || fail "wl_preflight refused a host with ifb and netem"
Bnoifb()  { B "ip() { if [ \"\$1 \$2\" = 'link add' ]; then return 1; fi; command ip \"\$@\"; }; $*"; }
Bnoifbq() { Bnoifb "$@" || true; }
wl_preflight Bnoifb 2>"$TMP/pf.err" && fail "wl_preflight accepted a host without ifb"
grep -q 'no ifb' "$TMP/pf.err" || fail "wl_preflight reason: $(cat "$TMP/pf.err")"
Bnonetem()  { B "tc() { if [ \"\$1 \$2\" = 'qdisc add' ]; then return 1; fi; command tc \"\$@\"; }; $*"; }
Bnonetemq() { Bnonetem "$@" || true; }
wl_preflight Bnonetem 2>"$TMP/pf.err" && fail "wl_preflight accepted a host without netem"
grep -q 'no netem' "$TMP/pf.err" || fail "wl_preflight reason: $(cat "$TMP/pf.err")"
read -r -a tx <<<"$(wl_read_tx A "$IPB")"
[[ "${tx[0]}" =~ ^[0-9]+$ && "${tx[1]}" =~ ^[0-9]+$ && "${tx[2]}" = NA-not-ena ]] || fail "wl_read_tx: ${tx[*]}"

echo "==> 6. probe traffic during a step"
wl_shape B 1%
r0="$(wl_read B)"; wl_fill_start A B "$IPB" "$(wl_fill_packets 1 "1%")" 2; wl_fill_wait A 10 || fail "filler did not finish"; sleep 0.5; r1="$(wl_read B)"
wl_check "$r0" "$r1" 1 "1%"
echo "    filler: $WL_PACKETS packets through netem, loss $WL_LOSS% -> $WL_WHY"
[ "$WL_PACKETS" -ge 3170 ] || fail "filler: $WL_PACKETS packets, want at least 3170"
[ "$(wl_fill_packets 0 "0%")" = 2000 ] && [ "$(wl_fill_packets 1 "1%")" = 3170 ] || fail "wl_fill_packets"

echo "==> 7. teardown restores and confirms"
wl_teardown B || fail "teardown failed on a clean host"
B "tc qdisc show dev vb" | grep -q 'ingress ffff:' && fail "teardown left the ingress qdisc"
B "ip link show $WL_IFB" >/dev/null 2>&1 && fail "teardown left the ifb"
[ "$(wl_offloads B vb | grep -o 'generic-receive-offload=[a-z]*')" = generic-receive-offload=on ] || fail "teardown did not put gro back on"
[ ! -e "$WL_STATE.vb" ] || fail "teardown left the offload record"
# A teardown that can't remove the ifb must fail.
Bstuck()  { B "ip() { if [ \"\$1 \$2\" = 'link del' ]; then return 0; fi; command ip \"\$@\"; }; $*"; }
Bstuckq() { Bstuck "$@" || true; }
wl_setup Bstuck "$IPA" || fail "wl_setup (stuck)"
wl_teardown Bstuck 2>/dev/null && fail "teardown reported clean with the ifb still there"
wl_teardown B || fail "teardown after the stuck one (from the host's record)"
[ "$(wl_offloads B vb | grep -o 'generic-receive-offload=[a-z]*')" = generic-receive-offload=on ] || fail "record-based teardown did not restore gro"
# An unreachable host is not "clean".
Bdown()  { return 255; }
Bdownq() { Bdown "$@" || true; }
wl_teardown Bdown 2>/dev/null && fail "teardown reported an unreachable host clean"

echo "==> 8. AF_XDP contenders are refused"
wl_loss_capable yip-xdp && fail "yip-xdp accepted"
wl_loss_capable yip "driver=xdp" && fail "driver=xdp accepted"
wl_loss_capable yip "mtu=1380" || fail "plain yip refused"

echo "==> 9. yipd's own traffic"
SKIPPED=""
Y="${YIPD:-}"
if [ -z "$Y" ]; then
    SKIPPED="block 9 skipped: no yipd given (set YIPD)"
elif [ ! -x "$Y" ]; then
    fail "YIPD=$Y is not an executable file"
elif ! command -v iperf3 >/dev/null; then
    SKIPPED="block 9 skipped: no iperf3"
else
    wl_setup B "$IPA" || fail "wl_setup (yipd)"
    field() { grep "^$2=" <<<"$1" | cut -d= -f2; }
    KA="$("$Y" --genkey)"; KB="$("$Y" --genkey)"
    cfg() { printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\npeer_public=%s\npq_public_key=%s\nlisten=%s:443\npeer_endpoint=%s:443\ndevice=yip0\ninitiate=%s\n' \
        "$(field "$2" private)" "$(field "$2" public)" "$(field "$2" local_pq_seed)" "$(field "$3" public)" "$(field "$3" pq_public)" "$4" "$5" "$6" >"$TMP/$1"; }
    cfg a.conf "$KA" "$KB" "$IPA" "$IPB" false; cfg b.conf "$KB" "$KA" "$IPB" "$IPA" true
    wl_shape B 1%
    A "$Y $TMP/a.conf >$TMP/a.log 2>&1 &"; B "$Y $TMP/b.conf >$TMP/b.log 2>&1 &"; sleep 1.5
    A "ip addr add 10.9.0.1/24 dev yip0 && ip link set yip0 up"; B "ip addr add 10.9.0.2/24 dev yip0 && ip link set yip0 up"; sleep 2
    B "iperf3 -s -1 -D -B 10.9.0.2 >/dev/null 2>&1"; sleep 0.5
    r0="$(wl_read B)"; A "iperf3 -c 10.9.0.2 -t 5 >/dev/null 2>&1" || true; sleep 1; r1="$(wl_read B)"
    wl_check "$r0" "$r1" 1 "1%"
    echo "    yipd: loss ${WL_LOSS}% of $WL_PACKETS, $WL_SKB bytes/packet -> $WL_WHY"
    [ "$WL_VALID" = true ] || fail "yipd cell: $WL_WHY"
    wl_teardown B || fail "teardown (yipd)"
fi
if [ -n "$SKIPPED" ]; then
    echo "    SKIP: $SKIPPED"
    echo "test-wan-loss: ok ($SKIPPED)"
else
    echo "test-wan-loss: ok"
fi
