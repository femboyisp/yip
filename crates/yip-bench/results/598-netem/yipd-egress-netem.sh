#!/usr/bin/env bash
# Does netem see yipd's UDP GSO batches with the veth's offloads off (#598)?
# Two namespaces; MODE=direct puts netem on the sender's own veth, MODE=wire on
# a bridge port between them (as netem_wire_link does). yipd tunnel, 4 s of
# iperf3 through it, then netem's counters against what the receiver got.
# Run inside `unshare -Urnm` from a scratch folder:
#   LOSS=1% unshare -Urnm bash yipd-egress-netem.sh direct|wire
set -u
Y=${YIPD:-/nix/store/d4vd5c1i3w6c279ahnl1pw17y1jjxm7y-yip-0.2.1/bin/yipd}
W=$PWD/work-$1; mkdir -p $W
mount -t tmpfs none /run/netns
field() { grep "^$2=" <<<"$1" | cut -d= -f2; }
KA="$($Y --genkey)"; KB="$($Y --genkey)"
cfg() { cat >"$W/$1" <<C
local_private=$(field "$2" private)
local_public=$(field "$2" public)
peer_public=$(field "$3" public)
pq_public_key=$(field "$3" pq_public)
listen=$4:443
peer_endpoint=$5:443
device=yip0
initiate=$6
C
}
cfg a.conf "$KA" "$KB" 10.0.0.1 10.0.0.2 false
cfg b.conf "$KB" "$KA" 10.0.0.2 10.0.0.1 true
MODE=$1
ip netns add A; ip netns add B
if [ "$MODE" = direct ]; then
  ip link add e0 netns A type veth peer name e0 netns B
  NETEM_NS=A; NETEM_DEV=e0
else
  ip netns add Wr
  ip link add e0 netns A type veth peer name wa netns Wr
  ip link add e0 netns B type veth peer name wb netns Wr
  ip netns exec Wr ip link add br0 type bridge
  for p in wa wb; do ip netns exec Wr ip link set $p master br0; ip netns exec Wr ethtool -K $p gro off gso off tso off tx-udp-segmentation off >/dev/null; ip netns exec Wr ip link set $p up; done
  ip netns exec Wr ip link set br0 up; ip netns exec Wr ip link set lo up
  NETEM_NS=Wr; NETEM_DEV=wb
fi
ip netns exec A ip addr add 10.0.0.1/24 dev e0; ip netns exec B ip addr add 10.0.0.2/24 dev e0
for n in A B; do ip netns exec $n ip link set lo up; ip netns exec $n ip link set e0 up
  ip netns exec $n ethtool -K e0 gso ${SENDER_OFFLOAD:-off} tso ${SENDER_OFFLOAD:-off} tx-udp-segmentation ${SENDER_OFFLOAD:-off} gro off >/dev/null; done
ip netns exec A ethtool -k e0 | grep -E "^(generic-segmentation|tx-udp-segmentation|generic-receive)"
ip netns exec A tc qdisc add dev e0 clsact
ip netns exec A tc filter add dev e0 egress matchall action ok
[ "${NONETEM:-}" ] || ip netns exec $NETEM_NS tc qdisc replace dev $NETEM_DEV root netem delay 5ms ${LOSS:+loss $LOSS} limit 50000
ip netns exec A $Y $W/a.conf >$W/a.log 2>&1 &
ip netns exec B $Y $W/b.conf >$W/b.log 2>&1 &
sleep 1.5
ip netns exec A ip addr add 10.9.0.1/24 dev yip0; ip netns exec B ip addr add 10.9.0.2/24 dev yip0
ip netns exec A ip link set yip0 up; ip netns exec B ip link set yip0 up
sleep 2
ip netns exec B iperf3 -s -1 -D -B 10.9.0.2 >/dev/null 2>&1; sleep 0.5
ip netns exec A iperf3 -c 10.9.0.2 -t 4 2>&1 | grep -E "sender|receiver"
ip netns exec $NETEM_NS tc -s qdisc show dev $NETEM_DEV | grep Sent | awk '{printf "%s mean bytes/skb=%.0f (%s)\n", "'$MODE'", $2/$4, $0}'
[ "$MODE" = wire ] && ip netns exec Wr ip -s -j link show wa | python3 -c 'import json,sys; t=json.load(sys.stdin)[0]["stats64"]["rx"]; print("wire ingress port rx mean bytes/skb=%.0f over %d skbs, rx dropped %d" % (t["bytes"]/t["packets"], t["packets"], t["dropped"]))'
ip netns exec A ip -s -j link show e0 | python3 -c 'import json,sys; t=json.load(sys.stdin)[0]["stats64"]["tx"]; print("'$MODE' sender veth tx mean bytes/skb=%.0f over %d skbs" % (t["bytes"]/t["packets"], t["packets"]))'
# Datagrams the sender offered (a matchall counter on its clsact egress, which
# runs before the root qdisc and counts a GSO skb's segments) against what the
# receiver's veth got, and netem's own count from tc.
OFF=$(ip netns exec A tc -s filter show dev e0 egress | awk '/Sent/ { print $4; exit }')
RX=$(ip netns exec B cat /sys/class/net/e0/statistics/rx_packets)
read -r NS ND <<<"$(ip netns exec $NETEM_NS tc -s qdisc show dev $NETEM_DEV | awk '/Sent/ { for (i = 1; i <= NF; i++) if ($i == "(dropped") { d = $(i + 1); sub(/,/, "", d) }; print $4, d; exit }')"
awk -v m="$MODE" -v s="$NS" -v d="$ND" -v o="$OFF" -v rx="$RX" 'BEGIN { printf "%s: netem counted %d drops of %d (%.3f%%); the sender offered %d datagrams, the receiver got %d: %.3f%% lost\n", m, d, s + d, 100 * d / (s + d), o, rx, 100 * (o - rx) / o }'
if [ -n "${BARE:-}" ]; then
ip netns exec B iperf3 -s -1 -D -B 10.0.0.2 >/dev/null 2>&1; sleep 0.5
ip netns exec A iperf3 -c 10.0.0.2 -t 4 2>&1 | grep -E "receiver" | sed "s/^/$MODE bare underlay TCP: /"
ip netns exec B iperf3 -s -1 -D -B 10.0.0.2 >/dev/null 2>&1; sleep 0.5
ip netns exec A iperf3 -c 10.0.0.2 -t 4 -P 4 2>&1 | grep -E "SUM.*receiver" | sed "s/^/$MODE bare underlay TCP -P4: /"
ip netns exec A ping -c 20 -i 0.05 -q 10.0.0.2 | tail -1 | sed "s/^/$MODE ping (netem 5ms one way): /"
fi
kill %1 %2 2>/dev/null; wait 2>/dev/null
