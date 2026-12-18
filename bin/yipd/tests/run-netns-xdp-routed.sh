#!/usr/bin/env bash
# Regression test for #529: `driver=xdp` must bring the tunnel up when the
# peer is off-link and behind 1:1 NAT, as on EC2.
#
# Topology (three namespaces):
#
#   A (10.51.1.2/24) -- R -- B (10.51.2.2/24)
#
# R routes between the two subnets and does 1:1 NAT: A is reachable as
# 198.51.100.1 and B as 198.51.100.2. Each yipd listens on 0.0.0.0 and
# names the other peer's "public" address, so neither peer is on-link and
# every datagram crosses a gateway and a NAT, in both directions.
#
# Before the fix the XDP redirect program sent every datagram for the
# listen port to an AF_XDP socket whose rings were never mapped, so the
# tunnel never came up on any NIC, routed or not.
#
# Passes when, for each shard count, a ping crosses the tunnel and both
# daemons print the driver=xdp startup line.
#
# Usage: run-netns-xdp-routed.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?usage: run-netns-xdp-routed.sh <path-to-yipd>}"
SHARD_COUNTS="${SHARD_COUNTS:-1 2}"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-xdp-routed: needs root"
    exit 0
fi
for tool in ip iptables ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-xdp-routed: $tool not installed"
        exit 0
    fi
done

NS_A=x529a NS_B=x529b NS_R=x529r
PORT=4529
TUN=yx529
PID_A="" PID_B=""
TMP="$(mktemp -d)"
FAILED=0

stop_daemons() {
    for p in $PID_A $PID_B; do kill "$p" 2>/dev/null || true; done
    for p in $PID_A $PID_B; do wait "$p" 2>/dev/null || true; done
    PID_A="" PID_B=""
}
cleanup() {
    stop_daemons
    for n in $NS_A $NS_B $NS_R; do ip netns del "$n" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

setup_topology() {
    for n in $NS_A $NS_B $NS_R; do
        ip netns del "$n" 2>/dev/null || true
        ip netns add "$n"
        ip -n "$n" link set lo up
    done
    ip link add a0 netns $NS_A type veth peer name ra netns $NS_R
    ip link add b0 netns $NS_B type veth peer name rb netns $NS_R
    ip -n $NS_A addr add 10.51.1.2/24 dev a0
    ip -n $NS_A link set a0 up
    ip -n $NS_B addr add 10.51.2.2/24 dev b0
    ip -n $NS_B link set b0 up
    ip -n $NS_R addr add 10.51.1.1/24 dev ra
    ip -n $NS_R link set ra up
    ip -n $NS_R addr add 10.51.2.1/24 dev rb
    ip -n $NS_R link set rb up
    ip -n $NS_A route add default via 10.51.1.1
    ip -n $NS_B route add default via 10.51.2.1
    ip netns exec $NS_R sysctl -qw net.ipv4.ip_forward=1
    local ipt=(ip netns exec $NS_R iptables -t nat)
    "${ipt[@]}" -A PREROUTING -d 198.51.100.1 -j DNAT --to-destination 10.51.1.2
    "${ipt[@]}" -A PREROUTING -d 198.51.100.2 -j DNAT --to-destination 10.51.2.2
    "${ipt[@]}" -A POSTROUTING -s 10.51.1.2 -j SNAT --to-source 198.51.100.1
    "${ipt[@]}" -A POSTROUTING -s 10.51.2.2 -j SNAT --to-source 198.51.100.2
}

k() { sed -n "s/^$1=//p" <<<"$2"; }
# conf <private> <public> <ifname> <shards> <peer public> <peer endpoint> <peer pq>
conf() {
    printf '%s\n' \
        "local_private=$1" "local_public=$2" "listen=0.0.0.0:$PORT" \
        "device=$TUN" "device_kind=tun" "mtu=1380" \
        "driver=xdp" "xdp_ifname=$3" "xdp_mode=generic" "shards=$4" \
        "[peer]" "public_key=$5" "endpoint=$6:$PORT" "pq_public_key=$7"
}

run_case() {
    local shards="$1" ka kb ok=0
    echo "--- driver=xdp shards=$shards (routed, 1:1 NAT)"
    setup_topology
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 "$shards" \
        "$(k public "$kb")" 198.51.100.2 "$(k pq_public "$kb")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$shards" \
        "$(k public "$ka")" 198.51.100.1 "$(k pq_public "$ka")" >"$TMP/b.conf"
    ip netns exec $NS_A "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
    PID_A=$!
    ip netns exec $NS_B "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 &
    PID_B=$!
    for _ in $(seq 1 50); do
        ip -n $NS_A link show $TUN >/dev/null 2>&1 \
            && ip -n $NS_B link show $TUN >/dev/null 2>&1 && break
        sleep 0.2
    done
    ip -n $NS_A addr add 10.52.0.1/24 dev $TUN && ip -n $NS_A link set $TUN up || true
    ip -n $NS_B addr add 10.52.0.2/24 dev $TUN && ip -n $NS_B link set $TUN up || true
    for _ in $(seq 1 15); do
        if ip netns exec $NS_A ping -c 1 -W 1 10.52.0.2 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    if [ "$ok" -eq 1 ]; then
        echo "[PASS] shards=$shards: ping crosses the tunnel"
    else
        echo "[FAIL] shards=$shards: no ping across the tunnel within 15 s"
        FAILED=1
    fi
    for side in a b; do
        if grep -q "yipd: warning: driver=xdp" "$TMP/$side.log"; then
            echo "[PASS] shards=$shards: yipd-$side logs the driver=xdp startup line"
        else
            echo "[FAIL] shards=$shards: yipd-$side does not log the driver=xdp startup line"
            FAILED=1
        fi
    done
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    for n in $NS_A $NS_B $NS_R; do ip netns del "$n" 2>/dev/null || true; done
}

for s in $SHARD_COUNTS; do
    run_case "$s"
done

if [ "$FAILED" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
