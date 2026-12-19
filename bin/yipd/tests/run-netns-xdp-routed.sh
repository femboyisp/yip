#!/usr/bin/env bash
# `driver=xdp` end to end (#529, #531): the tunnel comes up, and the AF_XDP
# ring data path, not the kernel UDP socket, carries its traffic.
#
# Topologies (TOPOLOGIES, default "direct routed nat"):
#
#   direct  A (10.51.0.1/24) ---------------- B (10.51.0.2/24)   one veth pair
#   routed  A (10.51.1.2/24) -- R -- B (10.51.2.2/24)            gateway hop
#   nat     as routed, and R does 1:1 NAT: A is reachable as 198.51.100.1 and
#           B as 198.51.100.2, and each names the other's NATed address, as
#           on EC2. Every datagram crosses a gateway and a NAT both ways.
#
# A's and B's veths get one RX queue per shard, so with shards=2 each shard
# owns a queue (and an AF_XDP socket) of its own.
#
# For each topology and shard count (SHARD_COUNTS, default "1 2") it passes
# when:
# - both daemons log the AF_XDP startup line and the resolved next hop;
# - a ping crosses the tunnel;
# - over a 200-packet ping flood, A's AF_XDP counters (yipctl xdp status)
#   rose by at least 200 datagrams each way, while A's kernel UDP counters
#   (/proc/net/snmp, Udp InDatagrams / OutDatagrams) rose by fewer than 20:
#   the rings carried the traffic.
#
# Optional: IPERF_SECS=<n> also runs iperf3 through the tunnel for each case
# and prints the rate. DRIVERS adds kernel-socket runs on the same topology
# for comparison (only xdp runs are checked for AF_XDP use):
# - epoll: driver=epoll (one shard runs the single-threaded poll loop);
# - xdp-kernel: driver=xdp on an interface that does not exist, so AF_XDP
#   setup fails and the same sharded loop runs on the kernel socket (#529).
#
# Usage: run-netns-xdp-routed.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?usage: run-netns-xdp-routed.sh <path-to-yipd>}"
YIPD="$(readlink -f "$YIPD")"
SHARD_COUNTS="${SHARD_COUNTS:-1 2}"
TOPOLOGIES="${TOPOLOGIES:-direct routed nat}"
DRIVERS="${DRIVERS:-xdp}"
IPERF_SECS="${IPERF_SECS:-}"
FLOOD=200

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
PID_A="" PID_B="" PID_I=""
TMP="$(mktemp -d)"
FAILED=0
ln -s "$YIPD" "$TMP/yipctl"

stop_daemons() {
    for p in $PID_A $PID_B $PID_I; do kill "$p" 2>/dev/null || true; done
    for p in $PID_A $PID_B $PID_I; do wait "$p" 2>/dev/null || true; done
    PID_A="" PID_B="" PID_I=""
}
del_ns() {
    for n in $NS_A $NS_B $NS_R; do ip netns del "$n" 2>/dev/null || true; done
}
cleanup() {
    stop_daemons
    del_ns
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

fail() {
    echo "[FAIL] $*"
    FAILED=1
}

# setup_topology <topology> <queues>; sets EP_A / EP_B (what each peer dials)
# and IF_A / IF_B.
setup_topology() {
    local topo="$1" q="$2"
    del_ns
    for n in $NS_A $NS_B; do
        ip netns add "$n"
        ip -n "$n" link set lo up
    done
    local mq=(numrxqueues "$q" numtxqueues "$q")
    if [ "$topo" = direct ]; then
        ip link add a0 netns $NS_A "${mq[@]}" type veth peer name b0 netns $NS_B "${mq[@]}"
        ip -n $NS_A addr add 10.51.0.1/24 dev a0
        ip -n $NS_B addr add 10.51.0.2/24 dev b0
        ip -n $NS_A link set a0 up
        ip -n $NS_B link set b0 up
        EP_A=10.51.0.1 EP_B=10.51.0.2
    else
        ip netns add $NS_R
        ip -n $NS_R link set lo up
        ip link add a0 netns $NS_A "${mq[@]}" type veth peer name ra netns $NS_R
        ip link add b0 netns $NS_B "${mq[@]}" type veth peer name rb netns $NS_R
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
        EP_A=10.51.1.2 EP_B=10.51.2.2
        if [ "$topo" = nat ]; then
            local ipt=(ip netns exec $NS_R iptables -t nat)
            "${ipt[@]}" -A PREROUTING -d 198.51.100.1 -j DNAT --to-destination 10.51.1.2
            "${ipt[@]}" -A PREROUTING -d 198.51.100.2 -j DNAT --to-destination 10.51.2.2
            "${ipt[@]}" -A POSTROUTING -s 10.51.1.2 -j SNAT --to-source 198.51.100.1
            "${ipt[@]}" -A POSTROUTING -s 10.51.2.2 -j SNAT --to-source 198.51.100.2
            EP_A=198.51.100.1 EP_B=198.51.100.2
        fi
    fi
}

k() { sed -n "s/^$1=//p" <<<"$2"; }
# conf <private> <public> <ifname> <shards> <peer public> <peer endpoint> <peer pq> <driver> <sock>
conf() {
    printf '%s\n' \
        "local_private=$1" "local_public=$2" "listen=0.0.0.0:$PORT" \
        "device=$TUN" "device_kind=tun" "mtu=1380" \
        "driver=${8%-kernel}" "xdp_ifname=$3" "xdp_mode=generic" "shards=$4" \
        "control_socket=$9" \
        "[peer]" "public_key=$5" "endpoint=$6:$PORT" "pq_public_key=$7"
}

# udp_snmp <ns>: "InDatagrams OutDatagrams" for the namespace's UDP stack.
udp_snmp() {
    ip netns exec "$1" awk '/^Udp:/ { if (h) { print $2, $5; exit } h = 1 }' /proc/net/snmp
}

# xsk_count <sock> <field>: a counter from `yipctl xdp status --json`.
xsk_count() {
    ip netns exec $NS_A "$TMP/yipctl" xdp status -c "$1" --json \
        | grep -o "\"$2\": *[0-9]*" | head -n1 | tr -dc '0-9\n'
}

run_case() {
    local topo="$1" shards="$2" driver="$3" ka kb ok=0
    local tag="$topo shards=$shards driver=$driver"
    echo "--- $tag"
    setup_topology "$topo" "$shards"
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 "$shards" \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" "$driver" "$TMP/a.sock" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$shards" \
        "$(k public "$ka")" "$EP_A" "$(k pq_public "$ka")" "$driver" "$TMP/b.sock" >"$TMP/b.conf"
    if [ "$driver" = xdp-kernel ]; then
        sed -i 's/^xdp_ifname=.*/xdp_ifname=yipnone0/' "$TMP/a.conf" "$TMP/b.conf"
    fi
    rm -f "$TMP/a.sock" "$TMP/b.sock"
    YIP_XDP_DEBUG=1 ip netns exec $NS_A "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
    PID_A=$!
    YIP_XDP_DEBUG=1 ip netns exec $NS_B "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 &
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
        echo "[PASS] $tag: ping crosses the tunnel"
    else
        fail "$tag: no ping across the tunnel within 15 s"
    fi

    if [ "$driver" = xdp ]; then
        for side in a b; do
            if grep -q "yipd: driver=xdp (xdp_mode=generic): AF_XDP data path on ${side}0: $shards RX queue" "$TMP/$side.log"; then
                echo "[PASS] $tag: yipd-$side brings up the AF_XDP data path"
            else
                fail "$tag: yipd-$side does not log the AF_XDP data path"
            fi
        done
        # Let the next hop resolve (the first datagrams go on the kernel
        # socket, which makes the kernel resolve it), then measure.
        ip netns exec $NS_A ping -c 3 -i 0.3 -W 1 10.52.0.2 >/dev/null 2>&1 || true
        local rx0 tx0 k0 rx1 tx1 k1 kin kout
        rx0="$(xsk_count "$TMP/a.sock" rx_packets)"
        tx0="$(xsk_count "$TMP/a.sock" tx_packets)"
        read -r -a k0 <<<"$(udp_snmp $NS_A)"
        ip netns exec $NS_A ping -f -c $FLOOD -W 1 10.52.0.2 >/dev/null 2>&1 \
            || fail "$tag: ping flood lost packets"
        # yipctl's counters are refreshed once a second.
        sleep 1.5
        rx1="$(xsk_count "$TMP/a.sock" rx_packets)"
        tx1="$(xsk_count "$TMP/a.sock" tx_packets)"
        read -r -a k1 <<<"$(udp_snmp $NS_A)"
        kin=$((k1[0] - k0[0]))
        kout=$((k1[1] - k0[1]))
        echo "      A over $FLOOD pings: AF_XDP rx +$((rx1 - rx0)) tx +$((tx1 - tx0)); kernel UDP in +$kin out +$kout"
        if [ $((rx1 - rx0)) -ge $FLOOD ] && [ $((tx1 - tx0)) -ge $FLOOD ] \
            && [ "$kin" -lt 20 ] && [ "$kout" -lt 20 ]; then
            echo "[PASS] $tag: the AF_XDP rings carried the traffic"
        else
            fail "$tag: the AF_XDP rings did not carry the traffic"
        fi
        local side ep
        for side in a b; do
            ep="$EP_B"
            [ "$side" = b ] && ep="$EP_A"
            if grep -q "yipd: driver=xdp: frames to $ep go to" "$TMP/$side.log"; then
                echo "[PASS] $tag: yipd-$side names the next hop for $ep"
            else
                fail "$tag: yipd-$side does not name the next hop for $ep"
            fi
        done
    fi

    if [ -n "$IPERF_SECS" ] && command -v iperf3 >/dev/null 2>&1; then
        ip netns exec $NS_B iperf3 -s -1 -B 10.52.0.2 >/dev/null 2>&1 &
        PID_I=$!
        sleep 0.5
        local bps
        bps="$(ip netns exec $NS_A iperf3 -c 10.52.0.2 -t "$IPERF_SECS" -J 2>/dev/null \
            | awk -F'[:,]' '/"sum_received"/ { s = 1 } s && /"bits_per_second"/ { print $2; exit }')"
        wait "$PID_I" 2>/dev/null || true
        PID_I=""
        echo "      iperf3 $tag: $(awk -v b="${bps:-0}" 'BEGIN { printf "%.2f Gbit/s", b / 1e9 }')"
        if [ "$driver" = xdp ]; then
            grep "AF_XDP rx" "$TMP/a.log" | tail -n1 | sed 's/^/      yipd-a: /'
        fi
    fi

    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    del_ns
}

for topo in $TOPOLOGIES; do
    for s in $SHARD_COUNTS; do
        for d in $DRIVERS; do
            run_case "$topo" "$s" "$d"
        done
    done
done

if [ "$FAILED" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
