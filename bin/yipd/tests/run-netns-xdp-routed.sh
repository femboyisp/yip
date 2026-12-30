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
# - after the daemons stop (SIGTERM), no XDP program is left on A's link.
#
# Then (EXTRA, default "filter pmtu ifname jumbo martian unequal"):
# - filter: yipd with driver=xdp runs on the router R (xdp on ra). A UDP
#   datagram from A to B's listen port crosses R and reaches B (transit
#   traffic is not taken), with yipd on R bound to the wildcard and then to
#   10.51.1.1 only; with the latter, a datagram to R's second address
#   10.51.1.11 on the same port reaches the socket bound there. A datagram
#   to R's listen address is taken by the AF_XDP path (rx counter).
# - pmtu: routed, shards 1. Once the tunnel is up, the R-B link's MTU drops
#   to 1300 (both ends). Large pings from A still cross: R's ICMP
#   "fragmentation needed" leaves a cached path MTU exception on A (checked
#   with `ip route get`), and A's AF_XDP path sends what exceeds it on the
#   kernel socket, which fragments; B re-reads its lowered link MTU.
# - ifname: driver=epoll with only xdp_ifname (and xdp_mode) set, at shards 2
#   (which attached the redirect before #529) and 1: the tunnel comes up,
#   both daemons say the settings are ignored, and no XDP program is
#   attached to a0 or b0.
# - jumbo: direct veth at MTU 9000, xdp_mode=native, 2048-byte chunks and a
#   1960-byte tunnel MTU (#542): native XDP attaches (frags-aware program),
#   the sockets bind multi-buffer, and over a flood of large pings A's
#   multi-buffer counters rose by at least 200 each way, on the rings.
# - unequal: direct, shards=2 on veths with 3 RX queues, then with 1. With
#   3, every check above passes and the startup line gives shard 0 queues 0
#   and 2 and shard 1 queue 1. With 1, the tunnel comes up and a ping flood
#   crosses, and the line says shard 1 owns no queue (it sends on the
#   kernel socket, so the ring-only check is skipped).
# - martian: direct, yipd on A only. B writes raw Ethernet frames to A's MAC
#   (AF_PACKET) for A's listen port: from 127.0.0.1 and from A's own
#   address the redirect program passes them to the kernel, which drops
#   and counts them (no AF_XDP delivery, kernel UDP +0, in_martian_src
#   +10); from A's own IPv6 address the program drops them (no rings, no
#   kernel UDP6), while a well-formed IPv6 one is delivered; from 169.254.7.7
#   the shard
#   drops them and counts rx_martian; a wrong UDP checksum counts
#   rx_bad_checksum; a well-formed one is delivered.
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
EXTRA="${EXTRA-filter pmtu ifname jumbo martian unequal}"
IPERF_SECS="${IPERF_SECS:-}"
IPERF_ARGS="${IPERF_ARGS:-}"
# XDP_MODE: xdp_mode= for the daemons (generic, native or auto).
XDP_MODE="${XDP_MODE:-generic}"
# UNDERLAY_MTU: MTU of every veth (default: the kernel's 1500). At 9000,
# native XDP on veth only attaches with a frags-aware program (#542).
UNDERLAY_MTU="${UNDERLAY_MTU:-}"
PERF_DIR="${PERF_DIR:-}"
PERF_WIDE="${PERF_WIDE:-}"
CPU_A="${CPU_A:-}"
CPU_B="${CPU_B:-}"
FLOOD=200

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-xdp-routed: needs root"
    exit 0
fi
for tool in ip iptables ping socat timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-xdp-routed: $tool not installed"
        exit 0
    fi
done

NS_A=x529a NS_B=x529b NS_R=x529r
PORT=4529
TUN=yx529
PID_A="" PID_B="" PID_I="" PID_R=""
TMP="$(mktemp -d)"
FAILED=0
ln -s "$YIPD" "$TMP/yipctl"

stop_daemons() {
    for p in $PID_A $PID_B $PID_I $PID_R; do kill "$p" 2>/dev/null || true; done
    for p in $PID_A $PID_B $PID_I $PID_R; do wait "$p" 2>/dev/null || true; done
    PID_A="" PID_B="" PID_I="" PID_R=""
}
del_ns() {
    for n in $NS_A $NS_B $NS_R; do ip netns del "$n" 2>/dev/null || true; done
}
cleanup() {
    stop_daemons
    del_ns
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
    echo "[FAIL] $*"
    FAILED=1
}

# set_mtu <ns> <if>: UNDERLAY_MTU on the link, when set.
set_mtu() {
    [ -z "$UNDERLAY_MTU" ] || ip -n "$1" link set "$2" mtu "$UNDERLAY_MTU"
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
        set_mtu $NS_A a0
        set_mtu $NS_B b0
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
        set_mtu $NS_A a0
        set_mtu $NS_B b0
        set_mtu $NS_R ra
        set_mtu $NS_R rb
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
# conf <private> <public> <ifname> <shards> <peer public> <peer endpoint> <peer pq> <driver> <sock> <pq seed>
conf() {
    printf '%s\n' \
        "local_private=$1" "local_public=$2" "local_pq_seed=${10}" "listen=0.0.0.0:$PORT" \
        "device=$TUN" "device_kind=tun" "mtu=1380" \
        "driver=${8%-kernel}" "xdp_ifname=$3" "xdp_mode=$XDP_MODE" "shards=$4" \
        "control_socket=$9" \
        "[peer]" "public_key=$5" "endpoint=$6:$PORT" "pq_public_key=$7"
}

# udp_snmp <ns>: "InDatagrams OutDatagrams" for the namespace's UDP stack.
udp_snmp() {
    ip netns exec "$1" awk '/^Udp:/ { if (h) { print $2, $5; exit } h = 1 }' /proc/net/snmp
}

# xsk_count <sock> <field> [ns]: a counter from `yipctl xdp status --json`.
xsk_count() {
    ip netns exec "${3:-$NS_A}" "$TMP/yipctl" xdp status -c "$1" --json \
        | grep -o "\"$2\": *[0-9]*" | head -n1 | tr -dc '0-9\n'
}

# udp_reaches <from-ns> <to-ns> <to-ip> <tag>: one datagram sent from
# <from-ns> to <to-ip>:PORT arrives at a socket bound there in <to-ns>.
udp_reaches() {
    local out="$TMP/recv.$RANDOM"
    rm -f "$out"
    ip netns exec "$2" timeout 4 socat -u "UDP4-RECV:$PORT,bind=$3" "OPEN:$out,creat" &
    local pid=$!
    sleep 0.5
    for _ in 1 2 3; do
        echo "probe-$4" | ip netns exec "$1" socat -u - "UDP4-SENDTO:$3:$PORT" 2>/dev/null || true
        sleep 0.3
        grep -q "probe-$4" "$out" 2>/dev/null && break
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -q "probe-$4" "$out" 2>/dev/null
}

# xdp_left <ns> <if>: an XDP program is attached to the link, or the link
# cannot be read (an empty output must not pass as "nothing attached").
xdp_left() {
    local out
    out="$(ip -n "$1" -d link show "$2")" || return 0
    grep -Eq 'xdp|prog/xdp' <<<"$out"
}

# run_case <topology> <shards> <driver> [queues (default: shards)]
#          [rings: 0 skips the check that the rings carried the traffic]
run_case() {
    local topo="$1" shards="$2" driver="$3" queues="${4:-$2}" rings="${5:-1}" ka kb ok=0
    local tag="$topo shards=$shards driver=$driver"
    [ "$queues" = "$shards" ] || tag="$tag queues=$queues"
    echo "--- $tag"
    setup_topology "$topo" "$queues"
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 "$shards" \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" "$driver" "$TMP/a.sock" "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$shards" \
        "$(k public "$ka")" "$EP_A" "$(k pq_public "$ka")" "$driver" "$TMP/b.sock" "$(k local_pq_seed "$kb")" >"$TMP/b.conf"
    if [ "$driver" = xdp-kernel ]; then
        sed -i 's/^xdp_ifname=.*/xdp_ifname=yipnone0/' "$TMP/a.conf" "$TMP/b.conf"
    fi
    # Each daemon pins its shards from shard_cpu_offset (default 0 for
    # both, which puts both shard 0s on one core). CPU_A / CPU_B move them
    # apart for throughput runs.
    [ -z "$CPU_A" ] || sed -i "/^shards=/a shard_cpu_offset=$CPU_A" "$TMP/a.conf"
    [ -z "$CPU_B" ] || sed -i "/^shards=/a shard_cpu_offset=$CPU_B" "$TMP/b.conf"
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
            if grep -q "yipd: driver=xdp (xdp_mode=$XDP_MODE): AF_XDP data path on ${side}0: $queues RX queue" "$TMP/$side.log"; then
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
        if [ "$rings" = 0 ]; then
            echo "      (a shard without a queue sends on the kernel socket: ring check skipped)"
        elif [ $((rx1 - rx0)) -ge $FLOOD ] && [ $((tx1 - tx0)) -ge $FLOOD ] \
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
        local bps pid_p=""
        if [ -n "$PERF_DIR" ]; then
            # Profile yipd-a for the middle of the run.
            # PERF_WIDE=1 records every CPU (both daemons, softirqs) instead.
            local target="-p $PID_A"
            [ -z "$PERF_WIDE" ] || target="-a"
            # shellcheck disable=SC2086
            (sleep 1; perf record -F 999 -g $target -o "$PERF_DIR/${tag// /_}.data" \
                -- sleep $((IPERF_SECS > 3 ? IPERF_SECS - 2 : 1)) >/dev/null 2>&1) &
            pid_p=$!
            (sleep 3; top -H -b -n 2 -d 3 -w 120 | awk "/^top -/{n++} n==2" | grep -E "yipd-shard-0|iperf|ksoftirq" | sort -k9 -rn | head -6 >"$PERF_DIR/top.txt") &
        fi
        # IPERF_ARGS, e.g. "-u -b 4G -l 1300", for a UDP run; the rate is
        # what the receiver got.
        # shellcheck disable=SC2086
        bps="$(ip netns exec $NS_A iperf3 -c 10.52.0.2 -t "$IPERF_SECS" $IPERF_ARGS -J 2>/dev/null \
            | python3 -c 'import json,sys
e=json.load(sys.stdin)["end"]
r=e.get("sum_received") or e.get("sum") or {}
s=e.get("sum_sent") or {}
print(r.get("bits_per_second",0), s.get("retransmits", r.get("lost_percent","-")))' 2>/dev/null)"
        [ -z "$pid_p" ] || wait "$pid_p" 2>/dev/null || true
        [ -z "$PERF_DIR" ] || cat "$PERF_DIR/top.txt" 2>/dev/null | sed 's/^/      top: /' || true
        wait "$PID_I" 2>/dev/null || true
        PID_I=""
        local extra="${bps#* }"
        bps="${bps%% *}"
        echo "      iperf3 $tag: $(awk -v b="${bps:-0}" 'BEGIN { printf "%.2f Gbit/s", b / 1e9 }') (retransmits or UDP loss %: ${extra:--})"
        if [ "$driver" = xdp ]; then
            grep "AF_XDP rx" "$TMP/a.log" | tail -n1 | sed 's/^/      yipd-a: /'
            grep "AF_XDP rx" "$TMP/b.log" | tail -n1 | sed 's/^/      yipd-b: /'
            ip netns exec $NS_B "$TMP/yipctl" xdp status -c "$TMP/b.sock" 2>/dev/null \
                | grep -E "Drops|Invalid|Empty|Rejected|Kernel Socket|Errors" | sed 's/^/      yipd-b /'
        fi
    fi

    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    if [ "$driver" = xdp ]; then
        if xdp_left $NS_A a0; then
            fail "$tag: an XDP program is still attached to a0 after SIGTERM"
        else
            echo "[PASS] $tag: the XDP program is gone after SIGTERM"
        fi
    fi
    del_ns
}

# start_r <listen-ip>: yipd with driver=xdp on R's ra, listening on
# <listen-ip>:PORT. Its one peer is unreachable (no route), so R sends
# nothing that could reach A's or B's test sockets.
start_r() {
    local kr kp
    kr="$("$YIPD" --genkey)"
    kp="$("$YIPD" --genkey)"
    conf "$(k private "$kr")" "$(k public "$kr")" ra 1 \
        "$(k public "$kp")" 192.0.2.1 "$(k pq_public "$kp")" xdp "$TMP/r.sock" "$(k local_pq_seed "$kr")" >"$TMP/r.conf"
    sed -i "s/^listen=.*/listen=$1:$PORT/" "$TMP/r.conf"
    rm -f "$TMP/r.sock"
    YIP_XDP_DEBUG=1 ip netns exec $NS_R "$YIPD" "$TMP/r.conf" >"$TMP/r.log" 2>&1 &
    PID_R=$!
    for _ in $(seq 1 50); do
        grep -q "AF_XDP data path on ra" "$TMP/r.log" 2>/dev/null && [ -S "$TMP/r.sock" ] && return 0
        sleep 0.2
    done
    return 1
}

run_filter_case() {
    local tag="filter" listen
    echo "--- $tag"
    setup_topology routed 1
    ip -n $NS_R addr add 10.51.1.11/24 dev ra
    for listen in 0.0.0.0 10.51.1.1; do
        if ! start_r "$listen"; then
            fail "$tag listen=$listen: yipd on R did not bring up AF_XDP"
            cat "$TMP/r.log"
            stop_daemons
            continue
        fi
        if udp_reaches $NS_A $NS_B 10.51.2.2 "transit-$listen"; then
            echo "[PASS] $tag listen=$listen: transit UDP to the port crosses R to B"
        else
            fail "$tag listen=$listen: transit UDP to the port was eaten on R"
        fi
        if [ "$listen" != 0.0.0.0 ]; then
            if udp_reaches $NS_A $NS_R 10.51.1.11 "second-$listen"; then
                echo "[PASS] $tag listen=$listen: UDP to R's second address reaches its socket"
            else
                fail "$tag listen=$listen: UDP to R's second address was eaten"
            fi
        fi
        local rx0 rx1
        rx0="$(xsk_count "$TMP/r.sock" rx_packets $NS_R)"
        for _ in 1 2 3; do
            echo junk | ip netns exec $NS_A socat -u - "UDP4-SENDTO:10.51.1.1:$PORT" || true
        done
        sleep 1.5
        rx1="$(xsk_count "$TMP/r.sock" rx_packets $NS_R)"
        if [ "$((rx1 - rx0))" -ge 3 ]; then
            echo "[PASS] $tag listen=$listen: UDP to R's listen address takes the AF_XDP path"
        else
            fail "$tag listen=$listen: UDP to R's listen address did not reach the rings ($rx0 -> $rx1)"
            cat "$TMP/r.log"
        fi
        stop_daemons
        if xdp_left $NS_R ra; then
            fail "$tag listen=$listen: XDP program left on ra after SIGTERM"
        fi
    done
    del_ns
}

run_pmtu_case() {
    local tag="pmtu" ok=0 got
    echo "--- $tag"
    setup_topology routed 1
    local ka kb
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 1 \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" xdp "$TMP/a.sock" "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 1 \
        "$(k public "$ka")" "$EP_A" "$(k pq_public "$ka")" xdp "$TMP/b.sock" "$(k local_pq_seed "$kb")" >"$TMP/b.conf"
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
        if ip netns exec $NS_A ping -c 1 -W 1 -s 1300 10.52.0.2 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    [ "$ok" -eq 1 ] || fail "$tag: no large ping across the tunnel before the MTU drop"
    # Through the rings first, then lower the R-B path's MTU.
    ip netns exec $NS_A ping -c 5 -i 0.2 -s 1300 10.52.0.2 >/dev/null 2>&1 || true
    ip -n $NS_R link set rb mtu 1300
    ip -n $NS_B link set b0 mtu 1300
    # The first large datagrams after the drop are lost (R answers with
    # ICMP); within a refresh (1 s) A must send around it.
    ip netns exec $NS_A ping -c 6 -i 0.5 -W 1 -s 1300 10.52.0.2 >/dev/null 2>&1 || true
    if ip -n $NS_A route get "$EP_B" | grep -q "mtu 1300"; then
        echo "[PASS] $tag: A holds a cached path MTU of 1300 for $EP_B"
    else
        fail "$tag: no cached path MTU on A: $(ip -n $NS_A route get "$EP_B" | tr '\n' ' ')"
    fi
    got="$(ip netns exec $NS_A ping -c 20 -i 0.2 -W 1 -s 1300 10.52.0.2 2>/dev/null \
        | sed -n 's/.* \([0-9]*\) received.*/\1/p')"
    echo "      after the drop: ${got:-0}/20 large pings answered"
    if [ "${got:-0}" -ge 18 ]; then
        echo "[PASS] $tag: large datagrams still cross below the path MTU"
    else
        fail "$tag: large datagrams are lost after the path MTU dropped"
    fi
    grep "AF_XDP rx" "$TMP/a.log" | tail -n1 | sed 's/^/      yipd-a: /' || true
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    del_ns
}

# jumbo (#542): direct veth at MTU 9000, native XDP, 2048-byte chunks
# (YIP_XDP_CHUNK_SIZE) and a 1960-byte tunnel MTU, so a full-size tunnel
# datagram's frame is longer than a chunk takes: it arrives over chained RX
# descriptors and leaves over two TX descriptors. Native XDP only attaches
# at this MTU with the frags-aware program.
run_jumbo_case() {
    local tag="jumbo" ok=0 side ka kb
    echo "--- $tag"
    local saved_mtu="$UNDERLAY_MTU" saved_mode="$XDP_MODE"
    UNDERLAY_MTU=9000 XDP_MODE=native
    setup_topology direct 1
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 1 \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" xdp "$TMP/a.sock" "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 1 \
        "$(k public "$ka")" "$EP_A" "$(k pq_public "$ka")" xdp "$TMP/b.sock" "$(k local_pq_seed "$kb")" >"$TMP/b.conf"
    sed -i 's/^mtu=.*/mtu=1960/' "$TMP/a.conf" "$TMP/b.conf"
    rm -f "$TMP/a.sock" "$TMP/b.sock"
    YIP_XDP_CHUNK_SIZE=2048 YIP_XDP_DEBUG=1 ip netns exec $NS_A "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
    PID_A=$!
    YIP_XDP_CHUNK_SIZE=2048 YIP_XDP_DEBUG=1 ip netns exec $NS_B "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 &
    PID_B=$!
    for _ in $(seq 1 50); do
        ip -n $NS_A link show $TUN >/dev/null 2>&1 \
            && ip -n $NS_B link show $TUN >/dev/null 2>&1 && break
        sleep 0.2
    done
    ip -n $NS_A addr add 10.52.0.1/24 dev $TUN && ip -n $NS_A link set $TUN up || true
    ip -n $NS_B addr add 10.52.0.2/24 dev $TUN && ip -n $NS_B link set $TUN up || true
    for _ in $(seq 1 15); do
        if ip netns exec $NS_A ping -c 1 -W 1 -s 1900 10.52.0.2 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    [ "$ok" -eq 1 ] || fail "$tag: no large ping across the tunnel"
    for side in a b; do
        if grep -q "AF_XDP data path on ${side}0: 1 RX queue, 2048-byte chunks, sockets bound in copy mode (multi-buffer.*attached in native mode (frags-aware)" "$TMP/$side.log"; then
            echo "[PASS] $tag: yipd-$side attaches native XDP at MTU 9000 with multi-buffer sockets"
        else
            fail "$tag: yipd-$side did not come up native with multi-buffer: $(grep 'driver=xdp' "$TMP/$side.log" | head -n1)"
        fi
    done
    ip netns exec $NS_A ping -c 3 -i 0.3 -W 1 -s 1900 10.52.0.2 >/dev/null 2>&1 || true
    local rx0 tx0 mrx0 mtx0 rx1 tx1 mrx1 mtx1 k0 k1
    rx0="$(xsk_count "$TMP/a.sock" rx_packets)"
    tx0="$(xsk_count "$TMP/a.sock" tx_packets)"
    mrx0="$(xsk_count "$TMP/a.sock" rx_multi_buffer)"
    mtx0="$(xsk_count "$TMP/a.sock" tx_multi_buffer)"
    read -r -a k0 <<<"$(udp_snmp $NS_A)"
    ip netns exec $NS_A ping -f -c $FLOOD -W 1 -s 1928 10.52.0.2 >/dev/null 2>&1 \
        || fail "$tag: large ping flood lost packets"
    sleep 1.5
    rx1="$(xsk_count "$TMP/a.sock" rx_packets)"
    tx1="$(xsk_count "$TMP/a.sock" tx_packets)"
    mrx1="$(xsk_count "$TMP/a.sock" rx_multi_buffer)"
    mtx1="$(xsk_count "$TMP/a.sock" tx_multi_buffer)"
    read -r -a k1 <<<"$(udp_snmp $NS_A)"
    echo "      A over $FLOOD large pings: AF_XDP rx +$((rx1 - rx0)) (multi-buffer +$((mrx1 - mrx0))) tx +$((tx1 - tx0)) (multi-buffer +$((mtx1 - mtx0))); kernel UDP in +$((k1[0] - k0[0])) out +$((k1[1] - k0[1]))"
    if [ $((mrx1 - mrx0)) -ge $FLOOD ] && [ $((mtx1 - mtx0)) -ge $FLOOD ] \
        && [ $((rx1 - rx0)) -ge $FLOOD ] && [ $((tx1 - tx0)) -ge $FLOOD ] \
        && [ $((k1[0] - k0[0])) -lt 20 ] && [ $((k1[1] - k0[1])) -lt 20 ]; then
        echo "[PASS] $tag: large datagrams crossed the rings over chained descriptors both ways"
    else
        fail "$tag: large datagrams did not cross the rings chained"
    fi
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    if xdp_left $NS_A a0; then
        fail "$tag: an XDP program is still attached to a0 after SIGTERM"
    fi
    del_ns
    UNDERLAY_MTU="$saved_mtu" XDP_MODE="$saved_mode"
}

# martian_src <ns>: the kernel's martian-source drop count in the namespace
# (/proc/net/stat/rt_cache in_martian_src, summed over CPUs).
martian_src() {
    ip netns exec "$1" python3 -c 'import sys
rows = [l.split() for l in open("/proc/net/stat/rt_cache")]
c = rows[0].index("in_martian_src")
print(sum(int(r[c], 16) for r in rows[1:]))'
}

# udp6_in <ns>: UDP-over-IPv6 datagrams the namespace's stack delivered.
udp6_in() {
    ip netns exec "$1" awk '$1 == "Udp6InDatagrams" { print $2 }' /proc/net/snmp6
}

# inject <ns> <if> <dst-mac> <src-ip> <dst-ip> <dport> <count> [bad]: write
# <count> UDP frames from <src-ip> straight onto <if> (AF_PACKET), with a
# correct UDP checksum unless "bad".
inject() {
    ip netns exec "$1" python3 - "$@" <<'PY'
import socket, struct, sys
_ns, ifn, dmac, sip, dip, dport, count = sys.argv[1:8]
bad = len(sys.argv) > 8
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((ifn, 0))
smac = s.getsockname()[4]
v6 = ":" in sip
fam = socket.AF_INET6 if v6 else socket.AF_INET
src, dst = socket.inet_pton(fam, sip), socket.inet_pton(fam, dip)
payload = b"martian-probe-payload"
ulen = 8 + len(payload)
udp = struct.pack("!HHHH", 40000, int(dport), ulen, 0) + payload
pseudo = src + dst + (struct.pack("!IxxxB", ulen, 17) if v6 else struct.pack("!BBH", 0, 17, ulen))
c = csum(pseudo + udp) or 0xffff
if bad: c ^= 0x5a5a
udp = udp[:6] + struct.pack("!H", c) + udp[8:]
if v6:
    iph = struct.pack("!IHBB16s16s", 0x60000000, ulen, 17, 64, src, dst)
    etype = b"\x86\xdd"
else:
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + ulen, 1, 0, 64, 17, 0, src, dst)
    iph = iph[:10] + struct.pack("!H", csum(iph)) + iph[12:]
    etype = b"\x08\x00"
frame = bytes.fromhex(dmac.replace(":", "")) + smac + etype + iph + udp
for _ in range(int(count)):
    s.send(frame)
PY
}

run_martian_case() {
    local tag="martian" ka kb mac cnt=10
    echo "--- $tag"
    setup_topology direct 1
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 1 \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" xdp "$TMP/a.sock" "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    # Dual-stack, so the program takes IPv6 too.
    ip -n $NS_A addr add fd00:51::1/64 dev a0 nodad
    ip -n $NS_B addr add fd00:51::2/64 dev b0 nodad
    sed -i "s/^listen=.*/listen=[::]:$PORT/" "$TMP/a.conf"
    rm -f "$TMP/a.sock"
    YIP_XDP_DEBUG=1 ip netns exec $NS_A "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
    PID_A=$!
    for _ in $(seq 1 50); do
        grep -q "AF_XDP data path on a0" "$TMP/a.log" 2>/dev/null && [ -S "$TMP/a.sock" ] && break
        sleep 0.2
    done
    mac="$(ip -n $NS_A -o link show a0 | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')"
    # <label> <src-ip> [bad|-] [dst-ip]: inject n frames, then print the
    # counter deltas "rx martian badsum kernel-in kernel-martian" (kernel-in
    # is UDP over IPv6 for an IPv6 source).
    probe() {
        local r0 m0 b0 r1 m1 b1 k0 k1 km0 km1
        r0="$(xsk_count "$TMP/a.sock" rx_packets)"
        m0="$(xsk_count "$TMP/a.sock" rx_martian)"
        b0="$(xsk_count "$TMP/a.sock" rx_bad_checksum)"
        read -r -a k0 <<<"$(udp_snmp $NS_A)"
        case "$2" in *:*) k0=("$(udp6_in $NS_A)") ;; esac
        km0="$(martian_src $NS_A)"
        local bad="${3:-}"
        [ "$bad" = - ] && bad=""
        inject $NS_B b0 "$mac" "$2" "${4:-10.51.0.1}" $PORT $cnt $bad
        sleep 1.5
        r1="$(xsk_count "$TMP/a.sock" rx_packets)"
        m1="$(xsk_count "$TMP/a.sock" rx_martian)"
        b1="$(xsk_count "$TMP/a.sock" rx_bad_checksum)"
        read -r -a k1 <<<"$(udp_snmp $NS_A)"
        case "$2" in *:*) k1=("$(udp6_in $NS_A)") ;; esac
        km1="$(martian_src $NS_A)"
        echo "$((r1 - r0)) $((m1 - m0)) $((b1 - b0)) $((k1[0] - k0[0])) $((km1 - km0))"
    }
    local got
    for src in 127.0.0.1 10.51.0.1; do
        got="$(probe "$src" "$src")"
        echo "      from $src: AF_XDP rx, rx_martian, rx_bad_checksum, kernel UDP in, kernel in_martian_src: $got"
        if [ "$got" = "0 0 0 0 $cnt" ]; then
            echo "[PASS] $tag: from $src: passed to the kernel by the program, dropped and counted there (in_martian_src)"
        else
            fail "$tag: from $src: expected 0 0 0 0 $cnt, got $got"
        fi
    done
    # IPv6 from A's own address: the kernel would accept it, so the program
    # drops it (XDP_DROP): neither the rings nor the kernel socket get it.
    got="$(probe own6 fd00:51::1 - fd00:51::1)"
    echo "      from A's own IPv6 address: $got"
    if [ "$got" = "0 0 0 0 0" ]; then
        echo "[PASS] $tag: an IPv6 datagram from A's own address is dropped by the program"
    else
        fail "$tag: IPv6 own source: expected 0 0 0 0 0, got $got"
    fi
    got="$(probe good6 fd00:51::2 - fd00:51::1)"
    echo "      well-formed IPv6 from B: $got"
    if [ "$got" = "$cnt 0 0 0 0" ]; then
        echo "[PASS] $tag: a well-formed IPv6 datagram from the peer is delivered through the rings"
    else
        fail "$tag: IPv6 well-formed: expected $cnt 0 0 0 0, got $got"
    fi
    got="$(probe ll 169.254.7.7)"
    echo "      from 169.254.7.7: $got"
    if [ "$got" = "0 $cnt 0 0 0" ]; then
        echo "[PASS] $tag: a link-local source is dropped and counted as martian by the shard"
    else
        fail "$tag: link-local source: expected 0 $cnt 0 0 0, got $got"
    fi
    got="$(probe bad 10.51.0.2 bad)"
    echo "      bad UDP checksum from 10.51.0.2: $got"
    if [ "$got" = "0 0 $cnt 0 0" ]; then
        echo "[PASS] $tag: a wrong UDP checksum is dropped and counted"
    else
        fail "$tag: bad checksum: expected 0 0 $cnt 0 0, got $got"
    fi
    got="$(probe good 10.51.0.2)"
    echo "      well-formed from 10.51.0.2: $got"
    if [ "$got" = "$cnt 0 0 0 0" ]; then
        echo "[PASS] $tag: a well-formed datagram from the peer is delivered through the rings"
    else
        fail "$tag: well-formed: expected $cnt 0 0 0 0, got $got"
    fi
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
    fi
    stop_daemons
    del_ns
}

run_ifname_case() {
    local s
    for s in 2 1; do run_ifname_shards "$s"; done
}

run_ifname_shards() {
    local sh="$1" tag="ifname driver=epoll shards=$1" ka kb ok=0 side ifc
    echo "--- $tag"
    setup_topology nat "$sh"
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 "$sh" \
        "$(k public "$kb")" "$EP_B" "$(k pq_public "$kb")" epoll "$TMP/a.sock" "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$sh" \
        "$(k public "$ka")" "$EP_A" "$(k pq_public "$ka")" epoll "$TMP/b.sock" "$(k local_pq_seed "$kb")" >"$TMP/b.conf"
    rm -f "$TMP/a.sock" "$TMP/b.sock"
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
        echo "[PASS] $tag: ping crosses the tunnel"
    else
        fail "$tag: no ping across the tunnel within 15 s"
    fi
    for side in a b; do
        ifc="${side}0"
        if grep -qF "yipd: warning: xdp_ifname=$ifc" "$TMP/$side.log"; then
            echo "[PASS] $tag: yipd-$side says xdp_ifname is ignored"
        else
            fail "$tag: yipd-$side does not say xdp_ifname is ignored"
        fi
    done
    if xdp_left $NS_A a0 || xdp_left $NS_B b0; then
        fail "$tag: an XDP program is attached"
    else
        echo "[PASS] $tag: no XDP program on a0 or b0"
    fi
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    stop_daemons
    del_ns
}

# unequal: more RX queues than shards (one shard owns two), then fewer (a
# shard owns none).
run_unequal_case() {
    local want
    run_case direct 2 xdp 3
    want="queues by shard: shard 0: 0,2; shard 1: 1"
    if grep -q "$want" "$TMP/a.log" && grep -q "$want" "$TMP/b.log"; then
        echo "[PASS] unequal 3 queues, 2 shards: $want"
    else
        fail "unequal 3 queues, 2 shards: no \"$want\" in the startup lines"
    fi
    run_case direct 2 xdp 1 0
    want="queues by shard: shard 0: 0; shard 1: none (kernel socket only)"
    if grep -q "$want" "$TMP/a.log" && grep -q "$want" "$TMP/b.log"; then
        echo "[PASS] unequal 1 queue, 2 shards: $want"
    else
        fail "unequal 1 queue, 2 shards: no \"$want\" in the startup lines"
    fi
}

for topo in $TOPOLOGIES; do
    for s in $SHARD_COUNTS; do
        for d in $DRIVERS; do
            run_case "$topo" "$s" "$d"
        done
    done
done
for e in $EXTRA; do
    "run_${e}_case"
done

if [ "$FAILED" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
