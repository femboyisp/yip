#!/usr/bin/env bash
# A peer behind NAT gets a new public address and port mid-session (Wi-Fi to
# mobile data), or a new port alone, and traffic must keep flowing both ways
# (#576). run-netns-roaming.sh changes the IP without a NAT, so the port stays
# and it cannot see a peer that keeps sending to the old port.
#
# Usage: run-netns-roaming-nat.sh <path-to-yipd-binary>
#
#   A --10.86.0.0/24, then 10.88.0.0/24-- T (NAT) --10.87.0.0/24-- B
#
# T maps A's listen port to a fixed public port, one for each address A has
# (10.87.0.8:20001 at first), and any other source port to a range of its own:
# with YIP_EGRESS_POOL, A's data leaves from sockets nobody reads, and must not
# be answered there. The roam gives A its second address and takes the first
# away, so what still goes to the old mapping is lost.
#
# Each case runs several pings A->B at once, each to another address of B's so
# that they spread over the shards, and checks:
#   1. each ping loses at most 5 % across the roam (staying on the old mapping
#      loses about two thirds). If A only receives, the pings go B->A, A's
#      kernel sends no replies, and what reaches A counts;
#   2. B says it moved A to exactly the new public address and port, and to no
#      other;
#   3. data used the egress pool if and only if the case turns it on, and never
#      with obf_psk: the source port would tell data from the rest.
# Some cases run with obf_psk.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-roaming-nat: needs root (netns + TUN)"
    exit 0
fi
for tool in ip iptables ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-roaming-nat: required tool '$tool' not found"
        exit 0
    fi
done

TMP="$(mktemp -d /tmp/yipd-netns-roaming-nat.XXXXXX)"
A="yipRnA"; B="yipRnB"; T="yipRnT"
PORT=443
PUB1="10.87.0.8"; PUB2="10.87.0.9"
B_IP="10.87.0.2"
FLOWS=8
CASE="setup"
PID_A=""; PID_B=""

teardown() {
    local pid ns
    for pid in $PID_A $PID_B; do kill "$pid" 2>/dev/null || true; done
    sleep 0.3
    for pid in $PID_A $PID_B; do kill -9 "$pid" 2>/dev/null || true; done
    PID_A=""; PID_B=""
    for ns in "$A" "$B" "$T"; do ip netns del "$ns" 2>/dev/null || true; done
}
trap 'teardown; rm -rf "$TMP"' EXIT

in_a() { ip netns exec "$A" "$@"; }
in_b() { ip netns exec "$B" "$@"; }
in_t() { ip netns exec "$T" "$@"; }

fail() {
    echo "[FAIL] $CASE: $1"
    echo "=== A ==="; cat "$TMP/a.log" || true
    echo "=== B ==="; cat "$TMP/b.log" || true
    in_t iptables -t nat -L POSTROUTING -v -n -x || true
    exit 1
}

field() { grep "^$2=" <<<"$1" | cut -d= -f2; }
PSK="$(printf '5a%.0s' $(seq 32))"
KEY_A="$("$YIPD" --genkey)"; KEY_B="$("$YIPD" --genkey)"

write_conf() { # file own-key peer-key listen peer-endpoint shards obf(0|1)
    cat >"$1" <<EOF
local_private=$(field "$2" private)
local_public=$(field "$2" public)
local_pq_seed=$(field "$2" local_pq_seed)
peer_public=$(field "$3" public)
pq_public_key=$(field "$3" pq_public)
listen=$4
peer_endpoint=$5
device=yip0
shards=$6
EOF
    [ "$7" -eq 0 ] || echo "obf_psk=$PSK" >>"$1"
}

topology() { # new-public-address
    local ns
    for ns in "$A" "$B" "$T"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done
    ip link add vRnA netns "$A" type veth peer name vRnTa netns "$T"
    ip link add vRnB netns "$B" type veth peer name vRnTb netns "$T"
    in_a ip addr add 10.86.0.2/24 dev vRnA
    in_a ip link set vRnA up
    in_b ip addr add "$B_IP/24" dev vRnB
    in_b ip link set vRnB up
    in_t ip addr add 10.86.0.1/24 dev vRnTa
    in_t ip addr add 10.88.0.1/24 dev vRnTa
    in_t ip addr add 10.87.0.1/24 dev vRnTb
    in_t ip addr add "$PUB1/24" dev vRnTb
    in_t ip addr add "$PUB2/24" dev vRnTb
    in_t ip link set vRnTa up
    in_t ip link set vRnTb up
    in_a ip route add default via 10.86.0.1
    in_t sysctl -q -w net.ipv4.ip_forward=1
    # A packet to a public port with no mapping is dropped, as home routers
    # do. Accepting it would claim the port, and A's mapping get another one.
    in_t iptables -A INPUT -i vRnTb -p udp -j DROP
    local nat=(in_t iptables -t nat -A POSTROUTING -o vRnTb -p udp)
    "${nat[@]}" -s 10.86.0.2 --sport "$PORT" -j SNAT --to-source "$PUB1:20001"
    "${nat[@]}" -s 10.88.0.2 --sport "$PORT" -j SNAT --to-source "$1:20002"
    "${nat[@]}" -s 10.86.0.2 -m comment --comment pool -j SNAT --to-source "$PUB1:30000-30999"
    "${nat[@]}" -s 10.88.0.2 -m comment --comment pool -j SNAT --to-source "$1:31000-31999"
}

run_case() { # name new-public-address shards pool(0|1) obf(0|1) receive-only(0|1)
    CASE="$1 shards=$3 pool=$4 obf_psk=$5 receive_only=$6"
    echo "[case] $CASE"
    topology "$2"
    write_conf "$TMP/a.conf" "$KEY_A" "$KEY_B" "0.0.0.0:$PORT" "$B_IP:$PORT" "$3" "$5"
    write_conf "$TMP/b.conf" "$KEY_B" "$KEY_A" "$B_IP:$PORT" "$PUB1:20001" "$3" "$5"
    local env_a=()
    [ "$4" -eq 0 ] || env_a+=(YIP_EGRESS_POOL=1)
    ip netns exec "$B" "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 & PID_B=$!
    ip netns exec "$A" env "${env_a[@]}" "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 & PID_A=$!

    local tries=0 n
    until in_a ip link show yip0 >/dev/null 2>&1 && in_b ip link show yip0 >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 80 ] || fail "no TUN devices after 20 s"
        sleep 0.25
    done
    in_a ip addr add 10.55.0.1/24 dev yip0
    in_a ip link set yip0 up
    in_b ip link set yip0 up
    for n in $(seq "$FLOWS"); do in_b ip addr add "10.55.0.$((10 + n))/24" dev yip0; done
    for n in $(seq "$FLOWS"); do
        in_a ping -c 10 -i 0.2 -W 2 "10.55.0.$((10 + n))" >/dev/null 2>&1 \
            || fail "flow $n: no session before the roam"
    done

    local pings=() loss
    if [ "$6" -eq 1 ]; then
        in_a iptables -A OUTPUT -o yip0 -j DROP
        for n in $(seq "$FLOWS"); do
            in_a iptables -A INPUT -i yip0 -p icmp -s "10.55.0.$((10 + n))" -m comment --comment "flow-$n-" -j ACCEPT
        done
    fi
    for n in $(seq "$FLOWS"); do
        if [ "$6" -eq 1 ]; then
            in_b ping -c 100 -i 0.1 -W 1 -I "10.55.0.$((10 + n))" 10.55.0.1 >"$TMP/ping.$n" 2>&1 & pings+=($!)
        else
            in_a ping -c 100 -i 0.1 -W 1 "10.55.0.$((10 + n))" >"$TMP/ping.$n" 2>&1 & pings+=($!)
        fi
    done
    sleep 3
    in_a ip addr add 10.88.0.2/24 dev vRnA
    in_a ip route replace default via 10.88.0.1 dev vRnA src 10.88.0.2
    in_a ip addr del 10.86.0.2/24 dev vRnA
    echo "[roam] $PUB1:20001 -> $2:20002"
    for n in "${pings[@]}"; do wait "$n" || true; done
    kill -0 "$PID_A" 2>/dev/null || fail "A died"
    kill -0 "$PID_B" 2>/dev/null || fail "B died"

    for n in $(seq "$FLOWS"); do
        if [ "$6" -eq 1 ]; then
            loss="$(in_a iptables -L INPUT -v -n -x | awk -v f="flow-$n-" 'index($0, f) {print 100 - $1}')"
        else
            loss="$(grep -oE '[0-9.]+% packet loss' "$TMP/ping.$n" | cut -d% -f1 || true)"
        fi
        [ -n "$loss" ] || fail "flow $n: no ping result"
        echo "[metric] $CASE flow $n: $loss% lost"
        awk "BEGIN {exit !($loss <= 5)}" || fail "flow $n lost $loss% across the roam"
    done
    local moves
    moves="$(grep -oE 'peer 0 roamed to [0-9.:]+' "$TMP/b.log" | sort -u || true)"
    [ "$moves" = "peer 0 roamed to $2:20002" ] || fail "B moved A to: ${moves:-nowhere}"
    local pooled
    pooled="$(in_t iptables -t nat -L POSTROUTING -v -n -x | awk '/pool/ {n += $1} END {print n + 0}')"
    [ "$((pooled > 0))" -eq "$(($4 && !$5))" ] || fail "$pooled flows left from the egress pool"
    if [ "$(($4 && $5))" -eq 1 ]; then
        grep -q "YIP_EGRESS_POOL is ignored with obf_psk" "$TMP/a.log" || fail "A does not say that it ignores the pool"
    fi
    echo "[PASS] $CASE"
    teardown
}

# The egress pool exists only with several shards.
run_case "new address and port" "$PUB2" 1 0 0 0
run_case "new port only" "$PUB1" 1 0 0 0
run_case "new address and port" "$PUB2" 4 0 0 0
run_case "new port only" "$PUB1" 4 0 0 0
run_case "new address and port" "$PUB2" 4 1 0 0
run_case "new port only" "$PUB1" 4 1 0 0
run_case "new address and port" "$PUB2" 1 0 1 0
run_case "new port only" "$PUB1" 4 1 1 0
run_case "new address and port" "$PUB2" 1 0 0 1
run_case "new address and port" "$PUB2" 4 0 1 1
echo "[PASS] run-netns-roaming-nat"
