#!/usr/bin/env bash
# An operator's route survives yipd (#415): node A's config names a prefix
# (allowed_ips) that the operator already routes over another device. yipd
# must leave that route alone through its start and stop, say why once, and
# still route its own prefixes (the IPv4 ping through the tunnel).
# Usage: run-netns-operator-route.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-oproute.XXXXXX)"
NS_A="yipORA"
NS_B="yipORB"
PORT=443
PID_A=""
PID_B=""

cleanup() {
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    sleep 0.2
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    rm -r -f "$TMPDIR_TEST"
}
trap cleanup EXIT

dump_logs() {
    echo "=== A log ==="; cat "$TMPDIR_TEST/a.log" || true
    echo "=== B log ==="; cat "$TMPDIR_TEST/b.log" || true
}
fail() { echo "[FAIL] $*"; dump_logs; exit 1; }

"$YIPD" --genkey >"$TMPDIR_TEST/a.key"
"$YIPD" --genkey >"$TMPDIR_TEST/b.key"
field() { grep "^$2=" "$TMPDIR_TEST/$1.key" | cut -d= -f2; }

conf() { # name listen v4 peer peer_endpoint peer_v4 [extra allowed_ips]
    cat >"$TMPDIR_TEST/$1.conf" <<CONF
local_private=$(field "$1" private)
local_public=$(field "$1" public)
listen=$2:$PORT
device=yip0
device_kind=tun
ipv4=$3/24
control_socket=$TMPDIR_TEST/$1.sock
[peer]
public_key=$(field "$4" public)
pq_public_key=$(field "$4" pq_public)
endpoint=$5:$PORT
allowed_ips=$6/32
CONF
    [ -n "${7:-}" ] && echo "allowed_ips=$7" >>"$TMPDIR_TEST/$1.conf"
    return 0
}
conf a 10.98.0.1 10.76.0.1 b 10.98.0.2 10.76.0.2 10.88.0.0/24
conf b 10.98.0.2 10.76.0.2 a 10.98.0.1 10.76.0.1

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add vORA type veth peer name vORB
ip link set vORA netns "$NS_A"
ip link set vORB netns "$NS_B"
ip netns exec "$NS_A" ip addr add 10.98.0.1/24 dev vORA
ip netns exec "$NS_B" ip addr add 10.98.0.2/24 dev vORB
for ns in "$NS_A" "$NS_B"; do ip netns exec "$ns" ip link set lo up; done
ip netns exec "$NS_A" ip link set vORA up
ip netns exec "$NS_B" ip link set vORB up

# The operator's route, on a dummy device in A.
ip netns exec "$NS_A" ip link add op0 type dummy
ip netns exec "$NS_A" ip link set op0 up
ip netns exec "$NS_A" ip route add 10.88.0.0/24 dev op0
op_route() { ip netns exec "$NS_A" ip -4 -o route show exact 10.88.0.0/24; }
[ -n "$(op_route)" ] || fail "setup of the operator route"

ip netns exec "$NS_A" "$YIPD" "$TMPDIR_TEST/a.conf" >"$TMPDIR_TEST/a.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$TMPDIR_TEST/b.conf" >"$TMPDIR_TEST/b.log" 2>&1 &
PID_B=$!

ok=0
for _ in $(seq 1 30); do
    if ip netns exec "$NS_A" ping -c 1 -W 1 10.76.0.2 >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 1
done
[ "$ok" = 1 ] || fail "no IPv4 reply through the tunnel"
echo "[PASS] IPv4 through the tunnel"

routes="$(op_route)"
echo "$routes"
echo "$routes" | grep -q 'dev op0' || fail "the operator's route is gone"
if echo "$routes" | grep -q 'dev yip0'; then
    fail "yipd routed the operator's prefix over yip0"
fi
refusals="$(grep -c 'not touching the route for 10.88.0.0/24' "$TMPDIR_TEST/a.log" || true)"
[ "$refusals" = 1 ] || fail "the refusal was logged $refusals times, not once"
echo "[PASS] the operator's route stayed while yipd ran, refused once in the log"

kill "$PID_A"
wait "$PID_A" 2>/dev/null || true
PID_A=""
op_route | grep -q 'dev op0' || fail "the operator's route went with yipd"
echo "[PASS] an operator's route survives yipd's start and stop"
