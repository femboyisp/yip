#!/usr/bin/env bash
# Full tunnels are not supported yet (#573): a peer whose allowed_ips add up
# to one must not cost the host its network.
# Usage: run-netns-full-tunnel.sh <yipd-binary>
# Needs root, iproute2 and ping; prints "SKIP run-netns-full-tunnel: ..." and
# exits 0 without them.
#
# Topology: A --10.241.1.0/24-- R --10.241.2.0/24-- B, R forwarding, IPv6
# alongside. 198.51.100.7 / 2001:db8:7::7 are on R: "the internet", reached
# only by A's own default route. 203.0.113.9 is on B, reached only through
# the tunnel. For each way to write a full tunnel, at start and by a reload:
#   - A's routes outside yip0 are unchanged, and so is what they reach;
#   - the tunnel to B works;
#   - `yipctl status` says what is not routed;
#   - when yipd ends, by SIGTERM or SIGKILL, every route on A is as it was;
#   - a route the operator adds on yip0 works, so B may still send from
#     addresses in the withheld routes.
# Before this, 0.0.0.0/0 replaced A's default route, and a route A already had
# was replaced as well.
set -euo pipefail

YIPD="$(realpath "${1:?Usage: $0 <yipd-binary>}")"
skip() { echo "SKIP run-netns-full-tunnel: $*"; exit 0; }
[ "$(id -u)" -eq 0 ] || skip "needs root"
for t in ip ping python3; do command -v "$t" >/dev/null 2>&1 || skip "needs $t"; done

TMP="$(mktemp -d /tmp/yipd-netns-full-tunnel.XXXXXX)"
A=yipftA; R=yipftR; B=yipftB
PID_A=""; PID_B=""; FAILED=0
cleanup() {
    for p in $PID_A $PID_B; do kill -9 "$p" 2>/dev/null || true; done
    for n in "$A" "$R" "$B"; do ip netns del "$n" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT

on() { local n="$1"; shift; ip netns exec "$n" "$@"; }
try() { on "$A" ping -c 1 -W 1 "$1" >/dev/null 2>&1; }
status() { "$YIPD" status --control "$TMP/a.sock" 2>&1; }
says() { status | grep -qF -- "$1"; }
within() {
    local end=$((SECONDS + $1)); shift
    until "$@"; do [ "$SECONDS" -lt "$end" ] || return 1; sleep 0.2; done
}
check() {
    local l="$1"; shift
    if "$@"; then echo "[PASS] $l"; return; fi
    echo "[FAIL] $l"; FAILED=1
    ip -n "$A" route show | sed 's/^/  A: /'; ip -n "$A" -6 route show | sed 's/^/  A: /'
    status | sed 's/^/  /' || true
    tail -n 20 "$TMP/yipA.log" | sed 's/^/  yipA: /' || true
}

link() { # node-iface r-iface ns subnet4 subnet6
    ip link add "$1" type veth peer name "$2"
    ip link set "$1" netns "$3"; ip link set "$2" netns "$R"
    ip -n "$3" link set "$1" up; ip -n "$R" link set "$2" up
    ip -n "$3" addr add "$4.1/24" dev "$1"; ip -n "$R" addr add "$4.254/24" dev "$2"
    ip -n "$3" addr add "$5::1/64" dev "$1" nodad; ip -n "$R" addr add "$5::ff/64" dev "$2" nodad
    ip -n "$3" route add default via "$4.254"; ip -n "$3" route add default via "$5::ff"
}
for n in "$A" "$R" "$B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
link ftwan ftra "$A" 10.241.1 2001:db8:1
link ftup ftrb "$B" 10.241.2 2001:db8:2
on "$R" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -n "$R" addr add 198.51.100.7/32 dev lo; ip -n "$R" addr add 2001:db8:7::7/128 dev lo nodad
ip -n "$B" addr add 203.0.113.9/32 dev lo
# The operator's own, one of them behind a metric.
ip -n "$A" route add 10.77.0.0/16 via 10.241.1.254
ip -n "$A" route add 10.78.0.0/16 via 10.241.1.254 metric 500

g() { echo "$1" | grep "^$2=" | cut -d= -f2; }
KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"
conf() { # own-keys peer-keys own-mesh-address peer-endpoint allowed_ips socket
    cat <<CFG
local_private=$(g "$1" private)
local_public=$(g "$1" public)
device=yip0
listen=0.0.0.0:443
ipv4=$3
control_socket=$6
[peer]
public_key=$(g "$2" public)
pq_public_key=$(g "$2" pq_public)
endpoint=$4:443
allowed_ips=$5
CFG
}
conf_a() { conf "$KA" "$KB" 10.238.0.1/32 10.241.2.1 "10.238.0.2/32,$1" "$TMP/a.sock" > "$TMP/a.conf"; }
conf "$KB" "$KA" 10.238.0.2/32 10.241.1.1 10.238.0.1/32 "$TMP/b.sock" > "$TMP/b.conf"

# Not through on(): $! must be yipd itself, to be signalled.
start_a() {
    ip netns exec "$A" "$YIPD" "$TMP/a.conf" >"$TMP/yipA.log" 2>&1 & PID_A=$!
    within 20 status >/dev/null || check "A's yipd came up" false
}
stop_a() { kill -"$1" "$PID_A"; wait "$PID_A" 2>/dev/null || true; PID_A=""; }
all_routes() { ip -n "$A" route show table all; ip -n "$A" -6 route show table all; ip -n "$A" rule; ip -n "$A" -6 rule; }
as_before() { all_routes | diff "$TMP/all-before" -; }
own_routes() {
    { ip -n "$A" route show table main; ip -n "$A" -6 route show table main; } | grep -vw yip0 || true
}
own_routes > "$TMP/before"
# Link-local routes come once duplicate address detection is over.
settled() { [ -z "$(ip -n "$A" -6 addr show tentative)" ]; }
within 10 settled || { echo "[FAIL] A's addresses never settled"; exit 1; }
all_routes > "$TMP/all-before"
unchanged() { own_routes | diff "$TMP/before" - ; }
online() { try 198.51.100.7 && try 2001:db8:7::7; }
expect() { # label a-withheld-route
    check "$1: the host's own routes are unchanged" unchanged
    check "$1: the host is online" online
    check "$1: the tunnel works" within 15 try 10.238.0.2
    check "$1: status names $2" within 5 says "$2"
    check "$1: status says why" says "a full tunnel is not supported yet"
}

ip netns exec "$B" "$YIPD" "$TMP/b.conf" >"$TMP/yipB.log" 2>&1 & PID_B=$!
check "before: the host is online" online

BUT_ONE="$(python3 -I -c 'import ipaddress as i
net, host = i.ip_network("0.0.0.0/0"), i.ip_network("10.241.2.1/32")
print(",".join(map(str, sorted(net.address_exclude(host)))))')"
DEFAULT="0.0.0.0/0,::/0"
HALVES="0.0.0.0/1,128.0.0.0/1,::/1,8000::/1"
for form in DEFAULT HALVES BUT_ONE; do
    conf_a "${!form}"; start_a
    case "$form" in DEFAULT) first=0.0.0.0/0 ;; HALVES) first=0.0.0.0/1 ;; *) first=0.0.0.0/5 ;; esac
    expect "$form" "$first"
    check "$form: the log says so" grep -q "a full tunnel is not supported yet" "$TMP/yipA.log"
    # Its routes are on its own device, so they go with it, whatever ends it.
    if [ "$form" = HALVES ]; then sig=KILL; else sig=TERM; fi
    check "$form: yipd had routes on yip0" bash -c "ip -n $A route show dev yip0 | grep -q ."
    stop_a "$sig"
    check "$form: no route is left after SIG$sig" within 5 as_before
done

conf_a 10.77.0.0/16,10.78.0.0/16; start_a
check "an operator's route is kept" unchanged
check "an operator's route is reported" says "10.77.0.0/16"
check "one with a metric is reported" says "metric 500"
check "the tunnel works" within 15 try 10.238.0.2

conf_a "$DEFAULT"
"$YIPD" reload --control "$TMP/a.sock" >/dev/null
expect "reload" 0.0.0.0/0
check "not through the tunnel by itself" bash -c "! ip netns exec $A ping -c 1 -W 1 203.0.113.9 >/dev/null 2>&1"
ip -n "$A" route add 203.0.113.9/32 dev yip0
check "a route the operator adds on yip0 works" within 10 try 203.0.113.9

if [ "$FAILED" -ne 0 ]; then echo "[FAIL] run-netns-full-tunnel"; exit 1; fi
echo "[PASS] run-netns-full-tunnel"
