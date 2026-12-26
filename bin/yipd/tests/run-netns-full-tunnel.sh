#!/usr/bin/env bash
# Full tunnels are not supported yet (#573): a peer whose allowed_ips add up
# to one must not cost the host its network.
# Usage: run-netns-full-tunnel.sh <yipd-binary> [<yip-ctrl-binary>]
# Needs root, iproute2, ping and python3, and curl and jq for the controller
# case; prints "SKIP run-netns-full-tunnel: ..." and exits 0 without them.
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
#     addresses in the withheld routes;
#   - private subnets named beside it go through the tunnel.
# Prefixes A already has a route for: the operator's own keeps the traffic, one
# from DHCP or a router advertisement does not.
# Before this, 0.0.0.0/0 replaced A's default route, and a route A already had
# was replaced as well.
set -euo pipefail

YIPD="$(realpath "${1:?Usage: $0 <yipd-binary> [<yip-ctrl-binary>]}")"
CTRL="${2:+$(realpath "$2")}"
skip() { echo "SKIP run-netns-full-tunnel: $*"; exit 0; }
[ "$(id -u)" -eq 0 ] || skip "needs root"
for t in ip ping python3 ${CTRL:+curl jq}; do command -v "$t" >/dev/null 2>&1 || skip "needs $t"; done

TMP="$(mktemp -d /tmp/yipd-netns-full-tunnel.XXXXXX)"
A=yipftA; R=yipftR; B=yipftB
PID_A=""; PID_B=""; PID_C=""; FAILED=0
cleanup() {
    for p in $PID_A $PID_B $PID_C; do kill -9 "$p" 2>/dev/null || true; done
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
    ip -n "$R" link add "$2" type veth peer name "$1" netns "$3"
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
# Only B has these, and R no route to them: an answer came through the tunnel.
for a in 203.0.113.9 10.20.0.9 10.79.0.9 10.80.0.9; do ip -n "$B" addr add "$a/32" dev lo; done
for a in 2001:db8:78::9 2001:db8:79::9; do ip -n "$B" addr add "$a/128" dev lo nodad; done
# The operator's own, one of them behind a metric.
ip -n "$A" route add 10.77.0.0/16 via 10.241.1.254
ip -n "$A" route add 10.78.0.0/16 via 10.241.1.254 metric 500
# From A's network: what a DHCP client and the kernel make of its offers.
ip -n "$A" route add 10.79.0.0/16 via 10.241.1.254 proto dhcp
ip -n "$A" route add 10.80.0.0/16 via 10.241.1.254 proto dhcp metric 100
ip -n "$A" route add 2001:db8:79::/48 via 2001:db8:1::ff proto ra metric 100

g() { echo "$1" | grep "^$2=" | cut -d= -f2; }
KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"
conf() { # own-keys peer-keys own-mesh-address peer-endpoint allowed_ips socket
    cat <<CFG
local_private=$(g "$1" private)
local_public=$(g "$1" public)
local_pq_seed=$(g "$1" local_pq_seed)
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
two_shards() { [ "$(cat /proc/"$PID_A"/task/*/comm | grep -c '^yipd-shard-')" -eq 2 ]; }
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
NOT_PRIVATE="$(python3 -I -c 'import ipaddress as i
nets = [i.ip_network("0.0.0.0/0")]
for p in "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10":
    p = i.ip_network(p)
    nets = [x for n in nets for x in (n.address_exclude(p) if p.subnet_of(n) else [n])]
print(",".join(map(str, sorted(nets))))'),10.20.0.0/16"
DEFAULT="0.0.0.0/0,::/0"
HALVES="0.0.0.0/1,128.0.0.0/1,::/1,8000::/1"
SHARDED="$DEFAULT"
for form in DEFAULT HALVES BUT_ONE NOT_PRIVATE SHARDED; do
    conf_a "${!form}"
    case "$form" in
        HALVES) first=0.0.0.0/1 ;;
        # Its pieces inside 10.0.0.0/8 are private: they go in.
        BUT_ONE) first=11.0.0.0/8 ;;
        NOT_PRIVATE) first=192.169.0.0/16 ;;
        *) first=0.0.0.0/0 ;;
    esac
    if [ "$form" = SHARDED ]; then sed -i '1i shards=2' "$TMP/a.conf"; fi
    start_a
    expect "$form" "$first"
    check "$form: the log says so" grep -q "a full tunnel is not supported yet" "$TMP/yipA.log"
    if [ "$form" = SHARDED ]; then
        check "$form: two shards are running" two_shards
    fi
    if [ "$form" = BUT_ONE ]; then
        check "$form: a private piece of it goes through the tunnel" within 10 try 10.20.0.9
    fi
    if [ "$form" = NOT_PRIVATE ]; then
        check "$form: a private subnet beside it goes through the tunnel" within 10 try 10.20.0.9
    fi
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
check "status says where its traffic goes" says "traffic to it goes outside the tunnel"
check "the tunnel works" within 15 try 10.238.0.2
stop_a TERM

LEARNED=10.79.0.0/16,10.80.0.0/16,2001:db8:78::/48,2001:db8:79::/48
# An advertised on-link prefix, as the kernel installs it.
ip -n "$A" -6 route add 2001:db8:78::/48 dev ftwan proto kernel metric 256 expires 1800
conf_a "$LEARNED,10.20.0.0/16"; start_a
check "an advertised on-link prefix does not take it out" within 15 try 2001:db8:78::9
ip -n "$A" -6 route del 2001:db8:78::/48 dev ftwan
check "a DHCP route does not take the prefix out of the tunnel" within 15 try 10.79.0.9
check "nor does one with a metric" within 10 try 10.80.0.9
check "nor does one from a router advertisement" within 10 try 2001:db8:79::9
check "they are still there" unchanged
ip -n "$A" route replace 10.80.0.0/16 via 10.241.1.254 proto dhcp metric 50
ip -n "$A" -6 route replace 2001:db8:79::/48 via 2001:db8:1::ff proto ra metric 50
check "nor does a better offer later" try 10.80.0.9
check "nor does a better advertisement later" try 2001:db8:79::9
ip -n "$A" route del 10.80.0.0/16 via 10.241.1.254 proto dhcp metric 50
ip -n "$A" -6 route del 2001:db8:79::/48 via 2001:db8:1::ff metric 50

check "a subnet goes through the tunnel" within 10 try 10.20.0.9
conf_a "$LEARNED"
"$YIPD" reload --control "$TMP/a.sock" > "$TMP/reload.txt"
on_yip0() { ip -n "$A" route show dev yip0 | grep -q "^$1 "; }
gone() { ! on_yip0 "$1"; }
has_address() { ip -n "$A" addr show dev yip0 | grep -qw "inet $1"; }
check "a reload removes a route" within 10 gone 10.20.0.0/16
check "and only that one" on_yip0 10.79.0.0/16
check "its reply has no warning" bash -c "! grep -q warning '$TMP/reload.txt'"

conf_a "$DEFAULT"
"$YIPD" reload --control "$TMP/a.sock" > "$TMP/reload.txt"
check "the reply to the reload warns" grep -q "warning: not routed: 0.0.0.0/0, ::/0: a full tunnel" "$TMP/reload.txt"
expect "reload" 0.0.0.0/0
check "not through the tunnel by itself" bash -c "! ip netns exec $A ping -c 1 -W 1 203.0.113.9 >/dev/null 2>&1"
ip -n "$A" route add 203.0.113.9/32 dev yip0
check "a route the operator adds on yip0 works" within 10 try 203.0.113.9

stop_a TERM

# The kernel routes an address's whole prefix to its device.
conf_a "$DEFAULT"; sed -i 's|^ipv4=.*|ipv4=172.16.0.1/4|' "$TMP/a.conf"; start_a
check "a very wide mesh prefix: its address is on yip0" within 5 has_address 172.16.0.1/32
check "a very wide mesh prefix gets no route" gone 160.0.0.0/4
# B expects A's usual address.
ip -n "$A" addr add 10.238.0.1/32 dev lo
usual() { on "$A" ping -c 1 -W 1 -I 10.238.0.1 10.238.0.2 >/dev/null 2>&1; }
check "a very wide mesh prefix: the tunnel works" within 15 usual
ip -n "$A" addr del 10.238.0.1/32 dev lo
check "a very wide mesh prefix: the host is online" online
stop_a TERM

# A device that outlives yipd, with a route an older version left on it.
ip -n "$A" tuntap add dev yip0 mode tun; ip -n "$A" link set yip0 up
ip -n "$A" route add default dev yip0 metric 5000
conf_a "$DEFAULT"; start_a
check "status names a default route left on the device" within 5 says "0.0.0.0/0 on yip0, not installed by this yipd"
check "it is left alone" bash -c "ip -n $A route show default dev yip0 | grep -q 5000"
stop_a TERM
ip -n "$A" link del yip0

if [ -n "$CTRL" ]; then
    kill -9 "$PID_B"; wait "$PID_B" 2>/dev/null || true; PID_B=""
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TMP/token"; chmod 600 "$TMP/token"
    db="$TMP/ctrl.db"
    mesh="$("$CTRL" mesh create --db "$db" --name t --ipv4-cidr 10.42.0.0/16 | jq -r .mesh_id)"
    ticket="$("$CTRL" ticket create --db "$db" --mesh "$mesh" --max-uses 2 | jq -r .ticket)"
    ip netns exec "$R" "$CTRL" serve --listen 0.0.0.0:8080 --db "$db" \
        --admin-token-file "$TMP/token" >"$TMP/ctrl.log" 2>&1 & PID_C=$!
    api() { # path, curl arguments
        local path="$1"; shift
        on "$R" curl -sf --max-time 5 -H "Authorization: Bearer $(cat "$TMP/token")" "$@" \
            "http://127.0.0.1:8080/v1/admin/meshes/$mesh/nodes$path"
    }
    managed() { # keys controller name
        printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\ndevice=yip0\nlisten=0.0.0.0:443\n' \
            "$(g "$1" private)" "$(g "$1" public)" "$(g "$1" local_pq_seed)"
        printf 'control_url=http://%s:8080\ncontrol_insecure=true\ncontrol_ticket=%s\n' "$2" "$ticket"
        printf 'control_state=%s\ncontrol_socket=%s\n' "$TMP/$3.state" "$TMP/$3.sock"
    }
    { managed "$KA" 10.241.1.254 a; echo "control_allow_exit=true"; } > "$TMP/a.conf"
    managed "$KB" 10.241.2.254 b > "$TMP/b.conf"
    check "yip-ctrl came up" within 10 api "" -o /dev/null
    ip netns exec "$B" "$YIPD" "$TMP/b.conf" >"$TMP/yipB.log" 2>&1 & PID_B=$!
    start_a
    joined() { [ "$(api "" | jq length)" = 2 ]; }
    check "both nodes enrolled" within 20 joined
    node_b="$(api "" | jq -r --arg k "$(g "$KB" public)" '.[] | select(tostring | contains($k)) | .node_id')"
    check "the offer is taken" api "/$node_b/routes" -o /dev/null -X PUT \
        -d '{"routes_v4":["0.0.0.0/0","10.20.0.0/16"]}'
    check "controller: status names the default route" within 30 says "0.0.0.0/0: a full tunnel is not supported yet"
    check "controller: the subnet goes through the tunnel" within 15 try 10.20.0.9
    check "controller: the host's own routes are unchanged" unchanged
    check "controller: the host is online" online
fi

if [ "$FAILED" -ne 0 ]; then echo "[FAIL] run-netns-full-tunnel"; exit 1; fi
echo "[PASS] run-netns-full-tunnel"
