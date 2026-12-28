#!/usr/bin/env bash
# Exit routes by policy routing (#573): where packets go, not what a table says.
# Usage: run-netns-exit.sh <yipd-binary> [<yip-ctrl-binary>]
# Needs root, iproute2, nft, ping and python3, and curl and jq for the
# controller case; prints "SKIP run-netns-exit: ..." and exits 0 without them.
#
# Topology: A --10.241.1.0/24-- R --10.241.2.0/24-- B, R forwarding, IPv6
# alongside, and a second link A --10.241.3.0/24-- R that is down at first.
# "The internet" is 198.51.100.7 and 2001:db8:7::7. Both R and B have them: R
# answers what leaves A in the clear, and counts it; B answers what comes
# through the tunnel. So for a packet A sends there it is known that it went
#   exit: answered, and R saw nothing;   direct: answered, and R saw it;
#   nowhere: no answer, and R saw nothing;   leaked: no answer, but R saw it.
# A has rp_filter=1 throughout.
set -euo pipefail

YIPD="$(realpath "${1:?Usage: $0 <yipd-binary> [<yip-ctrl-binary>]}")"
CTRL="${2:+$(realpath "$2")}"
skip() { echo "SKIP run-netns-exit: $*"; exit 0; }
[ "$(id -u)" -eq 0 ] || skip "needs root"
for t in ip ping python3 nft ${CTRL:+curl jq}; do command -v "$t" >/dev/null 2>&1 || skip "needs $t"; done

TMP="$(mktemp -d /tmp/yipd-netns-exit.XXXXXX)"
A=yipexA; R=yipexR; B=yipexB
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
    for f in -4 -6; do
        ip -n "$A" "$f" rule | sed "s/^/  A rule$f: /"
        ip -n "$A" "$f" route show table 31081 2>/dev/null | sed "s/^/  A table$f: /" || true
    done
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
ip -n "$R" link add ftra2 type veth peer name ftwan2 netns "$A"
ip -n "$R" link set ftra2 up; ip -n "$R" addr add 10.241.3.254/24 dev ftra2
ip -n "$R" addr add 2001:db8:3::ff/64 dev ftra2 nodad
on "$A" sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
on "$R" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -n "$R" addr add 198.51.100.7/32 dev lo; ip -n "$R" addr add 2001:db8:7::7/128 dev lo nodad
on "$R" nft -f - <<'NFT'
table inet seen {
  counter leaks { }
  chain in {
    type filter hook prerouting priority -300;
    iifname { "ftra", "ftra2" } ip daddr { 198.51.100.7, 198.51.100.8 } counter name leaks
    iifname { "ftra", "ftra2" } ip6 daddr 2001:db8:7::7 counter name leaks
  }
}
NFT
ip -n "$B" addr add 198.51.100.7/32 dev lo; ip -n "$B" addr add 2001:db8:7::7/128 dev lo nodad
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
EXTRA=""
conf() { # own-keys peer-keys own-mesh-address peer-endpoint allowed_ips socket
    local pq_seed
    pq_seed="$(echo "$1" | sed -n 's/^local_pq_seed=//p')"
    cat <<CFG
local_private=$(g "$1" private)
local_public=$(g "$1" public)
${pq_seed:+local_pq_seed=$pq_seed}
device=yip0
listen=0.0.0.0:443
$EXTRA
ipv4=$3
control_socket=$6
[peer]
public_key=$(g "$2" public)
pq_public_key=$(g "$2" pq_public)
endpoint=$4:443
allowed_ips=$5
CFG
}
# "exit", "direct", "nowhere" or "leaked".
way() {
    local seen answered=0
    on "$R" nft reset counter inet seen leaks >/dev/null
    if try "$1"; then answered=1; fi
    seen="$(on "$R" nft -j list counter inet seen leaks | python3 -I -c '
import json, sys
print(next(o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o))')"
    case "$answered$([ "$seen" -gt 0 ] && echo s)" in
        1) echo exit ;; 1s) echo direct ;; 0) echo nowhere ;; *) echo leaked ;;
    esac
}
goes() { local w; for a in "${@:2}"; do w="$(way "$a")"; [ "$w" = "$1" ] || { echo "  $a: $w" >&2; return 1; }; done; }
V4=198.51.100.7; V6=2001:db8:7::7
# While "$@" runs, does anything for the internet leave in the clear?
no_leak_during() {
    local p4 p6 seen
    on "$R" nft reset counter inet seen leaks >/dev/null
    ip netns exec "$A" ping -i 0.02 -W 1 "$V4" >/dev/null 2>&1 & p4=$!
    ip netns exec "$A" ping -i 0.02 -W 1 "$V6" >/dev/null 2>&1 & p6=$!
    sleep 0.3; "$@"; sleep 6
    kill "$p4" "$p6" 2>/dev/null || true; wait "$p4" "$p6" 2>/dev/null || true
    seen="$(on "$R" nft list counter inet seen leaks | sed -n 's/.*packets \([0-9]*\).*/\1/p')"
    [ "$seen" -eq 0 ] || { echo "  $seen packets left in the clear" >&2; return 1; }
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
online() { goes direct "$V4" "$V6"; }
exits_v4() { goes exit "$V4"; }
exits() { goes exit "$V4" "$V6"; }
two_shards() { [ "$(cat /proc/"$PID_A"/task/*/comm | grep -c '^yipd-shard-')" -eq 2 ]; }
LL="$(ip -n "$R" -6 -o addr show dev ftra scope link | sed 's|.*inet6 \([^/]*\)/.*|\1|')"
lan() { try 10.241.1.254 && try "$LL%ftwan"; }
by() { on "$A" ip route get "$1" | grep -qw "dev $2"; }
expect() { # label
    check "$1: the internet is reached through the exit" within 20 exits
    check "$1: the host's own routes are unchanged" unchanged
    check "$1: the mesh works" within 5 try 10.238.0.2
    check "$1: the LAN is direct" within 5 lan
    # IPv6 from the provider: public, so not a LAN of its own accord.
    check "$1: the LAN's public prefix goes through the exit" by 2001:db8:1::ff yip0
    check "$1: status names it, and the key" says "2001:db8:1::/64: a public prefix"
    check "$1: status says active" within 5 says "$(printf 'Exit IPv4:  \033[32mactive')"
    check "$1: nothing is missing" bash -c "! '$YIPD' status --control '$TMP/a.sock' | grep -q 'Not routed'"
}

ip netns exec "$B" "$YIPD" "$TMP/b.conf" >"$TMP/yipB.log" 2>&1 & PID_B=$!
check "before: the host is online" online

BUT_ONE="$(python3 -I -c 'import ipaddress as i
net, host = i.ip_network("0.0.0.0/0"), i.ip_network("10.241.2.1/32")
print(",".join(map(str, sorted(net.address_exclude(host)))))'),::/0"
NOT_PRIVATE="$(python3 -I -c 'import ipaddress as i
nets = [i.ip_network("0.0.0.0/0")]
for p in "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10":
    p = i.ip_network(p)
    nets = [x for n in nets for x in (n.address_exclude(p) if p.subnet_of(n) else [n])]
print(",".join(map(str, sorted(nets))))'),10.20.0.0/16,::/0"
DEFAULT="0.0.0.0/0,::/0"
HALVES="0.0.0.0/1,128.0.0.0/1,::/1,8000::/1"
SHARDED="$DEFAULT"
for form in DEFAULT HALVES BUT_ONE NOT_PRIVATE SHARDED; do
    conf_a "${!form}"
    if [ "$form" = SHARDED ]; then sed -i '1i shards=2' "$TMP/a.conf"; fi
    start_a
    expect "$form"
    if [ "$form" = SHARDED ]; then
        check "$form: two shards are running" two_shards
    fi
    if [ "$form" = NOT_PRIVATE ]; then
        check "$form: a private subnet beside it goes through the tunnel" within 10 try 10.20.0.9
    fi
    if [ "$form" = HALVES ]; then
        stop_a KILL
        check "$form: after SIGKILL the host is online" within 5 online
        check "$form: after SIGKILL the host's own routes are as they were" unchanged
        conf_a 10.20.0.0/16; start_a
        check "$form: the next start removes what was left" within 5 bash -c \
            "! ip -n $A rule | grep -q 31081 && ! ip -n $A -6 rule | grep -q 31081"
    fi
    stop_a TERM
    check "$form: after SIGTERM no route or rule is left" within 5 as_before
    check "$form: after SIGTERM the host is online" online
done

# The host's network moves under the exit. Nothing may leave in the clear, and
# the exit must come back by itself.
conf_a "$DEFAULT"; start_a
check "roam: the exit is up" within 20 exits
gateway_change() {
    ip -n "$R" addr add 10.241.1.253/24 dev ftra
    ip -n "$A" route replace default via 10.241.1.253
}
check "gateway change: no leak" no_leak_during gateway_change
check "gateway change: the exit works" within 20 exits
flap() {
    ip -n "$A" link set ftwan down; sleep 1; ip -n "$A" link set ftwan up
    ip -n "$A" addr replace 2001:db8:1::1/64 dev ftwan nodad
    ip -n "$A" route replace default via 10.241.1.254
    ip -n "$A" route replace default via 2001:db8:1::ff
}
check "link flap: no leak" no_leak_during flap
check "link flap: the exit works" within 30 exits
roam() {
    ip -n "$A" link set ftwan down
    ip -n "$A" link set ftwan2 up
    ip -n "$A" addr add 10.241.3.1/24 dev ftwan2
    ip -n "$A" addr add 2001:db8:3::1/64 dev ftwan2 nodad
    ip -n "$A" route replace default via 10.241.3.254
    ip -n "$A" route replace default via 2001:db8:3::ff
}
check "roam: no leak" no_leak_during roam
check "roam: the exit works on the new network" within 40 exits
check "roam: the new LAN is direct" within 5 try 10.241.3.254
check "roam: the old LAN's prefix is not" bash -c \
    "ip -n $A route show table 31081 | grep -q 'throw 10.241.3.0/24' && ! ip -n $A route show table 31081 | grep -q 'throw 10.241.1.0/24'"
onlink() {
    ip -n "$A" addr del 10.241.3.1/24 dev ftwan2
    ip -n "$A" addr add 10.241.3.1/32 dev ftwan2
    ip -n "$A" route replace default via 10.241.3.254 dev ftwan2 onlink
    ip -n "$R" route replace 10.241.3.1/32 dev ftra2
}
check "onlink gateway: no leak" no_leak_during onlink
check "onlink gateway: the exit works" within 30 exits
back() {
    ip -n "$A" link set ftwan2 down
    ip -n "$A" addr flush dev ftwan2
    ip -n "$A" link set ftwan up
    ip -n "$A" addr replace 2001:db8:1::1/64 dev ftwan nodad
    ip -n "$A" route replace default via 10.241.1.254
    ip -n "$A" route replace default via 2001:db8:1::ff
}
back
check "back again: the exit works" within 40 exits

# Routes supplied by the network do not change what the exit carries.
ip -n "$A" route add 198.51.100.0/24 via 10.241.1.254 proto dhcp
ip -n "$A" route add 2001:db8:7::/48 via 2001:db8:1::ff proto ra metric 100
ip -n "$A" -6 route add 2001:db8:7::/56 dev ftwan proto kernel metric 256 expires 1800
sleep 1
check "routes from DHCP and an RA do not take it out" within 3 exits
check "an RA's wide on-link prefix does not either" bash -c \
    "ip -n $A -6 route add 2000::/3 dev ftwan proto kernel metric 256 expires 1800; sleep 1; ip netns exec $A ip -6 route get 2001:db8:5::1 | grep -q yip0"
ip -n "$A" addr add 198.51.100.200/1 dev ftwan
sleep 1
check "nor does a DHCP netmask of /1" within 3 exits
check "status names it" says "128.0.0.0/1: a public prefix"
ip -n "$A" addr del 198.51.100.200/1 dev ftwan
ip -n "$A" -6 route del 2000::/3 dev ftwan
ip -n "$A" -6 route del 2001:db8:7::/56 dev ftwan
# A public prefix of a LAN's size on the link, with a neighbour that answers.
MAC="$(on "$R" cat /sys/class/net/ftra/address)"
public_lan() {
    ip -n "$A" addr add 198.51.200.1/16 dev ftwan
    ip -n "$A" -6 neigh replace 2001:db8:7::7 lladdr "$MAC" dev ftwan nud permanent
    ip -n "$A" -6 route add 2001:db8:7::/64 dev ftwan proto kernel metric 256 expires 1800
}
check "a public /16 and /64 on the LAN: no leak" no_leak_during public_lan
check "a public /16 and /64 on the LAN: the exit works" within 5 exits
check "status names the /16" says "198.51.0.0/16"
check "status names the /64" says "2001:db8:7::/64"
# The same as a server's own public network, its gateway in there too.
ip -n "$R" addr add 198.51.200.254/16 dev ftra
check "a gateway with a public address: no leak" no_leak_during \
    ip -n "$A" route replace default via 198.51.200.254
check "a gateway with a public address: the exit works" within 20 exits
reload_a() { conf_a "$DEFAULT"; "$YIPD" reload --control "$TMP/a.sock" >/dev/null; }
EXTRA="exit_local=198.51.0.0/16, 2001:db8:7::/64"; reload_a
check "exit_local: a listed public LAN is direct" within 5 online
check "exit_local: the rest is not" by 203.0.113.9 yip0
check "exit_local: status says so" says "NOT ALL TRAFFIC"
EXTRA=""; reload_a
check "exit_local: in the exit again without it" within 5 exits
ip -n "$A" route replace default via 10.241.1.254
ip -n "$A" addr del 198.51.200.1/16 dev ftwan
ip -n "$R" addr del 198.51.200.254/16 dev ftra
ip -n "$A" -6 route del 2001:db8:7::/64 dev ftwan
ip -n "$A" -6 neigh del 2001:db8:7::7 dev ftwan
check "the exit works after that" within 20 exits
ip -n "$A" route del 198.51.100.0/24
ip -n "$A" -6 route del 2001:db8:7::/48
# The same network, inside a route the operator has.
ip -n "$A" route add 10.76.0.0/16 via 10.241.1.254
ip -n "$A" route add 10.76.5.0/24 via 10.241.1.254 proto dhcp
check "the operator's private subnet stays direct" within 3 bash -c "ip netns exec $A ip route get 10.76.1.1 | grep -q ftwan"
check "a pushed route inside it does not" within 3 bash -c "ip netns exec $A ip route get 10.76.5.1 | grep -q yip0"
ip -n "$A" route del 10.76.5.0/24; ip -n "$A" route del 10.76.0.0/16

wipe() { ip -n "$A" rule del pref 30000; ip -n "$A" -6 rule del pref 30000; on "$A" nft flush ruleset; }
wipe
check "what another program wipes comes back" within 10 exits
stop_a TERM
check "the host is online after the exit" within 5 online

# Without IPv6 on the host, and with a peer that only has an IPv6 address.
on "$A" sysctl -qw net.ipv6.conf.ftwan.disable_ipv6=1 net.ipv6.conf.ftwan2.disable_ipv6=1
conf_a "$DEFAULT"
printf '[peer]\npublic_key=%s\nendpoint=[2001:db8:99::1]:443\nallowed_ips=10.238.0.3/32\n' \
    "$(printf '05%.0s' $(seq 32))" >> "$TMP/a.conf"
start_a
check "IPv4-only host with an IPv6 peer: the exit works" within 20 goes exit "$V4"
stop_a TERM
on "$A" sysctl -qw net.ipv6.conf.ftwan.disable_ipv6=0 net.ipv6.conf.ftwan2.disable_ipv6=0
ip -n "$A" addr replace 2001:db8:1::1/64 dev ftwan nodad
ip -n "$A" route replace default via 2001:db8:1::ff
ip -n "$A" route replace 2001:db8:79::/48 via 2001:db8:1::ff proto ra metric 100

# Another full tunnel is there first.
ip -n "$A" rule add not fwmark 0xca6c lookup 51820 pref 200
conf_a "$DEFAULT"; start_a
check "beside another full tunnel there is no exit" within 5 says "another full tunnel is up"
check "and the host is online" online
ip -n "$A" route add 203.0.113.9/32 dev yip0
check "a route the operator adds on yip0 works" within 10 try 203.0.113.9
ip -n "$A" route del 203.0.113.9/32 dev yip0
ip -n "$A" rule del pref 200
check "it goes in once the other is gone" within 20 exits
stop_a TERM

# require_exit: blocked rather than in the clear.
EXTRA="require_exit=true"
conf_a "$DEFAULT"; start_a
check "require_exit: the exit works" within 20 exits
check "require_exit: the log names its limit" grep -q "blocks traffic only while yipd runs" "$TMP/yipA.log"
stop_a TERM
check "require_exit: a stop opens the way, as documented" within 5 online
start_a
check "require_exit: the exit works after a restart" within 20 exits
conf_a 10.20.0.0/16
"$YIPD" reload --control "$TMP/a.sock" >/dev/null
check "require_exit: without a route it is blocked" within 5 goes nowhere "$V4" "$V6"
check "require_exit: status says so" within 5 says "REQUIRED, traffic is blocked"
check "require_exit: the LAN and the mesh work" within 10 bash -c \
    "ip netns exec $A ping -c1 -W1 10.241.1.254 >/dev/null && ip netns exec $A ping -c1 -W1 10.20.0.9 >/dev/null"
stop_a KILL
check "require_exit: after a crash it is still blocked" goes nowhere "$V4" "$V6"
conf_a "$DEFAULT"; start_a
check "require_exit: the next start brings the exit back" within 20 exits
stop_a KILL
check "require_exit: after another crash nothing leaves directly" goes nowhere "$V4" "$V6"
# A relay's name cannot be looked up through what is left.
EXTRA="$(printf 'require_exit=true\nrendezvous=relay.invalid:7000')"
conf_a "$DEFAULT"
timeout 60 ip netns exec "$A" "$YIPD" "$TMP/a.conf" >"$TMP/yipA.log" 2>&1 || true
check "require_exit: a failed relay lookup clears what is left" grep -q "took out what an earlier yipd left" "$TMP/yipA.log"
check "require_exit: and the host is online for the next try" within 5 online
EXTRA="require_exit=true"
conf_a "$DEFAULT"; start_a
check "require_exit: and that one brings the exit back" within 20 exits
check "require_exit: no leak when yip0 goes down" no_leak_during ip -n "$A" link set yip0 down
check "require_exit: blocked while it is down" goes nowhere "$V4" "$V6"
ip -n "$A" link set yip0 up
check "require_exit: back when it is up" within 20 exits
EXTRA=""; conf_a 10.20.0.0/16
"$YIPD" reload --control "$TMP/a.sock" >/dev/null
check "require_exit: open again without the key" within 5 online
check "status remembers the exit" says "ENDED"
stop_a TERM
check "require_exit: nothing is left" within 5 bash -c "! ip -n $A rule | grep -q 31081"
# The flaps above cost A some of its own routes.
ip -n "$A" route replace 10.77.0.0/16 via 10.241.1.254
ip -n "$A" route replace 10.78.0.0/16 via 10.241.1.254 metric 500
ip -n "$A" route replace 10.79.0.0/16 via 10.241.1.254 proto dhcp
ip -n "$A" route replace 10.80.0.0/16 via 10.241.1.254 proto dhcp metric 100
within 10 settled || check "A's addresses settled again" false
own_routes > "$TMP/before"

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
check "the reply to a reload says an exit is coming" grep -q "an exit route is being installed" "$TMP/reload.txt"
expect "reload"
stop_a TERM

# The kernel routes an address's whole prefix to its device.
conf_a 10.20.0.0/16; sed -i 's|^ipv4=.*|ipv4=172.16.0.1/4|' "$TMP/a.conf"; start_a
check "a very wide mesh prefix: its address is on yip0" within 5 has_address 172.16.0.1/32
check "a very wide mesh prefix gets no route" gone 160.0.0.0/4
# B expects A's usual address.
ip -n "$A" addr add 10.238.0.1/32 dev lo
usual() { on "$A" ping -c 1 -W 1 -I 10.238.0.1 10.238.0.2 >/dev/null 2>&1; }
check "a very wide mesh prefix: the tunnel works" within 15 usual
ip -n "$A" addr del 10.238.0.1/32 dev lo
check "a very wide mesh prefix: the host is online" online
stop_a TERM

# A device that outlives yipd.
ip -n "$A" tuntap add dev yip0 mode tun; ip -n "$A" link set yip0 up
ip -n "$A" route add default dev yip0 metric 5000
conf_a "$DEFAULT"; start_a
check "status names a default route left on the device" within 5 says "0.0.0.0/0 on yip0, not installed by this yipd"
check "it is left alone" bash -c "ip -n $A route show default dev yip0 | grep -q 5000"
ip -n "$A" route del default dev yip0 metric 5000
check "persistent device: the exit works" within 20 exits
stop_a KILL
check "persistent device: the host is online after SIGKILL" within 5 online
start_a
check "persistent device: the exit comes back" within 20 exits
stop_a TERM
check "persistent device: the host is online after SIGTERM" within 5 online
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
        local pq_seed
        pq_seed="$(echo "$1" | sed -n 's/^local_pq_seed=//p')"
        printf 'local_private=%s\nlocal_public=%s\ndevice=yip0\nlisten=0.0.0.0:443\n' \
            "$(g "$1" private)" "$(g "$1" public)"
        [ -n "$pq_seed" ] && printf 'local_pq_seed=%s\n' "$pq_seed"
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
    # The endpoints come from yip-ctrl, which sees each node's address.
    check "controller: the internet is reached through the exit" within 40 exits_v4
    check "controller: the subnet goes through the tunnel" within 15 try 10.20.0.9
    check "controller: the host's own routes are unchanged" unchanged
    check "controller: the offer is withdrawn" api "/$node_b/routes" -o /dev/null -X PUT \
        -d '{"routes_v4":["10.20.0.0/16"]}'
    check "controller: then the host is online" within 30 goes direct "$V4"
    check "controller: status says that it ended" within 5 says "ENDED"
fi

if [ "$FAILED" -ne 0 ]; then echo "[FAIL] run-netns-exit"; exit 1; fi
echo "[PASS] run-netns-exit"
