#!/usr/bin/env bash
# MTU black holes on the raw UDP path (#536, #538).
# Usage: run-netns-mtu-blackhole.sh <path-to-yipd-binary>
# Needs root, iproute2, nft, ethtool, tcpdump, iperf3, ping and python3;
# prints "SKIP run-netns-mtu-blackhole: ..." and exits 0 without them.
#
# Topology: A --10.237.1.0/24-- R --10.237.2.0/24-- B, R forwarding.
# MIN_MBIT (default 50) is the least TCP throughput that passes.
#
# 1. One-way black hole mid-transfer. A TCP upload runs A->B through the
#    tunnel; five seconds in, R starts dropping every IPv4 packet from A
#    larger than 1400 bytes, and sends nothing back (no ICMP). A must
#    confirm the black hole with probes and fall back to the PLPMTUD floor:
#      - A logs the fallback within 3 s of the onset;
#      - the in-flight upload moves data again before it ends (it read 0 for
#        the rest of the run before the fix);
#      - a new upload through the black hole runs at MIN_MBIT or more;
#      - R sees no fragments from A over the whole test (a PLPMTUD probe of
#        1530 on a 1500-byte link used to pass by being fragmented);
#      - neither side goes DF-clear (sections 2 and 3 too): the floor gets
#        through, so the paired DF-set/DF-clear floor probes never differ.
# 2. A path narrower than the configured size from the start: R's link to B
#    has MTU 1400, which neither end can see locally. The sockets do not
#    fragment, so nothing is fragmented; PLPMTUD finds that its 1436 tier
#    does not fit, which starts the check without waiting for loss reports,
#    and both sides fall back:
#      - R sees no fragments from A or from B;
#      - TCP both ways runs at MIN_MBIT or more;
#      - 50 pings of 1350 bytes A->B, after TCP both ways, lose none.
# 3. A local interface narrower than the data (A's link MTU 1450, like a
#    Docker bridge). A sees it locally and cuts its symbol size at once,
#    without probing (#538):
#      - A logs the cut ("local interface MTU 1450") as the session starts;
#      - R sees no fragments from A;
#      - TCP A->B runs at MIN_MBIT or more, and 1350-byte pings lose none
#        (see below for R's side).
# 4. An IPv4 hop narrower than yip's floor that neither end can see:
#    A -- R -- S -- B with the R-S link at MTU 1100 (floor datagrams are
#    1184 bytes). Run (a) with R and S sending ICMP "fragmentation needed",
#    which main survived by fragmenting locally, and (b) with ICMP dropped,
#    which main did not survive. Floor-size probes are lost with DF set, so
#    both ends retry with DF clear, and the routers fragment (#538):
#      - A and B both log the switch to DF clear;
#      - TCP both ways runs at MIN_MBIT_FRAG (default 20) or more;
#      - 50 pings of 1350 bytes A->B lose none.
#        (R's side is 1450 too: B's large replies need B's own fallback,
#        which the script waits for, up to 15 s, before pinging).
# 5. IPv6 underlay with MTU 1492 (#522). Full-size inner packets fit,
#    and neither daemon attempts an oversized MTU probe.
set -euo pipefail

PIDS=()
TCP_SERVER=""
TCP_CLIENT=""
FAILED=0

cleanup() {
    # The two TCP PIDs are timeout wrappers. Signal both together and let
    # timeout -k finish killing any stuck child before reusing the namespaces.
    # Putting the wrappers in PIDS would kill them before their grace expires.
    local p
    for p in "$TCP_CLIENT" "$TCP_SERVER"; do
        if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
    done
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.3
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    for p in "${PIDS[@]}" "$TCP_CLIENT" "$TCP_SERVER"; do
        if [ -n "$p" ]; then wait "$p" 2>/dev/null || true; fi
    done
    TCP_CLIENT=""
    TCP_SERVER=""
    PIDS=()
    for n in "$NS_A" "$NS_R" "$NS_S" "$NS_B"; do ip netns del "$n" 2>/dev/null || true; done
}
# The cleanup regression runs without root or network namespaces.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

YIPD="${1:?Usage: $0 <yipd-binary>}"
MIN_MBIT="${MIN_MBIT:-50}"
skip() { echo "SKIP run-netns-mtu-blackhole: $*"; exit 0; }
[ "$(id -u)" -eq 0 ] || skip "needs root"
for t in ip ss nft ethtool tcpdump iperf3 ping python3 timeout; do
    command -v "$t" >/dev/null 2>&1 || skip "needs $t"
done
TMP="$(mktemp -d /tmp/yipd-netns-mtu-blackhole.XXXXXX)"
NS_A=yipmbA; NS_R=yipmbR; NS_S=yipmbS; NS_B=yipmbB
A_IP=10.237.1.1; RA_IP=10.237.1.254; RB_IP=10.237.2.254; B_IP=10.237.2.1
TA=10.238.0.1; TB=10.238.0.2
trap 'cleanup; rm -rf "$TMP"' EXIT

pass() { echo "[PASS] $*"; }
fail() {
    echo "[FAIL] $*"; FAILED=1
    # What the daemons said, for a failure seen only in CI.
    for side in A B; do
        grep -h "yipd" "$TMP/yip$side.log" 2>/dev/null | tail -n 20 | sed "s/^/  yip$side: /" || true
    done
}
# no_df_clear <label>: neither side went DF-clear on a path that carries
# the floor: probes late or lost to congestion are no sign of a narrow hop.
no_df_clear() {
    if grep -q "DF clear" "$TMP/yipA.log" "$TMP/yipB.log"; then
        fail "DF clear $1: $(grep -h -m1 "DF clear" "$TMP/yipA.log" "$TMP/yipB.log" | head -n 1)"
    else
        pass "no DF clear $1"
    fi
}

KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"
g() { echo "$1" | grep "^$2=" | cut -d= -f2; }
conf() { # self peer listen endpoint
    cat <<EOF
local_private=$(g "$1" private)
local_public=$(g "$1" public)
local_pq_seed=$(g "$1" local_pq_seed)
peer_public=$(g "$2" public)
pq_public_key=$(g "$2" pq_public)
listen=$3:443
peer_endpoint=$4:443
device=yip0
EOF
}
conf "$KA" "$KB" "$A_IP" "$B_IP" > "$TMP/a.conf"
conf "$KB" "$KA" "$B_IP" "$A_IP" > "$TMP/b.conf"

# up <R-B link MTU> [<A-R link MTU>]: build the topology, start both
# daemons, bring the tunnel up.
up() {
    local mtu_ar="${2:-1500}"
    cleanup
    for n in "$NS_A" "$NS_R" "$NS_B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
    ip link add yipmbar type veth peer name yipmbra
    ip link add yipmbrb type veth peer name yipmbbr
    ip link set yipmbar netns "$NS_A"; ip link set yipmbra netns "$NS_R"
    ip link set yipmbrb netns "$NS_R"; ip link set yipmbbr netns "$NS_B"
    ip -n "$NS_A" addr add "$A_IP/24" dev yipmbar; ip -n "$NS_A" link set yipmbar mtu "$mtu_ar" up
    ip -n "$NS_R" addr add "$RA_IP/24" dev yipmbra; ip -n "$NS_R" link set yipmbra mtu "$mtu_ar" up
    ip -n "$NS_R" addr add "$RB_IP/24" dev yipmbrb; ip -n "$NS_R" link set yipmbrb mtu "$1" up
    ip -n "$NS_B" addr add "$B_IP/24" dev yipmbbr; ip -n "$NS_B" link set yipmbbr mtu "$1" up
    ip -n "$NS_A" route add default via "$RA_IP"; ip -n "$NS_B" route add default via "$RB_IP"
    ip netns exec "$NS_R" sysctl -qw net.ipv4.ip_forward=1
    # A path delay, and no ICMP errors from R: a black hole.
    ip netns exec "$NS_A" tc qdisc add dev yipmbar root netem delay 5ms limit 10000
    ip netns exec "$NS_B" tc qdisc add dev yipmbbr root netem delay 5ms limit 10000
    # Segment UDP GSO batches on A, so R's filter sees each datagram as a
    # router on a real link would, not a veth superpacket.
    ip netns exec "$NS_A" ethtool -K yipmbar tx-udp-segmentation off gso off >/dev/null 2>&1 || true
    ip netns exec "$NS_R" nft -f - <<EOF
table inet mb {
    chain out {
        type filter hook output priority 0; policy accept;
        meta l4proto icmp drop
    }
}
EOF
    start_tunnel
}

start_tunnel() {
    ip netns exec "$NS_A" "$YIPD" "$TMP/a.conf" >"$TMP/yipA.log" 2>&1 & PIDS+=($!)
    ip netns exec "$NS_B" "$YIPD" "$TMP/b.conf" >"$TMP/yipB.log" 2>&1 & PIDS+=($!)
    for _ in $(seq 1 120); do
        ip -n "$NS_A" link show yip0 >/dev/null 2>&1 && ip -n "$NS_B" link show yip0 >/dev/null 2>&1 && break
        sleep 0.25
    done
    ip -n "$NS_A" addr add "$TA/24" dev yip0; ip -n "$NS_B" addr add "$TB/24" dev yip0
    ip -n "$NS_A" link set yip0 up; ip -n "$NS_B" link set yip0 up
    ip netns exec "$NS_A" ping -c 5 -W 2 "$TB" >/dev/null || { echo "[FAIL] tunnel did not come up"; exit 1; }
}

# A long-lived iperf3 server aborted on the second upload in CI (#582).
# Give each transfer a single-use server. Observe its socket without opening
# a connection, which would consume the one permitted test.
tcp_start() { # <AB|BA> <seconds> <timeout> <json> [port]
    local src=$NS_A receiver=$NS_B dst=$TB port=${5:-5201}
    if [ "$1" = BA ]; then src=$NS_B; receiver=$NS_A; dst=$TA; fi
    timeout -k 3 "$(($3 + 5))" ip netns exec "$receiver" iperf3 -s -1 -p "$port" \
        >"$TMP/server.log" 2>&1 & TCP_SERVER=$!
    for _ in $(seq 1 50); do
        kill -0 "$TCP_SERVER" 2>/dev/null || break
        if ip netns exec "$receiver" ss -H -lnt "sport = :$port" | grep -q .; then
            timeout -k 3 "$3" ip netns exec "$src" iperf3 -c "$dst" -p "$port" \
                -t "$2" -i 1 --connect-timeout 3000 -J >"$4" 2>"$TMP/client.log" & TCP_CLIENT=$!
            return
        fi
        sleep 0.05
    done
    fail "iperf3 did not listen in $receiver on port $port"
    tail "$TMP/server.log"
    exit 1
}

tcp_finish() {
    local client=0 server=0
    wait "$TCP_CLIENT" || client=$?
    TCP_CLIENT=""
    wait "$TCP_SERVER" || server=$?
    TCP_SERVER=""
    if [ "$client" -ne 0 ] || [ "$server" -ne 0 ]; then
        fail "iperf3 client exited $client and server exited $server"
        tail "$TMP/client.log" "$TMP/server.log"
    fi
}

# frags <iface in R> <source> <file>: capture fragments from <source> on R.
frags_start() {
    ip netns exec "$NS_R" tcpdump -i "$1" -nn -q -l "src $2 and (ip[6:2] & 0x3fff != 0)" \
        2>/dev/null > "$3" & PIDS+=($!)
    sleep 0.5
}
frags_check() { # <file> <label>
    local n; n="$(grep -c . "$1" || true)"
    if [ "$n" -eq 0 ]; then pass "no fragments $2"; else fail "$n fragments $2"; fi
}
total_mbit() { # receiver-side Mbit/s of an iperf3 JSON file, 0 if none
    python3 -c 'import json,sys
try: print(int(json.load(open(sys.argv[1]))["end"]["sum_received"]["bits_per_second"]/1e6))
except Exception: print(0)' "$1"
}
at_least() { # <Mbit/s> <label>
    if [ "$1" -ge "$MIN_MBIT" ]; then pass "$2: $1 Mbit/s"; else fail "$2: $1 Mbit/s (< $MIN_MBIT)"; fi
}

mbits() { # per-second Mbit/s of an iperf3 JSON file
    python3 -c 'import json,sys
try: print(" ".join(str(int(i["sum"]["bits_per_second"]/1e6)) for i in json.load(open(sys.argv[1]))["intervals"]))
except Exception: print("")' "$1"
}

# ── 1. one-way black hole mid-transfer ──────────────────────────────────────
echo "== 1. one-way black hole for packets over 1400 bytes from A, mid-transfer"
up 1500
frags_start yipmbra "$A_IP" "$TMP/frags1.txt"
sleep 3
tcp_start AB 20 60 "$TMP/during.json"
sleep 5
ip netns exec "$NS_R" nft -f - <<EOF
table inet mbdrop {
    chain forward_drop {
        type filter hook forward priority 0; policy accept;
        ip saddr $A_IP ip length > 1400 drop
    }
}
EOF
ONSET=$(date +%s%N)
FELL=""
for _ in $(seq 1 100); do
    if grep -q "MTU black hole" "$TMP/yipA.log"; then FELL=$(date +%s%N); break; fi
    sleep 0.1
done
tcp_finish
SERIES="$(mbits "$TMP/during.json")"
echo "  in-flight TCP A->B, Mbit/s per second (black hole from t=5): $SERIES"
if [ -n "$FELL" ] && [ $(( (FELL - ONSET) / 1000000 )) -le 3000 ]; then
    pass "fallback $(( (FELL - ONSET) / 1000000 )) ms after the onset: $(grep -m1 'MTU black hole' "$TMP/yipA.log")"
else
    fail "no fallback within 3 s of the onset"
fi
AFTER="$(echo "$SERIES" | awk '{s=0; for (i=8; i<=NF; i++) s+=$i; print s}')"
if [ "${AFTER:-0}" -gt 0 ]; then
    pass "in-flight TCP moved data after the onset (seconds 8+: $AFTER Mbit total)"
else
    fail "in-flight TCP stalled for good after the onset"
fi
tcp_start AB 5 30 "$TMP/fresh.json" 5202
tcp_finish
at_least "$(total_mbit "$TMP/fresh.json")" "new TCP A->B through the black hole"
frags_check "$TMP/frags1.txt" "from A over the whole test"
no_df_clear "through the black hole"

# ── 2. narrow path from the start ───────────────────────────────────────────
echo "== 2. R-B link MTU 1400 from the start"
up 1400
frags_start yipmbra "$A_IP" "$TMP/frags2a.txt"
frags_start yipmbrb "$B_IP" "$TMP/frags2b.txt"
ip netns exec "$NS_A" ping -q -c 200 -i 0.1 "$TB" >/dev/null 2>&1 || true
for dir in AB BA; do
    tcp_start "$dir" 5 40 "$TMP/tcp-$dir.json"
    tcp_finish
    echo "  TCP $dir Mbit/s per second: $(mbits "$TMP/tcp-$dir.json")"
    at_least "$(total_mbit "$TMP/tcp-$dir.json")" "TCP $dir over the narrow path"
done
LOSS="$(ip netns exec "$NS_A" ping -q -s 1350 -c 50 -i 0.1 -W 1 "$TB" 2>/dev/null | grep -o '[0-9.]*% packet loss' || echo '100% packet loss')"
if [ "$LOSS" = "0% packet loss" ]; then pass "ping -s 1350 A->B: $LOSS"; else fail "ping -s 1350 A->B: $LOSS"; fi
grep -h "MTU black hole" "$TMP/yipA.log" "$TMP/yipB.log" | sed 's/^/  log: /' || true
frags_check "$TMP/frags2a.txt" "from A"
frags_check "$TMP/frags2b.txt" "from B"
no_df_clear "over the narrow path"

# ── 3. local interface narrower than the data ───────────────────────────────
echo "== 3. A's own link MTU 1450"
up 1500 1450
frags_start yipmbra "$A_IP" "$TMP/frags3.txt"
CUT=""
for _ in $(seq 1 30); do
    CUT="$(grep -m1 "local interface MTU 1450" "$TMP/yipA.log" || true)"
    [ -n "$CUT" ] && break
    sleep 0.1
done
if [ -n "$CUT" ]; then pass "A cut its size locally: $CUT"; else fail "A did not cut its size for its 1450-byte link"; fi
tcp_start AB 5 40 "$TMP/tcp3.json"
tcp_finish
at_least "$(total_mbit "$TMP/tcp3.json")" "TCP A->B over A's 1450-byte link"
# R's side of that link is 1450 too, so B's full-size replies are lost on
# the way back until B's own check falls back (B cannot see R's link).
for _ in $(seq 1 150); do
    grep -q "MTU black hole" "$TMP/yipB.log" && break
    sleep 0.1
done
grep -m1 "MTU black hole" "$TMP/yipB.log" | sed 's/^/  B: /' || echo "  B: no fallback logged"
LOSS="$(ip netns exec "$NS_A" ping -q -s 1350 -c 50 -i 0.1 -W 1 "$TB" 2>/dev/null | grep -o '[0-9.]*% packet loss' || echo '100% packet loss')"
if [ "$LOSS" = "0% packet loss" ]; then pass "ping -s 1350 A->B: $LOSS"; else fail "ping -s 1350 A->B: $LOSS"; fi
frags_check "$TMP/frags3.txt" "from A"
no_df_clear "over A's narrow link"
if grep -q "MTU black hole" "$TMP/yipA.log"; then
    echo "  note: $(grep -m1 'MTU black hole' "$TMP/yipA.log")"
fi

# ── 4. hidden IPv4 hop below the floor ──────────────────────────────────────
MIN_MBIT_FRAG="${MIN_MBIT_FRAG:-20}"
S_IP_R=10.237.3.2; R_IP_S=10.237.3.1
# up4 <allow|drop>: A -- R -- S -- B, R-S at MTU 1100; ICMP from R and S as given.
up4() {
    cleanup
    for n in "$NS_A" "$NS_R" "$NS_S" "$NS_B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
    ip link add yipmbar type veth peer name yipmbra
    ip link add yipmbrs type veth peer name yipmbsr
    ip link add yipmbsb type veth peer name yipmbbs
    ip link set yipmbar netns "$NS_A"; ip link set yipmbra netns "$NS_R"
    ip link set yipmbrs netns "$NS_R"; ip link set yipmbsr netns "$NS_S"
    ip link set yipmbsb netns "$NS_S"; ip link set yipmbbs netns "$NS_B"
    ip -n "$NS_A" addr add "$A_IP/24" dev yipmbar; ip -n "$NS_A" link set yipmbar up
    ip -n "$NS_R" addr add "$RA_IP/24" dev yipmbra; ip -n "$NS_R" link set yipmbra up
    ip -n "$NS_R" addr add "$R_IP_S/24" dev yipmbrs; ip -n "$NS_R" link set yipmbrs mtu 1100 up
    ip -n "$NS_S" addr add "$S_IP_R/24" dev yipmbsr; ip -n "$NS_S" link set yipmbsr mtu 1100 up
    ip -n "$NS_S" addr add "$RB_IP/24" dev yipmbsb; ip -n "$NS_S" link set yipmbsb up
    ip -n "$NS_B" addr add "$B_IP/24" dev yipmbbs; ip -n "$NS_B" link set yipmbbs up
    ip -n "$NS_A" route add default via "$RA_IP"; ip -n "$NS_B" route add default via "$RB_IP"
    ip -n "$NS_R" route add 10.237.2.0/24 via "$S_IP_R"
    ip -n "$NS_S" route add 10.237.1.0/24 via "$R_IP_S"
    ip netns exec "$NS_R" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS_S" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS_A" tc qdisc add dev yipmbar root netem delay 5ms limit 10000
    ip netns exec "$NS_B" tc qdisc add dev yipmbbs root netem delay 5ms limit 10000
    ip netns exec "$NS_A" ethtool -K yipmbar tx-udp-segmentation off gso off >/dev/null 2>&1 || true
    ip netns exec "$NS_B" ethtool -K yipmbbs tx-udp-segmentation off gso off >/dev/null 2>&1 || true
    if [ "$1" = drop ]; then
        for n in "$NS_R" "$NS_S"; do
            ip netns exec "$n" nft -f - <<EOF
table inet mb {
    chain out {
        type filter hook output priority 0; policy accept;
        meta l4proto icmp drop
    }
}
EOF
        done
    fi
    start_tunnel
}
for icmp in allow drop; do
    echo "== 4$([ $icmp = allow ] && echo a || echo b). R-S hop MTU 1100, ICMP $([ $icmp = allow ] && echo allowed || echo dropped)"
    up4 "$icmp"
    # Small pings keep both sessions busy while PLPMTUD and the check run.
    ip netns exec "$NS_A" ping -q -c 300 -i 0.1 "$TB" >/dev/null 2>&1 & PIDS+=($!)
    ip netns exec "$NS_B" ping -q -c 300 -i 0.1 "$TA" >/dev/null 2>&1 & PIDS+=($!)
    for _ in $(seq 1 300); do
        grep -q "DF clear" "$TMP/yipA.log" && grep -q "DF clear" "$TMP/yipB.log" && break
        sleep 0.1
    done
    for side in A B; do
        line="$(grep -m1 "DF clear" "$TMP/yip$side.log" || true)"
        if [ -n "$line" ]; then pass "$side went to DF clear: $line"; else fail "$side did not go to DF clear in 30 s"; fi
    done
    for dir in AB BA; do
        tcp_start "$dir" 5 40 "$TMP/tcp4-$dir.json"
        tcp_finish
        echo "  TCP $dir Mbit/s per second: $(mbits "$TMP/tcp4-$dir.json")"
        m="$(total_mbit "$TMP/tcp4-$dir.json")"
        if [ "$m" -ge "$MIN_MBIT_FRAG" ]; then pass "TCP $dir through the 1100-byte hop: $m Mbit/s"; else fail "TCP $dir through the 1100-byte hop: $m Mbit/s (< $MIN_MBIT_FRAG)"; fi
    done
    LOSS="$(ip netns exec "$NS_A" ping -q -s 1350 -c 50 -i 0.1 -W 1 "$TB" 2>/dev/null | grep -o '[0-9.]*% packet loss' || echo '100% packet loss')"
    if [ "$LOSS" = "0% packet loss" ]; then pass "ping -s 1350 A->B: $LOSS"; else fail "ping -s 1350 A->B: $LOSS"; fi
done

# ── 5. locally oversized PLPMTUD probes over IPv6 ──────────────────────────
echo "== 5. IPv6 link MTU 1492"
cleanup
for n in "$NS_A" "$NS_B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add yip6a netns "$NS_A" type veth peer name yip6b netns "$NS_B"
ip -n "$NS_A" link set yip6a mtu 1492 up
ip -n "$NS_B" link set yip6b mtu 1492 up
ip -n "$NS_A" -6 addr add fd00:522::1/64 dev yip6a nodad
ip -n "$NS_B" -6 addr add fd00:522::2/64 dev yip6b nodad
conf "$KA" "$KB" '[fd00:522::1]' '[fd00:522::2]' > "$TMP/a.conf"
conf "$KB" "$KA" '[fd00:522::2]' '[fd00:522::1]' > "$TMP/b.conf"
for side in a b; do
    printf 'mtu=1392\nshards=1\ncontrol_socket=%s/%s.sock\n' "$TMP" "$side" >> "$TMP/$side.conf"
done
start_tunnel
# 1364 + IPv4/ICMP = 1392 inner bytes. Keep data flowing past the 15 s
# reprobe interval. A 1472-byte probe would fail locally even with no
# lost pings, leaving holes in the counter sequence.
LOSS="$(ip netns exec "$NS_A" ping -q -M do -s 1364 -c 80 -i 0.25 -W 1 "$TB" | grep -o '[0-9.]*% packet loss' || echo '100% packet loss')"
if [ "$LOSS" = "0% packet loss" ]; then pass "IPv6 underlay: $LOSS"; else fail "IPv6 underlay: $LOSS"; fi
for side in a b; do
    drops="$("$YIPD" metrics --control "$TMP/$side.sock" | awk '$1 == "yip_udp_send_dropped_total{reason=\"too_big\"}" {print $2}')"
    if [ "$drops" = 0 ]; then
        pass "$side: $drops too_big drops"
    else
        fail "$side: expected zero too_big drops, got ${drops:-no counter}"
    fi
done

if [ "$FAILED" -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "ALL PASSED"
