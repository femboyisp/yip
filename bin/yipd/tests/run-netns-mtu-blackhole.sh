#!/usr/bin/env bash
# MTU black holes on the raw UDP path (#536).
# Usage: run-netns-mtu-blackhole.sh <path-to-yipd-binary>
# Needs root, iproute2, nft, ethtool, tcpdump, iperf3, ping and python3.
#
# Topology: A --10.237.1.0/24-- R --10.237.2.0/24-- B, R forwarding.
#
# 1. One-way black hole mid-transfer. A TCP upload runs A->B through the
#    tunnel; five seconds in, R starts dropping every IPv4 packet from A
#    larger than 1400 bytes, and sends nothing back (no ICMP). A must
#    confirm the black hole with probes and fall back to the PLPMTUD floor:
#      - A logs the fallback within 3 s of the onset;
#      - the in-flight upload moves data again before it ends (it read 0 for
#        the rest of the run before the fix);
#      - a new upload through the black hole gets through.
# 2. A path narrower than the configured size from the start: R's link to B
#    has MTU 1400. The sockets do not fragment, so nothing is fragmented;
#    PLPMTUD finds its 1436 tier does not fit, the check confirms it and
#    both sides fall back before data is lost:
#      - R sees no fragments from A;
#      - 50 pings of 1350 bytes A->B, after TCP both ways, lose none.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
TMP="$(mktemp -d /tmp/yipd-netns-mtu-blackhole.XXXXXX)"
NS_A=yipmbA; NS_R=yipmbR; NS_B=yipmbB
A_IP=10.237.1.1; RA_IP=10.237.1.254; RB_IP=10.237.2.254; B_IP=10.237.2.1
TA=10.238.0.1; TB=10.238.0.2
PIDS=()
FAILED=0

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.3
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    PIDS=()
    for n in "$NS_A" "$NS_R" "$NS_B"; do ip netns del "$n" 2>/dev/null || true; done
}
trap 'cleanup; rm -rf "$TMP"' EXIT

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*"; FAILED=1; }

KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"
g() { echo "$1" | grep "^$2=" | cut -d= -f2; }
conf() { # self peer listen endpoint initiate
    cat <<EOF
local_private=$(g "$1" private)
local_public=$(g "$1" public)
peer_public=$(g "$2" public)
pq_public_key=$(g "$2" pq_public)
listen=$3:443
peer_endpoint=$4:443
device=yip0
initiate=$5
EOF
}
conf "$KA" "$KB" "$A_IP" "$B_IP" false > "$TMP/a.conf"
conf "$KB" "$KA" "$B_IP" "$A_IP" true > "$TMP/b.conf"

# up <R-B link MTU>: build the topology, start both daemons, bring the tunnel up.
up() {
    cleanup
    for n in "$NS_A" "$NS_R" "$NS_B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
    ip link add yipmbar type veth peer name yipmbra
    ip link add yipmbrb type veth peer name yipmbbr
    ip link set yipmbar netns "$NS_A"; ip link set yipmbra netns "$NS_R"
    ip link set yipmbrb netns "$NS_R"; ip link set yipmbbr netns "$NS_B"
    ip -n "$NS_A" addr add "$A_IP/24" dev yipmbar; ip -n "$NS_A" link set yipmbar up
    ip -n "$NS_R" addr add "$RA_IP/24" dev yipmbra; ip -n "$NS_R" link set yipmbra up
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
    ip netns exec "$NS_A" "$YIPD" "$TMP/a.conf" >"$TMP/yipA.log" 2>&1 & PIDS+=($!)
    ip netns exec "$NS_B" "$YIPD" "$TMP/b.conf" >"$TMP/yipB.log" 2>&1 & PIDS+=($!)
    for _ in $(seq 1 120); do
        ip -n "$NS_A" link show yip0 >/dev/null 2>&1 && ip -n "$NS_B" link show yip0 >/dev/null 2>&1 && break
        sleep 0.25
    done
    ip -n "$NS_A" addr add "$TA/24" dev yip0; ip -n "$NS_B" addr add "$TB/24" dev yip0
    ip -n "$NS_A" link set yip0 up; ip -n "$NS_B" link set yip0 up
    ip netns exec "$NS_A" iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
    ip netns exec "$NS_B" iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
    ip netns exec "$NS_A" ping -c 5 -W 2 "$TB" >/dev/null || { echo "[FAIL] tunnel did not come up"; exit 1; }
}

mbits() { # per-second Mbit/s of an iperf3 JSON file
    python3 -c 'import json,sys
try: print(" ".join(str(int(i["sum"]["bits_per_second"]/1e6)) for i in json.load(open(sys.argv[1]))["intervals"]))
except Exception: print("")' "$1"
}

# ── 1. one-way black hole mid-transfer ──────────────────────────────────────
echo "== 1. one-way black hole for packets over 1400 bytes from A, mid-transfer"
up 1500
sleep 3
timeout 60 ip netns exec "$NS_A" iperf3 -c "$TB" -t 20 -i 1 -J > "$TMP/during.json" 2>/dev/null & IPERF=$!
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
wait "$IPERF" || true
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
timeout 30 ip netns exec "$NS_A" iperf3 -c "$TB" -t 5 --connect-timeout 3000 -J > "$TMP/fresh.json" 2>/dev/null || true
FRESH="$(python3 -c 'import json,sys
try: print(int(json.load(open(sys.argv[1]))["end"]["sum_received"]["bits_per_second"]/1e6))
except Exception: print(0)' "$TMP/fresh.json")"
if [ "$FRESH" -gt 0 ]; then pass "new TCP A->B through the black hole: $FRESH Mbit/s"; else fail "new TCP A->B through the black hole: 0"; fi

# ── 2. narrow path from the start ───────────────────────────────────────────
echo "== 2. R-B link MTU 1400 from the start"
up 1400
timeout 22 ip netns exec "$NS_R" tcpdump -i yipmbra -nn -q "src $A_IP and (ip[6:2] & 0x3fff != 0)" 2>/dev/null > "$TMP/frags.txt" & TD=$!
ip netns exec "$NS_A" ping -q -c 200 -i 0.1 "$TB" >/dev/null 2>&1 || true
wait "$TD" || true
FRAGS="$(grep -c . "$TMP/frags.txt" || true)"
if [ "$FRAGS" -eq 0 ]; then pass "no fragments from A in 20 s"; else fail "$FRAGS fragments from A"; fi
for dir in AB BA; do
    if [ "$dir" = AB ]; then src=$NS_A; dst=$TB; else src=$NS_B; dst=$TA; fi
    timeout 40 ip netns exec "$src" iperf3 -c "$dst" -t 5 --connect-timeout 3000 -J > "$TMP/tcp-$dir.json" 2>/dev/null || true
    echo "  TCP $dir Mbit/s per second: $(mbits "$TMP/tcp-$dir.json")"
done
LOSS="$(ip netns exec "$NS_A" ping -q -s 1350 -c 50 -i 0.1 -W 1 "$TB" 2>/dev/null | grep -o '[0-9.]*% packet loss' || echo '100% packet loss')"
if [ "$LOSS" = "0% packet loss" ]; then pass "ping -s 1350 A->B: $LOSS"; else fail "ping -s 1350 A->B: $LOSS"; fi
grep -h "MTU black hole" "$TMP/yipA.log" "$TMP/yipB.log" | sed 's/^/  log: /' || true

if [ "$FAILED" -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "ALL PASSED"
