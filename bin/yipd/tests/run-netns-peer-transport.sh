#!/usr/bin/env bash
# Per-peer transports (#565), end to end.
# Usage: run-netns-peer-transport.sh <path-to-yipd-binary>
#
# Three namespaces (A, B, C) on one bridge, one yipd each, each node listing
# the other two as [peer] blocks.
#
# 1. Mixed: A-B on raw UDP (no transport= key), A-C on QUIC (transport=quic
#    in both [peer] blocks). Both legs carry pings at once, and
#    `yipctl peers` shows "Direct UDP" for B and "QUIC" for C.
# 2. Live: A-B moves to QUIC, then to TLS, with `yipctl peer set-transport`
#    on both ends. After each move the tunnel carries pings again, status shows
#    the new transport on both ends, and the wire agrees:
#      - on TLS there is a TCP connection between A and B, and no UDP between
#        them at all;
#      - on QUIC there is no TCP connection, and tshark (when installed) reads
#        the UDP between them as QUIC.
#    A-C (QUIC) keeps working through all of it.
# 3. The other key order: A-C (where C has the smaller key, so C dials) moves
#    to TLS, and back to UDP.
# 4. Refusals: an unknown peer and an unknown transport are errors.
#
# Keys are drawn until PUB_A < PUB_B and PUB_C < PUB_A, so step 2 has A
# dialing and step 3 has the peer dialing: both connection roles are tested.
set -euo pipefail
export LC_ALL=C

YIPD="${1:?Usage: $0 <yipd-binary>}"
TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-ptrans.XXXXXX)"
ln -s "$YIPD" "$TMPDIR_TEST/yipctl"
YIPCTL="$TMPDIR_TEST/yipctl"

BR="brPtr0"
NS_A="yipPtrA"; NS_B="yipPtrB"; NS_C="yipPtrC"
VETH_A_H="vPtrA0"; VETH_A_N="vPtrA1"
VETH_B_H="vPtrB0"; VETH_B_N="vPtrB1"
VETH_C_H="vPtrC0"; VETH_C_N="vPtrC1"
IP_A="10.9.7.1"; IP_B="10.9.7.2"; IP_C="10.9.7.3"
PORT="443"
TUN_DEV="yip0"
PID_A=""; PID_B=""; PID_C=""
CAP_PID=""

cleanup() {
    echo "[cleanup] killing daemons and removing namespaces/bridge"
    if [ -n "$CAP_PID" ]; then
        kill "$CAP_PID" 2>/dev/null || true
        wait "$CAP_PID" 2>/dev/null || true
    fi
    for p in "$PID_A" "$PID_B" "$PID_C"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
    sleep 0.2
    for p in "$PID_A" "$PID_B" "$PID_C"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true; done
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip netns del "$NS_C" 2>/dev/null || true
    ip link del "$BR" 2>/dev/null || true
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

dump_logs() {
    for n in A B C; do
        echo "=== yip$n log ==="
        cat "$TMPDIR_TEST/yip$n.log" || true
    done
}

fail() {
    echo "[FAIL] $*"
    dump_logs
    exit 1
}

# ── 1. keys, with a fixed role order ──────────────────────────────────────────
genkey() { "$YIPD" --genkey; }
field() { echo "$1" | grep "^$2=" | cut -d= -f2; }
while true; do
    K_A="$(genkey)"; K_B="$(genkey)"; K_C="$(genkey)"
    PUB_A="$(field "$K_A" public)"; PUB_B="$(field "$K_B" public)"; PUB_C="$(field "$K_C" public)"
    if [[ "$PUB_A" < "$PUB_B" && "$PUB_C" < "$PUB_A" ]]; then
        break
    fi
done
PQ_A="$(field "$K_A" pq_public)"
PQ_B="$(field "$K_B" pq_public)"
PQ_C="$(field "$K_C" pq_public)"
ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
ADDR_C="$("$YIPD" --addr "$PUB_C")"

# ── 2. configs ────────────────────────────────────────────────────────────────
peer_block() { # pub pq ip [transport]
    printf '[peer]\npublic_key=%s\npq_public_key=%s\nendpoint=%s:%s\n' "$1" "$2" "$3" "$PORT"
    [ -n "${4:-}" ] && printf 'transport=%s\n' "$4"
    return 0
}
node_head() { # genkey-output pub ip name
    # B starts on raw UDP only, but must also support live transport
    # changes. All three nodes need the single-shard poll driver.
    printf 'shards=1\npipeline=off\nlocal_pq_seed=%s\n' "$(field "$1" local_pq_seed)"
    printf 'local_private=%s\nlocal_public=%s\nlisten=%s:%s\ndevice=%s\ndevice_kind=tun\ncontrol_socket=%s/%s.sock\n' \
        "$(field "$1" private)" "$2" "$3" "$PORT" "$TUN_DEV" "$TMPDIR_TEST" "$4"
}
{ node_head "$K_A" "$PUB_A" "$IP_A" a; peer_block "$PUB_B" "$PQ_B" "$IP_B"; peer_block "$PUB_C" "$PQ_C" "$IP_C" quic; } >"$TMPDIR_TEST/a.conf"
{ node_head "$K_B" "$PUB_B" "$IP_B" b; peer_block "$PUB_A" "$PQ_A" "$IP_A"; peer_block "$PUB_C" "$PQ_C" "$IP_C"; } >"$TMPDIR_TEST/b.conf"
{ node_head "$K_C" "$PUB_C" "$IP_C" c; peer_block "$PUB_A" "$PQ_A" "$IP_A" quic; peer_block "$PUB_B" "$PQ_B" "$IP_B"; } >"$TMPDIR_TEST/c.conf"
SOCK_A="$TMPDIR_TEST/a.sock"; SOCK_B="$TMPDIR_TEST/b.sock"; SOCK_C="$TMPDIR_TEST/c.sock"

# ── 3. namespaces on one bridge ───────────────────────────────────────────────
ip netns add "$NS_A"; ip netns add "$NS_B"; ip netns add "$NS_C"
ip link add "$BR" type bridge
ip link set "$BR" up
setup_leg() { # ns veth_host veth_ns ip
    ip link add "$2" type veth peer name "$3"
    ip link set "$3" netns "$1"
    ip link set "$2" master "$BR"
    ip link set "$2" up
    ip netns exec "$1" ip addr add "$4/24" dev "$3"
    ip netns exec "$1" ip link set "$3" up
    ip netns exec "$1" ip link set lo up
}
setup_leg "$NS_A" "$VETH_A_H" "$VETH_A_N" "$IP_A"
setup_leg "$NS_B" "$VETH_B_H" "$VETH_B_N" "$IP_B"
setup_leg "$NS_C" "$VETH_C_H" "$VETH_C_N" "$IP_C"

# ── 4. daemons ────────────────────────────────────────────────────────────────
ip netns exec "$NS_A" "$YIPD" "$TMPDIR_TEST/a.conf" >"$TMPDIR_TEST/yipA.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$TMPDIR_TEST/b.conf" >"$TMPDIR_TEST/yipB.log" 2>&1 &
PID_B=$!
ip netns exec "$NS_C" "$YIPD" "$TMPDIR_TEST/c.conf" >"$TMPDIR_TEST/yipC.log" 2>&1 &
PID_C=$!

for _ in $(seq 1 80); do
    up=0
    for ns in "$NS_A" "$NS_B" "$NS_C"; do
        ip netns exec "$ns" ip link show "$TUN_DEV" >/dev/null 2>&1 && up=$((up + 1))
    done
    [ -S "$SOCK_A" ] && [ -S "$SOCK_B" ] && [ -S "$SOCK_C" ] && [ "$up" -eq 3 ] && break
    for p in "$PID_A" "$PID_B" "$PID_C"; do
        kill -0 "$p" 2>/dev/null || fail "a daemon died at start-up"
    done
    sleep 0.25
done
[ -S "$SOCK_A" ] && [ -S "$SOCK_B" ] && [ -S "$SOCK_C" ] && [ "$up" -eq 3 ] \
    || fail "timed out waiting for all control sockets and TUN devices"

assign_mesh() { # ns addr
    ip netns exec "$1" ip -6 addr add "$2/128" dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$1" ip -6 route add fd00::/8 dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$1" ip link set "$TUN_DEV" up
}
assign_mesh "$NS_A" "$ADDR_A"; assign_mesh "$NS_B" "$ADDR_B"; assign_mesh "$NS_C" "$ADDR_C"
sleep 0.5

# ── helpers ───────────────────────────────────────────────────────────────────
# ping_ok <ns> <target> <leg>: warm up (handshakes), then 5 pings, 0% loss.
ping_ok() {
    local out status
    for _ in $(seq 1 15); do
        ip netns exec "$1" ping -6 -c 1 -W 1 "$2" >/dev/null 2>&1 && break
    done
    set +e
    out="$(ip netns exec "$1" ping -6 -c 5 -W 3 "$2" 2>&1)"
    status=$?
    set -e
    echo "$out" | tail -2
    if [ "$status" -ne 0 ] || ! echo "$out" | grep -q ' 0% packet loss'; then
        fail "$3: ping did not get 0% loss"
    fi
    echo "[PASS] $3"
}

# shown <sock> <ns> <peer-pub-hex>: the transport `yipctl peers` shows.
shown() {
    ip netns exec "$2" "$YIPCTL" peers -c "$1" --json | python3 -c '
import json, sys
want = bytes.fromhex(sys.argv[1])
for p in json.load(sys.stdin)["peers"]:
    if bytes(p["public_key"]) == want:
        print(p["transport"])
' "$3"
}

expect_shown() { # sock ns pub want leg
    local got
    got="$(shown "$1" "$2" "$3")"
    [ "$got" = "$4" ] || fail "$5: status shows '$got', want '$4'"
    echo "[PASS] $5: status shows $4"
}

set_transport() { # sock ns pub transport
    local out
    out="$(ip netns exec "$2" "$YIPCTL" peer set-transport "$3" "$4" -c "$1" 2>&1)" \
        || fail "set-transport $4 refused: $out"
    echo "[switch] $out"
}

# tcp_conns <ns> <peer-ip>: established TCP connections to/from the peer.
tcp_conns() {
    ip netns exec "$1" ss -Htn state established "( dst $2 or src $2 )" | wc -l
}

# start_capture <ns> <dev> <filter> <pcap> / stop_capture: tcpdump around
# a few pings. Use stdio so confined capture tools need no access to the
# private directory containing the node configs.
start_capture() {
    : >"$TMPDIR_TEST/tcpdump.log"
    ip netns exec "$1" tcpdump -i "$2" -U -w - "$3" >"$4" 2>>"$TMPDIR_TEST/tcpdump.log" &
    CAP_PID=$!
    for _ in $(seq 1 50); do
        kill -0 "$CAP_PID" 2>/dev/null || break
        grep -q 'listening on' "$TMPDIR_TEST/tcpdump.log" && return 0
        sleep 0.1
    done
    fail "tcpdump failed to start: $(cat "$TMPDIR_TEST/tcpdump.log")"
}
stop_capture() {
    kill "$CAP_PID" && wait "$CAP_PID" || fail "tcpdump failed: $(cat "$TMPDIR_TEST/tcpdump.log")"
    CAP_PID=""
}

# ── 5. mixed: A-B udp, A-C quic, at once ──────────────────────────────────────
ping_ok "$NS_A" "$ADDR_B" "mixed: A->B over udp"
ping_ok "$NS_A" "$ADDR_C" "mixed: A->C over quic"
ping_ok "$NS_B" "$ADDR_A" "mixed: B->A over udp"
ping_ok "$NS_C" "$ADDR_A" "mixed: C->A over quic"
expect_shown "$SOCK_A" "$NS_A" "$PUB_B" "Direct UDP" "mixed: A's B"
expect_shown "$SOCK_A" "$NS_A" "$PUB_C" "QUIC" "mixed: A's C"
expect_shown "$SOCK_C" "$NS_C" "$PUB_A" "QUIC" "mixed: C's A"

# ── 6. live: A-B udp -> quic -> tls (A dials) ─────────────────────────────────
# Include the QUIC handshake so tshark can identify short-header packets.
start_capture "$NS_B" "$VETH_B_N" "udp and host $IP_A" "$TMPDIR_TEST/quic.pcap"
set_transport "$SOCK_A" "$NS_A" "$PUB_B" quic
set_transport "$SOCK_B" "$NS_B" "$PUB_A" quic
ping_ok "$NS_A" "$ADDR_B" "live: A->B over quic"
ping_ok "$NS_B" "$ADDR_A" "live: B->A over quic"
stop_capture
expect_shown "$SOCK_A" "$NS_A" "$PUB_B" "QUIC" "live: A's B"
expect_shown "$SOCK_B" "$NS_B" "$PUB_A" "QUIC" "live: B's A"
[ "$(tcp_conns "$NS_A" "$IP_B")" -eq 0 ] || fail "live quic: a TCP connection between A and B"
if command -v tshark >/dev/null 2>&1; then
    n_quic="$(tshark -r - -Y quic -T fields -e frame.number <"$TMPDIR_TEST/quic.pcap" | wc -l)" \
        || fail "tshark could not read the QUIC capture"
    [ "$n_quic" -gt 0 ] || fail "live quic: tshark sees no QUIC between A and B"
    echo "[PASS] live quic: tshark reads $n_quic QUIC packets between A and B"
fi
ping_ok "$NS_A" "$ADDR_C" "live: A->C still over quic"

set_transport "$SOCK_A" "$NS_A" "$PUB_B" tls
set_transport "$SOCK_B" "$NS_B" "$PUB_A" tls
ping_ok "$NS_A" "$ADDR_B" "live: A->B over tls"
start_capture "$NS_B" "$VETH_B_N" "(udp or tcp) and host $IP_A" "$TMPDIR_TEST/tls.pcap"
ping_ok "$NS_A" "$ADDR_B" "live: A->B over tls (captured)"
ping_ok "$NS_B" "$ADDR_A" "live: B->A over tls"
stop_capture
expect_shown "$SOCK_A" "$NS_A" "$PUB_B" "TLS" "live: A's B"
expect_shown "$SOCK_B" "$NS_B" "$PUB_A" "TLS" "live: B's A"
[ "$(tcp_conns "$NS_A" "$IP_B")" -ge 1 ] || fail "live tls: no TCP connection between A and B"
n_tcp="$(tcpdump -nn -r - tcp <"$TMPDIR_TEST/tls.pcap" | wc -l)"
[ "$n_tcp" -gt 0 ] || fail "live tls: no TCP packets captured between A and B"
n_udp="$(tcpdump -nn -r - udp <"$TMPDIR_TEST/tls.pcap" | wc -l)"
[ "$n_udp" -eq 0 ] || fail "live tls: $n_udp UDP packets between A and B while on TLS"
echo "[PASS] live tls: TCP between A and B, no UDP"
ping_ok "$NS_A" "$ADDR_C" "live: A->C still over quic"
expect_shown "$SOCK_A" "$NS_A" "$PUB_C" "QUIC" "live: A's C"

# ── 7. the other role order: A-C quic -> tls -> udp (C dials) ─────────────────
set_transport "$SOCK_A" "$NS_A" "$PUB_C" tls
set_transport "$SOCK_C" "$NS_C" "$PUB_A" tls
ping_ok "$NS_C" "$ADDR_A" "role: C->A over tls"
ping_ok "$NS_A" "$ADDR_C" "role: A->C over tls"
expect_shown "$SOCK_A" "$NS_A" "$PUB_C" "TLS" "role: A's C"
set_transport "$SOCK_A" "$NS_A" "$PUB_C" udp
set_transport "$SOCK_C" "$NS_C" "$PUB_A" udp
ping_ok "$NS_A" "$ADDR_C" "role: A->C back on udp"
expect_shown "$SOCK_A" "$NS_A" "$PUB_C" "Direct UDP" "role: A's C"
ping_ok "$NS_A" "$ADDR_B" "role: A->B still over tls"

# ── 8. refusals ───────────────────────────────────────────────────────────────
UNKNOWN="$(printf '%064d' 7)"
if out="$(ip netns exec "$NS_A" "$YIPCTL" peer set-transport "$UNKNOWN" quic -c "$SOCK_A" 2>&1)"; then
    fail "set-transport for an unknown peer was acknowledged: $out"
fi
echo "$out" | grep -q "unknown peer" || fail "unknown peer: unexpected error: $out"
echo "[PASS] refusal: unknown peer"
if out="$(ip netns exec "$NS_A" "$YIPCTL" peer set-transport "$PUB_B" wireguard -c "$SOCK_A" 2>&1)"; then
    fail "set-transport to an unknown transport was acknowledged: $out"
fi
echo "$out" | grep -q "unknown transport" || fail "unknown transport: unexpected error: $out"
echo "[PASS] refusal: unknown transport"

for p in "$PID_A" "$PID_B" "$PID_C"; do
    kill -0 "$p" 2>/dev/null || fail "a daemon died during the test"
done
echo "[PASS] run-netns-peer-transport"
