#!/usr/bin/env bash
# #527 money test: mesh members behind NAT learn and publish their public
# address without a rendezvous server, and two of them then tunnel directly.
# Usage: run-netns-nat-learn.sh <path-to-yipd-binary> <path-to-yip-ca-binary>
#
# Topology. One bridge (brNl0) in the root namespace plays the internet,
# 198.51.100.0/24 (public: a private address is never published).
#
#   C1 198.51.100.1 ─┐
#   C2 198.51.100.2 ─┤ brNl0
#   RA 198.51.100.11 ┤      RA: NAT router, 192.168.10.1 inside, MASQUERADE out
#   RB 198.51.100.12 ┘      RB: NAT router, 192.168.20.1 inside, MASQUERADE out
#   A  192.168.10.2 (behind RA)    B  192.168.20.2 (behind RB)
#
# C1 and C2 are public members and both are roots. A and B listen on a
# wildcard and their interfaces show only private addresses, so at start
# they publish nothing (#515). There is NO rendezvous server, so no relay:
# any A<->B tunnel is a direct one.
#
# Why four members, not three: an address is published only when two
# distinct peers report the same one. With a single public member, A can
# reach only it (B cannot reach A before A publishes), so A would never
# collect a second report. Two public members are the least that lets a
# NATed member learn its address.
#
# Flow:
#   1. A and B bootstrap to C1 (a root), then dial C2 (the second root) to
#      learn their address: C1 and C2 each report in their handshake
#      response the source they saw, RA's / RB's public address.
#   2. Both agree, so A publishes 198.51.100.11:443 (B 198.51.100.12:443)
#      in a re-signed record, logged as "publishing learned public address".
#   3. Gossip carries the records through C1/C2.
#   4. A pings B and B pings A at the same time. Linux MASQUERADE keeps the
#      source port (443) and only lets in replies to flows it has seen, so
#      the first Init each way is dropped at the far NAT; each side's own
#      outgoing Init opens its NAT for the other's retry (a simultaneous
#      open, as in hole punching, but with addresses from the records rather
#      than a rendezvous server).
#
# The routers drop unsolicited inbound packets in INPUT, as a home router's
# firewall does. Without that, the NAT type changes: a router that accepts
# B's early Init (to no listener) confirms a conntrack entry for it, which
# takes RA's public :443 toward RB's, and A's own flow to B is then given a
# random source port. A's packets reach RB from a port B's NAT has no flow
# for, and neither side gets through: such a NAT behaves like a symmetric
# one toward that peer, and needs the rendezvous relay.
#
# Asserts: (1) A and B each log the learned address, (2) both pings succeed,
# (3) the capture on the internet bridge holds yipd traffic straight between
# RA's and RB's public addresses in both directions: the tunnel is direct,
# and it used the published (learned) addresses.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-ca-binary>}"
YIPCA="${2:?Usage: $0 <yipd-binary> <yip-ca-binary>}"
TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-nat-learn-test.XXXXXX)"

BR="brNl0"
NS_C1="yipNlC1"; NS_C2="yipNlC2"
NS_RA="yipNlRA"; NS_RB="yipNlRB"
NS_A="yipNlA";   NS_B="yipNlB"

IP_C1="198.51.100.1"; IP_C2="198.51.100.2"
IP_RA="198.51.100.11"; IP_RB="198.51.100.12"
IP_RA_IN="192.168.10.1"; IP_A="192.168.10.2"
IP_RB_IN="192.168.20.1"; IP_B="192.168.20.2"
PORT="443"
TUN_DEV="yip0"
NETWORK_ID="dadedadedadedadedadedadedadedad7"

PID_C1=""; PID_C2=""; PID_A=""; PID_B=""; TCPDUMP_PID=""

cleanup() {
    echo "[cleanup] killing daemons and removing namespaces/bridge"
    [ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null || true
    for p in "$PID_A" "$PID_B" "$PID_C1" "$PID_C2"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    sleep 0.2
    for p in "$PID_A" "$PID_B" "$PID_C1" "$PID_C2"; do
        [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
    done
    for ns in "$NS_A" "$NS_B" "$NS_RA" "$NS_RB" "$NS_C1" "$NS_C2"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$BR" 2>/dev/null || true
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

for tool in tcpdump tshark iptables; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP $0: missing required tool $tool"
        exit 0
    fi
done

# ── 1. offline CA + per-node keys/certs + signed root set (C1, C2) ───────────
echo "[setup] minting CA"
CA_OUT="$("$YIPCA" genkey)"
CA_PRIV="$(echo "$CA_OUT" | grep '^ca_private=' | cut -d= -f2)"
CA_PUB="$(echo "$CA_OUT" | grep '^ca_public=' | cut -d= -f2)"

gen_node() {
    local gk sk
    gk="$("$YIPD" --genkey)"
    sk="$("$YIPCA" genkey)"
    echo "$(echo "$gk" | grep '^private=' | cut -d= -f2)" \
         "$(echo "$gk" | grep '^public=' | cut -d= -f2)" \
         "$(echo "$sk" | grep '^ca_private=' | cut -d= -f2)" \
         "$(echo "$sk" | grep '^ca_public=' | cut -d= -f2)" \
         "$(echo "$gk" | grep '^pq_public=' | cut -d= -f2)" \
         "$(echo "$gk" | grep '^local_pq_seed=' | cut -d= -f2)"
}
read -r PRIV_C1 PUB_C1 SIGNPRIV_C1 SIGNPUB_C1 PQ_C1 PQ_SEED_C1 <<<"$(gen_node)"
read -r PRIV_C2 PUB_C2 SIGNPRIV_C2 SIGNPUB_C2 PQ_C2 PQ_SEED_C2 <<<"$(gen_node)"
read -r PRIV_A PUB_A SIGNPRIV_A SIGNPUB_A PQ_A PQ_SEED_A <<<"$(gen_node)"
read -r PRIV_B PUB_B SIGNPRIV_B SIGNPUB_B PQ_B PQ_SEED_B <<<"$(gen_node)"

ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
ADDR_C1="$("$YIPD" --addr "$PUB_C1")"
ADDR_C2="$("$YIPD" --addr "$PUB_C2")"

sign_cert() {
    echo "$CA_PRIV" | "$YIPCA" sign-cert --member "$1" --member-sign "$2" \
        --network "$NETWORK_ID" --days 30 --pq-key "$3"
}
for n in C1 C2 A B; do
    pub="PUB_$n"; spub="SIGNPUB_$n"; pq="PQ_$n"
    sign_cert "${!pub}" "${!spub}" "${!pq}" > "$TMPDIR_TEST/cert$n.hex"
done

ROOTS_IN="$TMPDIR_TEST/roots.in"
# Each root with its ML-KEM key (#513): A and B reach C2 through the root
# set alone.
printf '%s %s:%s %s\n%s %s:%s %s\n' "$PUB_C1" "$IP_C1" "$PORT" "$PQ_C1" \
    "$PUB_C2" "$IP_C2" "$PORT" "$PQ_C2" > "$ROOTS_IN"
ROOTS_FILE="$TMPDIR_TEST/roots.hex"
echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$ROOTS_IN" --version 1 > "$ROOTS_FILE"

# ── 2. configs: C1/C2 listen on their public address, A/B on a wildcard ─────
write_cfg() {
    local n="$1" listen="$2"
    local priv="PRIV_$n" pub="PUB_$n" spriv="SIGNPRIV_$n" pqseed="PQ_SEED_$n"
    local file="$TMPDIR_TEST/yip$n.conf"
    cat > "$file" <<EOF
local_private=${!priv}
local_public=${!pub}
local_pq_seed=${!pqseed}
listen=${listen}
device=${TUN_DEV}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${!spriv}
network_id=${NETWORK_ID}
cert=$TMPDIR_TEST/cert$n.hex
roots=${ROOTS_FILE}
EOF
    if [ "$n" != "C1" ]; then
        {
            echo "peer_public=${PUB_C1}"
            echo "peer_endpoint=${IP_C1}:${PORT}"
            echo "pq_public_key=${PQ_C1}"
        } >> "$file"
    fi
    if [ -n "${OBF_PSK:-}" ]; then
        echo "obf_psk=${OBF_PSK}" >> "$file"
    fi
}
write_cfg C1 "${IP_C1}:${PORT}"
write_cfg C2 "${IP_C2}:${PORT}"
write_cfg A "0.0.0.0:${PORT}"
write_cfg B "0.0.0.0:${PORT}"

# ── 3. namespaces: the internet bridge, two NAT routers, four members ───────
echo "[setup] creating namespaces"
for ns in "$NS_C1" "$NS_C2" "$NS_RA" "$NS_RB" "$NS_A" "$NS_B"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ip link add "$BR" type bridge
ip link set "$BR" up

# `<ns> <host-side veth> <ns-side veth> <addr>`: a leg on the internet bridge.
internet_leg() {
    ip link add "$2" type veth peer name "$3"
    ip link set "$3" netns "$1"
    ip link set "$2" master "$BR"
    ip link set "$2" up
    ip netns exec "$1" ip addr add "$4/24" dev "$3"
    ip netns exec "$1" ip link set "$3" up
}
internet_leg "$NS_C1" vNlC1h vNlC1n "$IP_C1"
internet_leg "$NS_C2" vNlC2h vNlC2n "$IP_C2"
internet_leg "$NS_RA" vNlRAh vNlRAn "$IP_RA"
internet_leg "$NS_RB" vNlRBh vNlRBn "$IP_RB"

# `<router ns> <member ns> <router-side veth> <member-side veth> <router ip> <member ip> <wan veth>`
lan() {
    ip link add "$3" type veth peer name "$4"
    ip link set "$3" netns "$1"
    ip link set "$4" netns "$2"
    ip netns exec "$1" ip addr add "$5/24" dev "$3"
    ip netns exec "$1" ip link set "$3" up
    ip netns exec "$2" ip addr add "$6/24" dev "$4"
    ip netns exec "$2" ip link set "$4" up
    ip netns exec "$2" ip route add default via "$5"
    ip netns exec "$1" sysctl -q -w net.ipv4.ip_forward=1
    ip netns exec "$1" iptables -t nat -A POSTROUTING -o "$7" -j MASQUERADE
    # A home router's firewall: unsolicited packets from the internet are
    # dropped. This matters beyond realism: Linux confirms a conntrack entry
    # for an unsolicited packet it accepts, and that entry then holds the
    # router's public :443 toward the sender, so the member's own outgoing
    # flow to the same peer gets a random source port from MASQUERADE, and
    # the address the member published no longer matches (see the header).
    ip netns exec "$1" iptables -A INPUT -i "$7" -m conntrack --ctstate NEW -j DROP
}
lan "$NS_RA" "$NS_A" vNlAr vNlAm "$IP_RA_IN" "$IP_A" vNlRAn
lan "$NS_RB" "$NS_B" vNlBr vNlBm "$IP_RB_IN" "$IP_B" vNlRBn

PCAP="$TMPDIR_TEST/nat-learn.pcap"
tcpdump -i "$BR" -w "$PCAP" -U "udp and port $PORT" >"$TMPDIR_TEST/tcpdump.log" 2>&1 &
TCPDUMP_PID=$!
sleep 0.3

# ── 4. start the daemons ────────────────────────────────────────────────────
dump_logs() {
    for n in C1 C2 A B; do
        echo "=== $n log ==="
        cat "$TMPDIR_TEST/yip$n.log" || true
    done
}
start() {
    ip netns exec "$1" "$YIPD" "$TMPDIR_TEST/yip$2.conf" >"$TMPDIR_TEST/yip$2.log" 2>&1 &
    echo $!
}
PID_C1="$(start "$NS_C1" C1)"
PID_C2="$(start "$NS_C2" C2)"
PID_A="$(start "$NS_A" A)"
PID_B="$(start "$NS_B" B)"

alive() {
    for p in "$PID_C1" "$PID_C2" "$PID_A" "$PID_B"; do
        if ! kill -0 "$p" 2>/dev/null; then
            echo "[error] a daemon died"
            dump_logs
            exit 1
        fi
    done
}

echo "[wait] TUN devices"
for _ in $(seq 1 80); do
    up=0
    for ns in "$NS_C1" "$NS_C2" "$NS_A" "$NS_B"; do
        ip netns exec "$ns" ip link show "$TUN_DEV" >/dev/null 2>&1 && up=$((up + 1))
    done
    [ "$up" -eq 4 ] && break
    alive
    sleep 0.25
done
if [ "$up" -ne 4 ]; then
    echo "[FAIL] TUN devices did not come up"
    dump_logs
    exit 1
fi
for pair in "$NS_C1:$ADDR_C1" "$NS_C2:$ADDR_C2" "$NS_A:$ADDR_A" "$NS_B:$ADDR_B"; do
    ns="${pair%%:*}"; addr="${pair#*:}"
    ip netns exec "$ns" ip -6 addr add "${addr}/128" dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$ns" ip link set "$TUN_DEV" up
    ip netns exec "$ns" ip -6 route add fd00::/8 dev "$TUN_DEV" 2>/dev/null || true
done

# ── 5. A and B learn and publish their NAT address ──────────────────────────
for pair in "A:$IP_RA" "B:$IP_RB"; do
    n="${pair%%:*}"; want="${pair#*:}:${PORT}"
    echo "[wait] $n publishes $want"
    ok=0
    for _ in $(seq 1 120); do
        if grep -q "publishing learned public address ${want}" "$TMPDIR_TEST/yip$n.log"; then
            ok=1
            break
        fi
        alive
        sleep 0.5
    done
    if [ "$ok" -ne 1 ]; then
        echo "[FAIL] $n did not publish its learned NAT address $want"
        dump_logs
        exit 1
    fi
    echo "[PASS] $n learned and published $want"
done

# ── 6. A and B ping each other at the same time ─────────────────────────────
echo "[test] A <-> B pings (no rendezvous: the path can only be direct)"
set +e
ip netns exec "$NS_A" ping -6 -c 60 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 &
PING_AB=$!
ip netns exec "$NS_B" ping -6 -c 60 -i 0.5 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 &
PING_BA=$!
wait "$PING_AB"; ST_AB=$?
wait "$PING_BA"; ST_BA=$?
set -e
cat "$TMPDIR_TEST/pingAB.log" "$TMPDIR_TEST/pingBA.log"
if [ "$ST_AB" -ne 0 ] || [ "$ST_BA" -ne 0 ]; then
    echo "[FAIL] A<->B ping failed (A->B exit $ST_AB, B->A exit $ST_BA)"
    dump_logs
    exit 1
fi
echo "[PASS] A and B reach each other"

# ── 7. the capture shows the tunnel runs straight between the NATs ─────────
sleep 0.5
kill "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
TCPDUMP_PID=""
count() {
    tshark -r - -Y "ip.src == $1 && ip.dst == $2 && udp.srcport == $PORT && udp.dstport == $PORT" \
        -T fields -e frame.number < "$PCAP" | wc -l
}
AB="$(count "$IP_RA" "$IP_RB")"
BA="$(count "$IP_RB" "$IP_RA")"
echo "[check] datagrams RA->RB: $AB, RB->RA: $BA"
if [ "$AB" -lt 10 ] || [ "$BA" -lt 10 ]; then
    echo "[FAIL] expected direct traffic between ${IP_RA}:${PORT} and ${IP_RB}:${PORT} both ways"
    dump_logs
    exit 1
fi
echo "[PASS] A and B tunnel directly between their learned public addresses"
