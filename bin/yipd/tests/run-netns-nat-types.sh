#!/usr/bin/env bash
# #568: NAT classification against real NATs, and the direct path between a
# symmetric NAT and a port-restricted cone through port prediction.
# Usage: run-netns-nat-types.sh <yipd-binary> <yip-rendezvous-binary> [<yip-ca-binary>]
#
# Topology. One bridge (brNt0) in the root namespace plays the internet,
# 198.51.100.0/24.
#
#   T  198.51.100.1 + .2 ─┐   yip-rendezvous on 0.0.0.0:51821, with
#                         │   --nat-alt-port 51822 --nat-alt-ip 198.51.100.2
#   RA 198.51.100.11 ─────┤ brNt0   RA: NAT router, 192.168.10.1 inside
#   RB 198.51.100.12 ─────┘         RB: NAT router, 192.168.20.1 inside
#   A  192.168.10.2:443 (behind RA)     B  192.168.20.2:443 (behind RB)
#
# A and B are mesh members (CA-signed records) that know each other by key
# only: everything they learn about each other comes from the relay. Each
# router runs one NAT profile, in nftables (RFC 4787 terms):
#
#   full_cone           masquerade (keeps the port: endpoint-independent
#                       mapping) and every packet to :443 forwarded inside
#                       (endpoint-independent filtering)
#   address_restricted  masquerade; forwarded inside only from an IP the
#                       inside host has sent to (address-dependent filtering)
#   port_restricted     masquerade; only replies to flows the host opened
#                       (address-and-port-dependent filtering)
#   symmetric_seq       a new port per destination, one up each time: the
#                       relay's main address 20000 (registration), the
#                       peer's :443 20001 (its first handshake, sent before
#                       its NAT probes ran), then the mapping probes to the
#                       relay's other port, address and both 20002..20004
#   symmetric_seq_after the same, with the peer's flow made after the probes
#                       (probes 20001..20003, peer 20004): the order once a
#                       node has classified, which needs the ports past the
#                       last observation
#   symmetric_random    masquerade fully-random: a random port per flow
#
# Linux allocates SNAT ports from a random offset, so a sequential symmetric
# NAT is built from one SNAT rule per destination, numbered in that order.
# These are emulated NATs: a real NAT whose other flows take ports in
# between defeats prediction more often than these do, so the success count
# here is for them only. Every router drops new connections to itself from
# the internet, as a home router does.
#
# A's key is always the smaller one: on a glare the cone side (A) keeps its
# own handshake, so the direct runs must take the path where A moves its
# punch to the address B's Init came from. The script asserts that it did.
#
# Runs (each on fresh namespaces):
#   1. A full_cone, B address_restricted: both classified (provisionally:
#      the first run cannot rule out open flows); ping; neither side on the
#      relay.
#   2. A port_restricted, B symmetric_seq and then symmetric_seq_after,
#      NAT_RUNS times each: both classified; ping; the tunnel is direct (B's
#      ports predicted, relay-forwarded=0) and A moved its punch; the
#      success count is printed.
#   3. A port_restricted, B symmetric_seq_after, traffic from A only: B
#      learns of A from the relay (A's observations) and the tunnel is
#      direct.
#   4. The same as 2 with nat_port_prediction=false on A: the tunnel needs
#      the relay (the control: prediction is what made run 2 direct).
#   5. A symmetric_random, B port_restricted: A classified symmetric and not
#      predictable; the ping goes through the relay; `yipctl peers` says
#      "relay".
#  5b. As 5 with two shards on both nodes and a rekey every 8 s: 40 s of
#      pings both ways over the relay get at least 70 of 80 replies each.
#   6. A and B both symmetric_seq, traffic from A only: they go to the
#      relay at once.
#   7. A port_restricted, B symmetric_seq_after, A started 2 s before B and
#      traffic from B only: B looks A up, so A (the smaller key) is the node
#      looked up. It opens its NAT toward B and answers B's handshake (or
#      moves its punch to it), and the tunnel is direct.
#  7b. As 7, but B joins 15 s after A, when A has long given up on it for
#      the relay (after the 5 s punch window: the same state as after a
#      minute). B's lookup brings A its observations; A tries a direct path
#      again and the tunnel is direct (if A's relayed handshake crossed
#      B's lookup, B moves from that relayed session to the direct one, and
#      the relay carries at most 10 of its datagrams).
#  7c. The same with two port-restricted NATs: A, waiting, answers B's
#      handshake (logged), and the tunnel is direct.
#   8. A and B on one LAN behind one port-restricted NAT (no hairpin), each
#      advertising its LAN address, A started first, traffic from B only:
#      B's handshake reaches A from its LAN address (A logs that it
#      answered it), not
#      the public one the relay sees; A, looked up with the smaller key,
#      answers it and the tunnel is direct. Tried up to 3 times while that
#      handshake overtakes the relay's notice of the lookup.
#  8b. Same LAN without advertise=. Stop the relay once both members have
#      switched to a direct path and require traffic to continue.
#  8c. Same public address but separate LANs. Traffic stays on the relay.
#  8d. One member sets lan_discovery=false. Traffic stays on the relay.
#   9. The cost of the wait: A and B port_restricted, A started first with
#      its own traffic, everything B sends A directly dropped. A is looked
#      up, waits for B's handshake, which never arrives, and then starts its
#      own; the time between the two is printed (the wait is 1.5 s) and the
#      ping goes through the relay.
#
# Every ping run of 30 needs at least MIN_REPLIES (10) replies, and
# MIN_LAST_REPLIES (3) to its last 5 pings, so that a tunnel that stops
# working fails. Run 9, which drops B's packets on purpose, needs only the 10
# (of 60); 5b and the late-joiner matrix have their own minimums.
#
# In runs 2 and 3 the direct path comes from A moving its punch to B's
# handshake or, when B looked A up while A was idle, from A answering it.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-rendezvous-binary> [<yip-ca-binary>]}"
RDV="${2:?Usage: $0 <yipd-binary> <yip-rendezvous-binary> [<yip-ca-binary>]}"
[ -n "${3:-}" ] && YIPCA="$3"
NAT_RUNS="${NAT_RUNS:-2}"
# NAT_LATE_MATRIX=report runs only the late-joiner matrix and reports the
# path of each case (it also runs older yipd and relay binaries, for a
# control run); NAT_LATE_MATRIX=expect requires a direct path in each
# with or without membership, and a relay that answered and forwarded
# where it should work.
NAT_LATE_MATRIX="${NAT_LATE_MATRIX:-}"
# LATE_NO_MEMBERSHIP=1: in the matrix, nodes without membership (no CA, an
# unsigned relay) that know each other's public address as a configured
# endpoint. LATE_OBF=1: both nodes and the relay use obf_psk.
LATE_NO_MEMBERSHIP="${LATE_NO_MEMBERSHIP:-}"
LATE_OBF="${LATE_OBF:-}"
LATE_OBF_PSK=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
# LATE_RELAY_DOWN=1: the nodes have a rendezvous line, but no relay runs
# (down or unreachable). LATE_FIRST_MAX=<s>: with `expect`, a case also
# fails when its first reply took longer.
LATE_RELAY_DOWN="${LATE_RELAY_DOWN:-}"
LATE_FIRST_MAX="${LATE_FIRST_MAX:-}"
# LATE_NO_RELAY=1: the nodes get no rendezvous line (direct only).
# LATE_KEEP=<dir>: keep, per case, both logs, A's peers just before B
# starts, and a capture of B's UDP.
LATE_NO_RELAY="${LATE_NO_RELAY:-}"
LATE_KEEP="${LATE_KEEP:-}"

for tool in nft; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP $(basename "$0"): missing required tool $tool"
        exit 0
    fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-signed-rdv.sh
source "$SCRIPT_DIR/lib-signed-rdv.sh"

BR="brNt0"
NS_T="yipNtT"; NS_RA="yipNtRA"; NS_RB="yipNtRB"; NS_A="yipNtA"; NS_B="yipNtB"
IP_T1="198.51.100.1"; IP_T2="198.51.100.2"
IP_RA="198.51.100.11"; IP_RB="198.51.100.12"
IP_RA_IN="192.168.10.1"; IP_A="192.168.10.2"
IP_RB_IN="192.168.20.1"; IP_B="192.168.20.2"
PORT="443"; RDV_PORT="51821"; RDV_ALT_PORT="51822"
TUN_DEV="yip0"

TMPDIR_TEST=""
PID_RDV=""; PID_A=""; PID_B=""

teardown() {
    for p in "$PID_A" "$PID_B" "$PID_RDV"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    sleep 0.2
    for p in "$PID_A" "$PID_B" "$PID_RDV"; do
        [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
    done
    PID_RDV=""; PID_A=""; PID_B=""
    LAN=0; DROP_B_AT_RA=0; BEFORE_B=""; EXTRA_B=""; SHARDS=1; NODE_ENV=()
    # Delete the veths here: a deleted namespace is freed asynchronously,
    # and the next run would find its links still there.
    for l in vNtTh vNtRAh vNtRBh vNtAh vNtBh; do
        ip link del "$l" 2>/dev/null || true
    done
    for ns in "$NS_A" "$NS_B" "$NS_RA" "$NS_RB" "$NS_T"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$BR" 2>/dev/null || true
    for _ in $(seq 1 50); do
        ip link show "$BR" >/dev/null 2>&1 || ip link show vNtTh >/dev/null 2>&1 || break
        sleep 0.1
    done
}
cleanup() {
    teardown
    [ -n "$KEEP_DIR" ] && rm -rf "$KEEP_DIR"
}
KEEP_DIR="$(mktemp -d /tmp/yipd-netns-nat-types.XXXXXX)"
trap cleanup EXIT

# ── keys, certs and the signed root set (once) ───────────────────────────────
TMPDIR_TEST="$KEEP_DIR"
setup_signed_rdv
gen_node() {
    local gk
    gk="$("$YIPD" --genkey)"
    # The seed behind pq_public=, looked up by public key in write_cfg.
    echo "$gk" | sed -n 's/^local_pq_seed=//p' \
        >"$KEEP_DIR/seed.$(echo "$gk" | sed -n 's/^public=//p')"
    echo "$(echo "$gk" | grep '^private=' | cut -d= -f2)" \
         "$(echo "$gk" | grep '^public=' | cut -d= -f2)" \
         "$(echo "$gk" | grep '^pq_public=' | cut -d= -f2)"
}
read -r PRIV_A PUB_A PQ_A <<<"$(gen_node)"
read -r PRIV_B PUB_B PQ_B <<<"$(gen_node)"
# A gets the smaller key (byte order: the keys are lowercase hex).
if [[ "$(LC_ALL=C; [[ "$PUB_A" > "$PUB_B" ]] && echo swap)" == swap ]]; then
    read -r PRIV_A PUB_A PQ_A PRIV_B PUB_B PQ_B <<<"$PRIV_B $PUB_B $PQ_B $PRIV_A $PUB_A $PQ_A"
fi
# Exchange A's and B's keys (and so their key order).
swap_keys() {
    read -r PRIV_A PUB_A PQ_A PRIV_B PUB_B PQ_B <<<"$PRIV_B $PUB_B $PQ_B $PRIV_A $PUB_A $PQ_A"
    local t
    t="$ADDR_A"; ADDR_A="$ADDR_B"; ADDR_B="$t"
    t="$NODE_CFG_A"; NODE_CFG_A="$NODE_CFG_B"; NODE_CFG_B="$t"
}
ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
NODE_CFG_A="$(emit_signed_node_cfg "$PUB_A" "$PQ_A" "$KEEP_DIR/certA.hex")"
NODE_CFG_B="$(emit_signed_node_cfg "$PUB_B" "$PQ_B" "$KEEP_DIR/certB.hex")"
if [ -n "$LATE_NO_MEMBERSHIP" ]; then
    NODE_CFG_A="shards=1"; NODE_CFG_B="shards=1"
    RDV_SIGNED_ARGS=(--allow-unsigned)
fi

# `<name> <peer name>`: a veth pair with a MAC address of its own on each end.
# Links made in the root namespace are seen by udev, whose default
# MACAddressPolicy=persistent gives a link without a set address one derived
# from its name. Both routers' `wan` (and both LAN nodes' `hlan`) then had
# the same MAC on one bridge, which sent frames for one to the other. An
# address set at creation is left alone.
VETH_N=0
veth_pair() {
    VETH_N=$((VETH_N + 1))
    local hi=$((VETH_N / 256)) lo=$((VETH_N % 256))
    ip link add "$1" address "$(printf '02:59:50:00:%02x:%02x' "$hi" "$lo")" type veth \
        peer name "$2" address "$(printf '02:59:50:01:%02x:%02x' "$hi" "$lo")"
}

# `<ns> <host veth> <ns veth> <addr>...`: a leg on the internet bridge.
internet_leg() {
    local ns="$1" host="$2" inner="$3"
    shift 3
    veth_pair "$host" "$inner"
    ip link set "$inner" netns "$ns"
    ip link set "$host" master "$BR"
    ip link set "$host" up
    for a in "$@"; do
        ip netns exec "$ns" ip addr add "$a/24" dev "$inner"
    done
    ip netns exec "$ns" ip link set "$inner" up
}

# `<router ns> <host ns> <router ip> <host ip> <public ip> <profile> <peer router ip>`
nat_router() {
    local r="$1" h="$2" rin="$3" hin="$4" pub="$5" profile="$6" peer="$7"
    veth_pair lan hlan
    ip link set lan netns "$r"
    ip link set hlan netns "$h"
    ip netns exec "$r" ip addr add "$rin/24" dev lan
    ip netns exec "$r" ip link set lan up
    ip netns exec "$h" ip addr add "$hin/24" dev hlan
    ip netns exec "$h" ip link set hlan up
    ip netns exec "$h" ip route add default via "$rin"
    ip netns exec "$r" sysctl -q -w net.ipv4.ip_forward=1

    local snat pre="" mark=""
    case "$profile" in
        full_cone)
            snat='oifname "wan" masquerade'
            pre="iifname \"wan\" udp dport $PORT dnat to $hin:$PORT"
            ;;
        address_restricted)
            snat='oifname "wan" masquerade'
            mark="iifname \"lan\" ip saddr $hin udp sport $PORT update @contacted { ip daddr }"
            pre="iifname \"wan\" udp dport $PORT ip saddr @contacted dnat to $hin:$PORT"
            ;;
        port_restricted)
            snat='oifname "wan" masquerade'
            ;;
        symmetric_seq)
            snat="oifname \"wan\" ip daddr $IP_T1 udp dport $RDV_PORT snat to $pub:20000
                oifname \"wan\" ip daddr $peer udp dport $PORT snat to $pub:20001
                oifname \"wan\" ip daddr $IP_T1 udp dport $RDV_ALT_PORT snat to $pub:20002
                oifname \"wan\" ip daddr $IP_T2 udp dport $RDV_PORT snat to $pub:20003
                oifname \"wan\" ip daddr $IP_T2 udp dport $RDV_ALT_PORT snat to $pub:20004
                oifname \"wan\" masquerade random"
            ;;
        symmetric_seq_after)
            snat="oifname \"wan\" ip daddr $IP_T1 udp dport $RDV_PORT snat to $pub:20000
                oifname \"wan\" ip daddr $IP_T1 udp dport $RDV_ALT_PORT snat to $pub:20001
                oifname \"wan\" ip daddr $IP_T2 udp dport $RDV_PORT snat to $pub:20002
                oifname \"wan\" ip daddr $IP_T2 udp dport $RDV_ALT_PORT snat to $pub:20003
                oifname \"wan\" ip daddr $peer udp dport $PORT snat to $pub:20004
                oifname \"wan\" masquerade random"
            ;;
        symmetric_random)
            snat='oifname "wan" masquerade fully-random'
            ;;
        *) echo "unknown NAT profile $profile" >&2; exit 1 ;;
    esac
    ip netns exec "$r" nft -f - <<EOF
table ip yipnat {
    set contacted { type ipv4_addr; flags dynamic,timeout; timeout 2m; }
    chain track {
        type filter hook prerouting priority -150; policy accept;
        $mark
    }
    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
        $pre
    }
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        $snat
    }
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "wan" ct state new drop
    }
}
EOF
}

# Behind RA, a port-restricted NAT without hairpinning. LAN=2 puts B on
# another link (192.168.20.0/24) with no forwarding between the two LANs.
lan_router() {
    local r="$NS_RA" h rest hin port gateway
    ip netns exec "$r" ip link add lanbr type bridge
    ip netns exec "$r" ip addr add "$IP_RA_IN/24" dev lanbr
    ip netns exec "$r" ip link set lanbr up
    for pair in "$NS_A:$IP_A:lanA" "$NS_B:$IP_B_LAN:lanB"; do
        h="${pair%%:*}"
        rest="${pair#*:}"
        hin="${rest%%:*}"
        port="${rest#*:}"
        veth_pair "$port" hlan
        ip link set "$port" netns "$r"
        ip link set hlan netns "$h"
        gateway="$IP_RA_IN"
        if [ "$LAN" = 2 ] && [ "$h" = "$NS_B" ]; then
            hin="$IP_B"
            gateway="$IP_RB_IN"
            ip netns exec "$r" ip addr add "$gateway/24" dev "$port"
        else
            ip netns exec "$r" ip link set "$port" master lanbr
        fi
        ip netns exec "$r" ip link set "$port" up
        ip netns exec "$h" ip addr add "$hin/24" dev hlan
        ip netns exec "$h" ip link set hlan up
        ip netns exec "$h" ip route add default via "$gateway"
    done
    ip netns exec "$r" sysctl -q -w net.ipv4.ip_forward=1
    ip netns exec "$r" nft -f - <<NFT
table ip yipnat {
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "lanB" oifname "lanbr" drop
        iifname "lanbr" oifname "lanB" drop
    }
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" masquerade
    }
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "wan" ct state new drop
    }
}
NFT
}

# Knobs for one run, reset by `teardown`: LAN=1 puts A and B behind RA on
# one LAN; DROP_B_AT_RA=1 drops everything from B's public address at RA;
# BEFORE_B names a function run once A is up, before B starts (with a
# delay); EXTRA_B is an extra config line for B; SHARDS is both nodes'
# shard count; NODE_ENV is extra environment for both daemons.
LAN=0; DROP_B_AT_RA=0; BEFORE_B=""; EXTRA_B=""; SHARDS=1; NODE_ENV=()
IP_B_LAN="192.168.10.3"

# `<A profile> <B profile> <extra config line for A> [<seconds before B starts>]`
setup_run() {
    local pa="$1" pb="$2" extra_a="$3" delay_b="${4:-0}"
    TMPDIR_TEST="$(mktemp -d "$KEEP_DIR/run.XXXXXX")"
    for ns in "$NS_T" "$NS_RA" "$NS_RB" "$NS_A" "$NS_B"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done
    ip link add "$BR" type bridge
    ip link set "$BR" up
    internet_leg "$NS_T" vNtTh vNtTn "$IP_T1" "$IP_T2"
    # Datagrams to the relay's port, counted: what the relay carries.
    ip netns exec "$NS_T" nft -f - <<NFT
table ip yipcount {
    chain in {
        type filter hook input priority 0; policy accept;
        udp dport $RDV_PORT counter
    }
}
NFT
    if [ "$LAN" != 0 ]; then
        internet_leg "$NS_RA" vNtRAh wan "$IP_RA"
        lan_router
    else
        # Profile "none": the node itself has the public address.
        if [ "$pa" = none ]; then
            internet_leg "$NS_A" vNtAh wan "$IP_RA"
        else
            internet_leg "$NS_RA" vNtRAh wan "$IP_RA"
            nat_router "$NS_RA" "$NS_A" "$IP_RA_IN" "$IP_A" "$IP_RA" "$pa" "$IP_RB"
        fi
        if [ "$pb" = none ]; then
            internet_leg "$NS_B" vNtBh wan "$IP_RB"
        else
            internet_leg "$NS_RB" vNtRBh wan "$IP_RB"
            nat_router "$NS_RB" "$NS_B" "$IP_RB_IN" "$IP_B" "$IP_RB" "$pb" "$IP_RA"
        fi
    fi
    if [ "$DROP_B_AT_RA" = 1 ]; then
        ip netns exec "$NS_RA" nft add table ip yipdrop
        ip netns exec "$NS_RA" nft add chain ip yipdrop pre \
            '{ type filter hook prerouting priority -300; policy accept; }'
        ip netns exec "$NS_RA" nft add rule ip yipdrop pre iifname wan ip saddr "$IP_RB" drop
    fi

    write_cfg() {
        local n="$1" priv="$2" pub="$3" node_cfg="$4" peer_pub="$5" peer_pq="$6" extra="$7"
        node_cfg="${node_cfg/shards=1/shards=$SHARDS}"
        cat > "$TMPDIR_TEST/yip$n.conf" <<EOF
local_private=${priv}
local_public=${pub}
local_pq_seed=$(cat "$KEEP_DIR/seed.$pub")
listen=0.0.0.0:${PORT}
device=${TUN_DEV}
device_kind=tun
control_socket=${TMPDIR_TEST}/yip$n.sock
${node_cfg}
rendezvous=${IP_T1}:${RDV_PORT}
${extra}
[peer]
public_key=${peer_pub}
pq_public_key=${peer_pq}
EOF
    }
    write_cfg A "$PRIV_A" "$PUB_A" "$NODE_CFG_A" "$PUB_B" "$PQ_B" "$extra_a"
    write_cfg B "$PRIV_B" "$PUB_B" "$NODE_CFG_B" "$PUB_A" "$PQ_A" "$EXTRA_B"
    if [ -n "$LATE_NO_MEMBERSHIP" ]; then
        echo "endpoint=${IP_RB}:${PORT}" >>"$TMPDIR_TEST/yipA.conf"
        echo "endpoint=${IP_RA}:${PORT}" >>"$TMPDIR_TEST/yipB.conf"
    fi
    if [ -n "$LATE_OBF" ]; then
        for n in A B; do
            sed -i "/^\[peer\]/i obf_psk=$LATE_OBF_PSK" \
                "$TMPDIR_TEST/yip$n.conf"
        done
    fi
    if [ -n "$LATE_NO_RELAY" ]; then
        sed -i "/^rendezvous=/d" "$TMPDIR_TEST/yipA.conf" "$TMPDIR_TEST/yipB.conf"
    fi

    local nat_args=(--nat-alt-port "$RDV_ALT_PORT" --nat-alt-ip "$IP_T2")
    # An older relay (control run) has no NAT probe addresses.
    [ "$NAT_LATE_MATRIX" = report ] && nat_args=()
    [ -n "$LATE_OBF" ] && nat_args+=(--obf-psk "$LATE_OBF_PSK")
    if [ -n "$LATE_RELAY_DOWN" ]; then
        : >"$TMPDIR_TEST/rdv.log"
    else
        ip netns exec "$NS_T" "$RDV" "0.0.0.0:${RDV_PORT}" "${RDV_SIGNED_ARGS[@]}" \
            "${nat_args[@]}" >"$TMPDIR_TEST/rdv.log" 2>&1 &
        PID_RDV=$!
    fi
    sleep 0.3
    launch_node A "$NS_A"
    if [ "$delay_b" != 0 ]; then
        tun_up "$NS_A" "$ADDR_A"
        if [ -n "$BEFORE_B" ]; then "$BEFORE_B"; fi
        sleep "$delay_b"
        launch_node B "$NS_B"
    else
        launch_node B "$NS_B"
        tun_up "$NS_A" "$ADDR_A"
    fi
    tun_up "$NS_B" "$ADDR_B"
}

# `<A|B> <ns>`: start a node's yipd, each log line prefixed with the time.
launch_node() {
    local n="$1" ns="$2" log="$TMPDIR_TEST/yip$1.log" fifo="$TMPDIR_TEST/yip$1.fifo"
    mkfifo "$fifo"
    # $EPOCHREALTIME, not `date`: no process per line, so a busy log does
    # not fall behind and shift the times runs 6 and 9 measure.
    (while IFS= read -r l; do printf '%s %s\n' "${EPOCHREALTIME/,/.}" "$l"; done \
        <"$fifo" >"$log") &
    ip netns exec "$ns" env "${NODE_ENV[@]}" "$YIPD" "$TMPDIR_TEST/yip$n.conf" >"$fifo" 2>&1 &
    if [ "$n" = A ]; then PID_A=$!; else PID_B=$!; fi
}

# `<log> <text>`: the time of the first line of a node's log with `text`.
logged_at() {
    grep -F "$2" "$TMPDIR_TEST/$1.log" | head -1 | cut -d' ' -f1
}

# `<ns> <addr>`: wait for a node's TUN device and give it its address.
tun_up() {
    local ns="$1" addr="$2" up=no
    for _ in $(seq 1 80); do
        if ip netns exec "$ns" ip link show "$TUN_DEV" >/dev/null 2>&1; then
            up=yes
            break
        fi
        alive
        sleep 0.25
    done
    if [ "$up" != yes ]; then
        echo "[FAIL] TUN device did not come up in $ns"
        dump_logs
        exit 1
    fi
    ip netns exec "$ns" ip -6 addr add "${addr}/128" dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$ns" ip link set "$TUN_DEV" up
    ip netns exec "$ns" ip -6 route add fd00::/8 dev "$TUN_DEV" 2>/dev/null || true
}

dump_logs() {
    echo "=== peers A ==="; ctl "$NS_A" A peers --json 2>&1 || true
    echo "=== peers B ==="; ctl "$NS_B" B peers --json 2>&1 || true
    for f in rdv yipA yipB; do
        echo "=== $f log ==="
        cat "$TMPDIR_TEST/$f.log" || true
    done
}

alive() {
    for p in "$PID_RDV" "$PID_A" "$PID_B"; do
        [ -z "$p" ] && continue
        if ! kill -0 "$p" 2>/dev/null; then
            echo "[error] a daemon died"
            dump_logs
            exit 1
        fi
    done
}

# `<ns> <node> <subcommand...>`: yipctl against a node's control socket.
ctl() {
    local ns="$1" n="$2"
    shift 2
    ip netns exec "$ns" "$YIPD" "$@" -c "$TMPDIR_TEST/yip$n.sock"
}

# `<ns> <node> <nat_type> [predictable]`: wait for the node's classification
# and assert it.
expect_nat() {
    local ns="$1" n="$2" want="$3" pred="${4:-}" json=""
    for _ in $(seq 1 60); do
        json="$(ctl "$ns" "$n" nat --json 2>/dev/null || true)"
        echo "$json" | grep -q '"state": "done"' && break
        alive
        sleep 0.5
    done
    if ! echo "$json" | grep -q "\"nat_type\": \"$want\""; then
        echo "[FAIL] $n: expected NAT type $want, got:"
        echo "$json"
        dump_logs
        exit 1
    fi
    if [ -n "$pred" ] && ! echo "$json" | grep -q "\"predictable\": $pred"; then
        echo "[FAIL] $n: expected predictable=$pred, got:"
        echo "$json"
        dump_logs
        exit 1
    fi
    echo "[PASS] $n classified $want${pred:+ (predictable=$pred)}"
    ctl "$ns" "$n" nat | sed 's/^/    /'
}

# The replies a ping run must get out of 30 (one every 0.5 s): the first
# wait for the tunnel (up to about 8 s through the relay), the rest must
# arrive. One reply is not a working tunnel.
MIN_REPLIES=10
MIN_LAST_REPLIES=3

# `<log>`: the replies a ping log counts.
replies() {
    local n
    n="$(grep -oE '[0-9]+ received' "$1" | cut -d' ' -f1)"
    echo "${n:-0}"
}

# `<log> <min>`: whether a ping log has at least `min` replies; says so
# when not.
enough_replies() {
    local got
    got="$(replies "$1")"
    [ "$got" -ge "$2" ] && return 0
    echo "[check] $(basename "$1" .log): $got replies, at least $2 needed"
    return 1
}

# `<log> <sent>`: how many of the last 5 of `sent` pings got a reply.
last_replies() {
    awk -v first="$(($2 - 4))" '
        / bytes from / && match($0, /icmp_seq=[0-9]+/) {
            n = substr($0, RSTART + 9, RLENGTH - 9) + 0
            if (n >= first && !(n in seen)) { seen[n]; got++ }
        }
        END { print got + 0 }' "$1"
}

# `<log>`: whether a run of 30 pings has at least MIN_REPLIES replies and the
# tunnel still worked at its end; says so when not.
ping_run_ok() {
    enough_replies "$1" "$MIN_REPLIES" || return 1
    local got
    got="$(last_replies "$1" 30)"
    [ "$got" -ge "$MIN_LAST_REPLIES" ] && return 0
    echo "[check] $(basename "$1" .log): $got replies to the last 5 pings, at least $MIN_LAST_REPLIES needed"
    return 1
}

# Ping B from A and A from B at once; 0 when both runs are `ping_run_ok`.
ping_both() {
    ip netns exec "$NS_A" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 &
    local p1=$!
    ip netns exec "$NS_B" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 &
    local p2=$!
    wait "$p1" || true
    wait "$p2" || true
    local ok=0
    ping_run_ok "$TMPDIR_TEST/pingAB.log" || ok=1
    ping_run_ok "$TMPDIR_TEST/pingBA.log" || ok=1
    return "$ok"
}

# Ping B from A only; 0 when the run is `ping_run_ok`.
ping_from_a() {
    ip netns exec "$NS_A" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 || true
    ping_run_ok "$TMPDIR_TEST/pingAB.log"
}

# Ping A from B only; 0 when the run is `ping_run_ok`.
ping_from_b() {
    ip netns exec "$NS_B" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 || true
    ping_run_ok "$TMPDIR_TEST/pingBA.log"
}

# `<log> <text>`: whether a node's log has a line.
logged() {
    grep -qF "$2" "$TMPDIR_TEST/$1.log"
}

# The relay's count of datagrams it forwarded. It logs the count every 5 s
# (its sweep), not on exit: wait for one more count line than there is now,
# so the count covers everything up to this call, then stop the relay. Fails
# when no new line comes within 12 s: the last count would be an old one.
relay_forwarded() {
    local n0 i new=no
    n0="$(grep -c 'relay-forwarded=' "$TMPDIR_TEST/rdv.log" || true)"
    for i in $(seq 1 120); do
        [ "$(grep -c 'relay-forwarded=' "$TMPDIR_TEST/rdv.log" || true)" -gt "${n0:-0}" ] && new=yes && break
        sleep 0.1
    done
    if [ "$new" != yes ]; then
        echo "[FAIL] the relay logged no new count within 12 s" >&2
        return 1
    fi
    kill "$PID_RDV" 2>/dev/null || true
    wait "$PID_RDV" 2>/dev/null || true
    PID_RDV=""
    grep -oE 'relay-forwarded=[0-9]+' "$TMPDIR_TEST/rdv.log" | tail -1 | cut -d= -f2
}

# `<ns> <node>`: the path of the node's one peer in `yipctl peers --json`.
peer_path() {
    ctl "$1" "$2" peers --json | grep -oE '"path": "[a-z]+"' | head -1 | cut -d'"' -f4
}

# Datagrams the relay received so far.
relay_pkts() {
    ip netns exec "$NS_T" nft list chain ip yipcount in | grep -oE 'packets [0-9]+' | head -1 | cut -d' ' -f2
}

# ── late-joiner matrix ──────────────────────────────────────────────────────
# B joins 15 s after A, when A has long given up on it for the relay, for
# each NAT profile on both sides and both key orders. After a first ping
# (the tunnel is up), 40 pings from B, of which at least 36 must be
# answered ("lossy" otherwise): the path is "relay" when the relay received
# at least 40 more datagrams meanwhile (keepalives and registrations are far
# fewer), "direct" otherwise.
if [ -n "$NAT_LATE_MATRIX" ]; then
    # Which binaries ran, so a report can be matched to its build.
    echo "[late] yipd sha256 $(sha256sum "$YIPD" | cut -d' ' -f1), yip-rendezvous sha256 $(sha256sum "$RDV" | cut -d' ' -f1)"
    mem=yes; obf=no
    [ -n "$LATE_NO_MEMBERSHIP" ] && mem="none (configured endpoints)"
    [ -n "$LATE_OBF" ] && obf=yes
    relay=yes; [ -n "$LATE_NO_RELAY" ] && relay=none; [ -n "$LATE_RELAY_DOWN" ] && relay=down
    echo "[late] membership: $mem, obf_psk: $obf, relay: $relay"
    late_watch() {
        # LATE_PING_A=1: A sends to B as soon as it is up, so its handshake
        # is under way when B starts.
        if [ -n "${LATE_PING_A:-}" ]; then
            ip netns exec "$NS_A" ping -6 -c 1 -W 1 "$ADDR_B" >/dev/null 2>&1 &
        fi
        (
            sleep 14.5
            ip netns exec "$NS_B" timeout 300 tcpdump -U -n -i any -w "$LATE_KEEP/$case_id-B.pcap" udp \
                >/dev/null 2>&1 &
            echo $! >"$LATE_KEEP/$case_id.tcpdump"
            echo "$(date +%s.%N) A path just before B starts: $(peer_path "$NS_A" A)" >"$LATE_KEEP/$case_id.atB"
            ctl "$NS_A" A peers --json >>"$LATE_KEEP/$case_id.atB" 2>&1
        ) &
    }
    late_fail=0
    for profile in ${LATE_PROFILES:-none full_cone address_restricted port_restricted}; do
        for order in A_smaller A_larger; do
            [ "$order" = A_larger ] && swap_keys
            case_id="$profile-$order"
            if [ -n "$LATE_KEEP" ]; then mkdir -p "$LATE_KEEP"; BEFORE_B=late_watch; fi
            setup_run "$profile" "$profile" "" 15
            t0="${EPOCHREALTIME/,/.}"
            [ -n "$LATE_KEEP" ] && echo "$t0 B's TUN up" >>"$LATE_KEEP/$case_id.atB"
            if ! ip netns exec "$NS_B" ping -6 -c 1 -w 120 "$ADDR_A" >/dev/null 2>&1; then
                path=none
                echo "[late] no reply within 120 s of B's start"
            else
                first="$(awk -v a="$t0" -v b="${EPOCHREALTIME/,/.}" 'BEGIN { printf "%.1f", b - a }')"
                echo "[late] first reply $first s after B's TUN was up"
                before="$(relay_pkts)"
                ip netns exec "$NS_B" ping -6 -c 40 -i 0.1 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 || true
                after="$(relay_pkts)"
                got="$(replies "$TMPDIR_TEST/pingBA.log")"
                if [ "$got" -lt 36 ]; then
                    path=lossy
                elif [ $((after - before)) -ge 40 ]; then
                    path=relay
                else
                    path=direct
                fi
                echo "[late] replies to 40 pings: $got, relay datagrams meanwhile: $((after - before))"
            fi
            echo "[late] $profile, $order: $path"
            # A relay that should work must have answered (the nodes'
            # NAT probes) and, on a relayed path, forwarded: otherwise the
            # case did not test what it claims (e.g. a relay without the
            # obf key). An older relay (report) answers no probes.
            relay_bad=""
            if [ "$relay" = yes ] && [ "$NAT_LATE_MATRIX" != report ]; then
                for f in yipA yipB; do
                    grep -qF "yipd: NAT: " "$TMPDIR_TEST/$f.log" || relay_bad="$relay_bad $f:no-NAT-answer"
                done
            fi
            # The relay prints its count every few seconds: on a relayed
            # path, wait up to 12 s for a count that includes the pings.
            fwd=0
            for _ in $(seq 1 48); do
                fwd="$(grep -oE 'relay-forwarded=[0-9]+' "$TMPDIR_TEST/rdv.log" | tail -1 | cut -d= -f2 || true)"
                { [ "$path" != relay ] || [ "${fwd:-0}" -gt 0 ]; } && break
                sleep 0.25
            done
            [ "$path" = relay ] && [ "${fwd:-0}" -eq 0 ] && relay_bad="$relay_bad relay-forwarded=0"
            if [ -n "$relay_bad" ]; then
                echo "[late] the relay did not work:$relay_bad"
                [ "$NAT_LATE_MATRIX" = expect ] && late_fail=1
            fi
            if [ -n "$LATE_FIRST_MAX" ] && [ "$path" != none ] \
                && awk -v f="$first" -v m="$LATE_FIRST_MAX" 'BEGIN { exit !(f > m) }'; then
                echo "[late] first reply after $first s, more than $LATE_FIRST_MAX s"
                [ "$NAT_LATE_MATRIX" = expect ] && late_fail=1
            fi
            if [ "$path" != direct ]; then
                for f in yipA yipB; do
                    echo "[late] --- $f.conf: $(awk -F= 'NF > 1 { printf "%s(%d) ", $1, length($2) }' "$TMPDIR_TEST/$f.conf")"
                    echo "[late] --- $f ($(grep -c . "$TMPDIR_TEST/$f.log") lines; repeated lines once)"
                    awk '{ $1 = ""; if (!seen[$0]++) print }' "$TMPDIR_TEST/$f.log" | head -n 40 | sed 's/^/[late]  /' || true
                done
                [ "$NAT_LATE_MATRIX" = expect ] && late_fail=1
            fi
            if [ -n "$LATE_KEEP" ]; then
                cp "$TMPDIR_TEST/yipA.log" "$LATE_KEEP/$case_id-A.log"
                cp "$TMPDIR_TEST/yipB.log" "$LATE_KEEP/$case_id-B.log"
                kill "$(cat "$LATE_KEEP/$case_id.tcpdump")" 2>/dev/null || true
            fi
            teardown
            [ "$order" = A_larger ] && swap_keys
        done
    done
    [ "$late_fail" = 0 ] || { echo "[FAIL] a late joiner did not get a direct path"; exit 1; }
    echo "[PASS] late-joiner matrix done"
    exit 0
fi

# #600. No endpoint hints in the directory. A direct upgrade must survive
# loss of the relay. A disabled or off-link trial must leave it usable.
lan_discovery() {
    local name="$1" layout="$2" extra="$3" expected="$4" a b forwarded
    echo "[run $name] one public IP, LAN=$layout, ${extra:-defaults}"
    LAN="$layout"
    setup_run port_restricted port_restricted "$extra" 2
    ping_from_b || { echo "[FAIL] ping from B"; dump_logs; exit 1; }
    a="$(peer_path "$NS_A" A)"
    b="$(peer_path "$NS_B" B)"
    echo "[check] path A: $a, path B: $b"
    if [ "$expected" = direct ]; then
        if [[ "$a" != direct && "$a" != punched ]] || [[ "$b" != direct && "$b" != punched ]]; then
            echo "[FAIL] default LAN discovery did not upgrade both paths"
            dump_logs
            exit 1
        fi
        # Confirm the initial relayed session and stop the relay before
        # testing the path in reverse.
        forwarded="$(relay_forwarded)" || { dump_logs; exit 1; }
        if [ "${forwarded:-0}" -eq 0 ]; then
            echo "[FAIL] no initial relayed traffic"
            dump_logs
            exit 1
        fi
    elif [ "$a" != relay ] || [ "$b" != relay ]; then
        echo "[FAIL] expected relay fallback"
        dump_logs
        exit 1
    fi
    ip netns exec "$NS_A" ping -6 -c 5 -i 0.2 -W 1 -w 5 "$ADDR_B" >/dev/null || {
        echo "[FAIL] $expected path from A did not carry traffic"; dump_logs; exit 1;
    }
    echo "[PASS] $expected path carried traffic"
    teardown
}

lan_cases() {
    lan_discovery 8b 1 "" direct
    lan_discovery 8c 2 "" relay
    lan_discovery 8d 1 lan_discovery=false relay
}

if [ -n "${NAT_LAN_ONLY:-}" ]; then
    lan_cases
    exit 0
fi

# ── run 1: full cone and address-restricted cone ────────────────────────────
echo "[run 1] A full_cone, B address_restricted"
setup_run full_cone address_restricted ""
expect_nat "$NS_A" A full_cone
expect_nat "$NS_B" B address_restricted
ping_both || { echo "[FAIL] ping"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
path_b="$(peer_path "$NS_B" B)"
echo "[check] path A: $path_a, path B: $path_b"
if [ "$path_a" = relay ] || [ "$path_b" = relay ]; then
    echo "[FAIL] two cones went through the relay"
    dump_logs
    exit 1
fi
echo "[PASS] A and B reach each other directly"
teardown

# ── run 2: port-restricted cone and a predictable symmetric NAT ─────────────
direct=0; total=0
for profile in symmetric_seq symmetric_seq_after; do
    for i in $(seq 1 "$NAT_RUNS"); do
        total=$((total + 1))
        echo "[run 2.$profile.$i] A port_restricted, B $profile (port prediction)"
        setup_run port_restricted "$profile" ""
        expect_nat "$NS_A" A port_restricted
        expect_nat "$NS_B" B symmetric true
        if ! ping_both; then
            echo "[FAIL] ping"
            dump_logs
            exit 1
        fi
        path_a="$(peer_path "$NS_A" A)"
        path_b="$(peer_path "$NS_B" B)"
        fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
        moved=no
        logged yipA "punching there" && moved=yes
        looked=no
        logged yipA "a member looked this node up" && looked=yes
        echo "[check] path A: $path_a, path B: $path_b, relay-forwarded=${fwd:-0}, A moved its punch: $moved, A was looked up: $looked"
        if [ "${fwd:-0}" -eq 0 ] && [ "$path_a" != relay ] && [ "$path_b" != relay ] \
            && { [ "$moved" = yes ] || [ "$looked" = yes ]; }; then
            direct=$((direct + 1))
        else
            echo "[info] run $profile.$i was not direct (through a moved punch or an answer)"
            dump_logs
        fi
        teardown
    done
done
echo "[result] symmetric <-> port-restricted (emulated NATs): direct in $direct of $total runs"
if [ "$direct" -ne "$total" ]; then
    echo "[FAIL] port prediction did not give a direct path every time"
    exit 1
fi
echo "[PASS] port prediction gives a direct path"

# ── run 3: traffic from the cone side only ──────────────────────────────────
echo "[run 3] A port_restricted, B symmetric_seq_after, ping from A only"
setup_run port_restricted symmetric_seq_after ""
expect_nat "$NS_A" A port_restricted
expect_nat "$NS_B" B symmetric true
ping_from_a || { echo "[FAIL] ping from A"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
echo "[check] path A: $path_a, relay-forwarded=${fwd:-0}"
if [ "${fwd:-0}" -ne 0 ] || [ "$path_a" = relay ]; then
    echo "[FAIL] one-sided traffic did not get a direct path"
    dump_logs
    exit 1
fi
echo "[PASS] one-sided traffic gets a direct path"
teardown

# ── run 4: the control, without prediction ──────────────────────────────────
echo "[run 4] A port_restricted (nat_port_prediction=false), B symmetric_seq"
setup_run port_restricted symmetric_seq "nat_port_prediction=false"
expect_nat "$NS_B" B symmetric true
ping_both || { echo "[FAIL] ping through the relay"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
echo "[check] path A: $path_a, relay-forwarded=${fwd:-0}"
if [ "$path_a" != relay ] || [ "${fwd:-0}" -eq 0 ]; then
    echo "[FAIL] without prediction the tunnel must need the relay"
    dump_logs
    exit 1
fi
echo "[PASS] without prediction the tunnel goes through the relay"
teardown

# ── run 5: an unpredictable symmetric NAT falls back to the relay ───────────
echo "[run 5] A symmetric_random, B port_restricted"
setup_run symmetric_random port_restricted ""
expect_nat "$NS_A" A symmetric false
expect_nat "$NS_B" B port_restricted
ping_both || { echo "[FAIL] ping through the relay"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
echo "[check] path A: $path_a"
if [ "$path_a" != relay ]; then
    echo "[FAIL] expected the relay path, got $path_a"
    dump_logs
    exit 1
fi
if ctl "$NS_A" A peers | grep -qi derp; then
    echo "[FAIL] yipctl peers mentions DERP"
    exit 1
fi
echo "[PASS] an unpredictable symmetric NAT uses the relay, shown as \"relay\""
teardown

# ── run 5b: two shards over the relay, through rekeys ───────────────────────
echo "[run 5b] as 5, two shards on both nodes, a rekey every 8 s, 40 s of pings both ways"
SHARDS=2; NODE_ENV=(YIP_REKEY_INTERVAL_MS=8000)
setup_run symmetric_random port_restricted ""
expect_nat "$NS_A" A symmetric false
set +e
ip netns exec "$NS_A" ping -6 -c 80 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 &
p1=$!
ip netns exec "$NS_B" ping -6 -c 80 -i 0.5 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 &
p2=$!
wait "$p1"; wait "$p2"
set -e
got_ab="$(grep -oE '[0-9]+ received' "$TMPDIR_TEST/pingAB.log" | cut -d' ' -f1)"
got_ba="$(grep -oE '[0-9]+ received' "$TMPDIR_TEST/pingBA.log" | cut -d' ' -f1)"
path_a="$(peer_path "$NS_A" A)"
echo "[check] path A: $path_a, replies A->B ${got_ab:-0}/80, B->A ${got_ba:-0}/80"
# The first replies wait for the tunnel: at least 70 of 80 replies each
# way, across the rekeys.
if [ "$path_a" != relay ] || [ "${got_ab:-0}" -lt 70 ] || [ "${got_ba:-0}" -lt 70 ]; then
    echo "[FAIL] two shards over the relay lost traffic across rekeys"
    dump_logs
    exit 1
fi
echo "[PASS] two shards over the relay keep working through rekeys"
teardown

# ── run 6: two symmetric NATs go to the relay at once ───────────────────────
echo "[run 6] A symmetric_seq, B symmetric_seq, ping from A only"
setup_run symmetric_seq symmetric_seq ""
expect_nat "$NS_A" A symmetric true
expect_nat "$NS_B" B symmetric true
ping_from_a || { echo "[FAIL] ping through the relay"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
echo "[check] path A: $path_a"
if [ "$path_a" != relay ]; then
    echo "[FAIL] expected the relay path, got $path_a"
    dump_logs
    exit 1
fi
# Both decide once both have classified (each needs the other's
# observations), well inside the 5 s punch window.
t_ca="$(logged_at yipA "NAT: symmetric")"
t_cb="$(logged_at yipB "NAT: symmetric")"
t_ra="$(logged_at yipA "using the relay at once")"
t_rb="$(logged_at yipB "using the relay at once")"
if [ -z "$t_ra" ] || [ -z "$t_rb" ]; then
    echo "[FAIL] not both nodes went to the relay at once (A: ${t_ra:-no}, B: ${t_rb:-no})"
    dump_logs
    exit 1
fi
read -r d_a d_b <<<"$(awk -v ca="$t_ca" -v cb="$t_cb" -v ra="$t_ra" -v rb="$t_rb" \
    'BEGIN { c = (ca > cb) ? ca : cb; printf "%.2f %.2f", ra - c, rb - c }')"
echo "[result] relay at once, after both classified: A ${d_a} s, B ${d_b} s"
if ! awk -v a="$d_a" -v b="$d_b" 'BEGIN { exit !(a <= 3 && b <= 3) }'; then
    echo "[FAIL] the relay decision took longer than 3 s"
    dump_logs
    exit 1
fi
echo "[PASS] two symmetric NATs use the relay at once"
teardown

# ── run 7: the node looked up has the smaller key ───────────────────────────
echo "[run 7] A port_restricted (started first), B symmetric_seq_after, ping from B only"
setup_run port_restricted symmetric_seq_after "" 2
expect_nat "$NS_A" A port_restricted
expect_nat "$NS_B" B symmetric true
ping_from_b || { echo "[FAIL] ping from B"; dump_logs; exit 1; }
path_b="$(peer_path "$NS_B" B)"
fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
looked=no; answered=no; moved=no
logged yipA "a member looked this node up" && looked=yes
logged yipA "answered the handshake of the member that looked this node up" && answered=yes
logged yipA "punching there" && moved=yes
echo "[check] path B: $path_b, relay-forwarded=${fwd:-0}, A was looked up: $looked, A answered while waiting: $answered, A moved its punch: $moved"
# B (symmetric) has not classified when it first looks A up, so A cannot
# predict B's port within the wait; A then reaches B by moving its punch
# once B's observations arrive. Either way A must have taken B's handshake.
if [ "$answered" != yes ] && [ "$moved" != yes ]; then
    echo "[FAIL] A neither answered nor moved its punch to B's handshake"
    dump_logs
    exit 1
fi
if [ "$looked" != yes ]; then
    echo "[FAIL] A was never the node looked up"
    dump_logs
    exit 1
fi
if [ "${fwd:-0}" -ne 0 ] || [ "$path_b" = relay ]; then
    echo "[FAIL] the node looked up, with the smaller key, did not get a direct path"
    dump_logs
    exit 1
fi
echo "[PASS] the node looked up takes the looker's handshake and the tunnel is direct"
teardown

# ── runs 7b and 7c: a peer that comes online later ─────────────────────────
# Two join delays each, apart by less than A's 1 s handshake retry, so B
# registers at another point of it (A's relayed handshake may cross B's
# lookup).
for variant in "7b symmetric_seq_after 15" "7b symmetric_seq_after 15.4" \
    "7c port_restricted 15.2" "7c port_restricted 15.6"; do
    read -r name pb delay <<<"$variant"
    echo "[run $name] A port_restricted, B $pb joining ${delay} s later, ping from B only"
    setup_run port_restricted "$pb" "" "$delay"
    ping_from_b || { echo "[FAIL] ping from B"; dump_logs; exit 1; }
    path_b="$(peer_path "$NS_B" B)"
    fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
    again=no; answered=no; crossed=no
    # A tried a direct path again, or (A's relayed handshake crossed B's
    # lookup) B moved from the relayed session to the direct one — or B's
    # boot-floor gate refused A's crossing relayed Init (2 fragments) before
    # the direct punch took over: then the relay carried a few datagrams.
    logged yipA "trying a direct path again" && again=yes
    logged yipB "answered on the direct path: moved to it" && again=yes && crossed=yes
    logged yipB "stale/replayed Init refused" && crossed=yes
    fwd_max=0
    [ "$crossed" = yes ] && fwd_max=10
    logged yipA "answered the handshake of the member that looked this node up" && answered=yes
    echo "[check] path B: $path_b, relay-forwarded=${fwd:-0} (at most $fwd_max), A tried direct again: $again, A answered while waiting: $answered"
    if [ "$again" != yes ] || [ "${fwd:-0}" -gt "$fwd_max" ] || [ "$path_b" = relay ]; then
        echo "[FAIL] a peer that came online later did not get a direct path"
        dump_logs
        exit 1
    fi
    if [ "$name" = 7c ] && [ "$answered" != yes ]; then
        echo "[FAIL] A did not answer B's handshake while waiting"
        dump_logs
        exit 1
    fi
    echo "[PASS] a peer that came online later gets a direct path"
    teardown
done

# ── run 8: one LAN behind one NAT ───────────────────────────────────────────
echo "[run 8] A and B on one LAN behind a port-restricted NAT, A started first, ping from B only"
# Both publish their LAN address (the router does not hairpin): B dials A's,
# and its handshake comes from B's LAN address, not the public one the relay
# sees. That handshake does not pass the relay or the NAT, so it can overtake
# the relay's notice to A that B looked it up. A then answers without having
# waited: the path must be direct all the same, and the run is repeated.
for try in 1 2 3; do
    LAN=1; EXTRA_B="advertise=$IP_B_LAN:$PORT"
    setup_run port_restricted port_restricted "advertise=$IP_A:$PORT" 2
    ping_from_b || { echo "[FAIL] ping from B"; dump_logs; exit 1; }
    path_b="$(peer_path "$NS_B" B)"
    fwd="$(relay_forwarded)" || { dump_logs; exit 1; }
    looked=no
    logged yipA "a member looked this node up" && looked=yes
    answered=no
    logged yipA "answered the handshake of the member that looked this node up" && answered=yes
    echo "[check] path B: $path_b, relay-forwarded=${fwd:-0}, A was looked up: $looked, A answered while waiting: $answered"
    if [ "${fwd:-0}" -ne 0 ] || [ "$path_b" = relay ]; then
        echo "[FAIL] two nodes on one LAN did not get a direct path"
        dump_logs
        exit 1
    fi
    [ "$answered" = yes ] && break
    if [ "$looked" = yes ]; then
        echo "[FAIL] A did not answer B's handshake while waiting"
        dump_logs
        exit 1
    fi
    if [ "$try" = 3 ]; then
        echo "[FAIL] A was not told of the lookup before it was connected, 3 times"
        dump_logs
        exit 1
    fi
    echo "[retry] A was connected before any notice of the lookup"
    for f in rdv yipA; do
        echo "=== $f log ==="
        grep -v 'failed to start handshake' "$TMPDIR_TEST/$f.log" || true
    done
    teardown
done
echo "[PASS] on one LAN the node looked up answers and the tunnel is direct"
teardown
lan_cases

# ── run 9: the cost of the wait ─────────────────────────────────────────────
ping_a_bg() {
    ip netns exec "$NS_A" ping -6 -c 60 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 &
    PING_A_PID=$!
}
echo "[run 9] A and B port_restricted, A started first with traffic, B's packets to A dropped"
DROP_B_AT_RA=1; BEFORE_B=ping_a_bg; PING_A_PID=""
setup_run port_restricted port_restricted "" 2
wait "$PING_A_PID" || true
t_looked="$(logged_at yipA "a member looked this node up")"
t_own="$(logged_at yipA "starting ours")"
if [ -z "$t_looked" ] || [ -z "$t_own" ]; then
    echo "[FAIL] A was not looked up, or never started its own handshake after waiting"
    dump_logs
    exit 1
fi
wait_s="$(awk -v a="$t_looked" -v b="$t_own" 'BEGIN { printf "%.2f", b - a }')"
echo "[result] looked up, own traffic, peer's handshake blocked: own handshake ${wait_s} s after the lookup (wait 1.5 s)"
if ! awk -v w="$wait_s" 'BEGIN { exit !(w >= 1.4 && w <= 2.5) }'; then
    echo "[FAIL] the wait was not about 1.5 s"
    dump_logs
    exit 1
fi
if ! enough_replies "$TMPDIR_TEST/pingAB.log" "$MIN_REPLIES"; then
    echo "[FAIL] ping from A through the relay"
    dump_logs
    exit 1
fi
echo "[PASS] the wait costs about 1.5 s when the peer's handshake never arrives"
teardown
echo "[PASS] all NAT runs"
