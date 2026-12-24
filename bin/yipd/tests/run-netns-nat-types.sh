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
#      the first run cannot rule out open flows); ping.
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
#   6. A and B both symmetric_seq: they go to the relay at once.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-rendezvous-binary> [<yip-ca-binary>]}"
RDV="${2:?Usage: $0 <yipd-binary> <yip-rendezvous-binary> [<yip-ca-binary>]}"
[ -n "${3:-}" ] && YIPCA="$3"
NAT_RUNS="${NAT_RUNS:-2}"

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
    for ns in "$NS_A" "$NS_B" "$NS_RA" "$NS_RB" "$NS_T"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$BR" 2>/dev/null || true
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
ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
NODE_CFG_A="$(emit_signed_node_cfg "$PUB_A" "$PQ_A" "$KEEP_DIR/certA.hex")"
NODE_CFG_B="$(emit_signed_node_cfg "$PUB_B" "$PQ_B" "$KEEP_DIR/certB.hex")"

# `<ns> <host veth> <ns veth> <addr>...`: a leg on the internet bridge.
internet_leg() {
    local ns="$1" host="$2" inner="$3"
    shift 3
    ip link add "$host" type veth peer name "$inner"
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
    ip link add lan type veth peer name hlan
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
    chain mark {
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

# `<A profile> <B profile> <extra config line for A>`
setup_run() {
    local pa="$1" pb="$2" extra_a="$3"
    TMPDIR_TEST="$(mktemp -d "$KEEP_DIR/run.XXXXXX")"
    for ns in "$NS_T" "$NS_RA" "$NS_RB" "$NS_A" "$NS_B"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done
    ip link add "$BR" type bridge
    ip link set "$BR" up
    internet_leg "$NS_T" vNtTh vNtTn "$IP_T1" "$IP_T2"
    internet_leg "$NS_RA" vNtRAh wan "$IP_RA"
    internet_leg "$NS_RB" vNtRBh wan "$IP_RB"
    nat_router "$NS_RA" "$NS_A" "$IP_RA_IN" "$IP_A" "$IP_RA" "$pa" "$IP_RB"
    nat_router "$NS_RB" "$NS_B" "$IP_RB_IN" "$IP_B" "$IP_RB" "$pb" "$IP_RA"

    write_cfg() {
        local n="$1" priv="$2" pub="$3" node_cfg="$4" peer_pub="$5" peer_pq="$6" extra="$7"
        cat > "$TMPDIR_TEST/yip$n.conf" <<EOF
local_private=${priv}
local_public=${pub}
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
    write_cfg B "$PRIV_B" "$PUB_B" "$NODE_CFG_B" "$PUB_A" "$PQ_A" ""

    ip netns exec "$NS_T" "$RDV" "0.0.0.0:${RDV_PORT}" "${RDV_SIGNED_ARGS[@]}" \
        --nat-alt-port "$RDV_ALT_PORT" --nat-alt-ip "$IP_T2" \
        >"$TMPDIR_TEST/rdv.log" 2>&1 &
    PID_RDV=$!
    sleep 0.3
    ip netns exec "$NS_A" "$YIPD" "$TMPDIR_TEST/yipA.conf" >"$TMPDIR_TEST/yipA.log" 2>&1 &
    PID_A=$!
    ip netns exec "$NS_B" "$YIPD" "$TMPDIR_TEST/yipB.conf" >"$TMPDIR_TEST/yipB.log" 2>&1 &
    PID_B=$!

    local up=0
    for _ in $(seq 1 80); do
        up=0
        for ns in "$NS_A" "$NS_B"; do
            ip netns exec "$ns" ip link show "$TUN_DEV" >/dev/null 2>&1 && up=$((up + 1))
        done
        [ "$up" -eq 2 ] && break
        alive
        sleep 0.25
    done
    if [ "$up" -ne 2 ]; then
        echo "[FAIL] TUN devices did not come up"
        dump_logs
        exit 1
    fi
    for pair in "$NS_A:$ADDR_A" "$NS_B:$ADDR_B"; do
        local ns="${pair%%:*}" addr="${pair#*:}"
        ip netns exec "$ns" ip -6 addr add "${addr}/128" dev "$TUN_DEV" 2>/dev/null || true
        ip netns exec "$ns" ip link set "$TUN_DEV" up
        ip netns exec "$ns" ip -6 route add fd00::/8 dev "$TUN_DEV" 2>/dev/null || true
    done
}

dump_logs() {
    for f in rdv yipA yipB; do
        echo "=== $f log ==="
        cat "$TMPDIR_TEST/$f.log" || true
    done
}

alive() {
    for p in "$PID_RDV" "$PID_A" "$PID_B"; do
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

# Ping B from A and B from A at once; 0 when both get replies.
ping_both() {
    set +e
    ip netns exec "$NS_A" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1 &
    local p1=$!
    ip netns exec "$NS_B" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_A" >"$TMPDIR_TEST/pingBA.log" 2>&1 &
    local p2=$!
    wait "$p1"; local s1=$?
    wait "$p2"; local s2=$?
    set -e
    [ "$s1" -eq 0 ] && [ "$s2" -eq 0 ]
}

# Ping B from A only; 0 when it gets replies.
ping_from_a() {
    ip netns exec "$NS_A" ping -6 -c 30 -i 0.5 -W 1 "$ADDR_B" >"$TMPDIR_TEST/pingAB.log" 2>&1
}

# `<log> <text>`: whether a node's log has a line.
logged() {
    grep -qF "$2" "$TMPDIR_TEST/$1.log"
}

# The relay's count of datagrams it forwarded (it logs it on exit).
relay_forwarded() {
    kill "$PID_RDV" 2>/dev/null || true
    wait "$PID_RDV" 2>/dev/null || true
    PID_RDV=""
    grep -oE 'relay-forwarded=[0-9]+' "$TMPDIR_TEST/rdv.log" | tail -1 | cut -d= -f2
}

# `<ns> <node>`: the path of the node's one peer in `yipctl peers --json`.
peer_path() {
    ctl "$1" "$2" peers --json | grep -oE '"path": "[a-z]+"' | head -1 | cut -d'"' -f4
}

# ── run 1: full cone and address-restricted cone ────────────────────────────
echo "[run 1] A full_cone, B address_restricted"
setup_run full_cone address_restricted ""
expect_nat "$NS_A" A full_cone
expect_nat "$NS_B" B address_restricted
ping_both || { echo "[FAIL] ping"; dump_logs; exit 1; }
echo "[PASS] A and B reach each other"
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
        fwd="$(relay_forwarded)"
        moved=no
        logged yipA "punching there" && moved=yes
        echo "[check] path A: $path_a, path B: $path_b, relay-forwarded=${fwd:-0}, A moved its punch: $moved"
        if [ "${fwd:-0}" -eq 0 ] && [ "$path_a" != relay ] && [ "$path_b" != relay ] \
            && [ "$moved" = yes ]; then
            direct=$((direct + 1))
        else
            echo "[info] run $profile.$i was not direct through a moved punch"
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
fwd="$(relay_forwarded)"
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
fwd="$(relay_forwarded)"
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

# ── run 6: two symmetric NATs go to the relay at once ───────────────────────
echo "[run 6] A symmetric_seq, B symmetric_seq"
setup_run symmetric_seq symmetric_seq ""
expect_nat "$NS_A" A symmetric true
expect_nat "$NS_B" B symmetric true
ping_both || { echo "[FAIL] ping through the relay"; dump_logs; exit 1; }
path_a="$(peer_path "$NS_A" A)"
echo "[check] path A: $path_a"
if [ "$path_a" != relay ]; then
    echo "[FAIL] expected the relay path, got $path_a"
    dump_logs
    exit 1
fi
if ! logged yipA "using the relay at once" && ! logged yipB "using the relay at once"; then
    echo "[FAIL] neither node went to the relay at once"
    dump_logs
    exit 1
fi
echo "[PASS] two symmetric NATs use the relay at once"
teardown
echo "[PASS] all NAT runs"
