#!/usr/bin/env bash
# ==============================================================================
# yip feature tour: a real three-node zero-trust mesh on one Linux host.
#
#   up    uses target/release/{yipd,yip-ca}. Creates an offline CA, three
#         member certificates and a signed root set, then starts three yipd
#         nodes in network namespaces joined by a bridge:
#
#             yt-a (seed)  10.70.0.1 ─┐
#             yt-b         10.70.0.2 ─┼─ bridge in yt-hub, 15 ms each way
#             yt-c         10.70.0.3 ─┘  yt-c's link also drops 5 % of packets
#
#         Nodes find each other through the seed (signed gossip), then tunnel
#         directly. Every output in assets/demo-tour.gif comes from this mesh.
#   down  stop the nodes and delete the namespaces.
#
# Usage: sudo scripts/demo-tour.sh up|down      (needs ip, tc, iperf3)
# ==============================================================================
set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || exec sudo bash "$0" "$@"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${YIP_BIN:-$ROOT/target/release}"
RUN=/run/yip-tour
NODES=(a b c)
NET_ID=f11a8e0df8fa6352eeb62192de7ece47
LOSS="${TOUR_LOSS:-5%}"
DELAY="${TOUR_DELAY:-15ms}"

ns() { ip netns exec "yt-$1" "${@:2}"; }
kv() { grep "^$1=" "$2" | cut -d= -f2; }

down() {
    for n in "${NODES[@]}"; do
        # everything running inside the node's namespace: yipd, iperf3
        ip netns pids "yt-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del "yt-$n" 2>/dev/null || true
    done
    ip netns del yt-hub 2>/dev/null || true
    rm -rf "$RUN"
}

up() {
    down
    for b in yipd yip-ca; do [[ -x "$BIN/$b" ]] || { echo "missing $BIN/$b (cargo build --release -p yipd -p yip-ca)" >&2; exit 1; }; done
    mkdir -p "$RUN" && chmod 755 "$RUN"
    mkdir -p "$RUN/bin"
    ln -sf "$BIN/yipd" "$RUN/yipctl"
    ln -sf "$BIN/yipd" "$RUN/bin/yipd"; ln -sf "$BIN/yip-ca" "$RUN/bin/yip-ca"

    # underlay: one bridge, three nodes
    ip netns add yt-hub
    ns hub ip link add br0 type bridge && ns hub ip link set br0 up
    local i=1
    for n in "${NODES[@]}"; do
        ip netns add "yt-$n"
        ip link add "yt-$n-0" netns "yt-$n" type veth peer name "port-$n" netns yt-hub
        ns "$n" ip addr add "10.70.0.$i/24" dev "yt-$n-0"
        ns "$n" ip link set lo up && ns "$n" ip link set "yt-$n-0" up
        ns hub ip link set "port-$n" master br0 up
        ns "$n" tc qdisc add dev "yt-$n-0" root netem delay "$DELAY"
        i=$((i + 1))
    done
    ns c tc qdisc change dev yt-c-0 root netem delay "$DELAY" loss "$LOSS"

    # offline CA, member certificates, signed root set (seed = a)
    "$BIN/yip-ca" genkey > "$RUN/ca.key"
    local ca_priv ca_pub; ca_priv="$(kv ca_private "$RUN/ca.key")"; ca_pub="$(kv ca_public "$RUN/ca.key")"
    i=1
    for n in "${NODES[@]}"; do
        "$BIN/yipd" --genkey > "$RUN/$n.key"
        "$BIN/yip-ca" genkey > "$RUN/$n.sign"
        "$BIN/yip-ca" sign-cert --member "$(kv public "$RUN/$n.key")" --member-sign "$(kv ca_public "$RUN/$n.sign")" \
            --pq-key "$(kv pq_public "$RUN/$n.key")" --network "$NET_ID" --days 30 --node-ipv4 "10.99.0.$i/24" --ca-private "$ca_priv" > "$RUN/$n.cert"
        i=$((i + 1))
    done
    echo "$(kv public "$RUN/a.key") 10.70.0.1:4433" > "$RUN/roots.in"
    "$BIN/yip-ca" sign-roots --roots "$RUN/roots.in" --version 1 --ca-private "$ca_priv" > "$RUN/network.roots"

    for n in "${NODES[@]}"; do
        cat > "$RUN/$n.conf" <<EOF
local_private=$(kv private "$RUN/$n.key")
local_public=$(kv public "$RUN/$n.key")
listen=0.0.0.0:4433
device=yip0
device_kind=tun
kem=mlkem768
ca_public=$ca_pub
cert=$RUN/$n.cert
roots=$RUN/network.roots
member_sign_private=$(kv ca_private "$RUN/$n.sign")
network_id=$NET_ID
control_socket=$RUN/$n.sock
EOF
        # The root set names the seed by X25519 key and address only, but the
        # PQNoise handshake also needs its ML-KEM key, so members carry it here.
        [[ "$n" != a ]] && printf '[peer]\npublic_key=%s\nendpoint=10.70.0.1:4433\npq_public_key=%s\n' \
            "$(kv public "$RUN/a.key")" "$(kv pq_public "$RUN/a.key")" >> "$RUN/$n.conf"
        chmod 600 "$RUN/$n.conf"
        ns "$n" "$BIN/yipd" "$RUN/$n.conf" > "$RUN/$n.log" 2>&1 &
        echo $! > "$RUN/$n.pid"
    done
    ns b iperf3 -s -p 5299 -D

    # wait until the seed holds tunnels to both members. Members reach each
    # other on demand, when traffic first flows between them.
    for _ in $(seq 1 60); do
        if [[ "$(ns a "$RUN/yipctl" peers --control "$RUN/a.sock" 2>/dev/null | grep -c established)" -ge 2 ]]; then
            echo "mesh up"; return 0
        fi
        sleep 1
    done
    echo "mesh did not converge; logs in $RUN/*.log" >&2
    tail -n 5 "$RUN"/*.log >&2
    return 1
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
