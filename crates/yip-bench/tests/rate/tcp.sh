#!/usr/bin/env bash
# From the repo root, run tcp.sh <contender> <path-to-yipd> or tcp.sh --header.
# run.sh supplies the private namespaces, addresses and bidirectional netem/TBF.
set -euo pipefail

if [[ ${BASH_SOURCE[0]} == "$0" && ${1:-} == --header ]]; then
    printf '%s\n' 'tool family outer sender_cc scenario wire_mbit flows duration_s delay_ms seed rx_mbps rx_bytes rx_seconds tx_bytes tcp_retransmits mean_rtt_ms max_rtt_ms ba_rlc_sent ba_rlnc_sent ba_rlc_recovered ba_rlnc_recovered ab_rlc_sent ab_rlnc_sent ab_rlc_recovered ab_rlnc_recovered ba_loss_pct ba_packets ba_tbf_drops ba_outside_drops ba_invalid ab_loss_pct ab_packets ab_tbf_drops ab_outside_drops ab_invalid' | tr ' ' '\t'
    exit 0
fi

cc=${TCP_CC:-cubic}
[[ $cc == cubic || $cc == bbr ]] || { echo 'TCP_CC must be cubic or bbr' >&2; exit 2; }
# Check availability before TCP_CONGESTION can trigger a kernel module request.
# Never change a system default or silently substitute another algorithm.
require_cc() {
    if [[ " $1 " != *" $cc "* ]]; then
        echo "TCP_CC=$cc unavailable (kernel offers: $1)" >&2
        exit 77
    fi
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    [[ $# == 2 ]] || exit 2
    require_cc "$(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
    exec bash "$(dirname "$0")/run.sh" "$@" --tcp
fi
require_cc "$(ip netns exec "$NS_B" cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
for cmd in iperf3 ss python3 timeout; do
    command -v "$cmd" >/dev/null || { echo "$cmd unavailable" >&2; exit 77; }
done
case $tool in
    plain) outer=direct ;;
    yip) ;;
    openziti|ziti) echo 'TCP proxy has no end-to-end sender socket' >&2; exit 77 ;;
    *) outer=NA ;;
esac

# Only B sends. Wait for the listener without consuming iperf3's one connection.
timeout "$((duration+50))" ip netns exec "$NS_A" iperf3 "-$family" -1 -s -J \
    -B "$TUN_A_IP" >"$TMPDIR_TEST/server.json" &
server=$!
for _ in {1..100}; do
    listener=$(ip netns exec "$NS_A" ss "-$family" -Hln -t 'sport = :5201')
    [[ -n $listener ]] && break
    kill -0 "$server" 2>/dev/null || break
    sleep 0.03
done
[[ -n $listener ]] || { echo 'iperf3 listener unavailable' >&2; exit 66; }

# Capture both ends after warmup. A can protect return traffic even if
# B never sends a sliding repair for the measured data direction.
snapshot() {
    if [[ $tool == yip ]]; then
        "$YIPD" metrics --control "$YIP_CTL_B" >"$TMPDIR_TEST/$1-b"
        "$YIPD" metrics --control "$YIP_CTL_A" >"$TMPDIR_TEST/$1-a"
    fi
}
snapshot before
netem_cell_begin ab "$NS_A" "$VETH_A"
netem_cell_begin ba "$NS_B" "$VETH_B"
if ! timeout "$((duration+45))" ip netns exec "$NS_B" iperf3 "-$family" \
    -c "$TUN_A_IP" -B "$TUN_B_IP" -P "$flows" -t "$duration" -C "$cc" \
    -J --get-server-output >"$TMPDIR_TEST/client.json" || ! wait "$server"; then
    echo "iperf3 failed for $tool IPv$family TCP $cc" >&2
    grep -m1 '"error"' "$TMPDIR_TEST/client.json" >&2 || true
    exit 66
fi

# TBF capacity drops are separate from the requested loss. Keep an invalid
# diagnostic row if either direction fails the shared checks.
directions=()
valid=true
record_direction() {
    netem_cell_end "$1" "$2" "$3" "$loss" "${drop[*]}"
    directions+=("$NETEM_CELL_LOSS" "$NETEM_CELL_PACKETS" "$NETEM_CELL_QUEUE_DROPS"
                 "$NETEM_CELL_DROPS" "$NETEM_CELL_WHY")
    if [[ $NETEM_CELL_VALID != true ]]; then valid=false; fi
}
record_direction ba "$NS_B" "$VETH_B"
record_direction ab "$NS_A" "$VETH_A"
snapshot after
stats=$(python3 "$(dirname "${BASH_SOURCE[0]}")/tcp_metrics.py" "$cc" "$family" "$TUN_B_IP" "$TUN_A_IP" \
    "$flows" "$duration" "$tool" "$TMPDIR_TEST" <"$TMPDIR_TEST/client.json") || exit 66
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
    "$tool" "$family" "$outer" "$cc" "$scenario" "$cap" "$flows" "$duration" "$delay" "$seed" "$stats"
printf '\t%s' "${directions[@]}"
printf '\n'
[[ $valid == true ]] || exit 65
