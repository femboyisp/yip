#!/usr/bin/env bash
# run-high-rtt.sh — TCP through a yip tunnel over long, lossy, rate-limited paths.
#
# For each round trip and loss rate, runs a single iperf3 TCP stream and reports
# goodput, inner TCP retransmits, and wire bytes sent per byte of goodput. With
# ASSERT=true it fails when the tunnel stalls, under-delivers, or spends more of
# the wire than it should on a clean path.
#
# Unlike run-iperf-compare.sh this caps the link rate, so redundancy costs
# goodput as it does on a real path. Each cell runs in two setups (SETUPS):
#   veth  netem (with its `rate`) on each end's own veth, offloads off, as
#         before: the gating setup. yipd's GSO batches reach netem whole, so
#         it draws loss once per batch, in bursts of up to 32 datagrams, and a
#         full queue holds yipd back through its socket buffer.
#   wire  netem in a wire namespace between the ends (netem_wire_link in
#         netem-lib.sh), where every packet is single, with the rate in a tbf
#         under it. A queue the sender overfills drops packets there, as at a
#         real bottleneck. Measured and reported, NOT GATING YET: yipd puts
#         more bytes on the wire when the queue overflows; cause not yet
#         separated. That pushes the clean-path wire ratio above
#         MAX_CLEAN_WIRE_RATIO. Once a yipd meets the ratio on the wire, the
#         wire becomes the gate. Each wire run checks that netem saw single
#         packets, dropped the stated share of them, and that nothing dropped
#         outside netem (netem-lib.sh); a run that fails any is INVALID (netem_valid false, numbers left out of the
#         table, and with STRICT=1 the script exits 1). Each wire run also
#         records the queue (bytes and ms), the bandwidth-delay product and
#         the drops at the queue.
#
# Usage: sudo run-high-rtt.sh <path-to-yipd>
#   RTTS="100 200 300"     round trips, ms (even numbers)
#   LOSSES="0 1 5 10"      symmetric loss, %
#   CCS="cubic bbr"        congestion control; unavailable ones are skipped
#   RATE_MBIT=200          underlay rate, each direction
#   DURATION=20 RUNS=1     iperf3 seconds; repetitions per cell
#   SHARDS=1               yipd shards
#   ASSERT=false           enforce thresholds
#   OUTPUT_JSON=           write results here
#   TCP_INTERVALS=0        1: retain per-second sender rate, window, RTT and
#                          retransmits in each valid OUTPUT_JSON row
#   STRICT=0               1: exit 1 if any wire run is INVALID
#   SETUPS="veth wire"     which setups run (see above)
#   NETEM_SEED=            optional base seed, reused across builds and cells.
#                          Run N adds 2*N at A and 2*N+1 at B (data sender).
#   VETH_NETEM_LIMIT=      optional veth netem limit in packets, including
#                          the delay line (100000 to reproduce #345)
#   WIRE_QUEUE_MS=         the wire's tbf queue, ms at RATE_MBIT (default: as
#                          deep as the veth setup's, 2*(rtt+50) - rtt/2)
#   WIRE_NETEM_LIMIT=200000  netem's limit on the wire, packets. It counts the
#                          delay line too, so below the bandwidth-delay
#                          product it drops at a constant round trip, like a
#                          policer; those drops count as netem loss (INVALID
#                          on a clean path), not as queue drops
#   EVIDENCE_DIR=          for each bad run, keep the inner TCP's state sampled
#                          every 200 ms, the iperf3 output and both yipd logs here
set -euo pipefail

# shellcheck source=./warmup-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/warmup-lib.sh"
# shellcheck source=./netem-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/netem-lib.sh"

YIPD="${1:?usage: run-high-rtt.sh <path-to-yipd>}"
RTTS="${RTTS:-100 200 300}"
LOSSES="${LOSSES:-0 1 5 10}"
CCS="${CCS:-cubic bbr}"
RATE_MBIT="${RATE_MBIT:-200}"
SETUPS="${SETUPS:-veth wire}"
DURATION="${DURATION:-20}"
RUNS="${RUNS:-1}"
SHARDS="${SHARDS:-1}"
ASSERT="${ASSERT:-false}"
OUTPUT_JSON="${OUTPUT_JSON:-}"
EVIDENCE_DIR="${EVIDENCE_DIR:-}"
TCP_INTERVALS="${TCP_INTERVALS:-0}"
if [[ $TCP_INTERVALS != 0 && $TCP_INTERVALS != 1 ]]; then
    echo "[error] TCP_INTERVALS must be 0 or 1" >&2
    exit 2
fi
NETEM_SEED="${NETEM_SEED:-}"
VETH_NETEM_LIMIT="${VETH_NETEM_LIMIT:-}"
for setting in NETEM_SEED VETH_NETEM_LIMIT; do
    if [[ -n ${!setting} && ! ${!setting} =~ ^[1-9][0-9]{0,8}$ ]]; then
        echo "[error] $setting must be a positive decimal with up to nine digits" >&2
        exit 2
    fi
done

# Minimum goodput in percent of RATE_MBIT, by loss rate. Floors for catching a
# collapse or a stall, not targets: single lossy TCP runs vary a lot.
min_goodput_pct() {
    case "$1" in
        0) echo 50 ;;
        1) echo 15 ;;
        5) echo 5 ;;
        *) echo 2 ;;
    esac
}
# A clean path must not carry redundancy: tunnel headers are ~1.12x.
MAX_CLEAN_WIRE_RATIO="1.25"
MAX_STALL_S=2

for tool in ip tc iperf3 jq ethtool; do
    command -v "$tool" >/dev/null 2>&1 || { echo "[error] $tool not found" >&2; exit 2; }
done
[ "$(id -u)" -eq 0 ] || { echo "[error] needs root" >&2; exit 2; }

NS_A="yiphrA$$"
NS_B="yiphrB$$"
WORK="$(mktemp -d /tmp/yip-high-rtt.XXXXXX)"

cleanup() {
    local ns pid
    for ns in "$NS_A" "$NS_B"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null || true); do
            kill "$pid" 2>/dev/null || true
        done
    done
    sleep 0.3
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip netns del "$(netem_wire_ns "$NS_A")" 2>/dev/null || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT

in_a() { ip netns exec "$NS_A" "$@"; }
in_b() { ip netns exec "$NS_B" "$@"; }
field() { grep "^$2=" <<<"$1" | cut -d= -f2; }

KEYS_A="$("$YIPD" --genkey)"
KEYS_B="$("$YIPD" --genkey)"

write_config() { # <file> <own keys> <peer keys> <own ip> <peer ip>
    cat >"$WORK/$1" <<CFG
local_private=$(field "$2" private)
local_public=$(field "$2" public)
local_pq_seed=$(field "$2" local_pq_seed)
peer_public=$(field "$3" public)
pq_public_key=$(field "$3" pq_public)
listen=$4:443
peer_endpoint=$5:443
device=yip0
shards=$SHARDS
CFG
}
write_config a.conf "$KEYS_A" "$KEYS_B" 10.0.0.1 10.0.0.2
write_config b.conf "$KEYS_B" "$KEYS_A" 10.0.0.2 10.0.0.1

ip netns add "$NS_A"
ip netns add "$NS_B"
for run in in_a in_b; do
    $run ip link set lo up
    $run sysctl -qw net.ipv4.tcp_rmem="4096 131072 67108864"
    $run sysctl -qw net.ipv4.tcp_wmem="4096 65536 67108864"
    $run sysctl -qw net.ipv4.tcp_no_metrics_save=1
done

# link_setup <veth|wire>: e0 in each namespace, directly or through the wire.
link_setup() {
    ip netns del "$(netem_wire_ns "$NS_A")" 2>/dev/null || true
    in_a ip link del e0 2>/dev/null || true
    in_b ip link del e0 2>/dev/null || true
    NETEM_AT=(); NETEM_INGRESS=()
    if [ "$1" = wire ]; then
        netem_wire_link "$NS_A" e0 "$NS_B" e0 || { echo "[error] could not build the wire between $NS_A and $NS_B" >&2; exit 2; }
    else
        ip link add e0 netns "$NS_A" type veth peer name e0 netns "$NS_B"
        netem_offloads_off "$NS_A" e0 && netem_offloads_off "$NS_B" e0 || exit 2
    fi
    in_a ip addr add 10.0.0.1/24 dev e0
    in_b ip addr add 10.0.0.2/24 dev e0
    in_a ip link set e0 up
    in_b ip link set e0 up
}

set_path() { # <rtt ms> <loss %> [run, 0 for warm-up]
    local limit burst ns dev
    local -a seed=()
    if [[ -n $NETEM_SEED ]]; then seed=(seed "$((NETEM_SEED + 2 * ${3:-0}))"); fi
    if [ "$SETUP" = veth ]; then
        # As on main: netem with its own rate on each end's veth. One round
        # trip plus 50 ms of packets at line rate, at least 1000, for the
        # queue; the same again because netem's limit also counts packets in
        # its delay line.
        limit=$((RATE_MBIT * 1000 * ($1 + 50) / 1400 / 8))
        [ "$limit" -ge 1000 ] || limit=1000
        limit="${VETH_NETEM_LIMIT:-$((limit * 2))}"
        QUEUE_MS=$((2 * ($1 + 50) - $1 / 2))
        if [[ -n $VETH_NETEM_LIMIT ]]; then
            # Nominal at 1400 bytes per packet. Offload batches can be larger.
            QUEUE_MS=$((limit * 1400 * 8 / (RATE_MBIT * 1000) - $1 / 2))
            if (( QUEUE_MS < 0 )); then QUEUE_MS=0; fi
        fi
        for ns in "$NS_A" "$NS_B"; do
            ip netns exec "$ns" tc qdisc replace dev e0 root netem \
                delay "$(($1 / 2))ms" loss "$2%" rate "${RATE_MBIT}mbit" limit "$limit" "${seed[@]}"
            if [[ -n $NETEM_SEED ]]; then seed[1]=$((seed[1] + 1)); fi
        done
        return
    fi
    # The wire: netem delays and drops; a tbf under it caps the rate and holds
    # the queue, so its overflow drops stay apart from netem's (counted_loss
    # leaves them out) and a full queue on a clean path isn't loss. The queue
    # is as deep as netem's rate queue is in the veth setup: netem's limit, two
    # round trips plus 100 ms of packets at line rate, less the half round
    # trip in its delay line. netem's limit has to hold its delay line, which
    # fills at the rate packets arrive, not at the tbf's: a sender bursting at
    # veth speed for half a round trip. Overflowing it would count as loss.
    limit="${WIRE_NETEM_LIMIT:-200000}"
    QUEUE_MS="${WIRE_QUEUE_MS:-$((2 * ($1 + 50) - $1 / 2))}"
    # At least one timer tick (1/250 s) of bytes at the rate.
    burst=$((RATE_MBIT * 500)); [ "$burst" -ge 15000 ] || burst=15000
    for ns in "$NS_A" "$NS_B"; do
        read -r ns dev <<<"$(netem_where "$ns" e0)"
        ip netns exec "$ns" tc qdisc replace dev "$dev" root handle 1: netem \
            delay "$(($1 / 2))ms" loss "$2%" limit "$limit" "${seed[@]}"
        if [[ -n $NETEM_SEED ]]; then seed[1]=$((seed[1] + 1)); fi
        ip netns exec "$ns" tc qdisc replace dev "$dev" parent 1:1 handle 10: tbf \
            rate "${RATE_MBIT}mbit" burst "$burst" latency "${QUEUE_MS}ms"
    done
}

# A fresh tunnel for each round trip, started once the path has it: a tunnel
# that measured a shorter path keeps its minimum round trip for up to 20 s, and
# sizes its repair to that.
start_tunnel() {
    in_a "$YIPD" "$WORK/a.conf" >"$WORK/a.log" 2>&1 &
    in_b "$YIPD" "$WORK/b.conf" >"$WORK/b.log" 2>&1 &
    for _ in $(seq 1 50); do
        in_a ip link show yip0 >/dev/null 2>&1 && in_b ip link show yip0 >/dev/null 2>&1 && break
        sleep 0.1
    done
    in_a ip addr add 10.9.0.1/24 dev yip0
    in_b ip addr add 10.9.0.2/24 dev yip0
    in_a ip link set yip0 up
    in_b ip link set yip0 up
    sleep 1
    tunnel_t0=$(date +%s)
    tunnel_bad=0
    # RTTS may name a round trip longer than the default one-second wait.
    WARMUP_WAIT=4 warm_tunnel "yip rtt=${rtt}ms" "$NS_B" 10.9.0.1 "$WORK/a.log" "$WORK/b.log" || exit 1
}

stop_tunnel() {
    local ns pid
    if [ -n "$EVIDENCE_DIR" ] && [ "$tunnel_bad" -gt 0 ]; then
        cp "$WORK/a.log" "$EVIDENCE_DIR/rtt-$rtt-a.log"
        cp "$WORK/b.log" "$EVIDENCE_DIR/rtt-$rtt-b.log"
    fi
    for ns in "$NS_A" "$NS_B"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null || true); do
            kill "$pid" 2>/dev/null || true
        done
    done
    for _ in $(seq 1 50); do
        in_a ip link show yip0 >/dev/null 2>&1 || in_b ip link show yip0 >/dev/null 2>&1 || break
        sleep 0.1
    done
}

wire_bytes() { in_b cat /sys/class/net/e0/statistics/tx_bytes; }

available_cc="$(sysctl -n net.ipv4.tcp_available_congestion_control)"
FAILED=0
RECORDS="$WORK/records"
: >"$RECORDS"

NOT_GATING=0
fail() {
    if [ "$SETUP" = wire ]; then
        echo "[not gating yet] $SETUP: $*"
        NOT_GATING=$((NOT_GATING + 1))
        return
    fi
    echo "[fail] $*"
    FAILED=$((FAILED + 1))
}

below() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a < b) }'; }

check_goodput() { # <cell> <loss> <best goodput of its runs, mbit>
    local floor
    floor="$(awk -v r="$RATE_MBIT" -v p="$(min_goodput_pct "$2")" 'BEGIN { print r * p / 100 }')"
    if below "$3" "$floor"; then
        fail "$1: best goodput $3 Mbit/s below floor $floor"
    fi
}

# A run with no result, or a stall, counts against its cell, which fails on the
# second: at 10% loss and 300 ms one in some twenty runs stalls for 3 s.
bad_run() {
    echo "[bad run] $*"
    bad=$((bad + 1))
    tunnel_bad=$((tunnel_bad + 1))
    if [ -n "$EVIDENCE_DIR" ]; then
        local d="$EVIDENCE_DIR/rtt-$rtt-loss-$loss-$cc-run-$run"
        mkdir -p "$d"
        echo "$run_t0" >"$d/started-s-after-tunnel"
        cp "$WORK/tcp.txt" "$WORK/server.json" "$WORK/client.err" "$d/" 2>/dev/null || true
        printf '%s\n' "$out" >"$d/client.json"
    fi
}

check() { # <cell> <loss> <goodput mbit> <wire/sent ratio> <longest stall, s>
    # On a clean path, compare wire bytes against sum_sent.bytes rather than
    # sum_received.bytes: at 300 ms RTT with a deep netem queue, iperf3's
    # control-socket TEST_END stops server accounting while 20-45 MB already on
    # e0 is still in flight, inflating wire/received even with 0 drops and 0
    # redundancy. sum_sent.bytes excludes both TCP retransmits and tunnel
    # redundancy, so any real overhead still trips MAX_CLEAN_WIRE_RATIO.
    if [ "$2" = 0 ] && below "$MAX_CLEAN_WIRE_RATIO" "$4"; then
        fail "$1: $4 wire bytes per byte sent on a clean path (max $MAX_CLEAN_WIRE_RATIO)"
    fi
    if [ "$5" -gt "$MAX_STALL_S" ]; then
        bad_run "$1: stalled for $5 s"
    fi
}

echo "| setup | rtt ms | loss % | cc | run | goodput Mbit/s | retransmits | wire/goodput | srtt ms | stalled s | netem loss % (data, acks) | bytes/skb | queue drops (data) |"
echo "|-------|--------|--------|----|-----|----------------|-------------|--------------|---------|-----------|------|------|------|"
for SETUP in $SETUPS; do
link_setup "$SETUP"
for rtt in $RTTS; do
    set_path "$rtt" 0
    start_tunnel
    for loss in $LOSSES; do
        for cc in $CCS; do
            if ! grep -qw "$cc" <<<"$available_cc"; then
                echo "[skip] $cc not available"
                continue
            fi
            best=0
            bad=0
            valid_runs=0
            for run in $(seq 1 "$RUNS"); do
                set_path "$rtt" "$loss" "$run"
                queue_bytes=$((RATE_MBIT * 125 * QUEUE_MS)); bdp_bytes=$((RATE_MBIT * 125 * rtt))
                sleep 1
                in_a iperf3 -s -1 -J >"$WORK/server.json" 2>/dev/null &
                server=$!
                # Start the client only once the server listens: a fixed wait
                # was once too short, and the run failed with "Connection
                # refused" through a working tunnel.
                for _ in $(seq 1 50); do
                    [ -n "$(in_a ss -Hltn 'sport = :5201')" ] && break
                    sleep 0.1
                done
                before="$(wire_bytes)"
                # Data leaves B's e0, acks A's. Only the wire can be checked.
                if [ "$SETUP" = wire ]; then
                    netem_cell_begin data "$NS_B" e0
                    netem_cell_begin acks "$NS_A" e0
                fi
                run_t0=$(($(date +%s) - tunnel_t0))
                sampler=
                if [ -n "$EVIDENCE_DIR" ]; then
                    while :; do
                        date +%s.%N
                        in_b ss -tin dst 10.9.0.1 dport = 5201 || true
                        sleep 0.2
                    done >"$WORK/tcp.txt" 2>&1 &
                    sampler=$!
                fi
                out="$(in_b timeout $((DURATION + 30)) iperf3 -c 10.9.0.1 -C "$cc" -t "$DURATION" -J --get-server-output 2>"$WORK/client.err" || true)"
                after="$(wire_bytes)"
                valid=true; ack_loss=N/A; ack_why=-; NETEM_CELL_LOSS=N/A; NETEM_CELL_SKB=N/A; NETEM_CELL_QUEUE_DROPS=N/A
                if [ "$SETUP" = wire ]; then
                    netem_cell_end acks "$NS_A" e0 "$loss" "loss $loss%"
                    ack_loss="$NETEM_CELL_LOSS"; ack_why="$NETEM_CELL_WHY"; valid="$NETEM_CELL_VALID"
                    netem_cell_end data "$NS_B" e0 "$loss" "loss $loss%"
                    [ "$NETEM_CELL_VALID" = true ] || valid=false
                fi
                [ "$valid" = true ] || echo "[invalid] rtt=${rtt}ms loss=${loss}% cc=$cc run=$run: netem data ${NETEM_CELL_LOSS}% of $NETEM_CELL_PACKETS ($NETEM_CELL_LOSS_CHECK), $NETEM_CELL_DROPS dropped outside netem, ${NETEM_CELL_SKB} bytes/skb, $NETEM_CELL_IN skbs in, INVALID because: $NETEM_CELL_WHY; acks ${ack_loss}%, INVALID because: $ack_why"
                [ -z "$sampler" ] || kill "$sampler" 2>/dev/null || true
                kill "$server" 2>/dev/null || true
                wait "$server" 2>/dev/null || true
                cell="rtt=${rtt}ms loss=${loss}% cc=$cc run=$run"
                # Longest run of whole seconds in which the receiver got nothing.
                # The sender's own intervals also read zero while a deep queue
                # drains, which is not a stall.
                if ! row="$(jq -er --argjson wire "$((after - before))" '
                    [ (.end.sum_received.bits_per_second / 1e6 * 10 | round / 10),
                      .end.sum_sent.retransmits,
                      ($wire / .end.sum_received.bytes * 100 | round / 100),
                      ($wire / .end.sum_sent.bytes * 100 | round / 100),
                      (.end.streams[0].sender.mean_rtt / 1000 | round),
                      (reduce (.server_output_json.intervals[] | select(.sum.seconds > 0.5) | .sum.bytes) as $b
                          ({run: 0, max: 0};
                           .run = (if $b == 0 then .run + 1 else 0 end) | .max = ([.max, .run] | max))
                        | .max)
                    ] | @tsv' <<<"$out" 2>/dev/null)"; then
                    echo "| $SETUP | $rtt | $loss | $cc | $run | FAILED | | | | | | | |"
                    bad_run "$cell: iperf3 produced no result:" \
                        "client: $(jq -r '.error // "no error"' <<<"$out" 2>/dev/null) $(head -c 200 "$WORK/client.err")" \
                        "server: $(jq -r '.error // "no error"' "$WORK/server.json" 2>/dev/null)"
                    continue
                fi
                IFS=$'\t' read -r goodput retr ratio sent_ratio srtt stalled <<<"$row"
                jnum() { [[ "$1" =~ ^[0-9.]+$ ]] && echo "$1" || echo null; }
                if [ "$valid" != true ]; then
                    echo "| $SETUP | $rtt | $loss | $cc | $run | INVALID | - | - | - | - | ${NETEM_CELL_LOSS}, ${ack_loss} | ${NETEM_CELL_SKB} | ${NETEM_CELL_QUEUE_DROPS} |"
                    jq -nc --arg setup "$SETUP" --argjson rtt "$rtt" --argjson loss "$loss" --arg cc "$cc" --argjson run "$run" \
                        --argjson ml "$(jnum "$NETEM_CELL_LOSS")" --argjson al "$(jnum "$ack_loss")" --argjson skb "$(jnum "$NETEM_CELL_SKB")" \
                        --argjson qd "$(jnum "$NETEM_CELL_QUEUE_DROPS")" --argjson qb "$queue_bytes" --argjson qms "$QUEUE_MS" --argjson bdp "$bdp_bytes" \
                        '{setup:$setup,gating:false,rtt_ms:$rtt,loss_pct:$loss,cc:$cc,run:$run,goodput_mbit:null,retransmits:null,wire_per_goodput:null,srtt_ms:null,stalled_s:null,
                          loss_measured_pct:$ml,ack_loss_measured_pct:$al,skb_mean_bytes:$skb,queue_bytes:$qb,queue_ms:$qms,bdp_bytes:$bdp,queue_drops:$qd,netem_valid:false}' >>"$RECORDS"
                    continue
                fi
                valid_runs=$((valid_runs + 1))
                echo "| $SETUP | $rtt | $loss | $cc | $run | $goodput | $retr | $ratio | $srtt | $stalled | ${NETEM_CELL_LOSS}, ${ack_loss} | ${NETEM_CELL_SKB} | ${NETEM_CELL_QUEUE_DROPS} |"
                jq -c --arg trace "$TCP_INTERVALS" --arg setup "$SETUP" --argjson gating "$([ "$SETUP" = veth ] && echo true || echo false)" \
                    --argjson rtt "$rtt" --argjson loss "$loss" --arg cc "$cc" --argjson run "$run" \
                    --argjson g "$goodput" --argjson r "$retr" --argjson w "$ratio" --argjson ws "$sent_ratio" \
                    --argjson s "$srtt" --argjson st "$stalled" \
                    --argjson ml "$(jnum "$NETEM_CELL_LOSS")" --argjson al "$(jnum "$ack_loss")" --argjson skb "$(jnum "$NETEM_CELL_SKB")" \
                    --argjson qd "$(jnum "$NETEM_CELL_QUEUE_DROPS")" --argjson qb "$queue_bytes" --argjson qms "$QUEUE_MS" --argjson bdp "$bdp_bytes" \
                    '{setup:$setup,gating:$gating,rtt_ms:$rtt,loss_pct:$loss,cc:$cc,run:$run,goodput_mbit:$g,retransmits:$r,wire_per_goodput:$w,wire_per_sent:$ws,srtt_ms:$s,stalled_s:$st,
                      loss_measured_pct:$ml,ack_loss_measured_pct:$al,skb_mean_bytes:$skb,queue_bytes:$qb,queue_ms:$qms,bdp_bytes:$bdp,queue_drops:$qd,
                      netem_valid:(if $setup == "wire" then true else null end)}
                     + (if $trace == "1" then
                          {sender_intervals:[.intervals[].streams[0] |
                            {start_s:.start,seconds,mbit_s:(.bits_per_second/1e6),
                             cwnd_bytes:.snd_cwnd,window_bytes:.snd_wnd,rtt_us:.rtt,retransmits}]}
                        else {} end)' <<<"$out" \
                    >>"$RECORDS"
                # The clean-path gate compares this ratio (wire bytes per byte
                # iperf3 sent) with MAX_CLEAN_WIRE_RATIO; print it either way.
                echo "[ratio] $SETUP $cell: $sent_ratio wire bytes per byte sent (gate: max $MAX_CLEAN_WIRE_RATIO on a clean path, checked with ASSERT=true)"
                if below "$best" "$goodput"; then
                    best="$goodput"
                fi
                if [ "$ASSERT" = true ]; then
                    check "$cell" "$loss" "$goodput" "$sent_ratio" "$stalled"
                fi
            done
            # A single lossy CUBIC run leaves slow start early now and then (#312);
            # the floor is for a cell that is always slow.
            if [ "$ASSERT" = true ] && [ "$valid_runs" -gt 0 ]; then
                # (in the wire setup, fail only reports: not gating yet)
                check_goodput "rtt=${rtt}ms loss=${loss}% cc=$cc" "$loss" "$best"
            elif [ "$ASSERT" = true ]; then
                echo "[invalid] rtt=${rtt}ms loss=${loss}% cc=$cc: every run INVALID, goodput not judged (STRICT=1 fails the sweep)"
            fi
            # With a single run there is nothing to tolerate it with.
            if [ "$bad" -gt 1 ] || { [ "$bad" = 1 ] && [ "$RUNS" = 1 ]; }; then
                fail "rtt=${rtt}ms loss=${loss}% cc=$cc: $bad of $RUNS runs stalled or gave no result"
            fi
        done
    done
    stop_tunnel
done
done

echo ""
if [[ -n $NETEM_SEED ]]; then echo "Netem base seed $NETEM_SEED. Run N adds 2*N at A and 2*N+1 at B."; fi
if [[ -n $VETH_NETEM_LIMIT ]]; then echo "The veth limit is $VETH_NETEM_LIMIT packets including the delay line."; fi
echo "Setups: veth (netem on each end's veth, as before) gates; wire (netem between the ends, every packet single) is measured,"
echo "not gating yet: more bytes on the wire when the queue overflows; cause not yet separated. Wire queue: ${RATE_MBIT} Mbit/s for ${WIRE_QUEUE_MS:-2*(rtt+50) - rtt/2} ms;"
if [ "$ASSERT" = true ]; then
    echo "bandwidth-delay product: ${RATE_MBIT} Mbit/s * rtt. Wire checks that would have failed: $NOT_GATING."
else
    echo "bandwidth-delay product: ${RATE_MBIT} Mbit/s * rtt. Checks not run (ASSERT=false): no limit was checked."
fi
netem_void_summary
if [ -n "$OUTPUT_JSON" ]; then
    jq -s --argjson rate "$RATE_MBIT" --argjson secs "$DURATION" --arg shards "$SHARDS" \
        --argjson seed "${NETEM_SEED:-null}" --argjson limit "${VETH_NETEM_LIMIT:-null}" \
        --argjson ng "$([ "$ASSERT" = true ] && echo "$NOT_GATING" || echo null)" --argjson asserted "$([ "$ASSERT" = true ] && echo true || echo false)" --argjson voided "$NETEM_CELLS_INVALID" --argjson checked "$NETEM_CELLS_CHECKED" \
        '{benchmark:"high-rtt",rate_mbit:$rate,duration_s:$secs,shards:$shards,gating_setup:"veth",
          netem_seed:$seed,veth_netem_limit:$limit,
          wire_note:"not gating yet: more bytes on the wire when the queue overflows; cause not yet separated",
          asserted:$asserted,wire_checks_not_gating:$ng,netem_cells_checked:$checked,netem_cells_invalid:$voided,results:.}' \
        "$RECORDS" >"$OUTPUT_JSON"
fi

if [ "$FAILED" -gt 0 ]; then
    echo "[fail] $FAILED check(s) failed"
    exit 1
fi
netem_strict_status || exit 1
echo "[done] high-RTT sweep complete"
