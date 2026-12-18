#!/usr/bin/env bash
# run-high-rtt.sh — TCP through a yip tunnel over long, lossy, rate-limited paths.
#
# For each round trip and loss rate, runs a single iperf3 TCP stream and reports
# goodput, inner TCP retransmits, and wire bytes sent per byte of goodput. With
# ASSERT=true it fails when the tunnel stalls, under-delivers, or spends more of
# the wire than it should on a clean path.
#
# Unlike run-iperf-compare.sh this caps the link rate, so redundancy costs
# goodput as it does on a real path, and it turns NIC offloads off on the
# underlay, so netem drops packets rather than whole GSO trains.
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
#   EVIDENCE_DIR=          for each bad run, keep the inner TCP's state sampled
#                          every 200 ms, the iperf3 output and both yipd logs here
set -euo pipefail

# shellcheck source=./warmup-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/warmup-lib.sh"

YIPD="${1:?usage: run-high-rtt.sh <path-to-yipd>}"
RTTS="${RTTS:-100 200 300}"
LOSSES="${LOSSES:-0 1 5 10}"
CCS="${CCS:-cubic bbr}"
RATE_MBIT="${RATE_MBIT:-200}"
DURATION="${DURATION:-20}"
RUNS="${RUNS:-1}"
SHARDS="${SHARDS:-1}"
ASSERT="${ASSERT:-false}"
OUTPUT_JSON="${OUTPUT_JSON:-}"
EVIDENCE_DIR="${EVIDENCE_DIR:-}"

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
    rm -rf -- "$WORK"
}
trap cleanup EXIT

in_a() { ip netns exec "$NS_A" "$@"; }
in_b() { ip netns exec "$NS_B" "$@"; }
field() { grep "^$2=" <<<"$1" | cut -d= -f2; }

KEYS_A="$("$YIPD" --genkey)"
KEYS_B="$("$YIPD" --genkey)"

write_config() { # <file> <own keys> <peer keys> <own ip> <peer ip> <initiate>
    cat >"$WORK/$1" <<CFG
local_private=$(field "$2" private)
local_public=$(field "$2" public)
peer_public=$(field "$3" public)
pq_public_key=$(field "$3" pq_public)
listen=$4:443
peer_endpoint=$5:443
device=yip0
initiate=$6
shards=$SHARDS
CFG
}
write_config a.conf "$KEYS_A" "$KEYS_B" 10.0.0.1 10.0.0.2 false
write_config b.conf "$KEYS_B" "$KEYS_A" 10.0.0.2 10.0.0.1 true

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add e0 netns "$NS_A" type veth peer name e0 netns "$NS_B"
in_a ip addr add 10.0.0.1/24 dev e0
in_b ip addr add 10.0.0.2/24 dev e0
for run in in_a in_b; do
    $run ip link set lo up
    $run ip link set e0 up
    $run ethtool -K e0 gso off tso off tx-udp-segmentation off gro off >/dev/null 2>&1 ||
        echo "[note] could not disable underlay offloads"
    $run sysctl -qw net.ipv4.tcp_rmem="4096 131072 67108864"
    $run sysctl -qw net.ipv4.tcp_wmem="4096 65536 67108864"
    $run sysctl -qw net.ipv4.tcp_no_metrics_save=1
done

set_path() { # <rtt ms> <loss %>
    local run limit
    # One round trip of packets at line rate, at least 1000, for the queue; the
    # same again because netem's limit also counts packets in its delay line.
    limit=$((RATE_MBIT * 1000 * ($1 + 50) / 1400 / 8))
    [ "$limit" -ge 1000 ] || limit=1000
    for run in in_a in_b; do
        $run tc qdisc replace dev e0 root netem \
            delay "$(($1 / 2))ms" loss "$2%" rate "${RATE_MBIT}mbit" limit "$((limit * 2))"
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

fail() {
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

echo "| rtt ms | loss % | cc | run | goodput Mbit/s | retransmits | wire/goodput | srtt ms | stalled s |"
echo "|--------|--------|----|-----|----------------|-------------|--------------|---------|-----------|"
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
            for run in $(seq 1 "$RUNS"); do
                set_path "$rtt" "$loss"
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
                    echo "| $rtt | $loss | $cc | $run | FAILED | | | | |"
                    bad_run "$cell: iperf3 produced no result:" \
                        "client: $(jq -r '.error // "no error"' <<<"$out" 2>/dev/null) $(head -c 200 "$WORK/client.err")" \
                        "server: $(jq -r '.error // "no error"' "$WORK/server.json" 2>/dev/null)"
                    continue
                fi
                IFS=$'\t' read -r goodput retr ratio sent_ratio srtt stalled <<<"$row"
                echo "| $rtt | $loss | $cc | $run | $goodput | $retr | $ratio | $srtt | $stalled |"
                jq -nc --argjson rtt "$rtt" --argjson loss "$loss" --arg cc "$cc" --argjson run "$run" \
                    --argjson g "$goodput" --argjson r "$retr" --argjson w "$ratio" \
                    --argjson s "$srtt" --argjson st "$stalled" \
                    '{rtt_ms:$rtt,loss_pct:$loss,cc:$cc,run:$run,goodput_mbit:$g,retransmits:$r,wire_per_goodput:$w,srtt_ms:$s,stalled_s:$st}' \
                    >>"$RECORDS"
                if below "$best" "$goodput"; then
                    best="$goodput"
                fi
                if [ "$ASSERT" = true ]; then
                    check "$cell" "$loss" "$goodput" "$sent_ratio" "$stalled"
                fi
            done
            # A single lossy CUBIC run leaves slow start early now and then (#312);
            # the floor is for a cell that is always slow.
            if [ "$ASSERT" = true ]; then
                check_goodput "rtt=${rtt}ms loss=${loss}% cc=$cc" "$loss" "$best"
            fi
            # With a single run there is nothing to tolerate it with.
            if [ "$bad" -gt 1 ] || { [ "$bad" = 1 ] && [ "$RUNS" = 1 ]; }; then
                fail "rtt=${rtt}ms loss=${loss}% cc=$cc: $bad of $RUNS runs stalled or gave no result"
            fi
        done
    done
    stop_tunnel
done

if [ -n "$OUTPUT_JSON" ]; then
    jq -s --argjson rate "$RATE_MBIT" --argjson secs "$DURATION" --arg shards "$SHARDS" \
        '{benchmark:"high-rtt",rate_mbit:$rate,duration_s:$secs,shards:$shards,results:.}' \
        "$RECORDS" >"$OUTPUT_JSON"
fi

if [ "$FAILED" -gt 0 ]; then
    echo "[fail] $FAILED check(s) failed"
    exit 1
fi
echo "[done] high-RTT sweep complete"
