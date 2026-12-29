#!/usr/bin/env bash
# run-pipeline-compare.sh — A/B benchmark comparing `pipeline = off` (single-threaded
# poll loop) vs `pipeline = on` (multi-threaded pipelined data plane) in isolated
# Linux network namespaces over a veth pair.
#
# Measures:
#   - Clean link (0% loss): Ping RTT, TCP 1-stream, TCP 4-stream, UDP throughput
#   - Lossy link (5% loss, 5 ms delay): Ping RTT, TCP 1-stream, TCP 4-stream
#
# Usage:
#   sudo bash crates/yip-bench/tests/run-pipeline-compare.sh <path-to-yipd>
#
# Optional env vars:
#   DURATION=8          iperf3 measurement duration in seconds (default: 8)
#   OUTPUT_JSON=...     write machine-readable JSON summary to this path
set -euo pipefail

# shellcheck source=./warmup-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/warmup-lib.sh"

YIPD="${1:?usage: run-pipeline-compare.sh <path-to-yipd>}"
DURATION="${DURATION:-8}"
OUTPUT_JSON="${OUTPUT_JSON:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run-pipeline-compare.sh must be run as root (for ip netns / tc netem)" >&2
    exit 1
fi
for bin in ip tc iperf3 ping jq awk; do
    command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: missing required tool: $bin" >&2; exit 1; }
done

NS_A="pipcmpA"; NS_B="pipcmpB"; VA="pipvA"; VB="pipvB"
VA_IP="10.22.0.1"; VB_IP="10.22.0.2"
TUN_A_IP="10.23.0.1"; TUN_B_IP="10.23.0.2"
PORT_A="51880"; PORT_B="51881"; TUN_DEV="yip0"; YIP_MTU=1184
PID_A=""; PID_B=""; LOG_A=""; LOG_B=""; PAIR=""
TMP="$(mktemp -d "${TMPDIR:-/tmp}/yip-pipeline-cmp.XXXXXX")"

cleanup_pair() {
    if [ -n "$PID_A" ]; then
        kill -9 "$PID_A" 2>/dev/null || true
        wait "$PID_A" 2>/dev/null || true
    fi
    if [ -n "$PID_B" ]; then
        kill -9 "$PID_B" 2>/dev/null || true
        wait "$PID_B" 2>/dev/null || true
    fi
    PID_A=""; PID_B=""
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
}

cleanup_all() {
    cleanup_pair
    rm -rf "$TMP"
}
trap cleanup_all EXIT

GA="$("$YIPD" --genkey)"; GB="$("$YIPD" --genkey)"
PRIV_A="$(echo "$GA" | grep '^private=' | cut -d= -f2)"
PUB_A="$(echo "$GA"  | grep '^public='  | cut -d= -f2)"
PQ_SEED_A="$(echo "$GA" | grep '^local_pq_seed=' | cut -d= -f2)"
PQ_PUB_A="$(echo "$GA" | grep '^pq_public=' | cut -d= -f2)"
PRIV_B="$(echo "$GB" | grep '^private=' | cut -d= -f2)"
PUB_B="$(echo "$GB"  | grep '^public='  | cut -d= -f2)"
PQ_SEED_B="$(echo "$GB" | grep '^local_pq_seed=' | cut -d= -f2)"
PQ_PUB_B="$(echo "$GB" | grep '^pq_public=' | cut -d= -f2)"

start_pair() {
    local mode="$1" loss="$2" delay="$3"
    cleanup_pair
    PAIR="pipeline=$mode, loss=$loss%"
    LOG_A="$TMP/a-${mode}-${loss}.log"; LOG_B="$TMP/b-${mode}-${loss}.log"

    cat > "$TMP/a.conf" <<EOF
local_private=${PRIV_A}
local_public=${PUB_A}
local_pq_seed=${PQ_SEED_A}
peer_public=${PUB_B}
pq_public_key=${PQ_PUB_B}
listen=${VA_IP}:${PORT_A}
peer_endpoint=${VB_IP}:${PORT_B}
device=${TUN_DEV}
shards=1
pipeline=${mode}
EOF
    cat > "$TMP/b.conf" <<EOF
local_private=${PRIV_B}
local_public=${PUB_B}
local_pq_seed=${PQ_SEED_B}
peer_public=${PUB_A}
pq_public_key=${PQ_PUB_A}
listen=${VB_IP}:${PORT_B}
peer_endpoint=${VA_IP}:${PORT_A}
device=${TUN_DEV}
shards=1
pipeline=${mode}
EOF

    ip netns add "$NS_A"; ip netns add "$NS_B"
    ip link add "$VA" type veth peer name "$VB"
    ip link set "$VA" netns "$NS_A"; ip link set "$VB" netns "$NS_B"
    ip netns exec "$NS_A" ip addr add "$VA_IP/24" dev "$VA"
    ip netns exec "$NS_A" ip link set "$VA" up
    ip netns exec "$NS_A" ip link set lo up
    ip netns exec "$NS_B" ip addr add "$VB_IP/24" dev "$VB"
    ip netns exec "$NS_B" ip link set "$VB" up
    ip netns exec "$NS_B" ip link set lo up

    if [ "$loss" != "0" ] || [ "$delay" != "0" ]; then
        ip netns exec "$NS_A" tc qdisc replace dev "$VA" root netem loss "${loss}%" delay "${delay}ms"
        ip netns exec "$NS_B" tc qdisc replace dev "$VB" root netem loss "${loss}%" delay "${delay}ms"
    fi

    ip netns exec "$NS_A" "$YIPD" "$TMP/a.conf" >"$TMP/a-${mode}-${loss}.log" 2>&1 & PID_A=$!
    ip netns exec "$NS_B" "$YIPD" "$TMP/b.conf" >"$TMP/b-${mode}-${loss}.log" 2>&1 & PID_B=$!

    local elapsed=0
    while true; do
        local A=0 B=0
        ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 && A=1 || true
        ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1 && B=1 || true
        [ "$A" -eq 1 ] && [ "$B" -eq 1 ] && break
        kill -0 "$PID_A" 2>/dev/null || { echo "ERROR: A died ($mode, loss=$loss)"; cat "$TMP/a-${mode}-${loss}.log"; exit 1; }
        kill -0 "$PID_B" 2>/dev/null || { echo "ERROR: B died ($mode, loss=$loss)"; cat "$TMP/b-${mode}-${loss}.log"; exit 1; }
        elapsed=$(awk "BEGIN{print $elapsed+0.25}")
        awk "BEGIN{exit ($elapsed>=20)?0:1}" && { echo "ERROR: tun timeout"; cat "$TMP/a-${mode}-${loss}.log" "$TMP/b-${mode}-${loss}.log"; exit 1; }
        sleep 0.25
    done

    ip netns exec "$NS_A" ip addr add "${TUN_A_IP}/24" dev "$TUN_DEV"
    ip netns exec "$NS_B" ip addr add "${TUN_B_IP}/24" dev "$TUN_DEV"
    ip netns exec "$NS_A" ip link set "$TUN_DEV" mtu "$YIP_MTU"
    ip netns exec "$NS_B" ip link set "$TUN_DEV" mtu "$YIP_MTU"
    ip netns exec "$NS_A" ip link set "$TUN_DEV" up
    ip netns exec "$NS_B" ip link set "$TUN_DEV" up
    sleep 0.5

    warm_tunnel "$PAIR" "$NS_B" "$TUN_A_IP" "$LOG_A" "$LOG_B" || exit 1

    # Verify the requested dataplane driver actually started.
    if [ "$mode" = "on" ]; then
        grep -q "pipeline: on (workers=" "$TMP/a-${mode}-${loss}.log" || {
            echo "ERROR: peer A did not start pipeline mode"; cat "$TMP/a-${mode}-${loss}.log"; exit 1;
        }
        grep -q "pipeline: on (workers=" "$TMP/b-${mode}-${loss}.log" || {
            echo "ERROR: peer B did not start pipeline mode"; cat "$TMP/b-${mode}-${loss}.log"; exit 1;
        }
    else
        if grep -q "pipeline: on (workers=" "$TMP/a-${mode}-${loss}.log"; then
            echo "ERROR: peer A unexpectedly started pipeline mode when pipeline=off"; exit 1
        fi
    fi
}

# The measure_* functions run inside $(...), where set -e does not apply, so each
# checks its own steps and returns 1, with the reason on stderr, when it has no
# result. Call them through `measure`, which ends the run then.
measure_ping() {
    local out stats
    out="$(ip netns exec "$NS_B" ping -c 20 -i 0.05 -W 2 "$TUN_A_IP")" || { echo "$out" >&2; return 1; }
    # rtt min/avg/max/mdev = 0.234/0.312/0.456/0.045 ms[, pipe 2]
    stats="$(sed -nE 's#^rtt min/avg/max/mdev = [0-9.]+/([0-9.]+)/[0-9.]+/([0-9.]+) ms.*#\1 \2#p' <<<"$out")"
    [ -n "$stats" ] || { echo "$out" >&2; return 1; }
    echo "$stats"
}

# iperf_client <iperf3 args>: one run against a fresh server; prints its JSON.
iperf_client() {
    ip netns exec "$NS_A" iperf3 -s -1 -B "$TUN_A_IP" >/dev/null 2>&1 &
    local spid=$!
    sleep 0.3
    local json
    if ! json="$(ip netns exec "$NS_B" iperf3 -c "$TUN_A_IP" -t "$DURATION" -O 1 -J "$@")"; then
        local err
        err="$(jq -r '.error // empty' <<<"$json" 2>/dev/null || true)"
        echo "iperf3: ${err:-no error given}" >&2
        # The server may still be waiting for its one client.
        kill "$spid" 2>/dev/null || true
        wait "$spid" 2>/dev/null || true
        return 1
    fi
    wait "$spid" 2>/dev/null || true
    echo "$json"
}

# json_number <json> <filter>: the number the filter gives, or fail.
json_number() {
    jq -er "($2) | numbers" <<<"$1" || { echo "iperf3: no $2 in its output" >&2; return 1; }
}

measure_tcp() {
    local json mbps retx
    json="$(iperf_client -P "$1")" || return 1
    mbps="$(json_number "$json" '.end.sum_received.bits_per_second | select(. > 0) / 1e6')" || return 1
    retx="$(json_number "$json" '.end.sum_sent.retransmits')" || return 1
    printf "%.1f %s" "$mbps" "$retx"
}

measure_udp() {
    local json mbps loss
    json="$(iperf_client -u -b 0 -l 1100)" || return 1
    mbps="$(json_number "$json" '.end.sum_received.bits_per_second // .end.sum.bits_per_second | select(. > 0) / 1e6')" || return 1
    loss="$(json_number "$json" '.end.sum.lost_percent')" || return 1
    printf "%.1f %.2f" "$mbps" "$loss"
}

# measure <measure_* function> [args]: sets MEASURED to its output, or prints
# both daemons' logs and ends the run.
measure() {
    if ! MEASURED="$("$@")"; then
        echo "ERROR: measurement failed: $* ($PAIR)" >&2
        cat "$LOG_A" "$LOG_B" >&2 || true
        exit 1
    fi
}

pct_delta() {
    local base="$1" new="$2"
    awk -v b="$base" -v n="$new" 'BEGIN {
        if (b <= 0) { printf "n/a" }
        else {
            pct = ((n - b) / b) * 100.0;
            ratio = n / b;
            printf "%+.1f%% (%.2fx)", pct, ratio;
        }
    }'
}

declare -A RES

for mode in off on; do
    echo "=== Measuring pipeline=${mode} (0% loss, 0ms delay) ===" >&2
    start_pair "$mode" 0 0
    measure measure_ping; read -r p_avg p_mdev <<<"$MEASURED"
    measure measure_tcp 1; read -r t1_mbps t1_retx <<<"$MEASURED"
    measure measure_tcp 4; read -r t4_mbps t4_retx <<<"$MEASURED"
    measure measure_udp; read -r u_mbps u_loss <<<"$MEASURED"
    RES["${mode}_0_ping_avg"]="$p_avg"
    RES["${mode}_0_ping_mdev"]="$p_mdev"
    RES["${mode}_0_tcp1_mbps"]="$t1_mbps"
    RES["${mode}_0_tcp1_retx"]="$t1_retx"
    RES["${mode}_0_tcp4_mbps"]="$t4_mbps"
    RES["${mode}_0_tcp4_retx"]="$t4_retx"
    RES["${mode}_0_udp_mbps"]="$u_mbps"
    RES["${mode}_0_udp_loss"]="$u_loss"

    echo "=== Measuring pipeline=${mode} (5% loss, 5ms delay) ===" >&2
    start_pair "$mode" 5 5
    measure measure_ping; read -r lp_avg lp_mdev <<<"$MEASURED"
    measure measure_tcp 1; read -r lt1_mbps lt1_retx <<<"$MEASURED"
    measure measure_tcp 4; read -r lt4_mbps lt4_retx <<<"$MEASURED"
    RES["${mode}_5_ping_avg"]="$lp_avg"
    RES["${mode}_5_ping_mdev"]="$lp_mdev"
    RES["${mode}_5_tcp1_mbps"]="$lt1_mbps"
    RES["${mode}_5_tcp1_retx"]="$lt1_retx"
    RES["${mode}_5_tcp4_mbps"]="$lt4_mbps"
    RES["${mode}_5_tcp4_retx"]="$lt4_retx"
done

cleanup_pair

WORKERS_LINE="$(grep -m1 "pipeline: on (workers=" "$TMP/a-on-0.log" || true)"

cat <<EOF
### Pipeline (\`pipeline = on\`) vs Non-Pipeline (\`pipeline = off\`) Benchmark

- **Host CPUs:** $(nproc)
- **Duration:** ${DURATION}s per iperf3 run (1s omit), MTU=${YIP_MTU}, \`shards = 1\`
- **Pipeline startup:** \`${WORKERS_LINE}\`

| Scenario | Metric | \`pipeline = off\` (poll) | \`pipeline = on\` (threaded) | Delta |
|---|---|---:|---:|---:|
| **0% loss, 0 ms** | TCP 1-stream | ${RES[off_0_tcp1_mbps]} Mbps (${RES[off_0_tcp1_retx]} retx) | ${RES[on_0_tcp1_mbps]} Mbps (${RES[on_0_tcp1_retx]} retx) | $(pct_delta "${RES[off_0_tcp1_mbps]}" "${RES[on_0_tcp1_mbps]}") |
| **0% loss, 0 ms** | TCP 4-stream | ${RES[off_0_tcp4_mbps]} Mbps (${RES[off_0_tcp4_retx]} retx) | ${RES[on_0_tcp4_mbps]} Mbps (${RES[on_0_tcp4_retx]} retx) | $(pct_delta "${RES[off_0_tcp4_mbps]}" "${RES[on_0_tcp4_mbps]}") |
| **0% loss, 0 ms** | UDP (1100 B) | ${RES[off_0_udp_mbps]} Mbps (${RES[off_0_udp_loss]}% loss) | ${RES[on_0_udp_mbps]} Mbps (${RES[on_0_udp_loss]}% loss) | $(pct_delta "${RES[off_0_udp_mbps]}" "${RES[on_0_udp_mbps]}") |
| **0% loss, 0 ms** | Ping RTT (avg ± mdev) | ${RES[off_0_ping_avg]} ± ${RES[off_0_ping_mdev]} ms | ${RES[on_0_ping_avg]} ± ${RES[on_0_ping_mdev]} ms | $(pct_delta "${RES[off_0_ping_avg]}" "${RES[on_0_ping_avg]}") |
| **5% loss, 5 ms** | TCP 1-stream | ${RES[off_5_tcp1_mbps]} Mbps (${RES[off_5_tcp1_retx]} retx) | ${RES[on_5_tcp1_mbps]} Mbps (${RES[on_5_tcp1_retx]} retx) | $(pct_delta "${RES[off_5_tcp1_mbps]}" "${RES[on_5_tcp1_mbps]}") |
| **5% loss, 5 ms** | TCP 4-stream | ${RES[off_5_tcp4_mbps]} Mbps (${RES[off_5_tcp4_retx]} retx) | ${RES[on_5_tcp4_mbps]} Mbps (${RES[on_5_tcp4_retx]} retx) | $(pct_delta "${RES[off_5_tcp4_mbps]}" "${RES[on_5_tcp4_mbps]}") |
| **5% loss, 5 ms** | Ping RTT (avg ± mdev) | ${RES[off_5_ping_avg]} ± ${RES[off_5_ping_mdev]} ms | ${RES[on_5_ping_avg]} ± ${RES[on_5_ping_mdev]} ms | $(pct_delta "${RES[off_5_ping_avg]}" "${RES[on_5_ping_avg]}") |
EOF

if [ -n "$OUTPUT_JSON" ]; then
    jq -n \
        --arg cpus "$(nproc)" \
        --arg duration "$DURATION" \
        --argjson off_0_tcp1 "${RES[off_0_tcp1_mbps]}" \
        --argjson on_0_tcp1 "${RES[on_0_tcp1_mbps]}" \
        --argjson off_0_tcp4 "${RES[off_0_tcp4_mbps]}" \
        --argjson on_0_tcp4 "${RES[on_0_tcp4_mbps]}" \
        --argjson off_0_udp "${RES[off_0_udp_mbps]}" \
        --argjson on_0_udp "${RES[on_0_udp_mbps]}" \
        --argjson off_0_ping "${RES[off_0_ping_avg]}" \
        --argjson on_0_ping "${RES[on_0_ping_avg]}" \
        --argjson off_5_tcp1 "${RES[off_5_tcp1_mbps]}" \
        --argjson on_5_tcp1 "${RES[on_5_tcp1_mbps]}" \
        --argjson off_5_tcp4 "${RES[off_5_tcp4_mbps]}" \
        --argjson on_5_tcp4 "${RES[on_5_tcp4_mbps]}" \
        --argjson off_5_ping "${RES[off_5_ping_avg]}" \
        --argjson on_5_ping "${RES[on_5_ping_avg]}" \
        '{
            cpus: ($cpus | tonumber),
            duration_s: ($duration | tonumber),
            clean_0pct: {
                tcp1_mbps: { off: $off_0_tcp1, on: $on_0_tcp1 },
                tcp4_mbps: { off: $off_0_tcp4, on: $on_0_tcp4 },
                udp_mbps: { off: $off_0_udp, on: $on_0_udp },
                ping_avg_ms: { off: $off_0_ping, on: $on_0_ping }
            },
            loss_5pct_5ms: {
                tcp1_mbps: { off: $off_5_tcp1, on: $on_5_tcp1 },
                tcp4_mbps: { off: $off_5_tcp4, on: $on_5_tcp4 },
                ping_avg_ms: { off: $off_5_ping, on: $on_5_ping }
            }
        }' > "$OUTPUT_JSON"
fi
