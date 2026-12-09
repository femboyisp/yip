#!/usr/bin/env bash
# run-high-rtt-contenders.sh — 100/200/300 ms RTT loss matrix for yip + contenders (#381).
#
# Drives `run-iperf-compare.sh` across RTTS (default: "100 200 300"), LOSS_RATES
# (default: "1 5 10"), and RUNS (default: 3), then reduces the runs with
# `reduce_high_rtt.py` to emit median goodput, run-to-run spread, CSV, Markdown,
# and SVG graph (plus optional baseline regression check against `main`).
#
# Usage:
#   sudo bash crates/yip-bench/tests/run-high-rtt-contenders.sh <path-to-yipd>
#
# Env vars:
#   RTTS="100 200 300"         symmetric RTTs in ms
#   LOSS_RATES="1 5 10"        symmetric netem packet loss %
#   RUNS=3                     repetitions per RTT for median + spread
#   TCP_CC=cubic               TCP congestion control (cubic | bbr)
#   CONTENDERS=all             contender filter passed to run-iperf-compare.sh
#   OUTPUT_PREFIX=high-rtt-contenders
#   BASELINE_CSV=""            optional baseline CSV for regression check
set -euo pipefail

YIPD="${1:?usage: run-high-rtt-contenders.sh <path-to-yipd>}"
RTTS="${RTTS:-100 200 300}"
LOSS_RATES="${LOSS_RATES:-1 5 10}"
RUNS="${RUNS:-3}"
TCP_CC="${TCP_CC:-cubic}"
CONTENDERS="${CONTENDERS:-all}"
OUTPUT_PREFIX="${OUTPUT_PREFIX:-high-rtt-contenders}"
BASELINE_CSV="${BASELINE_CSV:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="$(mktemp -d /tmp/yip-high-rtt-contenders.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

INPUT_ARGS=()
for rtt in $RTTS; do
    one_way=$((rtt / 2))
    for run in $(seq 1 "$RUNS"); do
        out_json="$TMP_DIR/rtt-${rtt}-run-${run}.json"
        echo "=== High-RTT contender sweep: RTT=${rtt}ms (delay=${one_way}ms each way), loss=[${LOSS_RATES}], run=${run}/${RUNS}, cc=${TCP_CC} ===" >&2
        NETEM_DELAY="${one_way}ms" \
        LOSS_RATES="$LOSS_RATES" \
        TCP_CC="$TCP_CC" \
        CONTENDERS="$CONTENDERS" \
        OUTPUT_JSON="$out_json" \
        bash "$SCRIPT_DIR/run-iperf-compare.sh" "$YIPD" >/dev/null
        INPUT_ARGS+=(--input "${rtt}:${out_json}")
    done
done

REDUCE_ARGS=(
    "${INPUT_ARGS[@]}"
    --cc "$TCP_CC"
    --csv "${OUTPUT_PREFIX}.csv"
    --md "${OUTPUT_PREFIX}.md"
    --svg "${OUTPUT_PREFIX}.svg"
)
if [ -n "$BASELINE_CSV" ]; then
    REDUCE_ARGS+=(--baseline-csv "$BASELINE_CSV")
fi

python3 "$SCRIPT_DIR/reduce_high_rtt.py" "${REDUCE_ARGS[@]}"
