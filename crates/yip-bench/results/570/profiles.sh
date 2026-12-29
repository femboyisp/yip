#!/usr/bin/env bash
# Run from the repository root in an isolated network namespace. Use
# absolute paths for the release binaries for each mode.
# Export YIP_RLC_METRICS=1 to include RLC-v1 counters separately in JSON.
set -euo pipefail
out=${OUT_DIR:-$(mktemp -d)}
mkdir -p "$out"
echo "Writing results under $out"
export CONTENDERS=yip PROFILES="rate-50mbit lte starlink wifi-lossy metro-congested"
export STREAMS=4 REPEATS=3 IPERF_DURATION=10 SCP_SIZE_MB=0 PING_COUNT=20 UL_ROUNDS=0 STRICT=1
unset NETEM_SEED
series=${1:-}
case "$series" in
    capped)
        [[ $# == 3 && -x "$2" && -x "$3" ]] || exit 2
        variants=(base rs rlnc)
        candidate=$3
        ;;
    floor)
        [[ $# == 2 && -x "$2" ]] || exit 2
        variants=(rs rlnc)
        candidate=$2
        export IPERF_DURATION=6
        ;;
    matched|final)
        [[ $# == 3 && -x "$2" && ($3 == rs || $3 == rlnc || $3 == hybrid) ]] || exit 2
        variants=("$3")
        candidate=$2
        export NETEM_SEED=57011
        ;;
    *) exit 2 ;;
esac
for variant in "${variants[@]}"; do
    bin=$candidate
    if [[ "$variant" == base ]]; then
        bin=$2
        export YIP_EXTRA_CONFIG=""
    else
        export YIP_EXTRA_CONFIG="fec_codec=$variant"
        if [[ "$series" == floor ]]; then
            YIP_EXTRA_CONFIG+='\nfec_redundancy=25'
        fi
    fi
    OUTPUT_JSON="$out/$series-$variant.json" bash crates/yip-bench/tests/run-chaos-compare.sh "$bin"
done
if [[ "$series" == capped || "$series" == floor ]]; then
    python3 "$(dirname "$0")/check.py" "$out" --series "$series"
fi
