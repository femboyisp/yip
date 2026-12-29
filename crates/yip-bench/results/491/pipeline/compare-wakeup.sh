#!/usr/bin/env bash
# Run from the a48627d harness checkout. Each trial gets fresh namespaces.
set -euo pipefail
export LC_ALL=C
if [[ $# != 3 || ! -x $1 || ! -x $2 || ! -x $3 ]]; then
    echo "usage: bash $0 /path/to/park /path/to/wake /path/to/udp-goodput" >&2
    exit 2
fi
park=$1
wake=$2
probe=$3
runner=crates/yip-bench/results/491/rate/run.sh
if cmp -s "$park" "$wake"; then
    echo "expected distinct control and candidate binaries" >&2
    exit 2
fi
export RATE=2000 FLOWS=2 SECONDS_PER_TRIAL=4 DELAY_MS=5 WIRE_MBIT=0
export YIP_SHARDS=1 YIP_MTU=1420 YIP_EXTRA_CONFIG='pipeline=on\npipeline_workers=1'
export YIP_UDP_GAPS=1
unset YIP_REKEY_INTERVAL_MS

# Keep stderr separate from the runner's tabular output. Extract the TUN
# counters from both snapshots. A missing counter must fail the run.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
header=$(bash "$runner" --header)
printf 'build\t%s\tsender_tun_tx_drop\treceiver_tun_rx_drop\n' "$header"
for seed in 57011 57012 57013; do
    for ip in 4 6; do
        for loss in 0 10; do
            arms=(park wake)
            if (((seed - 57011 + (ip == 6) + (loss == 10)) % 2)); then arms=(wake park); fi
            for arm in "${arms[@]}"; do
                echo "seed=$seed ip=$ip loss=$loss build=$arm" >&2
                row=$(FAMILY=$ip YIP_OUTER_FAMILY=$ip SEED=$seed SCENARIO=$loss \
                    timeout 60 bash "$runner" yip "${!arm}" "$probe" 2>"$log") || {
                    rc=$?
                    echo "Trial failed with exit code $rc" >&2
                    printf '%s\n' "$row" >&2
                    cat "$log" >&2
                    exit "$rc"
                }
                drops=$(awk '
                    $1 == "udp-link" && $3 == "dev=yip0" {
                        key = $2
                        if ($4 !~ /^rx_drop=[0-9]+$/ || $5 !~ /^tx_drop=[0-9]+$/) bad = 1
                        field = key ~ /^sender-/ ? $5 : $4
                        if (++seen[key] != 1) bad = 1
                        sub(/^[^=]+=/, "", field)
                        count[key] = field
                    }
                    END {
                        if (bad || !seen["sender-after"] || !seen["sender-before"] ||
                            !seen["receiver-after"] || !seen["receiver-before"]) exit 1
                        tx = count["sender-after"] - count["sender-before"]
                        rx = count["receiver-after"] - count["receiver-before"]
                        if (tx < 0 || rx < 0) exit 1
                        printf "%d\t%d", tx, rx
                    }' "$log") || {
                        echo "Missing or inconsistent TUN counters" >&2
                        cat "$log" >&2
                        exit 1
                    }
                printf '%s\t%s\t%s\n' "$arm" "$row" "$drops"
            done
        done
    done
done
