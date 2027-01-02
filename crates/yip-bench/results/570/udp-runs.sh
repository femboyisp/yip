#!/usr/bin/env bash
# Run from the repository root in an isolated Linux network namespace.
set -euo pipefail
[[ $# == 1 && -x "$1" ]] || exit 2
script="$(dirname "$0")/udp.sh"
printf 'codec\tpps\tloss_pct\tseed\tmeasured_loss_pct\tdelivered\trlnc_sent\trlnc_recovered\tinvalid\n'
for seed in 57001 57002 57003; do
    for pps in 2000 4000; do
        for loss in 5 10; do
            order=(rs rlnc)
            if (( (seed + loss) % 2 )); then order=(rlnc rs); fi
            for codec in "${order[@]}"; do
                bash "$script" "$1" "$codec" "$pps" "$loss" "$seed"
            done
        done
    done
done
