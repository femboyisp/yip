#!/usr/bin/env bash
# Run the #491 codec comparison on Linux. An optional second binary
# compares the previous hybrid implementation in the RLNC-only slot.
# Each run gets a private network and mount namespace.
set -euo pipefail
[[ $# == 1 || $# == 2 ]] && [[ -x "$1" ]] || exit 2
bin=$(realpath "$1")
reference=rlnc
if [[ $# == 2 ]]; then
    [[ -x "$2" && ${RECHECKS_ONLY:-0} != 1 ]] || exit 2
    prior=$(realpath "$2")
    reference=previous
fi
out=${OUT_DIR:-$(mktemp -d)}
mkdir -p "$out"
suite=crates/yip-bench/results/570
export OUT_DIR="$out" YIP_RLC_METRICS=1
echo "Writing results under $out"
isolate() {
    unshare --user --map-root-user --net --mount --pid --fork --mount-proc \
        bash -ec 'mount -t tmpfs tmpfs /run; exec "$@"' bash "$@"
}
if [[ ${RECHECKS_ONLY:-0} == 1 ]]; then
    export CONTENDERS=yip STREAMS=4 REPEATS=3 IPERF_DURATION=10
    export SCP_SIZE_MB=0 PING_COUNT=20 UL_ROUNDS=0 STRICT=1 NETEM_SEED=57011
    repeat_profile() {
        export PROFILES=$1 YIP_EXTRA_CONFIG="fec_codec=$2" OUTPUT_JSON="$out/$3.json"
        isolate bash crates/yip-bench/tests/run-chaos-compare.sh "$bin" >"$out/$3.log" 2>&1
    }
    repeat_profile rate-50mbit hybrid repeat-hybrid-50
    for codec in rs rlnc hybrid; do
        repeat_profile starlink "$codec" "starlink-$codec"
    done
    exit 0
fi
select_mode() {
    binary=$bin
    codec=$1
    if [[ "$1" == previous ]]; then
        binary=$prior
        codec=hybrid
    fi
}
printf 'variant\tcodec\tpps\tloss_pct\tseed\tmeasured_loss_pct\tdelivered\trlnc_sent\trlnc_recovered\tinvalid\trlc_sent\trlc_recovered\n' >"$out/udp.tsv"
udp() {
    echo "$1 $2 packets/s $3% loss seed $4"
    select_mode "$1"
    row=$(isolate bash "$suite/udp.sh" "$binary" "$codec" "$2" "$3" "$4")
    printf '%s\t%s\n' "$1" "$row" >>"$out/udp.tsv"
}
for mode in hybrid rs "$reference"; do udp "$mode" 4000 10 57001; done
for mode in "$reference" hybrid rs; do udp "$mode" 2000 5 57001; done
for mode in rs "$reference" hybrid; do udp "$mode" 4000 5 57002; done
for mode in hybrid rs "$reference"; do udp "$mode" 2000 10 57002; done
for mode in hybrid "$reference" rs; do
    echo "Capped profiles for $mode"
    select_mode "$mode"
    export OUT_DIR="$out/$mode"
    isolate bash "$suite/profiles.sh" final "$binary" "$codec" >"$out/final-$mode.log" 2>&1
    cp "$OUT_DIR/final-$codec.json" "$out/final-$mode.json"
done
