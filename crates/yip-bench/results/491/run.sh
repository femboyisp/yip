#!/usr/bin/env bash
# Run the #491 codec comparison with one release binary on Linux.
# Each run gets a private network and mount namespace.
set -euo pipefail
[[ $# == 1 && -x "$1" ]] || exit 2
bin=$(realpath "$1")
out=${OUT_DIR:-$(mktemp -d)}
mkdir -p "$out"
suite=crates/yip-bench/results/570
export OUT_DIR="$out"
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
printf 'codec\tpps\tloss_pct\tseed\tmeasured_loss_pct\tdelivered\trlnc_sent\trlnc_recovered\tinvalid\n' >"$out/udp.tsv"
udp() {
    echo "$1 $2 packets/s $3% loss seed $4"
    isolate bash "$suite/udp.sh" "$bin" "$@" >>"$out/udp.tsv"
}
for codec in hybrid rs rlnc; do udp "$codec" 4000 10 57001; done
for codec in rlnc hybrid rs; do udp "$codec" 2000 5 57001; done
for codec in rs rlnc hybrid; do udp "$codec" 4000 5 57002; done
for codec in hybrid rs rlnc; do udp "$codec" 2000 10 57002; done
for codec in hybrid rlnc rs; do
    echo "Capped profiles for $codec"
    isolate bash "$suite/profiles.sh" final "$bin" "$codec" >"$out/final-$codec.log" 2>&1
done
