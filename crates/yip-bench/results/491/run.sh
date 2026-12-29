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
udp() {
    echo "$1 $2 packets/s $3% loss seed $4"
    isolate bash "$suite/udp.sh" "$bin" "$@" >"$out/udp-$1-$2-$3-$4.tsv"
}
for codec in hybrid rs rlnc; do udp "$codec" 4000 10 57001; done
for codec in rlnc hybrid rs; do udp "$codec" 2000 5 57001; done
for codec in rs rlnc hybrid; do udp "$codec" 4000 5 57002; done
for codec in hybrid rs rlnc; do udp "$codec" 2000 10 57002; done
for codec in hybrid rlnc rs; do
    echo "Capped profiles for $codec"
    isolate bash "$suite/profiles.sh" final "$bin" "$codec" >"$out/final-$codec.log" 2>&1
done
