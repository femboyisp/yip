#!/usr/bin/env bash
# run-ab.sh <variants file> <outdir>: paired runs of yipd builds on one host.
# Variants file: one "label|binary|extra config lines (\n-separated)" a line.
# Each round runs every variant on every test, in rotated order, with the
# same netem seeds. Raw output is kept for each leg; a failed leg is logged
# and never replaced by a number.
# A third or fourth label with the same binary as the base shows the noise.
# env: ROUNDS=10  SETS="capped long udp"  SECS=10  PROFILES  STEPS  RATES  QUICK=1
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mapfile -t V < <(grep -v '^#' "$1" | grep .); OUT="$(mkdir -p "$2" && cd "$2" && pwd)"
ROUNDS="${ROUNDS:-10}"; SETS="${SETS:-capped long udp}"; SECS="${SECS:-10}"
PROFILES="${PROFILES:-rate-50mbit lte starlink wifi-lossy metro-congested}"
STEPS="${STEPS:-c r1 r5 b3}"; RATES="${RATES:-200 2000}"; FIRST="${FIRST:-1}"
cd "$here/src" || exit 1
T=crates/yip-bench/tests; PROBE="$here/udp-goodput"
iso() { if [ "$EUID" = 0 ]; then unshare -nm bash -c 'mount -t tmpfs -o mode=755 none /run && mkdir -p /run/netns && exec "$@"' ab "$@"
  else unshare -Urnm bash -c 'mount -t tmpfs -o mode=755 none /run && mkdir -p /run/netns && exec "$@"' ab "$@"; fi; }
leg() { # set round label bin extra seed
  local set=$1 r=$2 lab=$3 bin=$4 ex=$5 seed=$6 d rc=0 t0=$SECONDS l0; d="$OUT/$set/r$r-$lab"; mkdir -p "$d"
  l0=$(cut -d' ' -f1 /proc/loadavg)
  case $set in
    capped|capped4)
      iso env CONTENDERS=yip PROFILES="$PROFILES" STREAMS="1 4" REPEATS=1 IPERF_DURATION="$SECS" SCP_SIZE_MB=0 \
        PING_COUNT=20 UL_ROUNDS=0 BERT_CHECK=0 STRICT=1 NETEM_SEED="$seed" YIP_RLC_METRICS=1 \
        YIP_SHARDS=$([ $set = capped4 ] && echo 4 || echo 1) YIP_EXTRA_CONFIG="$ex" \
        OUTPUT_JSON="$d/chaos.json" OUTPUT_MD="$d/chaos.md" bash $T/run-chaos-compare.sh "$bin" >"$d/log" 2>&1 </dev/null || rc=$? ;;
    long|far) local delay=31 steps="$STEPS"; [ $set = far ] && { delay=150; steps="r1 b3"; }
      iso env DELAY=$delay TBF="rate 50mbit burst 32kbit latency 50ms" SHARDS=1 STEPS="$steps" TCP_SECS="$SECS" SEED="$seed" EXTRA_CONF="$ex" \
        bash "$here/sweep.sh" "$bin" "$lab" "$d/sweep.tsv" >"$d/log" 2>&1 </dev/null || rc=$? ;;
    udp) bash $T/rate/run.sh --header >"$d/udp.tsv"
      local rate ip loss c
      for rate in $RATES; do for ip in 4 6; do for loss in 0 10; do
        c=0; FAMILY=$ip YIP_OUTER_FAMILY=$ip SEED=$seed SCENARIO=$loss RATE=$rate FLOWS=2 SECONDS_PER_TRIAL=4 DELAY_MS=5 WIRE_MBIT=0 \
          YIP_SHARDS=1 YIP_MTU=1420 YIP_EXTRA_CONFIG="$ex" YIP_UDP_GAPS=1 \
          timeout 90 bash $T/rate/run.sh yip "$bin" "$PROBE" >>"$d/udp.tsv" 2>>"$d/log" </dev/null || c=$?
        echo "rate=$rate ip=$ip loss=$loss exit=$c" >>"$d/exits"; [ $c = 0 ] || rc=$c
      done; done; done ;;
  esac
  echo "$(date -u +%T) set=$set round=$r $lab seed=$seed exit=$rc secs=$((SECONDS-t0)) load=$l0->$(cut -d' ' -f1 /proc/loadavg)" | tee -a "$OUT/legs.log"
}
{ uname -r; lscpu | grep -E '^(Model name|CPU\(s\)|Thread)'; cat HARNESS_REV; for v in "${V[@]}"; do IFS='|' read -r l b e <<<"$v"; echo "$l $(sha256sum "$b" | cut -c1-64) extra=[$e]"; done; } >"$OUT/host.txt"
for ((r=FIRST; r<FIRST+ROUNDS; r++)); do
  for set in $SETS; do
    for ((i=0; i<${#V[@]}; i++)); do
      IFS='|' read -r lab bin ex <<<"${V[$(((i+r)%${#V[@]}))]}"
      leg "$set" "$r" "$lab" "$bin" "$ex" "$((57000+10*r))"
    done
  done
done
echo done >"$OUT/done"
