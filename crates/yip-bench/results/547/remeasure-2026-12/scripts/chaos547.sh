#!/usr/bin/env bash
# chaos547.sh: ab449x.sh without sudo (run inside ns602.sh), without the build yield, and with
# DEADLINE/ROUND_SECS: no round or rerun starts that would not end before DEADLINE (exit 3).
# ab449x.sh: ab449v6.sh plus env AB_PROFILES, AB_STREAMS, FIRST_ROUND, NO_BURST=1 (#547 extra rounds),
# and a round is void if any cargo/rustc/run-chaos-compare outside this tree ran during it (procwatch.py).
# ab449v6.sh <outdir> <rounds> <chaos-script> bin:lab ... (order rotates per round)
# Per round: #449 capped profiles (run-chaos-compare.sh, STRICT=1, wire
# namespace) for each build, then #522 burst steps (sweepw.sh b3 and b5, fresh
# tunnel) for each build in the same order. Each round starts at foreign load
# < 4 cores (fload.py), sampled every 5 s; a waiting #586 build goes first. If any arm is void (STRICT exit, a netem
# check row with drops outside netem or too few packets, load >= 4) the whole
# round of that kind is void and rerun, at most twice. Kept rounds: each
# build's files are moved into place, then the round marker
# (chaos-r<r>.ok / burst.rows/r<r>.tsv) is written last. $OUT/voids lists every
# voided arm by build.
OUT="$1"; ROUNDS="$2"; SCRIPT="$3"; shift 3; L=("$@"); D="$(dirname "$(readlink -f "$0")")"
MIN_PKTS="${MIN_PKTS:-5000}"
mkdir -p "$OUT/burst.rows"
# foreign load: the machine's busy cores less this driver's own process tree
waitload() { while :; do l=$(python3 "$D/fload.py" once $$ 15); awk -v l="$l" 'BEGIN{exit !(l < 4)}' && break; done; }
# chaos_extra <json>: the checks run-chaos-compare.sh doesn't make itself
chaos_extra() {
  python3 - "$1" "$MIN_PKTS" <<'PY'
import json, sys
try: j = json.load(open(sys.argv[1]))
except Exception: print("summary JSON unreadable"); sys.exit()
for c in j.get("netem_checks", []):
    if c.get("drops_outside_netem") != 0: print(f'{c["profile"]} {c["direction"]}: drops outside netem {c.get("drops_outside_netem")}')
    if c["direction"] == "A-B" and (c.get("loss_packets") or 0) < int(sys.argv[2]): print(f'{c["profile"]} A-B: {c.get("loss_packets")} packets')
    if c.get("skb_check") != "ok": print(f'{c["profile"]} {c["direction"]}: skb {c.get("skb_check")}')
PY
}
round() { # kind r order...
  [ "$(( $(date +%s) + ROUND_SECS ))" -lt "$DEADLINE" ] || { echo "deadline before round $2"; exit 3; }
  local kind=$1 r=$2; shift 2; local o=("$@") try bl bin lab bad mx l0 sp why
  if [ "$kind" = chaos ]; then [ -e "$OUT/chaos-r$r.ok" ] || [ -e "$OUT/chaos-r$r.void" ] && return
  else [ -e "$OUT/burst.rows/r$r.tsv" ] || [ -e "$OUT/burst.rows/r$r.void" ] && return; fi
  for try in 0 1 2; do
    [ "$(( $(date +%s) + ROUND_SECS ))" -lt "$DEADLINE" ] || { echo "deadline before try $try of round $r"; exit 3; }
    waitload; l0=$l
    : > "$OUT/load.$$"; python3 "$D/fload.py" watch $$ 5 "$OUT/load.$$" & sp=$!
    : > "$OUT/procs.$$"; python3 "$D/procwatch.py" $$ 1 "$OUT/procs.$$" & pw=$!
    bad=""; : > "$OUT/try.tsv"
    for bl in "${o[@]}"; do bin="${bl%%:*}"; lab="${bl##*:}"; why=""
      if [ "$kind" = chaos ]; then
        env CONTENDERS=yip PROFILES="${AB_PROFILES:-rate-50mbit lte starlink wifi-lossy metro-congested}" \
          STREAMS="${AB_STREAMS:-1 4}" REPEATS=3 SCP_SIZE_MB=0 PING_COUNT=20 UL_ROUNDS=0 \
          OUTPUT_JSON="$OUT/try-$lab.json" OUTPUT_MD="$OUT/try-$lab.md" \
          STRICT=1 bash "$SCRIPT" "$bin" >"$OUT/try-$lab.log" 2>&1 || why="rc=$? (strict) "
        why+="$(chaos_extra "$OUT/try-$lab.json" | tr '\n' ' ')"
      else
        for s in b3 b5; do env STEPS="$s" ${EXPECT_RETX_COUNTER:+EXPECT_RETX_COUNTER="$EXPECT_RETX_COUNTER"} ${RAW_DIR:+RAW_DIR="$RAW_DIR"} \
          bash "$D/sweepw.sh" "$bin" "$lab" "$OUT/try.tsv" >/dev/null 2>"$OUT/err.$$" || why+="rc=$? $s $(tr '\n' ' ' < "$OUT/err.$$")"; done
      fi
      echo "round=$r $kind $lab try=$try $(date +%T) ${why:+INVALID: $why}" >> "$OUT/legs.log"
      [ -n "$why" ] && { bad+="$lab "; echo "round=$r $kind try=$try $lab $why" >> "$OUT/voids"; }
    done
    kill $sp 2>/dev/null; wait $sp 2>/dev/null; mx=$(sort -g "$OUT/load.$$" | tail -1)
    kill $pw 2>/dev/null; wait $pw 2>/dev/null
    # another session's cargo/rustc/run-chaos-compare during the round voids it (both arms)
    if [ -s "$OUT/procs.$$" ]; then bad+="foreign-procs "; echo "round=$r $kind try=$try all: foreign process: $(head -1 "$OUT/procs.$$" | cut -c1-140) ($(wc -l < "$OUT/procs.$$") seen)" >> "$OUT/voids"; fi
    echo "  round=$r $kind try=$try start_load=$l0 max_load=$mx ${bad:+void: $bad}" >> "$OUT/legs.log"
    if [ -z "$bad" ] && awk -v m="$mx" 'BEGIN{exit !(m < 4)}'; then
      if [ "$kind" = chaos ]; then
        for bl in "${o[@]}"; do lab="${bl##*:}"
          mv "$OUT/try-$lab.md" "$OUT/$lab-r$r.md"; mv "$OUT/try-$lab.log" "$OUT/$lab-r$r.log"; mv "$OUT/try-$lab.json" "$OUT/$lab-r$r.json"; done
        echo "$(date +%T) load $l0-$mx" > "$OUT/chaos-r$r.ok"
      else sed "s/\$/\t$r\t$l0\t$mx/" "$OUT/try.tsv" > "$OUT/burst.rows/r$r.tsv.tmp" && mv "$OUT/burst.rows/r$r.tsv.tmp" "$OUT/burst.rows/r$r.tsv"; fi
      return
    fi
    [ -z "$bad" ] && echo "round=$r $kind try=$try all: max load $mx" >> "$OUT/voids"
  done
  if [ "$kind" = chaos ]; then touch "$OUT/chaos-r$r.void"; else touch "$OUT/burst.rows/r$r.void"; fi
}
for r in $(seq "${FIRST_ROUND:-1}" "$ROUNDS"); do
  n=${#L[@]}; o=(); for j in $(seq 0 $((n-1))); do o+=("${L[$(( (r-1+j) % n ))]}"); done
  round chaos "$r" "${o[@]}"
  [ "${NO_BURST:-0}" = 1 ] || round burst "$r" "${o[@]}"
done
echo done > "$OUT/done"
