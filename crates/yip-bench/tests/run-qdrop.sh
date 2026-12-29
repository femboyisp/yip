#!/usr/bin/env bash
# run-qdrop.sh — what a yip tunnel costs at a bottleneck that drops from its
# queue, on a clean path (#522, #547).
#
# One CUBIC stream through the tunnel, A -> B, across a wire namespace
# (netem_wire_link in netem-lib.sh): netem delays each direction by RTT/2, and a
# tbf under netem on A's side is the bottleneck. Three bottlenecks:
#   deep     netem's limit far above the delay line, a tbf queue of about one
#            BDP (DEEP_QUEUE_BDP)
#   shallow  the same with about 0.1 BDP of queue (SHALLOW_QUEUE_BDP)
#   policer  netem's limit at the delay line's packets at full rate
#            (POLICER_LIMIT_FACTOR), so netem itself drops what comes faster
#            than the rate; a shallow tbf after it
# The path states no loss: in deep and shallow every netem drop voids the cell;
# in policer netem's drops are the bottleneck's and are reported as such.
#
# Usage: sudo run-qdrop.sh <out_dir> <yipd>:<label> [<yipd>:<label> ...]
#   KINDS="deep policer shallow"  RTTS="100 200"  RATE_MBIT=50  TCP_SECS=30
#   N_DEEP=6 N_POLICER=4 N_SHALLOW=4  rounds per kind and RTT
#   PLAIN_N=2        plain TCP without yip per kind and RTT, the reference
#   MIN_PKTS=5000    fewest packets netem must see A -> B for a cell to count
#   RERUNS=2         reruns of a voided round, then the round stays void
#   KEEP_BACKLOG=1   retain the host backlog limit in a private user namespace
#   LOAD_MAX=4       a cell whose load (see FLOAD) reaches this is void
#   FLOAD=<fload.py> count foreign load in cores instead of the load average
#   PROCWATCH=<procwatch.py> a run is void if a cargo, rustc or
#                    run-chaos-compare outside this script ran during it
#                    (another session building or benchmarking unlocked)
#   ROUND_HOOK=<cmd> run before each round's load check (e.g. to let a
#                    waiting build go first)
#   EXPECT_RETX_COUNTER="<labels>"  builds whose `yipctl fec status` must
#                    report retransmit_symbols_tx (proves #547's code ran)
#   NO_FEC_CHECK="<labels>"  older builds (a release) whose fec status lacks
#                    the counters: their runs aren't voided for it
#   RAW_DIR          keep each run's iperf3 JSON, yipctl fec status and
#                    metrics before/after, and pings here
#   DEADLINE         epoch seconds: start no round after DEADLINE - ROUND_SECS
#   NETEM_LIB        netem-lib.sh from #599 (default: next to this script)
#
# A round runs every build once, in an order rotated per round; if any arm is
# void (a netem check, drops outside netem and the tbf, too few packets, an
# offload back on, an unreadable counter, load) the whole round is rerun, at
# most RERUNS times, so no build gets only its luckier runs kept. Each cell is a
# fresh namespace pair, wire and tunnel. A kept round's rows land in
# <out_dir>/rows/<kind>-<rtt>-r<round>.jsonl in one rename, which is also its
# marker: a rerun of the harness resumes after it. <out_dir>/manifest pins the
# binaries, this script, netem-lib.sh and the knobs; a different one refuses.
# <out_dir>/voids.jsonl has every voided run with its build and reasons.
# qdrop_table.py reads the rows.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETEM_LIB="${NETEM_LIB:-$HERE/netem-lib.sh}"
# shellcheck source=/dev/null
source "$NETEM_LIB" || { echo "[error] cannot source $NETEM_LIB" >&2; exit 2; }

OUT="${1:?usage: run-qdrop.sh <out_dir> <yipd>:<label> ...}"; shift
[ $# -ge 1 ] || { echo "usage: run-qdrop.sh <out_dir> <yipd>:<label> ..." >&2; exit 2; }
KINDS="${KINDS:-deep policer shallow}"; RTTS="${RTTS:-100 200}"
RATE_MBIT="${RATE_MBIT:-50}"; TCP_SECS="${TCP_SECS:-30}"
N_DEEP="${N_DEEP:-6}"; N_POLICER="${N_POLICER:-4}"; N_SHALLOW="${N_SHALLOW:-4}"; PLAIN_N="${PLAIN_N:-2}"
MIN_PKTS="${MIN_PKTS:-5000}"; RERUNS="${RERUNS:-2}"; LOAD_MAX="${LOAD_MAX:-4}"
DEEP_QUEUE_BDP="${DEEP_QUEUE_BDP:-1}"; SHALLOW_QUEUE_BDP="${SHALLOW_QUEUE_BDP:-0.1}"
POLICER_LIMIT_FACTOR="${POLICER_LIMIT_FACTOR:-1.0}"; EXPECT_RETX_COUNTER="${EXPECT_RETX_COUNTER:-}"
NS_A=qdA; NS_B=qdB; VA=qa; VB=qb; A_IP=10.79.0.1; B_IP=10.79.0.2; TA=10.80.0.1; TB=10.80.0.2
W="$(netem_wire_ns "$NS_A")"

declare -a BINS LABS
for bl in "$@"; do
    BINS+=("$(readlink -f "${bl%%:*}")"); LABS+=("${bl##*:}")
    [ -x "${BINS[-1]}" ] || { echo "[error] ${bl%%:*} is not executable" >&2; exit 2; }
done
mkdir -p "$OUT/rows" "$OUT/plain"
MAN="$( { for b in "${BINS[@]}"; do md5sum "$b" | cut -d' ' -f1; done; echo "${LABS[*]}"
         md5sum "${BASH_SOURCE[0]}" "$NETEM_LIB" | cut -d' ' -f1
         echo "$KINDS|$RTTS|$RATE_MBIT|$TCP_SECS|$N_DEEP/$N_POLICER/$N_SHALLOW/$PLAIN_N|$MIN_PKTS|$DEEP_QUEUE_BDP|$SHALLOW_QUEUE_BDP|$POLICER_LIMIT_FACTOR|$EXPECT_RETX_COUNTER|${KEEP_BACKLOG:-0}"; } | tr '\n' ' ')"
if [ -e "$OUT/manifest" ]; then
    [ "$(cat "$OUT/manifest")" = "$MAN" ] || { echo "[error] $OUT/manifest differs (other binaries, scripts or knobs); not resuming" >&2; exit 5; }
else echo "$MAN" > "$OUT/manifest"; fi

T="$(private_dir)" || exit 2
OLD_BACKLOG=
if [[ ${KEEP_BACKLOG:-0} != 1 ]]; then
    OLD_BACKLOG="$(sysctl -n net.core.netdev_max_backlog)" || exit 2
fi
cleanup() {
    teardown
    [[ -n $OLD_BACKLOG ]] && sysctl -qw net.core.netdev_max_backlog="$OLD_BACKLOG" >/dev/null && echo "netdev_max_backlog restored to $OLD_BACKLOG" >> "$OUT/run.log"
    rm -rf -- "$T"
}
teardown() {
    local ns
    for ns in "$NS_A" "$NS_B" "$W"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# The hop's own capacity: veth_xmit drops what the receiver's backlog has no
# room for. Host-wide, so the old value is noted and put back.
if [[ -n $OLD_BACKLOG ]]; then
    sysctl -qw net.core.netdev_max_backlog=10000 || { echo "[error] cannot set net.core.netdev_max_backlog (root?)" >&2; exit 2; }
    backlog="$OLD_BACKLOG -> 10000"
else
    backlog=unchanged
fi
echo "$(date -Is) start; netdev_max_backlog $backlog; netem-lib $(md5sum "$NETEM_LIB" | cut -d' ' -f1)" >> "$OUT/run.log"

# Load: the 1-min load average, or with FLOAD=<fload.py> the foreign load in
# cores (the machine's busy time less this script's own process tree, so the
# tunnel and iperf3 under test don't count against it).
ROOT_PID=$$
load1() { if [ -n "${FLOAD:-}" ]; then python3 "$FLOAD" once "$ROOT_PID" 5; else cut -d' ' -f1 /proc/loadavg; fi; }
waitload() {
    [ -n "${ROUND_HOOK:-}" ] && $ROUND_HOOK
    while ! awk -v l="$(load1)" -v m="$LOAD_MAX" 'BEGIN{exit !(l < m)}'; do [ -n "${FLOAD:-}" ] || sleep 15; done
}

# offloads_read_back <ns> <dev>: 0 if GSO, TSO, UDP segmentation and GRO all
# still read back off (netem_offloads_off set them at the start of the cell).
offloads_read_back() {
    local k
    k="$(ip netns exec "$1" ethtool -k "$2" 2>/dev/null)" || return 1
    ! grep -Eq '^(generic-segmentation-offload|tcp-segmentation-offload|tx-udp-segmentation|generic-receive-offload): on' <<<"$k"
}

# nft counters at both wire ports' ingress, i.e. what each end put on the wire,
# one frame per packet (GRO off), before netem: yip data packets (first payload
# byte Data = 2 or SteeredData = 9), all yip packets, TCP (the plain reference),
# everything. Bytes are IP bytes.
wire_counters_add() {
    local dev rules=""
    for dev in wa wb; do
        rules+="chain $dev { type filter hook ingress device \"$dev\" priority 0;
            udp dport 443 @th,64,8 { 2, 9 } counter comment \"data\"
            udp dport 443 counter comment \"yip\"
            ip protocol tcp counter comment \"tcp\"
            counter comment \"all\"
        }
        "
    done
    ip netns exec "$W" nft -f - <<<"table netdev qd {
        $rules
    }"
}
wire_counters() { ip netns exec "$W" nft -j list table netdev qd 2>/dev/null; }

# cell <kind> <rtt> <bin|plain> <label> <round> <row file>: one run; appends a
# JSON row with "valid" and "void_reasons". Returns 10 if the wire can't be
# built (fatal), else 0.
cell() {
    local kind=$1 rtt=$2 bin=$3 lab=$4 round=$5 row=$6
    local owd=$((rtt / 2)) bdp_pkts delay_pkts limit=200000 qms burst reasons=()
    bdp_pkts=$(( RATE_MBIT * 1000 * rtt / 8 / 1500 ))
    delay_pkts=$(( RATE_MBIT * 1000 * owd / 8 / 1500 ))
    case "$kind" in
        deep) qms=$(awk -v r="$rtt" -v f="$DEEP_QUEUE_BDP" 'BEGIN{printf "%d", r * f}') ;;
        shallow|policer) qms=$(awk -v r="$rtt" -v f="$SHALLOW_QUEUE_BDP" 'BEGIN{q = r * f; printf "%d", (q < 2 ? 2 : q)}') ;;
        *) echo "[error] unknown kind $kind" >&2; return 10 ;;
    esac
    [ "$kind" = policer ] && limit=$(awk -v d="$delay_pkts" -v f="$POLICER_LIMIT_FACTOR" 'BEGIN{printf "%d", d * f + 0.999}')
    burst=$(( RATE_MBIT * 1000 / 8 )); [ "$burst" -lt 3200 ] && burst=3200

    teardown
    ip netns add "$NS_A" && ip netns add "$NS_B" || return 10
    netem_wire_link "$NS_A" "$VA" "$NS_B" "$VB" || { echo "[error] netem_wire_link failed" >&2; return 10; }
    ip -n "$NS_A" addr add "$A_IP/24" dev "$VA"; ip -n "$NS_B" addr add "$B_IP/24" dev "$VB"
    local ns
    for ns in "$NS_A" "$NS_B"; do
        ip -n "$ns" link set lo up
        ip netns exec "$ns" sysctl -qw net.ipv4.tcp_no_metrics_save=1 net.ipv4.tcp_congestion_control=cubic \
            net.ipv4.tcp_rmem="4096 131072 67108864" net.ipv4.tcp_wmem="4096 16384 67108864"
    done
    ip -n "$NS_A" link set "$VA" up; ip -n "$NS_B" link set "$VB" up
    local wns wdev rns rdev
    read -r wns wdev <<<"$(netem_where "$NS_A" "$VA")"
    read -r rns rdev <<<"$(netem_where "$NS_B" "$VB")"
    ip netns exec "$wns" tc qdisc add dev "$wdev" root handle 1: netem delay "${owd}ms" limit "$limit" || return 10
    ip netns exec "$wns" tc qdisc add dev "$wdev" parent 1:1 handle 10: tbf rate "${RATE_MBIT}mbit" burst "$burst" latency "${qms}ms" || return 10
    ip netns exec "$rns" tc qdisc add dev "$rdev" root netem delay "${owd}ms" limit 200000 || return 10

    local base dst="$B_IP" pid_a="" pid_b=""
    base="$(ip netns exec "$NS_A" ping -n -c 5 -i 0.2 "$B_IP" 2>/dev/null | awk -F'[=/ ]' '/^rtt|^round-trip/{for(i=1;i<=NF;i++) if($i ~ /^[0-9.]+$/){print $i; exit}}')"
    [ -n "$base" ] || reasons+=("no base ping")
    if [ "$bin" != plain ]; then
        local K1 K2 side K P L E
        K1="$("$bin" --genkey)"; K2="$("$bin" --genkey)"
        kv() { grep "^$2=" <<<"$1" | cut -d= -f2; }
        for side in a b; do
            if [ $side = a ]; then K="$K1"; P="$K2"; L=$A_IP; E=$B_IP; else K="$K2"; P="$K1"; L=$B_IP; E=$A_IP; fi
            printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\npeer_public=%s\npq_public_key=%s\nlisten=%s:443\npeer_endpoint=%s:443\ndevice=yip0\ncontrol_socket=%s/%s.sock\n' \
                "$(kv "$K" private)" "$(kv "$K" public)" "$(kv "$K" local_pq_seed)" "$(kv "$P" public)" "$(kv "$P" pq_public)" "$L" "$E" "$T" "$side" > "$T/$side.conf"
        done
        rm -f "$T"/a.sock "$T"/b.sock
        ip netns exec "$NS_A" "$bin" "$T/a.conf" >"$T/a.log" 2>&1 & pid_a=$!
        ip netns exec "$NS_B" "$bin" "$T/b.conf" >"$T/b.log" 2>&1 & pid_b=$!
        for _ in $(seq 80); do ip -n "$NS_A" link show yip0 >/dev/null 2>&1 && ip -n "$NS_B" link show yip0 >/dev/null 2>&1 && break; sleep 0.25; done
        ip -n "$NS_A" addr add "$TA/24" dev yip0; ip -n "$NS_B" addr add "$TB/24" dev yip0
        ip -n "$NS_A" link set yip0 up; ip -n "$NS_B" link set yip0 up
        for _ in $(seq 60); do ip netns exec "$NS_A" ping -c1 -W1 "$TB" >/dev/null 2>&1 && break; sleep 0.5; done
        ln -sf "$bin" "$T/yipctl"
        dst="$TB"
    fi
    fec() { [ "$bin" = plain ] && { echo '{}'; return; }; ip netns exec "$1" "$T/yipctl" fec status --json --control "$T/$2.sock" 2>/dev/null || echo 'null'; }
    ip netns exec "$NS_B" iperf3 -s -1 -p 5201 >/dev/null 2>&1 & local pid_s=$!
    wire_counters_add || reasons+=("nft counters not added")
    sleep 0.5

    local fa0 fb0 n0 fa1 fb1 n1 pc0 pc1 j
    metrics() { [ -n "${RAW_DIR:-}" ] && [ "$bin" != plain ] && ip netns exec "$1" "$T/yipctl" metrics --control "$T/$2.sock" > "$3" 2>&1; }
    metrics "$NS_A" a "$T/ma0"; metrics "$NS_B" b "$T/mb0"
    fa0="$(fec "$NS_A" a)"; fb0="$(fec "$NS_B" b)"; n0="$(wire_counters)"
    netem_cell_begin A-B "$NS_A" "$VA"; netem_cell_begin B-A "$NS_B" "$VB"
    pc0="$(netem_path_counts "$NS_A" "$VA")"
    ip netns exec "$NS_A" ping -n -i 0.2 "$B_IP" > "$T/ping" 2>&1 & local pid_p=$!
    : > "$T/load"
    if [ -n "${FLOAD:-}" ]; then python3 "$FLOAD" watch "$ROOT_PID" 5 "$T/load" & else ( while :; do load1 >> "$T/load"; sleep 5; done ) & fi
    local pid_l=$!
    : > "$T/procs"; local pid_w=""
    [ -n "${PROCWATCH:-}" ] && { python3 "$PROCWATCH" "$ROOT_PID" 1 "$T/procs" & pid_w=$!; }
    # a snapshot at 10 s, to tell slow start's overshoot from the steady state
    rm -f "$T"/nftmid "$T"/famid "$T"/qmid "$T"/q0
    printf '%s' "${NETEM_CB_Q[A-B]}" > "$T/q0"
    ( sleep 10; wire_counters > "$T/nftmid"; fec "$NS_A" a > "$T/famid"
      qdisc_counts ip netns exec "$wns" tc -s qdisc show dev "$wdev" > "$T/qmid" ) & local pid_m=$!
    # observation only (prereg-547-deep200.md): sender's fec status once a second, same for every build
    : > "$T/fecseries"; ( while :; do printf '%s %s\n' "$(date +%s.%N)" "$(fec "$NS_A" a | tr -d '\n')" >> "$T/fecseries"; sleep 1; done ) & local pid_f=$!
    j="$(ip netns exec "$NS_A" timeout $((TCP_SECS + 40)) iperf3 -c "$dst" -p 5201 -t "$TCP_SECS" -C cubic -J 2>/dev/null)" || reasons+=("iperf3 failed")
    kill "$pid_p" 2>/dev/null; wait "$pid_p" 2>/dev/null
    # Let the queues drain so netem has passed or dropped all it took in.
    sleep "$(awk -v r="$rtt" -v q="$qms" 'BEGIN{printf "%.2f", (2 * r + q) / 1000 + 0.5}')"
    netem_cell_end A-B "$NS_A" "$VA" "$([ "$kind" = policer ] && echo - || echo 0)"
    local ab_loss="$NETEM_CELL_LOSS" ab_pk="$NETEM_CELL_PACKETS" ab_skb="$NETEM_CELL_SKB" ab_dr="$NETEM_CELL_DROPS" \
        ab_qd="$NETEM_CELL_QUEUE_DROPS" ab_lc="$NETEM_CELL_LOSS_CHECK" ab_sc="$NETEM_CELL_SKB_CHECK" ab_v="$NETEM_CELL_VALID"
    pc1="$(netem_path_counts "$NS_A" "$VA")"
    netem_cell_end B-A "$NS_B" "$VB" 0
    local ba_loss="$NETEM_CELL_LOSS" ba_pk="$NETEM_CELL_PACKETS" ba_skb="$NETEM_CELL_SKB" ba_dr="$NETEM_CELL_DROPS" \
        ba_qd="$NETEM_CELL_QUEUE_DROPS" ba_lc="$NETEM_CELL_LOSS_CHECK" ba_sc="$NETEM_CELL_SKB_CHECK" ba_v="$NETEM_CELL_VALID"
    n1="$(wire_counters)"; fa1="$(fec "$NS_A" a)"; fb1="$(fec "$NS_B" b)"
    metrics "$NS_A" a "$T/ma1"; metrics "$NS_B" b "$T/mb1"
    kill "$pid_l" 2>/dev/null; wait "$pid_l" 2>/dev/null; wait "$pid_m" 2>/dev/null
    kill $pid_w "$pid_f" 2>/dev/null; wait $pid_w "$pid_f" 2>/dev/null
    qdisc_counts ip netns exec "$wns" tc -s qdisc show dev "$wdev" > "$T/q1"
    local d
    for d in "$NS_A $VA" "$NS_B $VB" "$W wa" "$W wb"; do
        # shellcheck disable=SC2086
        offloads_read_back $d || reasons+=("offload on or unreadable: $d")
    done
    if [ "$bin" != plain ]; then
        kill -0 "$pid_a" 2>/dev/null && kill -0 "$pid_b" 2>/dev/null || reasons+=("yipd exited")
        kill "$pid_a" "$pid_b" 2>/dev/null; wait "$pid_a" "$pid_b" 2>/dev/null
    fi
    kill "$pid_s" 2>/dev/null; wait "$pid_s" 2>/dev/null

    [ "$ab_v" = true ] || reasons+=("netem A-B: loss $ab_loss% of $ab_pk ($ab_lc), $ab_skb B/skb ($ab_sc)")
    [ "$ba_v" = true ] || reasons+=("netem B-A: loss $ba_loss% of $ba_pk ($ba_lc), $ba_skb B/skb ($ba_sc)")
    # NETEM_CELL_DROPS is the sender veth's tx, the near port's rx and the far
    # port's tx drops: never the tbf's (NETEM_CELL_QUEUE_DROPS), so it must be 0.
    [ "$ab_dr" = 0 ] || reasons+=("A-B drops outside netem and the tbf: $ab_dr")
    [ "$ba_dr" = 0 ] || reasons+=("B-A drops outside netem and the tbf: $ba_dr")
    [ "$ab_qd" != N/A ] || reasons+=("tbf counter unreadable")
    [ "${ab_pk:-0}" -ge "$MIN_PKTS" ] 2>/dev/null || reasons+=("A-B: $ab_pk packets at netem, fewer than $MIN_PKTS")
    local mx; mx="$(sort -g "$T/load" | tail -1)"; [ -n "$mx" ] || mx="$(load1)"
    awk -v m="$mx" -v x="$LOAD_MAX" 'BEGIN{exit !(m < x)}' || reasons+=("load reached $mx")
    [ -s "$T/procs" ] && reasons+=("foreign process during the run: $(head -1 "$T/procs" | cut -c1-120) ($(wc -l < "$T/procs") seen)")

    printf '%s\n' "${reasons[@]+"${reasons[@]}"}" > "$T/reasons"
    printf '%s' "$j" > "$T/iperf.json"; printf '%s' "$n0" > "$T/nft0"; printf '%s' "$n1" > "$T/nft1"
    printf '%s' "$fa0" > "$T/fa0"; printf '%s' "$fa1" > "$T/fa1"; printf '%s' "$fb0" > "$T/fb0"; printf '%s' "$fb1" > "$T/fb1"
    if [ -n "${RAW_DIR:-}" ]; then
        local rd="$RAW_DIR/$kind-$rtt-r$round-$lab-$(date +%s)"; mkdir -p "$rd"
        command cp "$T/fecseries" "$rd/fecseries" 2>/dev/null
        cp "$T"/nftmid "$T"/famid "$T"/q0 "$T"/qmid "$T"/q1 "$rd"/ 2>/dev/null
        cp "$T"/iperf.json "$T"/fa0 "$T"/fa1 "$T"/fb0 "$T"/fb1 "$T"/ping "$T"/nft0 "$T"/nft1 "$rd"/ 2>/dev/null
        cp "$T"/ma0 "$T"/ma1 "$T"/mb0 "$T"/mb1 "$rd"/ 2>/dev/null; rm -f "$T"/ma0 "$T"/ma1 "$T"/mb0 "$T"/mb1
    fi
    python3 - "$row" <<PY || { echo "{\"kind\":\"$kind\",\"rtt_ms\":$rtt,\"label\":\"$lab\",\"round\":$round,\"valid\":false,\"void_reasons\":[\"row not written\"]}" >> "$row"; }
import json, re, statistics as st, sys
def js(s):
    try: return json.loads(s)
    except Exception: return None
def f(name): return open("$T/" + name).read()
def num(s):
    try: return float(s)
    except Exception: return None
reasons = [r for r in f("reasons").split("\n") if r]
expect = "$lab" in "$EXPECT_RETX_COUNTER".split()
row = {"kind": "$kind", "rtt_ms": $rtt, "label": "$lab", "round": $round, "plain": "$bin" == "plain",
       "bin_md5": "$( [ "$bin" = plain ] && echo - || md5sum "$bin" | cut -d' ' -f1)",
       "rate_mbit": $RATE_MBIT, "queue_ms": $qms, "netem_limit": $limit, "bdp_pkts": $bdp_pkts,
       "base_rtt_ms": num("$base"), "load_start": num("$(head -1 "$T/load")"), "load_max": num("$mx")}
# inner TCP
j = js(f("iperf.json"))
try:
    e = j["end"]; rx = e["sum_received"]; tx = e["sum_sent"]; snd = e["streams"][0]["sender"]
    iv = [s for i in j["intervals"] for s in i["streams"]]
    cw = [s["snd_cwnd"] for s in iv if "snd_cwnd" in s]; rt = [s["rtt"] / 1000 for s in iv if "rtt" in s]
    row.update(goodput_mbps=rx["bits_per_second"] / 1e6, goodput_bytes=rx["bytes"], sent_bytes=tx["bytes"],
               tcp_retransmits=tx.get("retransmits"), tcp_cwnd_mean=st.mean(cw) if cw else None,
               tcp_cwnd_max=snd.get("max_snd_cwnd"), tcp_rtt_mean_ms=snd.get("mean_rtt", 0) / 1000 if "mean_rtt" in snd else (st.mean(rt) if rt else None),
               tcp_rtt_max_ms=snd.get("max_rtt", 0) / 1000 if "max_rtt" in snd else None)
    if not rx["bytes"]: reasons.append("no goodput")
except Exception:
    reasons.append("iperf3 JSON unreadable")
# wire, per direction: what each end offered to the bottleneck
def counters(s):
    out = {}
    try:
        for it in js(s)["nftables"]:
            r = it.get("rule")
            if not r: continue
            c = next((x["counter"] for x in r["expr"] if "counter" in x), None)
            if c is not None: out[(r["chain"], r.get("comment"))] = (c["packets"], c["bytes"])
    except Exception:
        return None
    return out
c0, c1 = counters(f("nft0")), counters(f("nft1"))
if not c0 or not c1 or len(c0) != 8 or set(c0) != set(c1):
    reasons.append("nft counters unreadable")
else:
    for dev, d in (("wa", "ab"), ("wb", "ba")):
        for k in ("data", "yip", "tcp", "all"):
            p = c1[(dev, k)][0] - c0[(dev, k)][0]; b = c1[(dev, k)][1] - c0[(dev, k)][1]
            row[f"{d}_{k}_pkts"], row[f"{d}_{k}_bytes"] = p, b
        row[f"{d}_ctrl_pkts"] = row[f"{d}_yip_pkts"] - row[f"{d}_data_pkts"]
        row[f"{d}_ctrl_bytes"] = row[f"{d}_yip_bytes"] - row[f"{d}_data_bytes"]
    g = row.get("goodput_bytes")
    if g:
        tot = "tcp" if row["plain"] else "yip"
        row["wire_per_goodput_ab"] = row[f"ab_{tot}_bytes"] / g
        row["wire_per_goodput_ba"] = row[f"ba_{tot}_bytes"] / g
        row["wire_per_goodput"] = (row[f"ab_{tot}_bytes"] + row[f"ba_{tot}_bytes"]) / g
        if not row["plain"]:
            row["data_per_goodput_ab"] = row["ab_data_bytes"] / g
            row["ctrl_per_goodput_ab"] = row["ab_ctrl_bytes"] / g
# yipd's own counts (A sends the bulk); one datagram carries one symbol
if not row["plain"]:
    a0, a1, b0, b1 = (js(f(x)) for x in ("fa0", "fa1", "fb0", "fb1"))
    if not all(isinstance(x, dict) and isinstance(x.get("adaptive"), dict) for x in (a0, a1)):
        if "$lab" not in "${NO_FEC_CHECK:-}".split(): reasons.append("yipctl fec status unreadable")
    else:
        A0, A1 = a0["adaptive"], a1["adaptive"]
        dl = lambda k: (A1[k] - A0[k]) if k in A1 and k in A0 else None
        row.update(source_symbols=dl("source_symbols_tx"), repair_symbols=dl("repair_symbols_tx"),
                   retransmit_symbols=dl("retransmit_symbols_tx"), has_retransmit_counter="retransmit_symbols_tx" in A1)
        if expect and not row["has_retransmit_counter"]:
            reasons.append("expected retransmit_symbols_tx: this is not the build it claims")
        if not row["source_symbols"] and "$lab" not in "${NO_FEC_CHECK:-}".split():
            reasons.append("no source symbols counted: the FEC path did not run")
        dp = row.get("ab_data_pkts")
        if dp is not None and row["source_symbols"] is not None and row["repair_symbols"] is not None:
            # the remainder: retransmissions where the build doesn't count them
            row["retransmit_remainder"] = dp - row["source_symbols"] - row["repair_symbols"]
    if isinstance(b0, dict) and isinstance(b1, dict):
        row["recovered_symbols_rx_b"] = (b1.get("recovered_symbols_rx") or 0) - (b0.get("recovered_symbols_rx") or 0)
# the first 10 s against the rest: wire bytes, tbf drops, yipd's symbols, goodput
def rd(name):
    try: return f(name)
    except OSError: return ""
cm = counters(rd("nftmid")); q = [rd(x).split() for x in ("q0", "qmid", "q1")]
try:
    iv = [s for i in j["intervals"] for s in i["streams"]]
    gp = {"first10": sum(s["bytes"] for s in iv if s["start"] < 9.99), "after10": sum(s["bytes"] for s in iv if s["start"] >= 9.99)}
except Exception:
    gp = None
if cm and c0 and c1 and gp and all(len(x) >= 3 for x in q):
    tot = "tcp" if row["plain"] else "yip"
    for ph, a, b, qa, qb in (("first10", c0, cm, q[0], q[1]), ("after10", cm, c1, q[1], q[2])):
        w = b[("wa", tot)][1] - a[("wa", tot)][1]
        row[f"{ph}_goodput_mbps"] = gp[ph] * 8 / 1e6 / (10 if ph == "first10" else max(1, $TCP_SECS - 10))
        row[f"{ph}_wire_per_goodput_ab"] = w / gp[ph] if gp[ph] else None
        row[f"{ph}_tbf_drops"] = int(qb[2]) - int(qa[2])
        row[f"{ph}_netem_drops"] = (int(qb[1]) - int(qb[2])) - (int(qa[1]) - int(qa[2]))
    am = js(rd("famid"))
    if not row["plain"] and isinstance(am, dict) and isinstance(am.get("adaptive"), dict) and all(isinstance(x, dict) and isinstance(x.get("adaptive"), dict) for x in (a0, a1)):
        for k in ("source_symbols_tx", "repair_symbols_tx", "retransmit_symbols_tx"):
            if k in am["adaptive"] and k in a0["adaptive"] and k in a1["adaptive"]:
                row[f"first10_{k}"] = am["adaptive"][k] - a0["adaptive"][k]
                row[f"after10_{k}"] = a1["adaptive"][k] - am["adaptive"][k]
        dm = cm[("wa", "data")][0] - c0[("wa", "data")][0]; dl = c1[("wa", "data")][0] - cm[("wa", "data")][0]
        for ph, dp in (("first10", dm), ("after10", dl)):
            s_, r_ = row.get(f"{ph}_source_symbols_tx"), row.get(f"{ph}_repair_symbols_tx")
            if s_ is not None and r_ is not None: row[f"{ph}_retransmit_remainder"] = dp - s_ - r_
# netem, both directions
def n(v):
    try: return float(v) if "." in v else int(v)
    except Exception: return None
row["netem_ab"] = dict(loss_pct=n("$ab_loss"), packets=n("$ab_pk"), skb_mean_bytes=n("$ab_skb"), drops_outside=n("$ab_dr"),
                       tbf_drops=n("$ab_qd"), loss_check="$ab_lc", skb_check="$ab_sc", valid="$ab_v" == "true")
row["netem_ba"] = dict(loss_pct=n("$ba_loss"), packets=n("$ba_pk"), skb_mean_bytes=n("$ba_skb"), drops_outside=n("$ba_dr"),
                       tbf_drops=n("$ba_qd"), loss_check="$ba_lc", skb_check="$ba_sc", valid="$ba_v" == "true")
lp, pk = row["netem_ab"]["loss_pct"], row["netem_ab"]["packets"]
row["policer_drops"] = round(lp * pk / 100) if "$kind" == "policer" and lp is not None and pk else 0
row["queue_drops"] = (row["netem_ab"]["tbf_drops"] or 0) + row["policer_drops"]
# the extra check: frames entering the wire port against packets offered to netem
p0, p1 = "$pc0".split(), "$pc1".split()
try:
    entered = int(p1[0]) - int(p0[0]); row["wire_port_pkts_ab"] = entered
    if pk is None or abs(entered - pk) > max(20, 0.001 * pk):
        reasons.append(f"A-B: {entered} frames entered the wire port, netem was offered {pk}")
except Exception:
    reasons.append("wire port counter unreadable")
# queue delay: 5 Hz ping beside the stream, less the idle RTT
pings = [float(m) for m in re.findall(r"time=([0-9.]+)", open("$T/ping").read())]
base = row["base_rtt_ms"]
if pings and base:
    qd = sorted(p - base for p in pings)
    row.update(queue_delay_ms_median=st.median(qd), queue_delay_ms_p95=qd[int(0.95 * (len(qd) - 1))], ping_n=len(pings))
else:
    reasons.append("no queue-delay pings")
row["valid"] = not reasons; row["void_reasons"] = reasons
open(sys.argv[1], "a").write(json.dumps(row) + "\n")
PY
    teardown
    return 0
}

rounds_for() { case "$1" in deep) echo "$N_DEEP";; policer) echo "$N_POLICER";; shallow) echo "$N_SHALLOW";; esac; }
valid_rows() { python3 -c 'import json,sys; sys.exit(0 if all(json.loads(l)["valid"] for l in open(sys.argv[1])) else 1)' "$1"; }
log_voids() { # <tmp rows> <try>: one JSON line per void arm
    python3 - "$1" "$2" "$(date +%T)" >> "$OUT/voids.jsonl" <<'PY'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if not r["valid"]:
        print(json.dumps({"time": sys.argv[3], "kind": r["kind"], "rtt_ms": r["rtt_ms"], "round": r["round"],
                          "try": int(sys.argv[2]), "label": r["label"], "reasons": r["void_reasons"]}))
PY
}

n=${#LABS[@]}
for kind in $KINDS; do for rtt in $RTTS; do
    N="$(rounds_for "$kind")"
    for r in $(seq "$N"); do
        if [ -n "${DEADLINE:-}" ] && [ $(( $(date +%s) + ${ROUND_SECS:-200} )) -gt "$DEADLINE" ]; then
            echo "$(date +%T) deadline: stopping before $kind $rtt r$r" >> "$OUT/run.log"; break 3
        fi
        # the plain-TCP reference, its own marker and rerun cap
        if [ "$r" -le "$PLAIN_N" ] && [ ! -e "$OUT/plain/$kind-$rtt-r$r.jsonl" ] && [ ! -e "$OUT/plain/$kind-$rtt-r$r.void" ]; then
            for try in $(seq 0 "$RERUNS"); do
                waitload; : > "$T/rows"
                cell "$kind" "$rtt" plain plain "$r" "$T/rows" || exit 10
                if valid_rows "$T/rows"; then cp "$T/rows" "$OUT/plain/.tmp" && mv "$OUT/plain/.tmp" "$OUT/plain/$kind-$rtt-r$r.jsonl"; break; fi
                log_voids "$T/rows" "$try"
                [ "$try" -eq "$RERUNS" ] && touch "$OUT/plain/$kind-$rtt-r$r.void"
            done
        fi
        M="$OUT/rows/$kind-$rtt-r$r.jsonl"
        [ -e "$M" ] || [ -e "${M%.jsonl}.void" ] && continue
        for try in $(seq 0 "$RERUNS"); do
            waitload; : > "$T/rows"
            for k in $(seq 0 $((n - 1))); do
                i=$(( (r - 1 + k) % n ))
                echo "$(date +%T) $kind rtt=$rtt round=$r try=$try ${LABS[$i]}" >> "$OUT/run.log"
                cell "$kind" "$rtt" "${BINS[$i]}" "${LABS[$i]}" "$r" "$T/rows" || exit 10
            done
            if valid_rows "$T/rows"; then cp "$T/rows" "$M.tmp" && mv "$M.tmp" "$M"; break; fi
            # one void arm voids the round: rerunning only that build would keep its luckier runs
            log_voids "$T/rows" "$try"
            [ "$try" -eq "$RERUNS" ] && touch "${M%.jsonl}.void"
        done
    done
done; done
netem_void_summary | tee -a "$OUT/run.log"
echo "$(date -Is) done" >> "$OUT/run.log"
