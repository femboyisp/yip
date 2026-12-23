#!/usr/bin/env bash
# run-chaos-compare.sh — Compound network degradation ("chaos") benchmark (#278).
#
# In the spirit of Comcast (github.com/tylertreat/comcast): instead of the
# plain loss + 5 ms delay the other compare scripts sweep, each named profile
# below shapes the underlay veth pair of a contender with tc netem (and, for
# rate-limited profiles, a tbf child qdisc). Per profile and contender it runs:
#
#   ping   -c $PING_COUNT                  -> loss % and average RTT
#   iperf3 -P <n> for each n in $STREAMS   -> TCP goodput (default 1, 4, 8 streams)
#   scp    of a $SCP_SIZE_MB MB file       -> transfer time, goodput, integrity
#
# and, per run, the CPU time and memory of the contender's daemons (yipd for
# yip; none for kernel WireGuard) and yip's FEC/ARQ counters read from each
# yipd's control socket (`yipd metrics`), as deltas over the run.
#
# Topology, contender lifecycles and the measurement helpers are the shared
# ones in contenders-lib.sh and measure-lib.sh.
#
# ── Profiles ────────────────────────────────────────────────────────────────
# Each profile is applied identically to the egress of BOTH underlay veths, so
# delays are one-way (RTT is twice the delay) and rates apply per direction.
# The netem arguments below are passed verbatim, followed by
# `limit $NETEM_LIMIT`; a tbf argument string, when present, becomes a child
# of netem: `tc qdisc add dev X root handle 1: netem ... ;
# tc qdisc add dev X parent 1:1 handle 10: tbf ...`.
#
#   name             netem                                                         tbf
#   baseline         delay 5ms                                                     -
#   jitter-normal    delay 10ms 3ms distribution normal                            -
#   jitter-pareto    delay 10ms 5ms distribution pareto                            -
#   reorder          delay 10ms reorder 25% 50% gap 5                              -
#   duplicate        delay 5ms duplicate 2%                                        -
#   corrupt          delay 5ms corrupt 0.3%                                        -
#   rate-50mbit      delay 5ms                                                     rate 50mbit burst 32kbit latency 50ms
#   lte              delay 30ms 10ms distribution normal loss 0.5%                 rate 40mbit burst 64kbit latency 60ms
#   starlink         delay 20ms 6ms distribution normal loss 1% 25%                rate 100mbit burst 128kbit latency 50ms
#   wifi-lossy       delay 4ms 3ms distribution normal loss 3% 25% duplicate 0.5% corrupt 0.1%
#                                                                                  rate 20mbit burst 32kbit latency 40ms
#   metro-congested  delay 15ms 8ms distribution pareto loss 0.5% reorder 2% 25%   rate 10mbit burst 16kbit latency 150ms
#
# Corruption against drops at the same packet error rate (#557), the "per"
# set: each corrupt-X profile flips one bit in X% of packets, which the
# receiver's UDP checksum (or, failing that, the tunnel's AEAD) turns into
# the loss of that packet, and its loss-X
# twin drops X% of packets outright. Correlated twins use the same netem
# correlation; netem's correlated draw does not keep the marginal rate at X,
# so for those only measured rates are compared.
#
#   corrupt-0.01     delay 5ms corrupt 0.01%          loss-0.01     delay 5ms loss 0.01%
#   corrupt-0.1      delay 5ms corrupt 0.1%           loss-0.1      delay 5ms loss 0.1%
#   corrupt-1        delay 5ms corrupt 1%             loss-1        delay 5ms loss 1%
#   corrupt-1-corr   delay 5ms corrupt 1% 25%         loss-1-corr   delay 5ms loss 1% 25%
#
# netem sees a UDP GSO send as one packet: `loss` drops every datagram in
# it, `corrupt` damages just one. yipd sends with GSO, so the pairs are at
# the same per-datagram error rate only with YIP_UDP_GSO=off (each datagram
# its own packet); PROFILES=per sets that unless YIP_UDP_GSO is given. The
# report says which was used.
#
# Underlay check: for yip, each profile without a rate limit is checked with
# `yipd bert` from the B to the A namespace before the runs (BERT_CHECK=1).
# For corrupt p (uncorrelated) the expected payload BER is p / (8 * frame
# bytes), netem flipping one bit anywhere in the Ethernet frame; the check
# fails the run when the measured bit errors fall outside a 99.9% interval
# of that, or when a profile without corruption shows bit errors.
#
# Notes on what netem does with these:
#   * jitter without a rate reorders packets: each one gets its own delay, so
#     later packets overtake earlier ones. The jitter profiles therefore also
#     exercise reordering, much more than `reorder` does at high packet rates.
#   * `reorder 25% 50% gap 5` (tc-netem(8)): the first gap-1 = 4 packets of
#     each cycle are delayed by 10 ms; after that each packet is sent
#     immediately with probability 25% (50% correlated), else delayed. Without
#     `gap`, iproute2 sets an implicit `gap 1`, so `reorder 2% 25%` in
#     metro-congested sends 2% of all packets early.
#     make_pair sets net.ipv4.tcp_reordering=20 in each netns.
#   * `corrupt` flips one bit in the outer packet; both yip and WireGuard
#     reject it on AEAD (or UDP checksum), so it reaches them as loss.
#   * `loss X% 25%` is loss with 25% correlation (bursty).
#   * tbf shapes wire bytes, so each tunnel's own overhead (headers, and FEC
#     parity and retransmits for yip) counts against the rate. Bursts of
#     16-32 kbit (2-4 KB) are only one to three MTU-sized packets.
#   * `duplicate` with a child qdisc (wifi-lossy) depends on the kernel's
#     netem duplication path, which has changed across kernel versions; if tc
#     rejects it, the run fails rather than measuring a different profile.
#   * the presets are representative shapes, not measurements of real links.
#
# ── Run hygiene ─────────────────────────────────────────────────────────────
# Each contender's namespaces set net.ipv4.tcp_no_metrics_save=1, and each
# profile starts with `ip tcp_metrics flush` and a short warm-up transfer, so
# one profile's cwnd/ssthresh does not carry into the next. Each iperf3 cell
# is the median of REPEATS runs (default 1: a single sample).
#
# ── Environment ─────────────────────────────────────────────────────────────
#   CONTENDERS="yip wireguard"  any of the contenders-lib.sh names, or "all"
#   PROFILES="default"          "default" (the first table), "per" (the pairs), "all" (both),
#                               or a list of names
#   STREAMS="1 4 8"             iperf3 -P values
#   IPERF_DURATION=10           seconds per iperf3 run
#   REPEATS=1                   iperf3 runs per cell (median reported)
#   WARMUP_SECONDS=2            warm-up transfer after applying a profile (0: none)
#   TCP_CC=cubic
#   SCP_SIZE_MB=20              0 disables the scp leg
#   OUTPUT_JSON=""              write the JSON summary here
#   OUTPUT_MD=""                write the Markdown summary here (also printed)
#   YIP_UDP_GSO=""              "off" sends every yip datagram on its own (see above)
#   BERT_CHECK=1                0 skips the yipd bert underlay check
#   BERT_RATE_KBPS=20000 BERT_DURATION=15 BERT_SIZE=1200   the check's test stream
#
# Exit status: 1 if yip fails to start or its metrics can't be read, a
# contender named in CONTENDERS (anything but "all") fails to start, tc
# rejects a profile, yip's scp copy times out, any copy arrives corrupted, or the
# yipd bert underlay check fails.
# Throughput is reported, never asserted.
#
# Usage: sudo run-chaos-compare.sh [<path-to-yipd>]
set -euo pipefail

if ! command -v iperf3 >/dev/null 2>&1; then
    echo "[SKIP] iperf3 not found — skipping chaos comparison"
    exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

# ── binary ────────────────────────────────────────────────────────────────────
if [ $# -ge 1 ] && [ -n "${1:-}" ]; then
    YIPD="$1"
else
    if [ -n "${SUDO_USER:-}" ]; then
        sudo -u "$SUDO_USER" bash -lc "cargo build --release -p yipd --quiet --manifest-path '$WORKSPACE_ROOT/Cargo.toml'" 2>/dev/null || true
    elif command -v cargo >/dev/null 2>&1; then
        cargo build --release -p yipd --quiet --manifest-path "$WORKSPACE_ROOT/Cargo.toml" 2>/dev/null || true
    fi
    if [ ! -x "$WORKSPACE_ROOT/target/release/yipd" ]; then
        echo "[error] target/release/yipd does not exist and cargo build failed" >&2
        exit 1
    fi
    YIPD="$WORKSPACE_ROOT/target/release/yipd"
fi
[ -e "$YIPD" ] && YIPD="$(cd "$(dirname "$YIPD")" && pwd)/$(basename "$YIPD")"

# ── profiles ──────────────────────────────────────────────────────────────────
DEFAULT_PROFILES="baseline jitter-normal jitter-pareto reorder duplicate corrupt rate-50mbit lte starlink wifi-lossy metro-congested"
PER_PROFILES="corrupt-0.01 loss-0.01 corrupt-0.1 loss-0.1 corrupt-1 loss-1 corrupt-1-corr loss-1-corr"
ALL_PROFILES="$DEFAULT_PROFILES $PER_PROFILES"
declare -A PROFILE_NETEM=(
    [baseline]="delay 5ms"
    [jitter-normal]="delay 10ms 3ms distribution normal"
    [jitter-pareto]="delay 10ms 5ms distribution pareto"
    [reorder]="delay 10ms reorder 25% 50% gap 5"
    [duplicate]="delay 5ms duplicate 2%"
    [corrupt]="delay 5ms corrupt 0.3%"
    [rate-50mbit]="delay 5ms"
    [lte]="delay 30ms 10ms distribution normal loss 0.5%"
    [starlink]="delay 20ms 6ms distribution normal loss 1% 25%"
    [wifi-lossy]="delay 4ms 3ms distribution normal loss 3% 25% duplicate 0.5% corrupt 0.1%"
    [metro-congested]="delay 15ms 8ms distribution pareto loss 0.5% reorder 2% 25%"
    [corrupt-0.01]="delay 5ms corrupt 0.01%"
    [corrupt-0.1]="delay 5ms corrupt 0.1%"
    [corrupt-1]="delay 5ms corrupt 1%"
    [corrupt-1-corr]="delay 5ms corrupt 1% 25%"
    [loss-0.01]="delay 5ms loss 0.01%"
    [loss-0.1]="delay 5ms loss 0.1%"
    [loss-1]="delay 5ms loss 1%"
    [loss-1-corr]="delay 5ms loss 1% 25%"
)
declare -A PROFILE_TBF=(
    [rate-50mbit]="rate 50mbit burst 32kbit latency 50ms"
    [lte]="rate 40mbit burst 64kbit latency 60ms"
    [starlink]="rate 100mbit burst 128kbit latency 50ms"
    [wifi-lossy]="rate 20mbit burst 32kbit latency 40ms"
    [metro-congested]="rate 10mbit burst 16kbit latency 150ms"
)

# ── configuration ─────────────────────────────────────────────────────────────
ALL_CONTENDERS="yip wireguard wireguard-go amneziawg openvpn n2n zerotier tailscale netbird nebula openziti netmaker"
CONTENDERS="${CONTENDERS:-yip wireguard}"
# Named contenders must start; with "all", absent ones are skipped.
CONTENDERS_EXPLICIT=true
if [ "$CONTENDERS" = "all" ]; then
    CONTENDERS="$ALL_CONTENDERS"; CONTENDERS_EXPLICIT=false
fi
PROFILES="${PROFILES:-default}"
case "$PROFILES" in
    default) PROFILES="$DEFAULT_PROFILES" ;;
    all) PROFILES="$ALL_PROFILES" ;;
    per)
        PROFILES="$PER_PROFILES"
        YIP_UDP_GSO="${YIP_UDP_GSO:-off}"
        ;;
esac
# yipd reads it at start (yip-io); "" leaves GSO on.
if [ -n "${YIP_UDP_GSO:-}" ]; then
    export YIP_UDP_GSO
fi
BERT_CHECK="${BERT_CHECK:-1}"
BERT_RATE_KBPS="${BERT_RATE_KBPS:-20000}"
BERT_DURATION="${BERT_DURATION:-15}"
BERT_SIZE="${BERT_SIZE:-1200}"
if [ "$BERT_CHECK" = "1" ]; then
    # Let the B side test towards A, within the check's own stream.
    YIP_EXTRA_CONFIG="${YIP_EXTRA_CONFIG:+${YIP_EXTRA_CONFIG}\n}bert_allow=true\nbert_max_rate_kbps=${BERT_RATE_KBPS}\nbert_max_duration_secs=${BERT_DURATION}"
    export YIP_EXTRA_CONFIG
fi
STREAMS="${STREAMS:-1 4 8}"
IPERF_DURATION="${IPERF_DURATION:-10}"
REPEATS="${REPEATS:-1}"
WARMUP_SECONDS="${WARMUP_SECONDS:-2}"
TCP_CC="${TCP_CC:-cubic}"
IPERF_STREAMS=1
SCP_SIZE_MB="${SCP_SIZE_MB:-20}"
SSH_PORT="${SSH_PORT:-2222}"
OUTPUT_JSON="${OUTPUT_JSON:-}"
OUTPUT_MD="${OUTPUT_MD:-}"
PING_COUNT="${PING_COUNT:-50}"

for p in $PROFILES; do
    if [ -z "${PROFILE_NETEM[$p]+x}" ]; then
        echo "[error] unknown profile '$p' (known: $ALL_PROFILES)" >&2
        exit 2
    fi
done

SCP_ENABLED=true
if [ "$SCP_SIZE_MB" = "0" ]; then
    SCP_ENABLED=false
elif ! command -v scp >/dev/null 2>&1 || [ ! -x /usr/sbin/sshd ]; then
    echo "[note] scp or /usr/sbin/sshd missing — the scp leg is skipped"
    SCP_ENABLED=false
fi

# ── tmpdir + shared libs ──────────────────────────────────────────────────────
TMPDIR_TEST="$(mktemp -d /dev/shm/yip-chaos-compare.XXXXXX 2>/dev/null || mktemp -d /tmp/yip-chaos-compare.XXXXXX)"
chmod 777 "$TMPDIR_TEST"
RECORDS="$TMPDIR_TEST/records.tsv"
: > "$RECORDS"
# One row per BERT check: profile expected_ber ber lo hi bits errors sent errored header_errored lost verdict
BERT_RECORDS="$TMPDIR_TEST/bert.tsv"
: > "$BERT_RECORDS"
# yipd's FEC/ARQ counters come from its control socket.
YIP_CONTROL_SOCKETS=true

# shellcheck source=./contenders-lib.sh
source "$SCRIPT_DIR/contenders-lib.sh"
# shellcheck source=./measure-lib.sh
source "$SCRIPT_DIR/measure-lib.sh"

cleanup() {
    echo "[cleanup] stopping contenders and removing namespaces"
    for _pidfile in "$TMPDIR_TEST"/sshd-*.pid; do
        [ -f "$_pidfile" ] || continue
        _pid="$(cat "$_pidfile" 2>/dev/null || true)"
        [ -n "$_pid" ] && kill -9 "$_pid" 2>/dev/null || true
    done
    if type stop_all_contenders >/dev/null 2>&1; then
        stop_all_contenders
    fi
    for ns in "${ALL_NETNS_LIST[@]}"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT INT TERM HUP

clean_netns "${ALL_NETNS_LIST[@]}"
[ "$SCP_ENABLED" = true ] && gen_ssh_keys

# ── profile application ───────────────────────────────────────────────────────
# apply_profile <ns_a> <ns_b> <veth_a> <veth_b> <profile>; fails if tc refuses.
apply_profile() {
    local ns_a="$1" ns_b="$2" va="$3" vb="$4" profile="$5" ns dev
    local netem="${PROFILE_NETEM[$profile]}" tbf="${PROFILE_TBF[$profile]:-}"
    for pair in "$ns_a:$va" "$ns_b:$vb"; do
        ns="${pair%%:*}"; dev="${pair#*:}"
        ip netns exec "$ns" tc qdisc del dev "$dev" root 2>/dev/null || true
        # shellcheck disable=SC2086 # the profile strings are tc argument lists
        if ! ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: netem $netem limit "$NETEM_LIMIT"; then
            echo "[error] tc rejected netem '$netem' on $ns/$dev" >&2
            return 1
        fi
        if [ -n "$tbf" ]; then
            # shellcheck disable=SC2086
            if ! ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:1 handle 10: tbf $tbf; then
                echo "[error] tc rejected tbf '$tbf' on $ns/$dev" >&2
                return 1
            fi
        fi
        echo "[tc] $ns/$dev: $(ip netns exec "$ns" tc qdisc show dev "$dev" | tr '\n' ';')"
    done
}

# ── per-run resource + counter sampling ───────────────────────────────────────
CLK_TCK="$(getconf CLK_TCK)"

# daemon_pids <ns>...: long-lived contender processes in the namespaces (not
# the measurement tools themselves). Empty for in-kernel WireGuard.
daemon_pids() {
    local ns pid comm
    for ns in "$@"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null || true); do
            comm="$(cat "/proc/$pid/comm" 2>/dev/null || true)"
            case "$comm" in
                ''|iperf3|ping|bash|sh|sshd|sshd-session|scp|ssh|timeout|sleep|killall) continue ;;
            esac
            echo "$pid"
        done
    done
}

# cpu_ticks <pid>...: summed utime+stime (all threads) of the processes.
cpu_ticks() {
    local total=0 pid t
    for pid in "$@"; do
        t="$(sed 's/^.*) //' "/proc/$pid/stat" 2>/dev/null | awk '{print $12 + $13}' || true)"
        [ -n "$t" ] && total=$((total + t))
    done
    echo "$total"
}

# mem_kb <field> <pid>...: summed /proc/<pid>/status field (VmRSS, VmHWM), kB.
mem_kb() {
    local field="$1" total=0 pid v
    shift
    for pid in "$@"; do
        v="$(awk -v f="$field:" '$1 == f {print $2}' "/proc/$pid/status" 2>/dev/null || true)"
        [ -n "$v" ] && total=$((total + v))
    done
    echo "$total"
}

# yip_counters: "<fec_tx> <fec_recovered> <fec_unrecoverable> <arq_retx> <dropped>"
# summed over both daemons, read from their control sockets.
yip_counters() {
    local sock text
    {
        for sock in "$YIP_CTL_A" "$YIP_CTL_B"; do
            "$YIPD" metrics --control "$sock" 2>/dev/null || true
        done
    } | awk '
        $1 == "yip_fec_symbols_tx_total"           { tx += $2; seen = 1 }
        $1 == "yip_fec_recovered_symbols_total"    { rec += $2 }
        $1 == "yip_fec_unrecoverable_bursts_total" { unrec += $2 }
        $1 == "yip_arq_retransmits_total"          { arq += $2 }
        $1 == "yip_traffic_dropped_packets_total"  { drop += $2 }
        END { if (seen) printf "%d %d %d %d %d\n", tx, rec, unrec, arq, drop; else print "N/A N/A N/A N/A N/A" }'
}

RUN_PIDS=(); RUN_T0=0; RUN_TICKS0=0; RUN_CTR0=""
YIP_METRICS_CHECKED=false
run_begin() {
    local pid
    mapfile -t RUN_PIDS < <(daemon_pids "$NS_A" "$NS_B")
    # Reset each daemon's VmHWM to its current RSS, so "peak" is this run's.
    for pid in "${RUN_PIDS[@]}"; do
        if ! echo 5 2>/dev/null > "/proc/$pid/clear_refs"; then
            echo "[warn] could not reset VmHWM of pid $pid; its peak RSS is the lifetime peak" >&2
        fi
    done
    RUN_T0="$(date +%s.%N)"
    RUN_TICKS0="$(cpu_ticks "${RUN_PIDS[@]}")"
    RUN_CTR0=""
    if [ "$CONTENDER_CANONICAL" = "yip" ]; then
        RUN_CTR0="$(yip_counters)"
        if [ "$YIP_METRICS_CHECKED" = false ]; then
            YIP_METRICS_CHECKED=true
            if [ "${RUN_CTR0%% *}" = "N/A" ]; then
                BENCH_FAILED=true; FAIL_REASONS+=("could not read yipd metrics from $YIP_CTL_A / $YIP_CTL_B")
            fi
        fi
    fi
    return 0
}

# median of the numbers given (N/A if none)
median() {
    printf '%s\n' "$@" | { grep -E '^[0-9.]+$' || true; } | sort -n | awk '{v[NR] = $1} END {
        if (NR == 0) print "N/A"; else if (NR % 2) print v[(NR + 1) / 2]; else printf "%.1f\n", (v[NR / 2] + v[NR / 2 + 1]) / 2 }'
}

# prepare_profile: clear TCP metrics and run a short warm-up transfer.
prepare_profile() {
    ip netns exec "$NS_A" ip tcp_metrics flush 2>/dev/null || true
    ip netns exec "$NS_B" ip tcp_metrics flush 2>/dev/null || true
    if [ "$WARMUP_SECONDS" != "0" ]; then
        IPERF_DURATION="$WARMUP_SECONDS" measure_iperf "$SRV_NS" "$SRV_IP" "$CLI_NS" 1 >/dev/null
    fi
}

# run_end -> sets RUN_CPU (% of one core, all daemons), RUN_RSS_MB, RUN_HWM_MB,
# and RUN_FEC_TX RUN_FEC_REC RUN_FEC_UNREC RUN_ARQ RUN_DROP (yip only).
run_end() {
    local t1 ticks1 elapsed
    t1="$(date +%s.%N)"
    RUN_CPU="N/A"; RUN_RSS_MB="N/A"; RUN_HWM_MB="N/A"
    RUN_FEC_TX="N/A"; RUN_FEC_REC="N/A"; RUN_FEC_UNREC="N/A"; RUN_ARQ="N/A"; RUN_DROP="N/A"
    if [ "${#RUN_PIDS[@]}" -gt 0 ]; then
        ticks1="$(cpu_ticks "${RUN_PIDS[@]}")"
        elapsed="$(awk -v a="$RUN_T0" -v b="$t1" 'BEGIN {print b - a}')"
        RUN_CPU="$(awk -v d=$((ticks1 - RUN_TICKS0)) -v hz="$CLK_TCK" -v e="$elapsed" \
            'BEGIN { if (e > 0) printf "%.1f", d / hz / e * 100; else print "N/A" }')"
        RUN_RSS_MB="$(awk -v k="$(mem_kb VmRSS "${RUN_PIDS[@]}")" 'BEGIN {printf "%.1f", k / 1024}')"
        RUN_HWM_MB="$(awk -v k="$(mem_kb VmHWM "${RUN_PIDS[@]}")" 'BEGIN {printf "%.1f", k / 1024}')"
    fi
    if [ -n "$RUN_CTR0" ]; then
        local c1 a b
        c1="$(yip_counters)"
        read -r -a a <<< "$RUN_CTR0"
        read -r -a b <<< "$c1"
        if [ "${a[0]}" != "N/A" ] && [ "${b[0]}" != "N/A" ]; then
            RUN_FEC_TX=$((b[0] - a[0])); RUN_FEC_REC=$((b[1] - a[1])); RUN_FEC_UNREC=$((b[2] - a[2]))
            RUN_ARQ=$((b[3] - a[3])); RUN_DROP=$((b[4] - a[4]))
        fi
    fi
}

# record <test> <mbps> <extra1> <extra2> <extra3>
# One TSV row per run: contender profile test mbps x1 x2 x3 cpu rss hwm fec_tx fec_rec fec_unrec arq drop
record() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$CONTENDER_CANONICAL" "$PROFILE" "$1" "$2" "$3" "$4" "$5" \
        "$RUN_CPU" "$RUN_RSS_MB" "$RUN_HWM_MB" \
        "$RUN_FEC_TX" "$RUN_FEC_REC" "$RUN_FEC_UNREC" "$RUN_ARQ" "$RUN_DROP" >> "$RECORDS"
}

# ── underlay check with yipd bert (#557) ──────────────────────────────────────
# bert_check <profile>: test B -> A on yip's underlay and record what it saw.
bert_check() {
    local profile="$1" netem="${PROFILE_NETEM[$1]}" peer out verdict
    out="$TMPDIR_TEST/bert-$profile.json"
    # A's mesh address, from B's only peer.
    peer="$("$YIPD" peers --control "$YIP_CTL_B" --json 2>/dev/null \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["peers"][0]["node_addr"])' 2>/dev/null || true)"
    if [ -z "$peer" ]; then
        BENCH_FAILED=true; FAIL_REASONS+=("yip/$profile: no peer for the BERT check")
        return 0
    fi
    if ! ip netns exec "$NS_B" "$YIPD" bert "$peer" --control "$YIP_CTL_B" --json \
        --rate "$BERT_RATE_KBPS" --duration "$BERT_DURATION" --size "$BERT_SIZE" \
        >"$out" 2>"$out.err" </dev/null; then
        echo "[warn] [yip] [$profile] BERT did not complete: $(tail -n1 "$out.err")" >&2
        BENCH_FAILED=true; FAIL_REASONS+=("yip/$profile: the BERT check did not complete")
        return 0
    fi
    # Frame: Ethernet + IPv4 + UDP + test payload, as netem sees it.
    verdict="$(python3 - "$out" "$netem" "$((14 + 20 + 8 + BERT_SIZE))" <<'PY'
import json, math, re, sys
r = json.load(open(sys.argv[1]))["bert"]["report"]
netem, frame = sys.argv[2], int(sys.argv[3])
m = re.search(r"corrupt ([0-9.]+)%( [0-9.]+%)?", netem)
bits, e = r["bits_tested"], r["bit_errors"]
if m and not m.group(2):
    exp = float(m.group(1)) / 100 / (8 * frame)
    lam = exp * bits
    # 99.9% two-sided: exact enough from the normal tail above ~10 events,
    # and at least one count either way below it.
    tol = 3.29 * math.sqrt(lam) + 1
    ok = abs(e - lam) <= tol
    exp_s = f"{exp:.3e}"
    # Below ~10 expected errors the interval reaches 0: no evidence either way.
    weak = lam < 10
elif m:
    ok, exp_s, weak = True, "n/a", False  # correlated: report only
else:
    # No corruption configured: no bit errors, and no header-errored
    # packets either (the BER leaves those out).
    ok, exp_s, weak = e == 0 and r["packets_header_errored"] == 0, "0", False
sent = r["packets_sent"] or 0
print("\t".join(str(x) for x in [
    exp_s, f"{r['ber']:.3e}", f"{r['ber_lower_95']:.2e}", f"{r['ber_upper_95']:.2e}",
    bits, e, sent, r["packets_errored"], r["packets_header_errored"], r["packets_lost"],
    ("ok (weak: few errors expected)" if weak else "ok") if ok else "MISMATCH"]))
PY
)" || verdict=""
    if [ -z "$verdict" ]; then
        BENCH_FAILED=true; FAIL_REASONS+=("yip/$profile: unreadable BERT report")
        return 0
    fi
    printf '%s\t%s\n' "$profile" "$verdict" >> "$BERT_RECORDS"
    echo "[$CONTENDER_CANONICAL] [$profile] bert: $(echo "$verdict" | awk -F'\t' '{printf "expected %s measured %s (95%% %s..%s), %s errored bits in %s, packets %s sent %s errored %s lost, %s", $1, $2, $3, $4, $6, $5, $7, $8, $10, $11}')"
    if [[ "$verdict" == *MISMATCH ]]; then
        BENCH_FAILED=true; FAIL_REASONS+=("yip/$profile: the BERT does not see the configured corruption")
    fi
}

# ── sweep ─────────────────────────────────────────────────────────────────────
BENCH_FAILED=false
FAIL_REASONS=()
declare -A STARTED

echo "=========================================================="
echo "  Chaos degradation benchmark (#278)"
echo "  Profiles:   ${PROFILES}"
echo "  Contenders: ${CONTENDERS}"
echo "  iperf3 -P:  ${STREAMS} (${IPERF_DURATION}s, ${TCP_CC}) | scp: ${SCP_SIZE_MB} MB ($([ "$SCP_ENABLED" = true ] && echo on || echo off))"
echo "=========================================================="

if [ "$SCP_ENABLED" = true ]; then
    PAYLOAD="$TMPDIR_TEST/payload_${SCP_SIZE_MB}MB"
    # Random, not zeros: an all-zero file would hide corruption that keeps length.
    head -c "$((SCP_SIZE_MB * 1024 * 1024))" /dev/urandom > "$PAYLOAD"
    chmod 644 "$PAYLOAD"
fi

for CONTENDER in $CONTENDERS; do
    echo ""
    echo "── contender: $CONTENDER ──"
    if ! get_contender_info "$CONTENDER"; then
        echo "[skip] unknown contender $CONTENDER"
        continue
    fi
    if ! start_contender "$CONTENDER_CANONICAL"; then
        echo "[$CONTENDER_CANONICAL] SKIP: startup skipped or failed"
        stop_contender "$CONTENDER_CANONICAL" 2>/dev/null || true
        if [ "$CONTENDER_CANONICAL" = "yip" ] || [ "$CONTENDERS_EXPLICIT" = true ]; then
            BENCH_FAILED=true; FAIL_REASONS+=("$CONTENDER_CANONICAL failed to start")
        fi
        continue
    fi
    STARTED["$CONTENDER_CANONICAL"]=1
    get_contender_info "$CONTENDER_CANONICAL"
    SRV_NS="$NS_A"; CLI_NS="$NS_B"; SRV_IP="$TUN_A_IP"
    for ns in "$NS_A" "$NS_B"; do
        ip netns exec "$ns" sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null || true
    done

    for PROFILE in $PROFILES; do
        echo "[$CONTENDER_CANONICAL] profile=$PROFILE"
        if ! apply_profile "$NS_A" "$NS_B" "$VETH_A" "$VETH_B" "$PROFILE"; then
            BENCH_FAILED=true; FAIL_REASONS+=("tc rejected profile $PROFILE")
            continue
        fi
        sleep 1
        if [ "$CONTENDER_CANONICAL" = "yip" ] && [ "$BERT_CHECK" = "1" ] && [ -z "${PROFILE_TBF[$PROFILE]:-}" ]; then
            bert_check "$PROFILE"
        fi
        prepare_profile

        run_begin
        read -r P_LOSS P_RTT <<< "$(measure_ping "$CLI_NS" "$SRV_IP")"
        run_end
        record ping "N/A" "$P_LOSS" "$P_RTT" "N/A"
        echo "[$CONTENDER_CANONICAL] [$PROFILE] ping loss=${P_LOSS}% rtt=${P_RTT}ms"

        for N in $STREAMS; do
            run_begin
            samples=(); retxs=()
            for _ in $(seq 1 "$REPEATS"); do
                read -r m r <<< "$(measure_iperf "$SRV_NS" "$SRV_IP" "$CLI_NS" "$N")"
                # measure_iperf's "no result after three attempts".
                if [ "$CONTENDER_CANONICAL" = "yip" ] && [ "$m $r" = "0.0 100.0" ]; then
                    echo "[error] [yip] [$PROFILE] iperf3 -P $N gave no result" >&2
                    cat "$LOG_A" "$LOG_B" >&2 || true
                    BENCH_FAILED=true; FAIL_REASONS+=("yip/$PROFILE: iperf3 -P $N gave no result")
                    m="N/A"; r="N/A"
                fi
                samples+=("$m"); retxs+=("$r")
            done
            run_end
            MBPS="$(median "${samples[@]}")"; RETX="$(median "${retxs[@]}")"
            record "iperf-P$N" "$MBPS" "$RETX" "N/A" "N/A"
            echo "[$CONTENDER_CANONICAL] [$PROFILE] iperf3 -P $N: ${MBPS} Mbit/s retx=${RETX}% cpu=${RUN_CPU}% rss=${RUN_RSS_MB}MB fec_rec=${RUN_FEC_REC} unrec=${RUN_FEC_UNREC} arq=${RUN_ARQ}"
            sleep 0.5
        done

        if [ "$SCP_ENABLED" = true ]; then
            SSHD_PID="$TMPDIR_TEST/sshd-${CONTENDER_CANONICAL}.pid"
            SSHD_LOG="$TMPDIR_TEST/sshd-${CONTENDER_CANONICAL}.log"
            REMOTE_DEST="$TMPDIR_TEST/scp-${CONTENDER_CANONICAL}.copy"
            rm -f "$REMOTE_DEST"
            # The slowest profile (10 Mbit/s) moves ~1 MB/s; allow 4x that.
            TIMEOUT_SEC=$((60 + SCP_SIZE_MB * 4))
            if start_sshd "$SRV_NS" "$SSHD_PID" "$SSHD_LOG"; then
                run_begin
                t_start="$(date +%s.%N)"
                ok=0
                scp_copy "$CLI_NS" "$SRV_IP" "$PAYLOAD" "$REMOTE_DEST" "$TIMEOUT_SEC" && ok=1
                t_end="$(date +%s.%N)"
                run_end
                stop_sshd "$SSHD_PID"
                if [ "$ok" -eq 1 ]; then
                    secs="$(awk -v a="$t_start" -v b="$t_end" 'BEGIN {printf "%.2f", b - a}')"
                    smbps="$(awk -v s="$secs" -v m="$SCP_SIZE_MB" 'BEGIN { if (s > 0) printf "%.1f", m * 8.388608 / s; else print "0.0" }')"
                    integrity=OK
                    if ! cmp -s "$PAYLOAD" "$REMOTE_DEST"; then
                        integrity=FAIL
                        BENCH_FAILED=true; FAIL_REASONS+=("$CONTENDER_CANONICAL/$PROFILE: scp copy corrupted")
                    fi
                else
                    secs=TIMEOUT; smbps="0.0"; integrity=FAIL
                    if [ "$CONTENDER_CANONICAL" = "yip" ]; then
                        BENCH_FAILED=true; FAIL_REASONS+=("yip/$PROFILE: scp did not finish in ${TIMEOUT_SEC}s")
                    fi
                fi
                record scp "$smbps" "$secs" "$integrity" "N/A"
                echo "[$CONTENDER_CANONICAL] [$PROFILE] scp ${SCP_SIZE_MB}MB: ${secs}s ${smbps} Mbit/s integrity=${integrity} cpu=${RUN_CPU}%"
            else
                echo "[$CONTENDER_CANONICAL] [$PROFILE] scp leg skipped: sshd did not start"
            fi
            rm -f "$REMOTE_DEST"
        fi
    done

    stop_contender "$CONTENDER_CANONICAL"
    verify_isolation "$CONTENDER_CANONICAL"
done

# ── summaries ─────────────────────────────────────────────────────────────────
# field <contender> <profile> <test> <column(1-based)>
field() {
    awk -F'\t' -v c="$1" -v p="$2" -v t="$3" -v col="$4" \
        '$1 == c && $2 == p && $3 == t { v = $col } END { print (v == "" ? "N/A" : v) }' "$RECORDS"
}

render_md() {
    echo "## Chaos degradation benchmark"
    echo ""
    echo "Contenders: ${CONTENDERS}. iperf3 ${IPERF_DURATION}s per run, ${TCP_CC}; scp ${SCP_SIZE_MB} MB."
    echo "Profiles shape both underlay directions (delays are one-way). See run-chaos-compare.sh for the exact tc parameters."
    echo ""
    local p c n hdr sep
    hdr="| contender | ping loss % | RTT ms |"; sep="|---|---|---|"
    for n in $STREAMS; do hdr="$hdr -P $n Mbit/s |"; sep="$sep---|"; done
    if [ "$SCP_ENABLED" = true ]; then hdr="$hdr scp s | scp Mbit/s | integrity |"; sep="$sep---|---|---|"; fi
    for p in $PROFILES; do
        echo "### \`$p\`"
        echo ""
        echo "netem \`${PROFILE_NETEM[$p]}\`$([ -n "${PROFILE_TBF[$p]:-}" ] && echo " + tbf \`${PROFILE_TBF[$p]}\`")"
        echo ""
        echo "$hdr"
        echo "$sep"
        for c in $CONTENDERS; do
            get_contender_info "$c" || continue
            c="$CONTENDER_CANONICAL"
            if [ -z "${STARTED[$c]:-}" ]; then
                continue
            fi
            local row="| $c | $(field "$c" "$p" ping 5) | $(field "$c" "$p" ping 6) |"
            for n in $STREAMS; do row="$row $(field "$c" "$p" "iperf-P$n" 4) |"; done
            if [ "$SCP_ENABLED" = true ]; then
                row="$row $(field "$c" "$p" scp 5) | $(field "$c" "$p" scp 4) | $(field "$c" "$p" scp 6) |"
            fi
            echo "$row"
        done
        echo ""
    done
    if [ -s "$BERT_RECORDS" ]; then
        echo "### Underlay check: \`yipd bert\` (B to A, ${BERT_RATE_KBPS} kbit/s for ${BERT_DURATION}s, ${BERT_SIZE}-byte packets)"
        echo ""
        echo "Expected BER for \`corrupt p\` is p / (8 x frame bytes): netem flips one bit anywhere in the frame. Bounds are one-sided 95% Poisson. \"ok\": within a 99.9% interval of the expected count (or no bit errors without corruption); \"weak\": fewer than 10 errors expected, so the check cannot tell; correlated profiles are reported only."
        echo ""
        echo "| profile | expected BER | measured BER | 95% bounds | bits tested | bit errors | sent | errored | header-errored | lost | check |"
        echo "|---|---|---|---|---|---|---|---|---|---|---|"
        awk -F'\t' '{ printf "| %s | %s | %s | %s..%s | %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12 }' "$BERT_RECORDS"
        echo ""
    fi
    local base first_n
    first_n="${STREAMS%% *}"
    if [[ " $PROFILES " == *" corrupt-"* || " $PROFILES " == *" loss-"* ]]; then
        echo "### Corruption against drops at the same packet error rate"
        echo ""
        echo "UDP GSO in yipd: ${YIP_UDP_GSO:-on}. Only with it off is each yip pair at the same per-datagram error rate (see run-chaos-compare.sh); the switch is yipd's, and other contenders keep their own segmentation, so their pairs need not be at equal datagram error rates. Packet error % is the BERT's (errored + header-errored + lost) / sent, measured on yip's veth pair only: N/A for the other contenders, whose links were not measured. iperf3 -P ${first_n}; FEC/ARQ are that run's yipd counter deltas, both daemons."
        echo ""
        echo "| pair | profile | contender | BERT packet error % | Mbit/s | FEC symbols tx | FEC recovered | FEC unrecoverable | ARQ retx |"
        echo "|---|---|---|---|---|---|---|---|---|"
        for base in 0.01 0.1 1 1-corr; do
            for p in "corrupt-$base" "loss-$base"; do
                case " $PROFILES " in *" $p "*) ;; *) continue ;; esac
                local per
                per="$(awk -F'\t' -v p="$p" '$1 == p && $8 > 0 { printf "%.3f", ($9 + $10 + $11) * 100 / $8 }' "$BERT_RECORDS")"
                for c in $CONTENDERS; do
                    get_contender_info "$c" || continue
                    c="$CONTENDER_CANONICAL"
                    [ -n "${STARTED[$c]:-}" ] || continue
                    local per_c="N/A"
                    [ "$c" = yip ] && per_c="${per:-N/A}"
                    echo "| $base | $p | $c | $per_c | $(field "$c" "$p" "iperf-P$first_n" 4) | $(field "$c" "$p" "iperf-P$first_n" 11) | $(field "$c" "$p" "iperf-P$first_n" 12) | $(field "$c" "$p" "iperf-P$first_n" 13) | $(field "$c" "$p" "iperf-P$first_n" 14) |"
                done
            done
        done
        echo ""
    fi
    echo "### Daemon CPU, memory and yip FEC/ARQ counters per run"
    echo ""
    echo "CPU is the contender's daemons' CPU time over the run as % of one core (N/A: in-kernel, no daemon)."
    echo "RSS is their resident memory at the end of the run, peak RSS the high-water mark during that run (reset before each run); FEC/ARQ columns are yipd counter deltas over the run, both daemons summed."
    echo "Each iperf3 cell is the median of ${REPEATS} run(s); with 1 it is a single sample."
    echo ""
    echo "| contender | profile | test | Mbit/s | CPU % | RSS MB | peak RSS MB | FEC symbols tx | FEC recovered | FEC unrecoverable | ARQ retx | dropped |"
    echo "|---|---|---|---|---|---|---|---|---|---|---|---|"
    awk -F'\t' '$3 != "ping" { printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $8, $9, $10, $11, $12, $13, $14, $15 }' "$RECORDS"
    echo ""
}

render_json() {
    awk -F'\t' -v ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -v streams="$STREAMS" -v scp_mb="$SCP_SIZE_MB" \
        -v dur="$IPERF_DURATION" -v cc="$TCP_CC" '
    function num(v) { return (v == "N/A" || v == "" || v == "TIMEOUT") ? "null" : v }
    function str(v) { return (v == "N/A" || v == "") ? "null" : "\"" v "\"" }
    BEGIN {
        printf "{\n  \"benchmark\": \"chaos-compare\",\n  \"timestamp\": \"%s\",\n", ts
        printf "  \"iperf_duration_s\": %s,\n  \"tcp_cc\": \"%s\",\n  \"scp_size_mb\": %s,\n", dur, cc, scp_mb
        n = split(streams, s, " "); printf "  \"streams\": ["
        for (i = 1; i <= n; i++) printf "%s%s", (i > 1 ? ", " : ""), s[i]
        printf "],\n  \"results\": [\n"
        first = 1
    }
    {
        if (!first) printf ",\n"; first = 0
        printf "    {\"contender\": \"%s\", \"profile\": \"%s\", \"test\": \"%s\"", $1, $2, $3
        if ($3 == "ping") {
            printf ", \"ping_loss_pct\": %s, \"rtt_ms\": %s", num($5), num($6)
        } else if ($3 == "scp") {
            printf ", \"throughput_mbps\": %s, \"transfer_time_s\": %s, \"integrity\": %s", num($4), num($5), str($6)
        } else {
            printf ", \"throughput_mbps\": %s, \"tcp_retx_pct\": %s", num($4), num($5)
        }
        printf ", \"cpu_pct\": %s, \"rss_mb\": %s, \"peak_rss_mb\": %s", num($8), num($9), num($10)
        printf ", \"fec_symbols_tx\": %s, \"fec_recovered_symbols\": %s, \"fec_unrecoverable_bursts\": %s, \"arq_retransmits\": %s, \"dropped_packets\": %s}", num($11), num($12), num($13), num($14), num($15)
    }
    END { printf "\n  ],\n  \"profiles\": {\n" }' "$RECORDS"
    local first=1 p
    for p in $PROFILES; do
        [ "$first" -eq 1 ] || printf ',\n'
        first=0
        printf '    "%s": {"netem": "%s", "tbf": %s}' "$p" "${PROFILE_NETEM[$p]}" \
            "$([ -n "${PROFILE_TBF[$p]:-}" ] && printf '"%s"' "${PROFILE_TBF[$p]}" || echo null)"
    done
    printf '\n  },\n  "udp_gso": "%s",\n  "bert_checks": [' "${YIP_UDP_GSO:-on}"
    awk -F'\t' 'BEGIN { first = 1 }
    function num(v) { return (v == "n/a" || v == "") ? "null" : v }
    {
        if (!first) printf ","; first = 0
        printf "\n    {\"profile\": \"%s\", \"expected_ber\": %s, \"ber\": %s, \"ber_lower_95\": %s, \"ber_upper_95\": %s, \"bits_tested\": %s, \"bit_errors\": %s, \"packets_sent\": %s, \"packets_errored\": %s, \"packets_header_errored\": %s, \"packets_lost\": %s, \"check\": \"%s\"}", $1, num($2), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
    }' "$BERT_RECORDS"
    printf '\n  ]\n}\n'
}

echo ""
MD="$(render_md)"
echo "$MD"
if [ -n "$OUTPUT_MD" ]; then
    mkdir -p "$(dirname "$OUTPUT_MD")" 2>/dev/null || true
    echo "$MD" > "$OUTPUT_MD"
fi
if [ -n "$OUTPUT_JSON" ]; then
    mkdir -p "$(dirname "$OUTPUT_JSON")" 2>/dev/null || true
    render_json > "$OUTPUT_JSON"
    echo "[telemetry] JSON written to $OUTPUT_JSON"
fi

if [ "$BENCH_FAILED" = true ]; then
    printf '[fail] %s\n' "${FAIL_REASONS[@]}" >&2
    exit 1
fi
if [ "$ISOLATION_FAILED" = true ]; then
    echo "[fail] resource leak detected during isolation verification" >&2
    exit 1
fi
echo "[done] chaos sweep complete"
