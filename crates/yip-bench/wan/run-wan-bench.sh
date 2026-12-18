#!/usr/bin/env bash
# Run the WAN benchmark matrix: each tunnel in contenders.sh is brought up on
# its own, measured, and torn down before the next, so no idle daemon competes
# for CPU. Per tunnel: TCP 1 and 4 streams, UDP, idle and loaded RTT, sender
# CPU (all-core average and the busiest single core, on both hosts), and a
# netem loss sweep with in-tunnel effective loss, RTT p50/p99 and TCP goodput.
# Writes results/<ts>/wan.csv and results/<ts>/facts.txt.
#
# Env: DUR (s per TCP run, 12), UDP_DUR (10), UDP_RATE (iperf3 -b per stream, 0 = unlimited),
#      UDP_STREAMS (4),
#      PING_COUNT (per loss step, 200), ONLY="yip wireguard" to run a subset.
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# shellcheck source=contenders.sh
. "$SUITE_DIR/contenders.sh"

DUR="${DUR:-12}"
UDP_DUR="${UDP_DUR:-10}"
UDP_RATE="${UDP_RATE:-0}"      # iperf3 -b: 0 = as fast as the sender can go
UDP_STREAMS="${UDP_STREAMS:-4}"
PING_COUNT="${PING_COUNT:-200}"
PING_INTERVAL="${PING_INTERVAL:-0.02}"
LOSS_STEPS=(0 1 3 5 10)
IPERF_PORT=5201
read -r -a RUN_TUNNELS <<<"${ONLY:-${TUNNELS[*]}}"

EGRESS="$(A "ip route get $HOST_B | grep -oE 'dev [a-z0-9]+' | awk '{print \$2}' | head -1")"
[[ -n "$EGRESS" ]] || die "could not detect egress iface on host A"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
RESULTS_DIR="$SUITE_DIR/results/$TS"; mkdir -p "$RESULTS_DIR"
CSV_FILE="$RESULTS_DIR/wan.csv"; echo "$CSV_HEADER" > "$CSV_FILE"
FACTS_FILE="$RESULTS_DIR/facts.txt"
[[ -f "$SUITE_DIR/results/.facts" ]] && cp "$SUITE_DIR/results/.facts" "$FACTS_FILE"
fact run "dur_s=$DUR udp_dur_s=$UDP_DUR udp_rate=${UDP_RATE/#0/unlimited} udp_streams=$UDP_STREAMS ping_count=$PING_COUNT ping_interval_s=$PING_INTERVAL loss_steps=${LOSS_STEPS[*]// /,}"
log "results -> $RESULTS_DIR (egress=$EGRESS)"

iperf_up()   { B "systemctl stop yipbench-iperf 2>/dev/null; systemctl reset-failed yipbench-iperf 2>/dev/null; \
                  systemd-run --unit=yipbench-iperf --collect iperf3 -s -p $IPERF_PORT >/dev/null"; sleep 1; }
iperf_down() { Bq "systemctl stop yipbench-iperf 2>/dev/null"; }

# netem on A's egress to B only (all-zero priomap prio, so control SSH is never hit)
netem_on() {
    netem_off
    [[ "$1" == "0" ]] && return 0
    A "tc qdisc add dev $EGRESS root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 && \
       tc qdisc add dev $EGRESS parent 1:4 handle 40: netem loss ${1}% && \
       tc filter add dev $EGRESS parent 1:0 protocol ip prio 1 u32 match ip dst $HOST_B/32 flowid 1:4"
}
netem_off() { Aq "tc qdisc del dev $EGRESS root 2>/dev/null"; }

cleanup() { netem_off; iperf_down; for t in "${RUN_TUNNELS[@]}"; do down_tunnel "$t"; done; }
trap cleanup EXIT

jget() {
    python3 -c '
import sys, json
d = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if k.lstrip("-").isdigit() else d[k]
print(d)
' "$1"
}
rnd() { awk -v v="$1" -v s="$2" -v dv="${3:-1}" 'BEGIN{printf "%.*f", s, v/dv}'; }

# ICMP-capable? OpenZiti carries only TCP/UDP.
has_icmp() { [[ "$1" != openziti ]]; }

# ── measurements ────────────────────────────────────────────────────────────
tcp_tput() { # <tunnel> <dst> <streams>
    local j mbps
    j="$(A "timeout $((DUR + 30)) iperf3 -c $2 -p $IPERF_PORT -t $DUR -P $3 -J 2>/dev/null")"
    mbps="$(rnd "$(jget end.sum_received.bits_per_second <<<"$j" 2>/dev/null || echo 0)" 1 1e6)"
    [[ "$mbps" == "0.0" ]] && { warn "$1 tcp P$3: no data"; return; }
    csv_row "$1" tcp_throughput "streams=$3" mbit_s "$mbps" clean
    log "  $1 TCP x$3: $mbps Mbit/s"
}

udp_tput() { # <tunnel> <dst>
    local j mbps jit loss
    j="$(A "timeout $((UDP_DUR + 30)) iperf3 -c $2 -p $IPERF_PORT -u -b $UDP_RATE -P $UDP_STREAMS -l 1200 -t $UDP_DUR -J 2>/dev/null")"
    # Delivered rate from what the receiver counted: (sent - lost) packets of
    # 1200 B over the test. end.sum.bits_per_second is the SENDING rate for a
    # UDP client, which an unlimited -b pushes far past what the path carries.
    mbps="$(python3 -c '
import json, sys
s = json.load(sys.stdin)["end"]["sum"]
print(max(0, s["packets"] - s["lost_packets"]) * 1200 * 8 / s["seconds"] / 1e6)
' <<<"$j" 2>/dev/null || echo 0)"
    mbps="$(rnd "$mbps" 1)"
    [[ "$mbps" == "0.0" ]] && { warn "$1 udp: no data"; return; }
    jit="$(rnd "$(jget end.sum.jitter_ms <<<"$j" 2>/dev/null || echo 0)" 3)"
    loss="$(rnd "$(jget end.sum.lost_percent <<<"$j" 2>/dev/null || echo 0)" 2)"
    csv_row "$1" udp_throughput "offered=${UDP_RATE/#0/unlimited}x$UDP_STREAMS" mbit_s "$mbps" clean
    csv_row "$1" udp_jitter     "offered=${UDP_RATE/#0/unlimited}x$UDP_STREAMS" ms     "$jit"  clean
    csv_row "$1" udp_loss       "offered=${UDP_RATE/#0/unlimited}x$UDP_STREAMS" pct    "$loss" clean
    log "  $1 UDP @$UDP_RATE: $mbps Mbit/s delivered, jitter $jit ms, loss $loss%"
}

# ping stats: prints "<loss%> <p50> <p99>" from a ping run (RTTs of replies only)
ping_stats() { # <count> <interval> <dst>
    Aq "ping -c $1 -i $2 -W 2 $3" | python3 -c '
import re, sys
rtts, loss = [], "NA"
for line in sys.stdin:
    m = re.search(r"time=([0-9.]+) ms", line)
    if m: rtts.append(float(m.group(1)))
    m = re.search(r"([0-9.]+)% packet loss", line)
    if m: loss = m.group(1)
def pct(p):
    if not rtts: return "NA"
    s = sorted(rtts); return "%.2f" % s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]
print(loss, pct(50), pct(99))'
}

latency_load() { # <tunnel> <dst>
    local idle loaded
    read -r _ idle _ <<<"$(ping_stats 30 0.2 "$2")"
    loaded="$(A "timeout 45 iperf3 -c $2 -p $IPERF_PORT -t 12 >/dev/null 2>&1 & sleep 2; \
                 ping -c 40 -i 0.2 -W 2 $2 | grep -oE 'time=[0-9.]+' | cut -d= -f2 | sort -n | awk '{a[NR]=\$1} END{if(NR) print a[int((NR+1)/2)]}'; wait" 2>/dev/null)"
    csv_row "$1" latency idle   rtt_ms "${idle:-NA}"   clean
    csv_row "$1" latency loaded rtt_ms "${loaded:-NA}" saturated
    log "  $1 RTT p50: idle ${idle:-NA} ms -> loaded ${loaded:-NA} ms"
}

# CPU during a 4-stream TCP run: all-core average and the busiest core, on
# the sender (A) and the receiver (B). Shows whether one core is the limit.
cpu_profile() { # <tunnel> <dst>
    local mp='mpstat -P ALL 1 8 | awk '"'"'$1=="Average:" && $2 ~ /^[0-9]+$/ {b=100-$NF; if(b>m)m=b} $1=="Average:" && $2=="all" {a=100-$NF} END{printf "%.1f %.1f", a, m}'"'"''
    B "rm -f /tmp/yb-mpstat; ($mp > /tmp/yb-mpstat) >/dev/null 2>&1 &"
    local a; a="$(A "($mp > /tmp/yb-mpstat) & sleep 0.5; timeout 40 iperf3 -c $2 -p $IPERF_PORT -t 8 -P 4 >/dev/null 2>&1; wait; cat /tmp/yb-mpstat")"
    sleep 1
    local b; b="$(B "cat /tmp/yb-mpstat")"
    read -r a_all a_peak <<<"$a"; read -r b_all b_peak <<<"$b"
    csv_row "$1" cpu_used    sender_all_cores   pct "${a_all:-NA}"  tcp_p4
    csv_row "$1" cpu_used    sender_busiest_core pct "${a_peak:-NA}" tcp_p4
    csv_row "$1" cpu_used    receiver_all_cores pct "${b_all:-NA}"  tcp_p4
    csv_row "$1" cpu_used    receiver_busiest_core pct "${b_peak:-NA}" tcp_p4
    log "  $1 CPU (TCP x4): sender ${a_all:-NA}% avg / ${a_peak:-NA}% busiest core; receiver ${b_all:-NA}% / ${b_peak:-NA}%"
}

loss_sweep() { # <tunnel> <dst>
    local L eff p50 p99 j good
    for L in "${LOSS_STEPS[@]}"; do
        netem_on "$L"
        if has_icmp "$1"; then
            read -r eff p50 p99 <<<"$(ping_stats "$PING_COUNT" "$PING_INTERVAL" "$2")"
            csv_row "$1" loss_effective "injected=${L}pct" pct "${eff:-NA}" "netem_${L}pct"
            csv_row "$1" loss_rtt_p50   "injected=${L}pct" ms  "${p50:-NA}" "netem_${L}pct"
            csv_row "$1" loss_rtt_p99   "injected=${L}pct" ms  "${p99:-NA}" "netem_${L}pct"
        fi
        j="$(A "timeout $((DUR + 30)) iperf3 -c $2 -p $IPERF_PORT -t $DUR -J 2>/dev/null")"
        good="$(rnd "$(jget end.sum_received.bits_per_second <<<"$j" 2>/dev/null || echo 0)" 2 1e6)"
        [[ "$good" == "0.00" ]] && good=NA
        csv_row "$1" loss_goodput "injected=${L}pct" mbit_s "$good" "netem_${L}pct"
        log "  $1 @${L}%: in-tunnel loss ${eff:-NA}%, RTT p99 ${p99:-NA} ms, TCP ${good} Mbit/s"
        netem_off
    done
}

# ── run ─────────────────────────────────────────────────────────────────────
set +e
iperf_up
for t in "${RUN_TUNNELS[@]}"; do
    log "── $t ─────────────────────────────────────────"
    if ! up_tunnel "$t"; then
        warn "$t did not come up; recording it as not measured"
        # Keep why (the hosts are torn down at the end of the run), but only in
        # a local, gitignored file: journal lines carry host IPs and unit
        # command lines (auth keys). The published facts get a fixed status.
        for h in A B; do
            "$h" "journalctl -u 'yb-$t*' -n 12 --no-pager -o cat 2>/dev/null" 2>/dev/null \
                | sed "s/^/[$h] /" >> "$SUITE_DIR/results/.contenders-fail-$t.log" || true
        done
        warn "  journal tails: results/.contenders-fail-$t.log (local only)"
        fact "$t" "status=failed-to-start"
        down_tunnel "$t"
        continue
    fi
    fact "$t" "status=measured"
    sleep 2
    tcp_tput "$t" "$OVL_B" 1
    tcp_tput "$t" "$OVL_B" 4
    udp_tput "$t" "$OVL_B"
    has_icmp "$t" && latency_load "$t" "$OVL_B"
    cpu_profile "$t" "$OVL_B"
    loss_sweep "$t" "$OVL_B"
    down_tunnel "$t"
done
log "matrix complete -> $CSV_FILE"
