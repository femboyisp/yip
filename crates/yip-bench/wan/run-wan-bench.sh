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
#      PING_COUNT (per loss step, 200), ONLY="yip wireguard" to run a subset,
#      REPEATS (TCP runs per measurement, 3): each TCP figure is the median of
#      REPEATS fresh connections, with the min and max recorded beside it. One
#      connection that loses packets early can stay slow for the whole run, so
#      a single run can land anywhere in a wide range.
#      LOSS_DIRS ("both"): which loss sweeps run. "ab" drops packets from A
#      to B only (the data; ACKs and feedback get through), as the runs before
#      #598's fix did, so it is the one to compare with them (marked as
#      measured differently: those put netem on A's egress, where GSO/TSO
#      batches were dropped whole). "both" drops in both directions, as a real
#      lossy link does: the fair headline. CSV profiles: loss_/burst_ for "ab",
#      sloss_/sburst_ for "both".
#      PROBE_N (20000), PROBE_PPS (4000): the sequenced probe that measures
#      netem's loss and mean burst length per step (checked against the
#      spec: netem-calibration.tsv), and, per contender and sweep, the path's
#      own loss (one retry; a path that still loses packets voids the sweep).
#      FILL_S (5): every loss step also sends probe traffic outside the
#      tunnel for FILL_S seconds, after its TCP runs (wl_fill_start), so
#      netem draws enough packets to judge its rate even for a slow tunnel.
#      At most about 22,000 packets (the 1 % burst step), so about 4,400
#      packets/s at 5 s, close to the calibration probe's 4,000.
#
# Loss goes on the receiver's ingress (loss-lib.sh): an ifb behind a u32
# filter on the peer's address, with GRO, LRO and their relatives off on the
# receiving NIC (the same for every contender in a sweep; the 0% step keeps
# that set-up, so its cost shows against the clean numbers, which run with
# the NIC's defaults). Each step is checked: netem's measured loss against the
# stated rate, no joined packets, nothing dropped outside netem (NIC drops,
# ENA allowance counters, the probe's path loss at 0%), receive offloads still
# off, enough packets, and on the sender: no qdisc, NIC or ENA allowance
# drops. A failing step is voided: its numbers are not written, and
# netem-raw.tsv says why (and which checks were made). Contenders that take
# frames in the driver (AF_XDP) bypass tc ingress and run clean only. If the
# loss set-up can't be removed and confirmed gone, the run stops: the next
# tunnel's clean numbers would be measured with it in place.
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# shellcheck source=contenders.sh
. "$SUITE_DIR/contenders.sh"
# shellcheck source=loss-lib.sh
. "$SUITE_DIR/loss-lib.sh"

DUR="${DUR:-12}"
REPEATS="${REPEATS:-3}"
UDP_DUR="${UDP_DUR:-10}"
UDP_RATE="${UDP_RATE:-0}"      # iperf3 -b: 0 = as fast as the sender can go
UDP_STREAMS="${UDP_STREAMS:-4}"
PING_COUNT="${PING_COUNT:-200}"
PING_INTERVAL="${PING_INTERVAL:-0.02}"
LOSS_STEPS=(0 1 3 5 10)
# Burst loss (Gilbert-Elliott, netem gemodel): average loss in %, with a mean
# burst of BURST_LEN packets. Random loss is the easiest case for FEC; real
# links (Wi-Fi, cellular, congested queues) lose packets in runs.
BURST_STEPS=(1 3 5)
BURST_LEN="${BURST_LEN:-4}"
IPERF_PORT=5201
read -r -a RUN_TUNNELS <<<"${ONLY:-${TUNNELS[*]}}"

# The main run sweeps both directions only (the headline; the matrix takes
# about 210 min on one host pair without retries, within the workflow's
# 260-minute step limit). "ab" runs the A->B-only sweep instead, comparable
# in direction with runs before #598; "ab both" (both sweeps) is too long for
# one job and is for runs by hand.
LOSS_DIRS="${LOSS_DIRS:-both}"
PROBE_N="${PROBE_N:-20000}" PROBE_PPS="${PROBE_PPS:-4000}" FILL_S="${FILL_S:-5}"
for m in $LOSS_DIRS; do [[ "$m" == ab || "$m" == both ]] || die "LOSS_DIRS: unknown mode $m (ab, both)"; done

iperf_up()   { B "systemctl stop yipbench-iperf 2>/dev/null; systemctl reset-failed yipbench-iperf 2>/dev/null; \
                  systemd-run --unit=yipbench-iperf --collect iperf3 -s -p $IPERF_PORT >/dev/null"; sleep 1; }
iperf_down() { Bq "systemctl stop yipbench-iperf 2>/dev/null"; }

# loss_dirs <mode>: the receivers, as "<host fn>:<sender endpoint>" pairs.
loss_dirs() { if [[ "$1" == both ]]; then echo "B:$EP_A A:$EP_B"; else echo "B:$EP_A"; fi; }
# dir_tx <rx host fn>: "<tx host fn> <rx endpoint>" for that direction.
dir_tx() { if [[ "$1" == B ]]; then echo "A $EP_B"; else echo "B $EP_A"; fi; }
dir_name() { if [[ "$1" == B ]]; then echo A-B; else echo B-A; fi; }
loss_setup()    { local d; for d in $(loss_dirs "$1"); do wl_setup "${d%%:*}" "${d#*:}" || return 1; done; }
# Both hosts, whatever the mode; fails unless both are confirmed clean.
loss_teardown() { local rc=0; wl_teardown B || rc=1; wl_teardown A || rc=1; return $rc; }
loss_teardown_or_stop() {
    loss_teardown || die "the loss set-up (ingress filter, ifb or receive offloads) could not be removed and confirmed gone; stopping: the next tunnel's clean numbers would be wrong"
}
loss_shape()    { local d; for d in $(loss_dirs "$1"); do wl_shape "${d%%:*}" "$2" || return 1; done; }
# netem gemodel for an average loss of $1 % in bursts of $BURST_LEN packets:
# r = 1/BURST_LEN (bad -> good), p = L*r/(1-L) (good -> bad), all lost in bad.
burst_spec() { awk -v L="$1" -v n="$BURST_LEN" 'BEGIN{l=L/100; r=1/n; printf "gemodel %.4f%% %.4f%%", 100*l*r/(1-l), 100*r}'; }

# Bytes A sends toward B, counted at netfilter OUTPUT, before netem drops
# anything: with goodput, the wire cost of each delivered byte (FEC parity,
# retransmissions, encapsulation).
wire_up() { A "nft delete table inet ybwire 2>/dev/null; nft add table inet ybwire && \
    nft add chain inet ybwire out '{ type filter hook output priority 0; }' && \
    nft add rule inet ybwire out ip daddr $HOST_B counter"; }
wire_bytes() { Aq "nft list chain inet ybwire out" | awk '/counter/{for(i=1;i<NF;i++) if($i=="bytes") print $(i+1)}'; }
wire_down() { Aq "nft delete table inet ybwire 2>/dev/null"; }
cleanup() { loss_teardown || warn "loss set-up not confirmed gone at exit; run teardown.sh"; wire_down; iperf_down; for t in "${RUN_TUNNELS[@]}"; do down_tunnel "$t"; done; }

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
# tcp_runs <tunnel> <dst> <streams>: REPEATS iperf3 runs, one "mbit_s
# wire_cost" line each (wire_cost NA without the nftables counter); failed
# runs are skipped. Why one failed goes to results/.tcp-fail.log (git-ignored,
# never published), with the tunnel's name and no addresses (tcp_fail_note).
TCP_FAIL_LOG="$SUITE_DIR/results/.tcp-fail.log"
tcp_fail_note() { echo "$(date -u +%FT%TZ) $(scrub_addrs "$*")" >> "$TCP_FAIL_LOG"; }
tcp_runs() {
    local i j w0 w1 rx mbps t="$1"; shift
    for i in $(seq 1 "$REPEATS"); do
        w0="$(wire_bytes)"
        j="$(A "timeout $((DUR + 30)) iperf3 -c $1 -p $IPERF_PORT -t $DUR -P $2 -J 2>/dev/null")"
        w1="$(wire_bytes)"
        mbps="$(jget end.sum_received.bits_per_second <<<"$j" 2>/dev/null || echo 0)"
        rx="$(jget end.sum_received.bytes <<<"$j" 2>/dev/null || echo 0)"
        if [[ "${rx%.*}" -le 0 ]]; then
            tcp_fail_note "$t P$2: $(jget error <<<"$j" 2>/dev/null || echo "no iperf3 output")"
            # A client cut off mid-test can leave the one-shot iperf3 server
            # wedged or gone; the next run gets a fresh one.
            iperf_up
            # Give a tunnel that dropped its connections (a proxying tunnel
            # re-dialling its router) up to 60 s to carry a new one.
            A "for i in \$(seq 1 30); do timeout 2 bash -c '</dev/tcp/$1/$IPERF_PORT' 2>/dev/null && exit 0; sleep 2; done; exit 1" \
                || tcp_fail_note "$t: no TCP connection for 60 s after the failure"
            continue
        fi
        if [[ -n "$w0" && -n "$w1" ]]; then
            echo "$mbps $(awk -v a="$w0" -v b="$w1" -v r="$rx" 'BEGIN{printf "%.3f", (b-a)/r}')"
        else
            echo "$mbps NA"
        fi
        sleep 1
    done
}
# median_of <column> < lines: median, min and max of a column (NA if none).
median_of() {
    awk -v c="$1" 'NF && $c != "NA" {print $c}' | sort -g | awk '{v[NR] = $1} END {
        if (!NR) { print "NA NA NA"; exit }
        m = (NR % 2) ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
        print m, v[1], v[NR] }'
}

tcp_tput() { # <tunnel> <dst> <streams>
    local runs med lo hi
    runs="$(tcp_runs "$1" "$2" "$3")"
    csv_row "$1" tcp_throughput_runs "streams=$3" "of_$REPEATS" "$(grep -c . <<<"$runs")" clean
    [[ -n "$runs" ]] || { warn "$1 tcp P$3: no data"; csv_row "$1" tcp_throughput_failed "streams=$3" reason "no TCP run completed" clean; return; }
    read -r med lo hi <<<"$(median_of 1 <<<"$runs")"
    csv_row "$1" tcp_throughput     "streams=$3" mbit_s "$(rnd "$med" 1 1e6)" clean
    csv_row "$1" tcp_throughput_min "streams=$3" mbit_s "$(rnd "$lo" 1 1e6)" clean
    csv_row "$1" tcp_throughput_max "streams=$3" mbit_s "$(rnd "$hi" 1 1e6)" clean
    log "  $1 TCP x$3: median $(rnd "$med" 1 1e6) Mbit/s (range $(rnd "$lo" 1 1e6)-$(rnd "$hi" 1 1e6), $(wc -l <<<"$runs") runs)"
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

# A tunnel that carries no ICMP: the idle round trip of a 1-byte request and
# its reply over one TCP connection (TCP_NODELAY), median of 30, marked as
# such. Not the TCP stack's RTT: a tunnel that proxies TCP (OpenZiti) answers
# the handshake and ACKs locally, which would show a few ms.
ECHO_PORT="${ECHO_PORT:-5299}"
tcp_latency() { # <tunnel> <dst>
    local ms
    B "systemctl stop yipbench-echo 2>/dev/null; systemctl reset-failed yipbench-echo 2>/dev/null; \
       systemd-run --unit=yipbench-echo --collect python3 -c 'import socket
s = socket.create_server((\"\", $ECHO_PORT))
while True:
    c, _ = s.accept()
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while (b := c.recv(64)):
        c.sendall(b)
    c.close()' >/dev/null"
    sleep 1
    ms="$(A "timeout 60 python3 -c 'import socket, statistics, time
c = socket.create_connection((\"$2\", $ECHO_PORT), timeout=10)
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
c.sendall(b\"w\"); c.recv(64)
t = []
for _ in range(30):
    a = time.monotonic(); c.sendall(b\"x\")
    if not c.recv(64): break
    t.append((time.monotonic() - a) * 1000); time.sleep(0.1)
print(\"%.2f\" % statistics.median(t) if t else \"NA\")'" 2>/dev/null)"
    Bq "systemctl stop yipbench-echo 2>/dev/null"
    csv_row "$1" latency idle rtt_ms "${ms:-NA}" clean_tcp_echo
    fact "$1" "rtt=tcp-echo-no-icmp"
    log "  $1 RTT (TCP echo, no ICMP): idle ${ms:-NA} ms"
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

# One loss step: in-tunnel loss and RTT (ping), TCP goodput, wire cost. The
# counters of each direction, receiver and sender, are read once before and
# once after; a step that fails a check in any direction is voided (no numbers
# written; netem-raw.tsv has the counters, the checks made and the reason) and
# run once more, the same for every contender. The drops outside netem are
# published for every attempt (<prefix>_outside_drops).
#
# Probe traffic outside the tunnel (wl_fill_start) goes AFTER ping and the
# TCP runs, before the "after" counters: netem draws enough packets to judge
# its rate even for a slow tunnel, but shares none of its burst state with the
# tunnel's traffic (it would soak up part of every burst), and the nftables
# wire counter (read around each TCP run only) never counts it.
loss_step() { # <tunnel> <dst> <profile prefix> <param> <stated %> <netem spec> <mode>
    local try
    for try in 1 2; do
        loss_step_once "$@" "$try" && return 0
        [[ "$LS_RETRY" == yes && "$try" == 1 ]] || break
        warn "  $1 $3 $4: voided ($LS_WHY); once more"
    done
    csv_row "$1" "${3}_void" "$4" reason "$LS_WHY" "netem_$4"
}
# loss_step_once <loss_step args> <try>: 0 and the numbers written if valid;
# else 1 with LS_WHY, and LS_RETRY=no when a retry can't change the outcome.
loss_step_once() {
    local eff p50 p99 runs good lo hi cost d h tx rxip dir valid=true why="" n drops=0 skbs=0 try="$8"
    local -A before after txb txa
    LS_RETRY=yes
    loss_shape "$7" "$6" || { warn "$1 $3 $4: netem would not take '$6'"; LS_WHY="netem-spec" LS_RETRY=no; return 1; }
    n="$(wl_fill_packets "$5" "$6")"
    for d in $(loss_dirs "$7"); do
        h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"
        before[$h]="$(wl_read "$h")"; txb[$h]="$(wl_read_tx "$tx" "$rxip")"
    done
    if has_icmp "$1"; then
        read -r eff p50 p99 <<<"$(ping_stats "$PING_COUNT" "$PING_INTERVAL" "$2")"
    fi
    runs="$(tcp_runs "$1" "$2" 1)"
    for d in $(loss_dirs "$7"); do
        h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"
        wl_fill_start "$tx" "$h" "$rxip" "$n" "$FILL_S"
    done
    for d in $(loss_dirs "$7"); do
        h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"
        wl_fill_wait "$tx" "$((FILL_S + 30))" || warn "$1 $3 $4: probe traffic did not finish"
    done
    sleep 1
    for d in $(loss_dirs "$7"); do
        h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"; dir="$(dir_name "$h")"
        after[$h]="$(wl_read "$h")"; txa[$h]="$(wl_read_tx "$tx" "$rxip")"
        wl_check "${before[$h]}" "${after[$h]}" "$5" "$6" "${txb[$h]}" "${txa[$h]}"
        if [[ -n "${CAL_BAD[$7|$6]:-}" ]]; then
            WL_VALID=false; if [[ "$WL_WHY" == - ]]; then WL_WHY=calibration; else WL_WHY+=" calibration"; fi
            LS_RETRY=no
        fi
        [[ "$WL_DROPS" =~ ^[0-9]+$ ]] && drops=$((drops + WL_DROPS))
        [[ "$WL_TXDROPS" =~ ^[0-9]+$ ]] && drops=$((drops + WL_TXDROPS))
        [[ "$WL_TXSKBS" =~ ^[0-9]+$ ]] && skbs=$((skbs + WL_TXSKBS))
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$7" "$4" "$dir" "$5" "$6" \
            "${before[$h]%%|*}" "${after[$h]%%|*}" "${txb[$h]}" "${txa[$h]}" "$WL_LOSS" "$WL_PACKETS" "$WL_IN" "$WL_SKB" \
            "$WL_DROPS" "$WL_TXDROPS" "$WL_TXSKBS" "$WL_DROP_LIMIT" "$WL_OFFLOADS" "$WL_CHECKED" "$WL_WHY" "$try" >>"$RAW_FILE"
        log "  $1 $3 $4 $dir: netem ${WL_LOSS}% of $WL_PACKETS, $WL_SKB B/packet, $WL_DROPS dropped outside netem, sender $WL_TXSKBS skbs ($WL_TXDROPS counted; limit $WL_DROP_LIMIT for both) -> ${WL_WHY}"
        [[ "$WL_VALID" == true ]] || { valid=false; why+=" $dir:${WL_WHY// /,}"; }
    done
    csv_row "$1" "${3}_outside_drops" "$4" "packets_try$try" "$drops" "netem_$4"
    csv_row "$1" "${3}_sender_drop_skbs" "$4" "skbs_try$try" "$skbs" "netem_$4"
    if [[ "$valid" != true ]]; then
        LS_WHY="${why# }"
        warn "  $1 $3 $4: VOIDED ($LS_WHY) - numbers withheld"
        return 1
    fi
    csv_row "$1" "${3}_runs" "$4" "of_$REPEATS" "$(grep -c . <<<"$runs")" "netem_$4"
    if [[ -z "$runs" ]]; then
        warn "  $1 $3 $4: no TCP run completed"
        csv_row "$1" "${3}_failed" "$4" reason "no TCP run completed" "netem_$4"
    fi
    if has_icmp "$1"; then
        csv_row "$1" "${3}_effective" "$4" pct "${eff:-NA}" "netem_$4"
        csv_row "$1" "${3}_rtt_p50"   "$4" ms  "${p50:-NA}" "netem_$4"
        csv_row "$1" "${3}_rtt_p99"   "$4" ms  "${p99:-NA}" "netem_$4"
    fi
    [[ -n "$runs" ]] || return 0
    read -r good lo hi <<<"$(median_of 1 <<<"$runs")"
    read -r cost _ _ <<<"$(median_of 2 <<<"$runs")"
    good="$(rnd "$good" 2 1e6)"; lo="$(rnd "$lo" 2 1e6)"; hi="$(rnd "$hi" 2 1e6)"
    csv_row "$1" "${3}_goodput_min" "$4" mbit_s "$lo" "netem_$4"
    csv_row "$1" "${3}_goodput_max" "$4" mbit_s "$hi" "netem_$4"
    csv_row "$1" "${3}_goodput"   "$4" mbit_s "$good" "netem_$4"
    csv_row "$1" "${3}_wire_cost" "$4" bytes_per_delivered_byte "$cost" "netem_$4"
    log "  $1 $3 $4: in-tunnel loss ${eff:-NA}%, RTT p99 ${p99:-NA} ms, TCP median ${good} Mbit/s (${lo}-${hi}), ${cost} wire B per delivered B"
}

# path_probe <mode> <tunnel> <loss prefix>: the path's own loss at 0% netem
# (set up), each direction, one retry; at most WL_PATH_LIMIT_PCT may be lost.
# The measured value is printed and published (<prefix>_path_loss). 0 if
# within the limit, else 1.
path_probe() {
    local d h tx rxip p try ok c
    for d in $(loss_dirs "$1"); do
        h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"
        ok=0
        for try in 1 2; do
            p="$(wl_probe "$tx" "$h" "$rxip" "$PROBE_N" "$PROBE_PPS")"
            c="$(wl_probe_check "$p" 0 "0%" -)"
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$2" "$1" "$(dir_name "$h")" "path-try$try" "0%" "$p" "$c" >>"$CAL_FILE"
            csv_row "$2" "${3}_path_loss" "dir=$(dir_name "$h");try=$try" pct "$(grep -oE 'lost_pct=[0-9.]+' <<<"$p" | cut -d= -f2)" "limit_${WL_PATH_LIMIT_PCT}pct"
            log "  $2 $1 $(dir_name "$h"): path probe $p (limit ${WL_PATH_LIMIT_PCT}%) -> $c"
            if [[ "$c" == ok ]]; then ok=1; break; fi
            warn "  $2 $1 $(dir_name "$h"): the path itself lost more than ${WL_PATH_LIMIT_PCT}% ($p)$([[ $try == 1 ]] && echo '; once more')"
        done
        [[ "$ok" == 1 ]] || return 1
    done
}

# loss_void_all <tunnel> <random prefix> <burst prefix> <reason>: a void row
# for every step of a sweep that did not run.
loss_void_all() {
    local L
    for L in "${LOSS_STEPS[@]}"; do csv_row "$1" "${2}_void" "injected=${L}pct" reason "$4" "netem_injected=${L}pct"; done
    for L in "${BURST_STEPS[@]}"; do csv_row "$1" "${3}_void" "avg=${L}pct;burst=$BURST_LEN" reason "$4" "netem_avg=${L}pct;burst=$BURST_LEN"; done
}

loss_sweep() { # <tunnel> <dst>
    local L mode lp bp
    for mode in $LOSS_DIRS; do
        if [[ "$mode" == ab ]]; then lp=loss bp=burst; else lp=sloss bp=sburst; fi
        if ! loss_setup "$mode"; then
            warn "$1: loss set-up failed ($mode); sweep not run"
            loss_void_all "$1" "$lp" "$bp" "setup-failed"; loss_teardown_or_stop; continue
        fi
        if ! path_probe "$mode" "$1" "$lp"; then
            warn "$1: the path loses packets on its own ($mode, after one retry); sweep not run"
            loss_void_all "$1" "$lp" "$bp" "path-loss"; loss_teardown_or_stop; continue
        fi
        for L in "${LOSS_STEPS[@]}"; do loss_step "$1" "$2" "$lp" "injected=${L}pct" "$L" "${L}%" "$mode"; done
        for L in "${BURST_STEPS[@]}"; do
            loss_step "$1" "$2" "$bp" "avg=${L}pct;burst=$BURST_LEN" "$L" "$(burst_spec "$L")" "$mode"
        done
        loss_teardown_or_stop
    done
}

# calibrate <mode>: before any tunnel, the probe through each step's netem in
# each direction: measured loss and mean burst length per step, each checked
# against the spec (wl_probe_check), with one retry. A step whose calibration
# still fails is voided for every tunnel ("calibration"). If the loss set-up
# itself fails, the run stops here.
declare -gA CAL_BAD
calibrate() {
    local mode="$1" d h tx rxip spec L p c stated blen try
    if ! loss_setup "$mode"; then
        loss_teardown || true
        die "calibration: the loss set-up (ifb, ingress filter, offloads) failed ($mode); stopping before any tunnel is measured: every loss step would be void"
    fi
    for spec in $(printf '%s%% ' "${LOSS_STEPS[@]}") $(for L in "${BURST_STEPS[@]}"; do printf '%s ' "$(burst_spec "$L" | tr ' ' '_')"; done); do
        spec="${spec//_/ }"
        if [[ "$spec" == gemodel* ]]; then
            blen="$BURST_LEN"; stated="$(for L in "${BURST_STEPS[@]}"; do [[ "$(burst_spec "$L")" == "$spec" ]] && echo "$L"; done)"
        else
            blen=-; stated="${spec%\%}"
        fi
        loss_shape "$mode" "$spec"
        for d in $(loss_dirs "$mode"); do
            h="${d%%:*}"; read -r tx rxip <<<"$(dir_tx "$h")"
            for try in 1 2; do
                p="$(wl_probe "$tx" "$h" "$rxip" "$PROBE_N" "$PROBE_PPS")"
                c="$(wl_probe_check "$p" "$stated" "$spec" "$blen")"
                printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "calibration-try$try" "$mode" "$(dir_name "$h")" "$spec" "$spec" "$p" "$c" >>"$CAL_FILE"
                log "  calibration $mode $(dir_name "$h") '$spec' (try $try): $p -> $c"
                [[ "$c" == ok ]] && break
            done
            if [[ "$c" != ok ]]; then
                CAL_BAD["$mode|$spec"]=1; warn "calibration: '$spec' ($mode) is off its spec ($c); that step is voided for every tunnel"
            fi
        done
    done
    loss_teardown_or_stop
}

# Tests source this file for its functions only (tests/test-wan-harness.sh).
if [[ "${WAN_BENCH_LIB_ONLY:-0}" == 1 ]]; then return 0 2>/dev/null || exit 0; fi

# ── run ─────────────────────────────────────────────────────────────────────
# results/.current-run names this run's folder, for collect.sh: gone first,
# so a run that stops before its folder exists leaves no stale name behind.
rm -f "$SUITE_DIR/results/.current-run"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
RESULTS_DIR="$SUITE_DIR/results/$TS"; mkdir -p "$RESULTS_DIR"
echo "$RESULTS_DIR" >"$SUITE_DIR/results/.current-run"
log "this run's results: results/$TS (collect.sh results/$TS)"
CSV_FILE="$RESULTS_DIR/wan.csv"; echo "$CSV_HEADER" > "$CSV_FILE"
FACTS_FILE="$RESULTS_DIR/facts.txt"
[[ -f "$SUITE_DIR/results/.facts" ]] && cp "$SUITE_DIR/results/.facts" "$FACTS_FILE"
fact run "dur_s=$DUR udp_dur_s=$UDP_DUR udp_rate=${UDP_RATE/#0/unlimited} udp_streams=$UDP_STREAMS ping_count=$PING_COUNT ping_interval_s=$PING_INTERVAL repeats=$REPEATS loss_steps=${LOSS_STEPS[*]// /,} burst_steps=${BURST_STEPS[*]// /,} burst_len=$BURST_LEN"
RAW_FILE="$RESULTS_DIR/netem-raw.tsv"
printf 'tunnel\tmode\tstep\tdirection\tstated_pct\tspec\tbefore\tafter\ttx_before\ttx_after\tloss_pct\tpackets\tin\tbytes_per_packet\tdrops_outside_netem\tsender_drops_counted\tsender_drop_skbs\tdrop_limit\toffloads\tchecked\tinvalid_why\ttry\n' >"$RAW_FILE"
CAL_FILE="$RESULTS_DIR/netem-calibration.tsv"
printf 'scope\tmode\tdirection\tstep\tspec\tprobe\tcheck\n' >"$CAL_FILE"
# What was measured, with no addresses or keys.
for h in A B; do
    nic="$(wl_nic "$h" "$([[ $h == A ]] && echo "$EP_B" || echo "$EP_A")")"
    fact "loss_$h" "kernel=$("$h" 'uname -r') nic_driver=$("$h" "ethtool -i $nic" | sed -n 's/^driver: //p') rx_offload_defaults=$(wl_offloads "$h" "$nic" | tr ' ' ',') instance=$("${h}q" 'T=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60"); curl -s -m 2 -H "X-aws-ec2-metadata-token: $T" http://169.254.169.254/latest/meta-data/instance-type')"
done
fact loss "placement=receiver-ingress-ifb rx_offloads=off-for-every-loss-step dirs=${LOSS_DIRS// /,} netem_limit=$WL_NETEM_LIMIT probe=${PROBE_N}x${PROBE_PPS}pps fill_s=$FILL_S harness_sha=$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)"
log "results -> $RESULTS_DIR (loss on the receiver's ingress, sweeps: $LOSS_DIRS)"

trap cleanup EXIT
for h in A B; do wl_preflight "$h" || die "host $h can't run the loss sweep (see above); stopping before anything is measured"; done
set +e
iperf_up
wire_up || warn "nftables wire counter unavailable; wire_cost will be NA"
for m in $LOSS_DIRS; do calibrate "$m"; done
for t in "${RUN_TUNNELS[@]}"; do
    log "── $t ─────────────────────────────────────────"
    if ! up_tunnel "$t"; then
        warn "$t did not come up; recording it as not measured"
        # Keep why (the hosts are torn down at the end of the run), but only in
        # a local, gitignored file: journal lines carry host IPs and unit
        # command lines (auth keys). The published facts get a fixed status.
        for h in A B; do
            # Daemons the contender installs as its own units (netclient) and
            # its join output, where there is one.
            "$h" "journalctl -u 'yb-$t*' -u netclient -n 12 --no-pager -o cat 2>/dev/null; \
                  tail -n 8 $ETC/$t/join.log 2>/dev/null" 2>/dev/null \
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
    if has_icmp "$t"; then latency_load "$t" "$OVL_B"; else tcp_latency "$t" "$OVL_B"; fi
    cpu_profile "$t" "$OVL_B"
    if wl_loss_capable "$t"; then
        loss_sweep "$t" "$OVL_B"
    else
        fact "$t" "loss=not-measured-takes-frames-before-tc"
        warn "$t takes frames in the driver (AF_XDP), before tc ingress: loss sweep refused, clean numbers only"
    fi
    down_tunnel "$t"
done
log "matrix complete -> $CSV_FILE"
