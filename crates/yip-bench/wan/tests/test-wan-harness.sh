#!/usr/bin/env bash
# The WAN matrix's own logic, without hosts (#530 review): run-wan-bench.sh's
# loss sweep (path probe, voids, failed steps, run counts, calibration, the
# stop on an unconfirmed teardown), addresses kept out of results/, OpenVPN's
# DCO read-back, teardown.sh's exit status, collect.sh's tables and
# completeness check, the charts' headline series, and the workflows. Each
# block fails if the check it covers is taken out. Pure local; no root.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAN="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$WAN/../../.." && pwd)"
TMP="$(mktemp -d -t yip-wan-harness-530-XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT
PASS=0
ok()   { PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; exit 1; }
has()  { grep -qF -- "$2" <<<"$1" || fail "$3: '$2' not in: $1"; }
hasnt() { ! grep -qE -- "$2" <<<"$1" || fail "$3: '$2' found in: $1"; }

# A copy of the suite in a throwaway repo layout, with the example env, so
# nothing here touches the real results/, README or RESULTS.md.
T="$TMP/repo"; mkdir -p "$T/crates/yip-bench/wan/results"
command cp "$WAN"/*.sh "$WAN"/*.py "$WAN/wan.env.example" "$T/crates/yip-bench/wan/"
command cp "$WAN/../generate-graphs.py" "$T/crates/yip-bench/"
S="$T/crates/yip-bench/wan"
export ALLOW_EXAMPLE_ENV=1 HOST_A_LABEL="host A" HOST_B_LABEL="host B"

echo "==> 1. no addresses in results/"
src() { WAN_BENCH_LIB_ONLY=1 . "$S/run-wan-bench.sh"; set +e; }
(
    src
    out="$(scrub_addrs "connect 203.0.113.10:5201 refused; [2001:db8::7]:443, fe80::1%ens5, 198.51.100.20 host-b.example")"
    hasnt "$out" '([0-9]{1,3}\.){3}[0-9]{1,3}|2001:db8|fe80::' "scrub_addrs"
    has "$out" "<addr>:5201 refused" "scrub_addrs keeps the text"
    HOST_B=host-b.example; out="$(scrub_addrs "unable to connect to host-b.example")"
    has "$out" "unable to connect to <addr>" "scrub_addrs: the configured host name"
    # tcp_runs on a failed iperf3 run: the log names the tunnel, never the address.
    TCP_FAIL_LOG="$TMP/tcp-fail.log"; REPEATS=2
    A() { case "$*" in *iperf3*) echo '{"error": "unable to connect to server 198.51.100.20: Connection refused"}' ;; *) return 1 ;; esac; }
    wire_bytes() { echo 0; }; iperf_up() { :; }
    got="$(tcp_runs wireguard 198.51.100.20 1)"
    [ -z "$got" ] || fail "tcp_runs returned data for failed runs: $got"
    log="$(cat "$TCP_FAIL_LOG")"
    has "$log" "wireguard P1: unable to connect to server <addr>" "tcp-fail log"
    hasnt "$log" '198\.51\.100\.20' "tcp-fail log"
)
git -C "$REPO" check-ignore -q crates/yip-bench/wan/results/.tcp-fail.log || fail ".tcp-fail.log is not git-ignored"
# No paths from one machine (a Nix store build, a home directory) in the
# harness, its tests, the chart script or the workflows: they exist nowhere else.
local_paths="$(cd "$REPO" && grep -rnE '/ni[x]/store/|/hom[e]/[A-Za-z0-9_.-]+/|/User[s]/[A-Za-z0-9_.-]+/' \
    crates/yip-bench/wan crates/yip-bench/generate-graphs.py crates/yip-bench/tests/test_graphs.py \
    .github/workflows/wan-benchmark.yml .github/workflows/ci.yml \
    --include='*.sh' --include='*.py' --include='*.yml' 2>/dev/null || true)"
[ -z "$local_paths" ] || fail "local paths in the harness: $local_paths"
# test-wan-loss.sh block 9 without YIPD: skipped, and the last line says so.
grep -q 'Y="${YIPD:-}"' "$WAN/tests/test-wan-loss.sh" || fail "test-wan-loss.sh: YIPD has a default"
grep -q 'test-wan-loss: ok ($SKIPPED)' "$WAN/tests/test-wan-loss.sh" || fail "test-wan-loss.sh: a skip is not in the last line"
ok

echo "==> 2. loss sweep: path probe, voids, failed steps, run counts, stop"
(
    src
    RESULTS_DIR="$TMP/r2"; mkdir -p "$RESULTS_DIR"
    CSV_FILE="$RESULTS_DIR/wan.csv"; echo "$CSV_HEADER" >"$CSV_FILE"
    RAW_FILE="$RESULTS_DIR/raw.tsv"; CAL_FILE="$RESULTS_DIR/cal.tsv"; : >"$RAW_FILE"; : >"$CAL_FILE"
    REPEATS=3 FILL_S=1 LOSS_DIRS=ab EP_A=a EP_B=b
    wl_setup() { :; }; wl_shape() { :; }; wl_teardown() { :; }
    wl_read() { echo "0 0 0 0 0 0 0 0 0 0 NA-not-ena|x"; }; wl_read_tx() { echo "0 0 NA-not-ena"; }
    wl_fill_start() { :; }; wl_fill_wait() { :; }; has_icmp() { return 1; }; sleep() { :; }
    # Path probe: lossy once, then clean -> the sweep runs; two rows written.
    # (wl_probe runs in a command substitution: count in a file)
    : >"$TMP/probes"; wl_probe() { echo x >>"$TMP/probes"; if [ "$(wc -l <"$TMP/probes")" = 1 ]; then echo "lost_pct=0.200 bursts=3 mean_burst=1.00 received=19960"; else echo "lost_pct=0.000 bursts=0 mean_burst=NA received=20000"; fi; }
    path_probe ab yip loss 2>/dev/null || fail "path_probe gave up after one lossy try"
    [ "$(grep -c path-try "$CAL_FILE")" = 2 ] || fail "path_probe: $(cat "$CAL_FILE")"
    grep -q ',yip,loss_path_loss,dir=A-B;try=1,pct,0.200,limit_0.05pct' "$CSV_FILE" || fail "path loss not published: $(grep path_loss "$CSV_FILE")"
    # 2 lost of 20,000 (0.01%) is under the 0.05% limit: no retry needed.
    : >"$CAL_FILE"; wl_probe() { echo "lost_pct=0.010 bursts=2 mean_burst=1.00 received=19998"; }
    path_probe ab yip loss 2>/dev/null || fail "path_probe voided 0.01% (limit 0.05%)"
    [ "$(grep -c path-try "$CAL_FILE")" = 1 ] || fail "path_probe retried within the limit"
    # Lossy twice -> the sweep is voided without a step being run.
    wl_probe() { echo "lost_pct=0.200 bursts=3 mean_burst=1.00 received=19960"; }
    loss_step() { fail "loss_step ran on a lossy path"; }
    loss_sweep tunx dst 2>/dev/null
    [ "$(grep -c '^.*,tunx,loss_void,injected=.*,reason,path-loss,' "$CSV_FILE")" = "${#LOSS_STEPS[@]}" ] || fail "path-loss voids: $(grep tunx "$CSV_FILE")"
    grep -q ',tunx,burst_void,avg=1pct;burst=4,reason,path-loss,' "$CSV_FILE" || fail "burst steps not voided on a lossy path"
    # A teardown that can't be confirmed stops the run.
    wl_teardown() { return 1; }
    ( loss_teardown_or_stop ) 2>/dev/null && fail "an unconfirmed teardown did not stop the run"
    wl_teardown() { :; }
    ( loss_teardown_or_stop ) || fail "a clean teardown stopped the run"
)
(
    src
    RESULTS_DIR="$TMP/r3"; mkdir -p "$RESULTS_DIR"
    CSV_FILE="$RESULTS_DIR/wan.csv"; echo "$CSV_HEADER" >"$CSV_FILE"
    RAW_FILE="$RESULTS_DIR/raw.tsv"; CAL_FILE="$RESULTS_DIR/cal.tsv"; : >"$RAW_FILE"; : >"$CAL_FILE"
    REPEATS=3 FILL_S=1 EP_A=a EP_B=b
    wl_shape() { :; }; wl_fill_start() { :; }; wl_fill_wait() { :; }; has_icmp() { return 1; }; sleep() { :; }
    # The order inside a step: counters, ping/TCP, THEN the probe traffic,
    # then counters again (the filler must not share netem's bursts with the
    # tunnel, nor count into the wire cost read around each TCP run).
    : >"$TMP/order"
    wl_read() { echo read >>"$TMP/order"; echo "R$1"; }; wl_read_tx() { echo "T$1"; }
    wl_fill_start() { echo fill >>"$TMP/order"; }
    tcp_runs() { echo tcp >>"$TMP/order"; printf '10000000 1.1\n'; }
    wl_check() { WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_TXDROPS=0 WL_DROP_LIMIT=1 WL_TXSKBS=0 WL_OFFLOADS=off WL_CHECKED=loss WL_WHY=- WL_VALID=true; }
    loss_step tun dst loss "injected=1pct" 1 "1%" ab 2>/dev/null
    [ "$(paste -sd' ' "$TMP/order")" = "read tcp fill read" ] || fail "step order: $(paste -sd' ' "$TMP/order")"
    wl_read() { echo "R$1"; }; wl_fill_start() { :; }
    # Sender drops above the limit in the B->A direction of a both-ways step
    # void it; it is run once more (the same for every contender), voided
    # again, and the drops are published for both tries.
    wl_check() { WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_DROP_LIMIT=1 WL_TXSKBS=0 WL_OFFLOADS=off WL_CHECKED="loss,tx-drops"
        if [ "$5" = TB ]; then WL_TXSKBS=2 WL_TXDROPS=128 WL_WHY=sender-drops WL_VALID=false; else WL_TXDROPS=0 WL_WHY=- WL_VALID=true; fi; }
    loss_step tun dst sloss "injected=1pct" 1 "1%" both 2>/dev/null
    [ "$(grep -c ',tun,sloss_void,injected=1pct,reason,B-A:sender-drops,' "$CSV_FILE")" = 1 ] || fail "sender drops not voided once: $(cat "$CSV_FILE")"
    grep -q 'sloss_goodput' "$CSV_FILE" && fail "a voided step published goodput"
    grep -q ',tun,sloss_outside_drops,injected=1pct,packets_try1,128,' "$CSV_FILE" && grep -q ',tun,sloss_outside_drops,injected=1pct,packets_try2,128,' "$CSV_FILE" \
        || fail "drops not published for both tries: $(grep outside "$CSV_FILE")"
    grep -q ',tun,sloss_sender_drop_skbs,injected=1pct,skbs_try1,2,' "$CSV_FILE" || fail "raw skb count not published: $(grep skbs "$CSV_FILE")"
    [ "$(grep -c $'\tboth\t' "$RAW_FILE")" = 4 ] || fail "one raw row per direction and try: $(cat "$RAW_FILE")"
    awk -F'\t' '$4 == "B-A" && $9 == "TB" && $16 == 128 && $17 == 2 && $18 == 1 && $20 == "loss,tx-drops" && $21 == "sender-drops" && $22 == 2 { f = 1 } END { exit !f }' "$RAW_FILE" \
        || fail "raw row lacks the sender counters, the limit, the checks made or the try: $(cat "$RAW_FILE")"
    # Voided once, valid on the retry: published.
    : >"$TMP/tries"
    wl_check() { echo x >>"$TMP/tries"; WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_DROP_LIMIT=1 WL_TXSKBS=0 WL_OFFLOADS=off WL_CHECKED=loss
        if [ "$(wc -l <"$TMP/tries")" = 1 ]; then WL_TXDROPS=64 WL_WHY=sender-drops WL_VALID=false; else WL_TXDROPS=0 WL_WHY=- WL_VALID=true; fi; }
    loss_step tun dst loss "injected=10pct" 10 "10%" ab 2>/dev/null
    grep -q ',tun,loss_goodput,injected=10pct,mbit_s,' "$CSV_FILE" || fail "a step valid on its retry was not published"
    grep -q ',tun,loss_void,injected=10pct,' "$CSV_FILE" && fail "a step valid on its retry was voided"
    # A valid step whose TCP runs all failed: "failed", and 0 of 3 runs.
    wl_check() { WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_TXDROPS=0 WL_DROP_LIMIT=1 WL_TXSKBS=0 WL_OFFLOADS=off WL_CHECKED=loss WL_WHY=- WL_VALID=true; }
    tcp_runs() { :; }
    loss_step tun dst loss "injected=3pct" 3 "3%" ab 2>/dev/null
    grep -q ',tun,loss_failed,injected=3pct,reason,no TCP run completed,' "$CSV_FILE" || fail "no 'failed' row"
    grep -q ',tun,loss_runs,injected=3pct,of_3,0,' "$CSV_FILE" || fail "no run count"
    # Two of three runs: counted, and the goodput published.
    tcp_runs() { printf '10000000 1.1\n20000000 1.2\n'; }
    loss_step tun dst loss "injected=5pct" 5 "5%" ab 2>/dev/null
    grep -q ',tun,loss_runs,injected=5pct,of_3,2,' "$CSV_FILE" || fail "run count 2 of 3"
    grep -q ',tun,loss_goodput,injected=5pct,mbit_s,' "$CSV_FILE" || fail "goodput of a valid step"
    # Calibration: one retry for every step (0% loses 1 of 20,000 by luck
    # once: under the limit anyway; then 0.1% once and clean on the retry);
    # 3% off its spec twice voids that step for every tunnel, without a retry
    # per tunnel.
    wl_setup() { :; }; wl_teardown() { :; }
    : >"$TMP/zero"
    wl_probe() { if [ "$(cat "$TMP/spec")" = "3%" ]; then echo "lost_pct=9.000 bursts=900 mean_burst=1.00 received=18200"
        else echo x >>"$TMP/zero"; if [ "$(wc -l <"$TMP/zero")" = 1 ]; then echo "lost_pct=0.100 bursts=20 mean_burst=1.00 received=19980"; else echo "lost_pct=0.005 bursts=1 mean_burst=1.00 received=19999"; fi; fi; }
    loss_shape() { echo "$2" >"$TMP/spec"; }
    LOSS_STEPS=(0 3) BURST_STEPS=()
    calibrate ab 2>/dev/null
    [ "${CAL_BAD[ab|3%]:-}" = 1 ] || fail "calibration at 3% not flagged"
    [ -z "${CAL_BAD[ab|0%]:-}" ] || fail "calibration at 0% flagged although its retry passed"
    grep -q $'calibration-try2\tab\tA-B\t0%\t0%\tlost_pct=0.005.*\tok' "$CAL_FILE" || fail "0% calibration retry: $(cat "$CAL_FILE")"
    grep -q $'calibration-try2\tab\tA-B\t3%\t3%\tlost_pct=9.000.*\tINVALID:loss' "$CAL_FILE" || fail "calibration row: $(cat "$CAL_FILE")"
    : >"$RAW_FILE"
    loss_step tun dst loss "injected=3pct" 3 "3%" ab 2>/dev/null
    grep -q ',tun,loss_void,injected=3pct,reason,A-B:calibration,' "$CSV_FILE" || fail "a step with failed calibration was not voided"
    [ "$(wc -l <"$RAW_FILE")" = 1 ] || fail "a calibration void was retried: $(cat "$RAW_FILE")"
    # A loss set-up that fails at calibration stops the run.
    wl_setup() { return 1; }
    ( calibrate ab ) 2>/dev/null && fail "calibrate went on without a loss set-up"
    true
)
# Clean TCP: the run count, and "failed" when no run completed.
(
    src
    CSV_FILE="$TMP/clean.csv"; echo "$CSV_HEADER" >"$CSV_FILE"; REPEATS=3
    tcp_runs() { :; }
    tcp_tput tun dst 1 2>/dev/null
    grep -q ',tun,tcp_throughput_runs,streams=1,of_3,0,clean' "$CSV_FILE" || fail "clean run count"
    grep -q ',tun,tcp_throughput_failed,streams=1,reason,' "$CSV_FILE" || fail "clean 'failed' row"
)
ok

echo "==> 3. OpenVPN: DCO off, read back"
(
    src
    Xq() { case "$*" in *help*) echo "  --disable-dco   : Do not attempt using Data Channel Offload." ;;
                        *) printf '9: yb-ovpn: <POINTOPOINT,UP> mtu 1500\n    link/none  promiscuity 0\n    tun type tun pi off vnet_hdr off persist off\n' ;; esac; }
    Yq() { case "$*" in *help*) echo "  --dev tunX" ;;
                        *) printf '9: yb-ovpn: <POINTOPOINT,UP> mtu 1500\n    link/none  promiscuity 0\n    ovpn-dco addrgenmode none\n' ;; esac; }
    Zq() { :; }
    [ "$(ovpn_dco_flag X)" = --disable-dco ] || fail "ovpn_dco_flag on 2.6"
    [ -z "$(ovpn_dco_flag Y)" ] || fail "ovpn_dco_flag on an OpenVPN without DCO"
    [ "$(ovpn_dco_state X)" = off ] || fail "a tun device reads $(ovpn_dco_state X)"
    [ "$(ovpn_dco_state Y)" = on ] || fail "a DCO device reads $(ovpn_dco_state Y)"
    [ "$(ovpn_dco_state Z)" = NA ] || fail "no device reads $(ovpn_dco_state Z)"
    # up_openvpn refuses a DCO device.
    _ovpn_cert() { echo fp; }; _ovpn() { echo "$7" >>"$TMP/ovpn-flags"; }; reach() { :; }
    Aq() { Yq "$@"; }; Bq() { Yq "$@"; }; mtu_of() { echo 1500; }; fact() { echo "$*" >>"$TMP/ovpn-facts"; }
    up_openvpn 2>/dev/null && fail "up_openvpn measured a DCO device"
    Aq() { Xq "$@"; }; Bq() { Xq "$@"; }
    up_openvpn 2>/dev/null || fail "up_openvpn refused user-space OpenVPN"
    grep -q -- --disable-dco "$TMP/ovpn-flags" || fail "--disable-dco not passed"
    grep -q 'dco=off-userspace(disable-dco),read-back-tun' "$TMP/ovpn-facts" || fail "dco fact: $(cat "$TMP/ovpn-facts")"
)
ok

echo "==> 4. teardown.sh fails unless both hosts are confirmed clean"
mkdir -p "$TMP/bin"; printf '#!/bin/sh\nexit 255\n' >"$TMP/bin/ssh"; chmod +x "$TMP/bin/ssh"
if PATH="$TMP/bin:$PATH" bash "$S/teardown.sh" >"$TMP/td.log" 2>&1; then fail "teardown.sh exited 0 with both hosts unreachable"; fi
grep -q 'not clean: unreachable' "$TMP/td.log" || fail "teardown.sh: $(tail -5 "$TMP/td.log")"
ok

echo "==> 5. collect.sh: tables, headline, completeness"
mkrun() { # <dir> <dirs fact> <prefixes...>: a run with every tunnel measured
    local d="$S/results/$1"; shift; local dirs="$1"; shift; mkdir -p "$d"
    printf 'run repeats=3 dur_s=12\nloss placement=receiver-ingress-ifb dirs=%s\npath rtt_ms=60\n' "$dirs" >"$d/facts.txt"
    python3 - "$d/wan.csv" "$@" <<'PY'
import sys
out, prefixes = sys.argv[1], sys.argv[2:]
tun = "baseline yip yip-sharded yip-obf yip-quic yip-uring wireguard wireguard-go amneziawg openvpn n2n zerotier tailscale netbird nebula openziti netmaker".split()
rows = ["ts,host_pair,commit,tunnel,profile,param,metric,value,conditions"]
r = lambda t, p, q, m, v: rows.append(f"2026-12-24T00:00:00Z,host A->host B,abc1234,{t},{p},{q},{m},{v},x")
for t in tun:
    for s in (1, 4):
        r(t, "tcp_throughput", f"streams={s}", "mbit_s", "900")
    for lp in prefixes:
        for pct in (0, 1, 5):
            r(t, f"{lp}_goodput", f"injected={pct}pct", "mbit_s", "800" if lp == "sloss" else "700")
            r(t, f"{lp}_wire_cost", f"injected={pct}pct", "b", "1.1")
        r(t, f"{lp.replace('loss', 'burst')}_goodput", "avg=5pct;burst=4", "mbit_s", "500")
# yip: a voided step, a failed step and 2 of 3 runs.
if "sloss" in prefixes:
    rows[:] = [x for x in rows if not (",yip,sloss_goodput,injected=1pct," in x or ",yip,sloss_goodput,injected=5pct," in x)]
    r("yip", "sloss_void", "injected=1pct", "reason", "B-A:sender-drops")
    r("yip", "sloss_failed", "injected=5pct", "reason", "no TCP run completed")
    r("yip", "sloss_runs", "injected=0pct", "of_3", "2")
    r("yip", "sloss_outside_drops", "injected=0pct", "packets_try1", "0")
    r("yip", "sloss_outside_drops", "injected=1pct", "packets_try1", "128")
    r("yip", "sloss_sender_drop_skbs", "injected=1pct", "skbs_try1", "2")
    r("yip", "sloss_outside_drops", "injected=1pct", "packets_try2", "192")
    r("yip", "sloss_sender_drop_skbs", "injected=1pct", "skbs_try2", "3")
    r("yip", "sloss_path_loss", "dir=A-B;try=1", "pct", "0.005")
open(out, "w").write("\n".join(rows) + "\n")
PY
}
printf '# R\n<!-- WAN-BENCHMARK-START -->\n<!-- WAN-BENCHMARK-END -->\n' >"$T/crates/yip-bench/RESULTS.md"
printf '# README\n<!-- BENCHMARK-TABLE-START -->\n<!-- BENCHMARK-TABLE-END -->\n' >"$T/README.md"
# LOSS_DIRS=both alone is a complete run.
mkrun 20261224T000001Z both sloss
bash "$S/collect.sh" "$S/results/20261224T000001Z" >"$TMP/c1.log" 2>&1 || fail "collect.sh refused a both-only run: $(tail -5 "$TMP/c1.log")"
readme="$(cat "$T/README.md")"; results="$(cat "$T/crates/yip-bench/RESULTS.md")"
has "$readme" "TCP @1% random loss (both directions)" "headline is both directions"
has "$readme" "void: B-A:sender-drops" "headline void cell"
has "$readme" "| failed |" "headline failed cell"
has "$readme" "receive offloads (GRO, LRO) off" "headline says GRO was off"
has "$readme" "median of 3 repeats within one run" "the headline's repeats are within one run, not runs"
has "$results" "injected (receive offloads off)" "loss tables say GRO was off"
has "$results" "the 0% row included" "the 0% row is with GRO off"
has "$results" "(2/3 runs)" "run count in a cell"
hasnt "$results" "not measured \|" "no 'not measured' cell for a void or failed step"
has "$results" "192 (3 skbs), retried (try 1: 128 (2 skbs))" "drops outside netem and the retry in RESULTS.md"
has "$results" "yip A-B try 1: 0.005%" "path loss in RESULTS.md"
# summary.csv keeps a receiver-side run apart from the older egress-loss runs.
grep -q '^host A->host B (loss on the receiver),yip,tcp_throughput,streams=1,' "$S/results/summary.csv" || fail "summary.csv pooled the receiver-side run: $(head -3 "$S/results/summary.csv")"
has "$results" "### Every run on this host pair and loss method" "every-run table in RESULTS.md"
has "$(cat "$S/results/readme-snippet.md")" "TCP @1% random loss (both directions)" "the README snippet file"
# A run whose benchmark step was cut off: marked incomplete, history untouched.
hist_before="$(cat "$S/results/history.csv")"
charts_before="$(cat "$T"/assets/bench-*.svg | sha256sum)"
sum_before="$(cat "$S/results/summary.csv")"
INCOMPLETE=1 ALLOW_PARTIAL=1 bash "$S/collect.sh" "$S/results/20261224T000001Z" >"$TMP/c4.log" 2>&1 || fail "collect.sh failed on an incomplete run"
has "$(cat "$T/crates/yip-bench/RESULTS.md")" "INCOMPLETE RUN" "incomplete RESULTS.md"
has "$(cat "$T/README.md")" "INCOMPLETE RUN: not published." "incomplete README"
[ "$(cat "$S/results/history.csv")" = "$hist_before" ] || fail "an incomplete run was appended to history.csv"
[ "$(cat "$T"/assets/bench-*.svg | sha256sum)" = "$charts_before" ] || fail "an incomplete run redrew the charts"
grep -q 'incomplete run: charts not redrawn' "$TMP/c4.log" || fail "collect.sh: $(tail -3 "$TMP/c4.log")"
[ "$(cat "$S/results/summary.csv")" = "$sum_before" ] || fail "an incomplete run changed summary.csv"
# A run that made both sweeps but lacks one is incomplete.
mkrun 20261224T000002Z ab,both sloss
bash "$S/collect.sh" "$S/results/20261224T000002Z" >"$TMP/c2.log" 2>&1 && fail "collect.sh published a run without its A->B sweep"
grep -q 'loss sweep (0% step)' "$TMP/c2.log" || fail "collect.sh: $(tail -3 "$TMP/c2.log")"
# Without the run named, collect.sh stops, and touches no run (not even the
# newest one, which it used to take and relabel).
mkdir -p "$S/results/20991231T000000Z"
printf 'ts,host_pair,commit,tunnel,profile,param,metric,value,conditions\n2026-12-24T00:00:00Z,192.0.2.1->192.0.2.2,abc1234,yip,tcp_throughput,streams=1,mbit_s,900,x\n' >"$S/results/20991231T000000Z/wan.csv"
before="$(cat "$S/results/20991231T000000Z/wan.csv")"
bash "$S/collect.sh" >"$TMP/c5.log" 2>&1 && fail "collect.sh ran without the run's folder"
grep -q 'usage: collect.sh results/<ts>' "$TMP/c5.log" || fail "collect.sh without a run: $(tail -3 "$TMP/c5.log")"
[ "$(cat "$S/results/20991231T000000Z/wan.csv")" = "$before" ] || fail "collect.sh without a run rewrote the newest run's wan.csv"
rm -rf -- "$S/results/20991231T000000Z"
grep -q '^rm -f "$SUITE_DIR/results/.current-run"$' "$WAN/run-wan-bench.sh" || fail "run-wan-bench.sh must drop a stale .current-run first"
python3 - "$WAN/run-wan-bench.sh" <<'PY' || fail "run-wan-bench.sh: .current-run order"
import sys
s = open(sys.argv[1]).read()
i, j, k = s.index('rm -f "$SUITE_DIR/results/.current-run"'), s.index('mkdir -p "$RESULTS_DIR"'), s.index('echo "$RESULTS_DIR" >"$SUITE_DIR/results/.current-run"')
assert i < j < k and s.index("WAN_BENCH_LIB_ONLY") < i, (i, j, k)
PY
# Without a both-ways sweep the headline says A->B.
mkrun 20261224T000003Z ab loss
bash "$S/collect.sh" "$S/results/20261224T000003Z" >"$TMP/c3.log" 2>&1 || fail "collect.sh refused an ab run: $(tail -3 "$TMP/c3.log")"
has "$(cat "$T/README.md")" "TCP @1% random loss (A→B)" "A->B headline"
ok

echo "==> 6. charts: the both-ways sweep first"
python3 - "$T/crates/yip-bench/generate-graphs.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gg", sys.argv[1]); gg = importlib.util.module_from_spec(spec); spec.loader.exec_module(gg)
row = lambda p, q, v: {"tunnel": "yip", "profile": p, "param": q, "value": v}
run = {"rows": [row("loss_goodput", "injected=1pct", "700"), row("sloss_goodput", "injected=1pct", "800")]}
s, both = gg.wan_loss_pick(run, "loss_goodput")
assert both and s == {"yip": {1: 800.0}}, (s, both)
s, both = gg.wan_loss_pick({"rows": run["rows"][:1]}, "loss_goodput")
assert not both and s == {"yip": {1: 700.0}}, (s, both)
# A void breaks the line and is marked; "failed" counts for TCP figures only.
rows = [row("sloss_goodput", "injected=0pct", "800"), row("sloss_void", "injected=1pct", "B-A:sender-drops"),
        row("sloss_goodput", "injected=5pct", "700"), row("sloss_failed", "injected=10pct", "no TCP run completed")]
g = gg.wan_loss_gaps({"rows": rows}, "loss_goodput", True)
assert g == {"yip": {1: "void", 10: "failed"}}, g
assert gg.wan_loss_gaps({"rows": rows}, "loss_effective", True) == {"yip": {1: "void"}}
series, _ = gg.wan_loss_pick({"rows": rows}, "loss_goodput")
svg = gg.line_chart("t", "s", series, gg.TUNNEL_STYLE, gg.TUNNEL_ORDER, gg._loss_levels(series, g), "x", "y", "f", gaps=g)
assert "<polyline" not in svg, "a line was drawn across the void"
assert "\u00d7 yip void" in svg and "\u00d7 yip failed" in svg, "gaps not marked"
svg = gg.line_chart("t", "s", series, gg.TUNNEL_STYLE, gg.TUNNEL_ORDER, [0, 1, 5], "x", "y", "f",
                    gaps={**g, "wireguard": {0: "void", 1: "void", 5: "void"}})
assert "wireguard (kernel) (no valid steps)" in svg.lower(), "a tunnel with every step void left the chart"
# Every step failed (no TCP run survived), or some void and the rest failed:
# not "all steps void", which would misstate why.
svg = gg.line_chart("t", "s", series, gg.TUNNEL_STYLE, gg.TUNNEL_ORDER, [0, 1, 5], "x", "y", "f",
                    gaps={**g, "openvpn": {0: "failed", 1: "failed", 5: "failed"}, "nebula": {0: "void", 1: "failed", 5: "failed"}})
assert "OpenVPN (no valid steps)" in svg and "Nebula (no valid steps)" in svg, "an all-failed tunnel is not listed as having no valid steps"
assert "all steps void" not in svg, "an all-failed tunnel is called all void"
series2 = {"yip": {0: 800.0, 1: 790.0, 5: 700.0}}
assert gg.line_chart("t", "s", series2, gg.TUNNEL_STYLE, gg.TUNNEL_ORDER, [0, 1, 5], "x", "y", "f").count("<polyline") == 1
PY
ok

echo "==> 7. workflows"
wf="$(cat "$REPO/.github/workflows/wan-benchmark.yml")"
hasnt "$wf" 'aws-down\.sh *\|\| *true' "wan-benchmark.yml swallows a failed aws-down"
hasnt "$wf" 'teardown\.sh *\|\| *true' "wan-benchmark.yml swallows a failed teardown"
# AWS mode: aws-down.sh first (a cancelled job has only minutes), the overlay
# teardown only on static hosts; step time limits leave room before 6 h; a
# good run gets its results PR even if a teardown failed, an incomplete or
# unchecked one never; the artifact lists its files, so no session or config.
python3 - "$REPO/.github/workflows/wan-benchmark.yml" <<'PY' || fail "wan-benchmark.yml: AWS teardown order or limits"
import re, sys
steps = re.split(r"\n      - name: ", open(sys.argv[1]).read())
def step(name):
    m = [s for s in steps if s.startswith(name)]
    assert m, name
    return m[0], steps.index(m[0])
down, i_down = step("teardown aws instances")
over, i_over = step("teardown overlays")
assert i_down < i_over, "aws-down.sh must run before the overlay teardown"
assert "mode == 'aws'" in down and "always()" in down, down
assert "mode == 'static'" in over, "the overlay teardown must be skipped in AWS mode"
total = sum(int(m) for s in steps for m in re.findall(r"timeout-minutes: (\d+)", s.split("\n      - name: ")[0]) if not s.startswith(("teardown", "commit", "upload", "watch the timed power-off")))
bench, _ = step("run benchmark matrix")
assert "timeout-minutes:" in bench, "the benchmark step needs its own time limit"
assert total + int(re.search(r"timeout-minutes: (\d+)", down).group(1)) <= 355, f"the job's steps may take {total} min, plus the AWS teardown"
measured, _ = step("check results come from measured data")
assert "always()" in measured and "steps.bench.outcome == 'success'" in measured and "steps.collect.outcome == 'success'" in measured, measured
wf = open(sys.argv[1]).read()
assert "publish: ${{ steps.measured.outcome == 'success' && steps.check-secrets.outputs.trial != 'true' && 'true' || 'false' }}" in wf, "publish output: never for a trial"
pr = wf[wf.index("\n  results-pr:"):]
assert re.search(r"\n    if: always\(\) && .*needs\.wan-benchmark\.outputs\.publish == 'true'", pr), "results-pr must need publish, and survive a failed teardown"
assert "git push origin main" not in wf, "results only arrive as a pull request"
up, _ = step("upload wan benchmark artifacts")
paths = [l.strip() for l in up.split("path: |", 1)[1].split("retention-days")[0].splitlines() if l.strip()]
assert paths and all(not l.endswith("/") and ".aws-session" not in l for l in paths), paths
assert "crates/yip-bench/wan/results/*/netem-raw.tsv" in paths and "crates/yip-bench/wan/results/*/facts.txt" in paths, paths
bench_env = bench
assert "LOSS_DIRS: ${{ inputs.loss_dirs || 'both' }}" in bench_env, bench_env
assert "- ab both" not in "".join(steps), "both sweeps do not fit in one job"
assert "cargo build" not in "".join(steps), "the runner builds no yipd (provision.sh builds on host A)"
coll, i_coll = step("reduce results")
assert "always()" in coll and "INCOMPLETE=1 ALLOW_PARTIAL=1" in coll, "a cut-off run must still be reduced, marked incomplete"
assert i_down < i_coll, "the AWS teardown must not wait for collect"
assert "timeout-minutes: 285" in bench, bench
assert 'RUN="$(cat crates/yip-bench/wan/results/.current-run' in coll and 'collect.sh "$RUN"' in coll and re.search(r"collect\.sh *$", coll, re.M) is None, "collect.sh must get this run's folder"
body = pr[pr.index("pr-body.md"):]
for item in ("number of runs", "t3.small", "Comparison With Other Tunnels", "which contenders were measured", "host A's outer egress"):
    assert item in body, f"the results PR body must list the README text to update: {item}"
assert "--body-file" in pr, "results PR body"
# The power-off trial: its own step, before the AWS teardown (which runs
# always()), no provisioning or benchmark, a limit that covers 60 + 5 min.
chk, _ = step("check secrets availability")
po, i_po = step("watch the timed power-off")
assert "mode == 'aws-poweroff'" in po and "aws-poweroff-check.sh" in po and "--teardown" not in po, po
po_limit = int(re.search(r"timeout-minutes: (\d+)", po).group(1))
assert po_limit >= 75 and "--grace-min 10" in po, (po_limit, po)
up_t = int(re.search(r"timeout-minutes: (\d+)", step("spin up ephemeral aws instances")[0]).group(1))
assert up_t + po_limit + int(re.search(r"timeout-minutes: (\d+)", down).group(1)) <= 355
assert i_po < i_down and "mode == 'aws-poweroff'" in down and "always()" in down, "the teardown must follow the power-off watch in every case"
prov, _ = step("provision hosts and overlays")
assert "mode != 'aws-poweroff'" in prov and "mode != 'aws-poweroff'" in bench, "no provisioning or benchmark in the power-off trial"
assert "terminate" not in po.split("run:", 1)[1].replace("terminated", ""), "the watch step sends no terminate request"
assert "crates/yip-bench/wan/results/poweroff-trial.tsv" in paths, paths
assert "> crates/yip-bench/wan/results/TRIAL.txt" not in coll and "> crates/yip-bench/wan/results/TRIAL.txt" in chk and 'INCOMPLETE=$inc' in coll, "a cut-off trial is marked incomplete; TRIAL.txt is written with the inputs"
# Trial inputs: through env into trial-inputs.sh, never pasted into a shell
# line; passed on from its checked outputs; a trial opens no results PR and
# its artifact has its own name and marker.
chk, _ = step("check secrets availability")
for i in ("trial", "max_lifetime_min", "only"):
    assert f"INPUT_{i.upper()}: ${{{{ inputs.{i} }}}}" in chk, i
for s in steps:
    if "run:" not in s:
        continue
    body = s.split("run:", 1)[1]
    for i in ("trial", "max_lifetime_min", "only"):
        assert f"inputs.{i}" not in body, f"inputs.{i} pasted into a run script"
assert "bash crates/yip-bench/wan/trial-inputs.sh" in chk, chk
up_aws, _ = step("spin up ephemeral aws instances")
assert "MAX_LIFETIME_MIN: ${{ steps.check-secrets.outputs.max_lifetime_min }}" in up_aws and '--max-lifetime-min "$MAX_LIFETIME_MIN"' in up_aws, up_aws
assert "ONLY: ${{ steps.check-secrets.outputs.only }}" in bench, bench
assert "needs.wan-benchmark.outputs.trial != 'true'" in pr.split("\n    runs-on:")[0], "results-pr must skip a trial"
assert "name: ${{ steps.check-secrets.outputs.trial == 'true' && 'wan-benchmark-trial' || 'wan-benchmark-results' }}" in up, up
assert "crates/yip-bench/wan/results/TRIAL.txt" in paths and "TRIAL.txt" in chk, "a trial's artifact carries its marker"
assert "name: wan-benchmark-results" in pr, "results-pr takes only the non-trial artifact"
PY
# The workflow's own "check secrets availability" script, run with test
# inputs: a trial's values reach $GITHUB_OUTPUT, a bad one fails the step.
python3 - "$REPO/.github/workflows/wan-benchmark.yml" >"$TMP/check-secrets.sh" <<'PY' || fail "check secrets step not found"
import sys
# Plain text, no YAML module: the "run: |" block of the step, de-indented.
lines = open(sys.argv[1]).read().split("\n")
i = lines.index("      - name: check secrets availability")
i = next(j for j in range(i, len(lines)) if lines[j] == "        run: |") + 1
out = []
for l in lines[i:]:
    if l.strip() and not l.startswith(" " * 10):
        break
    out.append(l[10:])
assert out, "empty run block"
print("\n".join(out))
PY
# Run in the throwaway copy: the step writes results/TRIAL.txt for a trial.
cs() { rm -f "$T/crates/yip-bench/wan/results/TRIAL.txt"; ( cd "$T" && env -i PATH="$PATH" GITHUB_OUTPUT="$TMP/gh-out" AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test INPUT_MODE=aws "$@" bash -e "$TMP/check-secrets.sh" ) >/dev/null 2>&1; }
: >"$TMP/gh-out"; cs INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=10 INPUT_ONLY="wireguard openvpn yip" || fail "check secrets: a valid trial failed"
grep -qx 'trial=true' "$TMP/gh-out" && grep -qx 'max_lifetime_min=10' "$TMP/gh-out" && grep -qx 'only=wireguard openvpn yip' "$TMP/gh-out" && grep -qx 'skip=false' "$TMP/gh-out" || fail "check secrets outputs: $(cat "$TMP/gh-out")"
[ -f "$T/crates/yip-bench/wan/results/TRIAL.txt" ] || fail "check secrets: a trial's TRIAL.txt is not written when the inputs are checked"
: >"$TMP/gh-out"; cs INPUT_MODE=aws-poweroff INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=10 || fail "check secrets: a power-off trial failed"
grep -qx 'mode=aws-poweroff' "$TMP/gh-out" && grep -qx 'skip=false' "$TMP/gh-out" || fail "check secrets outputs (power-off): $(cat "$TMP/gh-out")"
cs INPUT_MODE=aws-poweroff INPUT_MAX_LIFETIME_MIN=10 && fail "check secrets: a power-off run without trial passed"
cs INPUT_MODE=aws-poweroff INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=61 && fail "check secrets: a power-off trial over 60 min passed"
cs INPUT_MODE=aws-poweroff INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=10 INPUT_ONLY=yip && fail "check secrets: a power-off trial with contenders passed"
: >"$TMP/gh-out"; cs INPUT_TRIAL=false || fail "check secrets: a normal run failed"
grep -qx 'trial=false' "$TMP/gh-out" && grep -qx 'max_lifetime_min=400' "$TMP/gh-out" && grep -qx 'only=' "$TMP/gh-out" || fail "check secrets outputs (normal): $(cat "$TMP/gh-out")"
: >"$TMP/gh-out"; cs INPUT_TRIAL=true INPUT_ONLY="yip nosuch" && fail "check secrets: an unknown contender passed"
grep -q '^only=' "$TMP/gh-out" && fail "check secrets wrote outputs for a bad input"
[ -f "$T/crates/yip-bench/wan/results/TRIAL.txt" ] && fail "check secrets wrote TRIAL.txt for a bad input"
: >"$TMP/gh-out"; cs INPUT_TRIAL=false || fail "check secrets: a normal run failed (2)"
[ -f "$T/crates/yip-bench/wan/results/TRIAL.txt" ] && fail "check secrets wrote TRIAL.txt for a normal run"
: >"$TMP/gh-out"; cs INPUT_MAX_LIFETIME_MIN=10 && fail "check secrets: a short lifetime passed without trial"
# trial-inputs.sh: the values it accepts and what it refuses.
ti() { env -i PATH="$PATH" "$@" bash "$WAN/trial-inputs.sh" 2>&1; }
out="$(ti)" || fail "trial-inputs: defaults refused: $out"
[ "$out" = "$(printf 'trial=false\nmax_lifetime_min=400\nonly=')" ] || fail "trial-inputs defaults: $out"
out="$(ti INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=10 INPUT_ONLY="wireguard openvpn yip wireguard")" || fail "trial-inputs: trial refused: $out"
[ "$out" = "$(printf 'trial=true\nmax_lifetime_min=10\nonly=wireguard openvpn yip')" ] || fail "trial-inputs trial: $out"
out="$(ti INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=010)" || fail "trial-inputs: 010 refused"
has "$out" "max_lifetime_min=10" "trial-inputs: leading zero is decimal"
for bad in "INPUT_TRIAL=yes" \
           "INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=9" \
           "INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=401" \
           "INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=1e2" \
           "INPUT_TRIAL=true INPUT_ONLY=nosuch" \
           "INPUT_TRIAL=true INPUT_ONLY=yip;id" \
           "INPUT_TRIAL=true INPUT_ONLY=yip\$(id)" \
           "INPUT_MAX_LIFETIME_MIN=10" \
           "INPUT_ONLY=yip" \
           "INPUT_MODE=bogus" \
           "INPUT_MODE=aws-poweroff INPUT_MAX_LIFETIME_MIN=10" \
           "INPUT_MODE=aws-poweroff INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=400" \
           "INPUT_MODE=aws-poweroff INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN=10 INPUT_ONLY=yip"; do
    read -r -a kv <<<"$bad"
    out="$(ti "${kv[@]}")" && fail "trial-inputs accepted: $bad"
    has "$out" "::error::" "trial-inputs error for: $bad"
    hasnt "$out" 'nosuch|;id|\$\(id\)' "trial-inputs echoes the bad value"
done
out="$(ti INPUT_TRIAL=true INPUT_MAX_LIFETIME_MIN="$(printf '10\nonly=x')")" && fail "trial-inputs accepted a newline"
out="$(ti INPUT_TRIAL=true INPUT_ONLY="$(printf 'yip\nfoo=bar')")" && fail "trial-inputs accepted a newline in only"
out="$(ti INPUT_TRIAL=true INPUT_ONLY="yip  wireguard")" && fail "trial-inputs accepted a double space"
out="$(ti INPUT_TRIAL=true INPUT_ONLY=" yip")" && fail "trial-inputs accepted a leading space"
ci="$(cat "$REPO/.github/workflows/ci.yml")"
has "$ci" "WAN_LOSS_REAL=1 bash crates/yip-bench/wan/tests/test-wan-loss.sh" "ci.yml runs test-wan-loss.sh"
has "$ci" "bash crates/yip-bench/wan/tests/test-wan-harness.sh" "ci.yml runs test-wan-harness.sh"
has "$ci" "bash crates/yip-bench/wan/tests/test-aws-harness-args.sh" "ci.yml runs test-aws-harness-args.sh"
hasnt "$ci" 'modprobe -a sch_netem ifb veth *\|\|' "ci.yml hides a failed modprobe"
grep -q '^LOSS_DIRS="${LOSS_DIRS:-both}"' "$WAN/run-wan-bench.sh" || fail "the main run's default sweep is not both directions"
ok

echo "test-wan-harness: ok ($PASS blocks)"
