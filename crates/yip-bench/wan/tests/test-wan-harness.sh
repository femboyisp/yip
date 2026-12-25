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
command cp "$WAN"/*.sh "$WAN/wan.env.example" "$T/crates/yip-bench/wan/"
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
    path_probe ab yip 2>/dev/null || fail "path_probe gave up after one lossy try"
    [ "$(grep -c path-try "$CAL_FILE")" = 2 ] || fail "path_probe: $(cat "$CAL_FILE")"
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
    wl_read() { echo "R$1"; }; wl_read_tx() { echo "T$1"; }
    # Sender drops in the B->A direction of a both-ways step void the step.
    wl_check() { WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_OFFLOADS=off WL_CHECKED="loss,tx-drops"
        if [ "$5" = TB ]; then WL_TXDROPS=7 WL_WHY=sender-drops WL_VALID=false; else WL_TXDROPS=0 WL_WHY=- WL_VALID=true; fi; }
    tcp_runs() { printf '10000000 1.1\n'; }
    loss_step tun dst sloss "injected=1pct" 1 "1%" both 2>/dev/null
    grep -q ',tun,sloss_void,injected=1pct,reason,B-A:sender-drops,' "$CSV_FILE" || fail "sender drops not voided: $(cat "$CSV_FILE")"
    grep -q 'sloss_goodput' "$CSV_FILE" && fail "a voided step published goodput"
    [ "$(wc -l <"$RAW_FILE")" = 2 ] || fail "one raw row per direction: $(cat "$RAW_FILE")"
    awk -F'\t' '$4 == "B-A" && $9 == "TB" && $16 == 7 && $18 == "loss,tx-drops" && $19 == "sender-drops" { f = 1 } END { exit !f }' "$RAW_FILE" \
        || fail "raw row lacks the sender counters or the checks made: $(cat "$RAW_FILE")"
    # A valid step whose TCP runs all failed: "failed", and 0 of 3 runs.
    wl_check() { WL_LOSS=1.0 WL_PACKETS=5000 WL_IN=5000 WL_SKB=1200 WL_DROPS=0 WL_TXDROPS=0 WL_OFFLOADS=off WL_CHECKED=loss WL_WHY=- WL_VALID=true; }
    tcp_runs() { :; }
    loss_step tun dst loss "injected=3pct" 3 "3%" ab 2>/dev/null
    grep -q ',tun,loss_failed,injected=3pct,reason,no TCP run completed,' "$CSV_FILE" || fail "no 'failed' row"
    grep -q ',tun,loss_runs,injected=3pct,of_3,0,' "$CSV_FILE" || fail "no run count"
    # Two of three runs: counted, and the goodput published.
    tcp_runs() { printf '10000000 1.1\n20000000 1.2\n'; }
    loss_step tun dst loss "injected=5pct" 5 "5%" ab 2>/dev/null
    grep -q ',tun,loss_runs,injected=5pct,of_3,2,' "$CSV_FILE" || fail "run count 2 of 3"
    grep -q ',tun,loss_goodput,injected=5pct,mbit_s,' "$CSV_FILE" || fail "goodput of a valid step"
    # Calibration off its spec voids that step for every tunnel.
    wl_setup() { :; }; wl_teardown() { :; }
    wl_probe() { if [ "$(cat "$TMP/spec")" = "3%" ]; then echo "lost_pct=9.000 bursts=900 mean_burst=1.00 received=18200"; else echo "lost_pct=0.000 bursts=0 mean_burst=NA received=20000"; fi; }
    loss_shape() { echo "$2" >"$TMP/spec"; }
    LOSS_STEPS=(0 3) BURST_STEPS=()
    calibrate ab 2>/dev/null
    [ "${CAL_BAD[ab|3%]:-}" = 1 ] || fail "calibration at 3% not flagged"
    [ -z "${CAL_BAD[ab|0%]:-}" ] || fail "calibration at 0% flagged"
    grep -q $'calibration\tab\tA-B\t3%\t3%\tlost_pct=9.000.*\tINVALID:loss' "$CAL_FILE" || fail "calibration row: $(cat "$CAL_FILE")"
    loss_step tun dst loss "injected=3pct" 3 "3%" ab 2>/dev/null
    grep -q ',tun,loss_void,injected=3pct,reason,A-B:calibration,' "$CSV_FILE" || fail "a step with failed calibration was not voided"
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
has "$results" "injected (receive offloads off)" "loss tables say GRO was off"
has "$results" "the 0% row included" "the 0% row is with GRO off"
has "$results" "(2/3 runs)" "run count in a cell"
hasnt "$results" "not measured \|" "no 'not measured' cell for a void or failed step"
# A run that made both sweeps but lacks one is incomplete.
mkrun 20261224T000002Z ab,both sloss
bash "$S/collect.sh" "$S/results/20261224T000002Z" >"$TMP/c2.log" 2>&1 && fail "collect.sh published a run without its A->B sweep"
grep -q 'loss sweep (0% step)' "$TMP/c2.log" || fail "collect.sh: $(tail -3 "$TMP/c2.log")"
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
PY
ok

echo "==> 7. workflows"
wf="$(cat "$REPO/.github/workflows/wan-benchmark.yml")"
hasnt "$wf" 'aws-down\.sh *\|\| *true' "wan-benchmark.yml swallows a failed aws-down"
hasnt "$wf" 'teardown\.sh *\|\| *true' "wan-benchmark.yml swallows a failed teardown"
ci="$(cat "$REPO/.github/workflows/ci.yml")"
has "$ci" "WAN_LOSS_REAL=1 bash crates/yip-bench/wan/tests/test-wan-loss.sh" "ci.yml runs test-wan-loss.sh"
has "$ci" "bash crates/yip-bench/wan/tests/test-wan-harness.sh" "ci.yml runs test-wan-harness.sh"
has "$ci" "bash crates/yip-bench/wan/tests/test-aws-harness-args.sh" "ci.yml runs test-aws-harness-args.sh"
ok

echo "test-wan-harness: ok ($PASS blocks)"
