#!/usr/bin/env bash
# test-warmup.sh — warm_tunnel, and what the benchmark scripts do when a
# measurement fails. Needs no root or network: ip, ping, iperf3, tc, id and yipd
# are fakes on PATH.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
export TMPDIR="$TEMP_DIR" FAKE_DIR="$TEMP_DIR"
export WARMUP_INTERVAL=0
OUT="$TEMP_DIR/stdout"; ERR="$TEMP_DIR/stderr"; LOG="$TEMP_DIR/daemon.log"
echo "log line of the daemon" > "$LOG"

fake() { cat > "$TEMP_DIR/bin/$1"; chmod +x "$TEMP_DIR/bin/$1"; }
mkdir "$TEMP_DIR/bin"
# Runs only the other fakes "in" a namespace; everything else just succeeds.
fake ip <<'SH'
#!/usr/bin/env bash
if [ "${1:-} ${2:-}" = "netns exec" ]; then
    shift 3
    case "${1##*/}" in
        ping|iperf3|yipd) exec "$@" ;;
        ss)
            if [ -r "$FAKE_DIR/iperf-server" ]; then
                read -r pid < "$FAKE_DIR/iperf-server"
                echo "LISTEN 0 5 *:5201 *:* users:((iperf3,pid=${FOREIGN_PID:-$pid},fd=3))"
            fi ;;
        killall) echo "$*" >> "$FAKE_DIR/global-kills"; exit 1 ;;
    esac
fi
exit 0
SH
# A warm-up ping (-c 1) is answered from try PING_OK_AT on (0: never); any other
# ping is a measurement and fails if PING_MEASURE=fail.
fake ping <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/pings"
case " $* " in
    *" -c 1 "*)
        [ "${PING_OK_AT:-1}" -gt 0 ] && [ "$(wc -l < "$FAKE_DIR/pings")" -ge "${PING_OK_AT:-1}" ]
        exit ;;
esac
if [ "${PING_MEASURE:-ok}" = fail ]; then
    echo "20 packets transmitted, 0 received, 100% packet loss"
    exit 1
fi
echo "20 packets transmitted, 20 received, 0% packet loss"
echo "rtt min/avg/max/mdev = 0.234/0.312/0.456/0.045 ms, pipe 2"
SH
# IPERF: ok, fail (exit status 1), or empty (success without a result).
fake iperf3 <<'SH'
#!/usr/bin/env bash
[ "$1" = -s ] && exit 0
case "${IPERF:-ok}" in
    fail) echo '{"error": "unable to connect to server"}'; exit 1 ;;
    empty) echo '{"end": {}}' ;;
    ok) echo '{"end": {"sum_sent": {"retransmits": 0}, "sum_received": {"bits_per_second": 123400000}, "sum": {"lost_percent": 1.5}}}' ;;
esac
SH
fake yipd <<'SH'
#!/usr/bin/env bash
if [ "$1" = --genkey ]; then
    printf 'private=a\npublic=b\nlocal_pq_seed=d\npq_public=c\n'
    exit
fi
if [ "$1" = metrics ]; then
    echo "yip_fec_symbols_tx_total 42"
    exit
fi
echo "fake yipd started"
grep -q '^pipeline=on' "$1" && echo "pipeline: on (workers=2)"
exec tail -f /dev/null
SH
fake id <<< $'#!/bin/sh\necho 0'
fake tc <<< $'#!/bin/sh\nexit 0'
export PATH="$TEMP_DIR/bin:$PATH"

fail() {
    echo "FAIL: $*"
    echo "--- stdout"; cat "$OUT"
    echo "--- stderr"; cat "$ERR"
    exit 1
}
# run <command...>: sets RC, $OUT and $ERR.
run() {
    rm -f "$TEMP_DIR/pings"
    RC=0
    "$@" >"$OUT" 2>"$ERR" || RC=$?
}
pings() { wc -l < "$TEMP_DIR/pings"; }
# A script under the options the benchmarks use, so errexit applies to it.
strict() { bash -c "set -euo pipefail; source '$TESTS_DIR/warmup-lib.sh'; $1"; }

echo "==> iperf3 TCP receiver reports"
tcp_result() { python3 "$TESTS_DIR/iperf_tcp.py" cubic <<< "$1"; }
# Older client reports may label both aggregates sender=true. The aggregate
# name distinguishes the measurements, not the endpoint flag.
export TCP_RESULT='{"start":{"test_start":{"protocol":"TCP","reverse":0}},
"end":{"sender_tcp_congestion":"cubic","receiver_tcp_congestion":"bbr",
"sum_received":{"bits_per_second":1400000000,"bytes":13990000,"sender":true},
"sum_sent":{"bits_per_second":1600000000,"bytes":14000000,"retransmits":1}}}'
read -r rate retx <<< "$(tcp_result "$TCP_RESULT")"
[ "$rate" = 1400.0 ] && awk -v r="$retx" 'BEGIN {exit !(r > 0.00999 && r < 0.01)}' || fail "TCP receiver rate and small retransmit ratio"
for edit in '.start.test_start.reverse=1' '.start.test_start.protocol="UDP"' '.start.test_start.bidir=1' \
            'del(.end.sum_received)' '.end.sum_received.bits_per_second=0' '.end.sum_received.bytes=0' \
            '.end.sum_received.bits_per_second="10"' '.end.sum_sent.bytes=false' 'del(.end.sum_sent.retransmits)' \
            '.end.sum_sent.retransmits=-1' '.end.sum_sent.retransmits=null' '.error="partial"' \
            '.end.sender_tcp_congestion="bbr"' 'del(.end.sender_tcp_congestion) | .end.receiver_tcp_congestion="cubic"'; do
    run tcp_result "$(jq -c "$edit" <<< "$TCP_RESULT")"
    [ "$RC" != 0 ] && [ ! -s "$OUT" ] || fail "accepted bad TCP result ($edit)"
done

echo "==> iperf3 UDP receiver reports"
udp_result() { python3 "$TESTS_DIR/iperf_udp.py" <<< "$1"; }
valid='{"bits_per_second":123400000,"packets":10000,"lost_packets":0,"lost_percent":0}'
small='{"bits_per_second":200000000,"packets":10000,"lost_packets":1,"lost_percent":0.01}'
[ "$(udp_result "{\"end\":{\"sum\":$valid}}")" = "123.4 0.0" ] || fail "legacy UDP summary"
[ "$(udp_result "{\"end\":{\"sum_received\":$small,\"sum\":$valid}}")" = "200.0 0.01" ] || fail "small UDP loss"

# A modern report's aggregate can contain the sender rate and receiver loss.
# Dropping just the receiver summary must invalidate the entire measurement.
modern="{\"end\":{\"sum_sent\":$valid,\"sum\":$valid,\"sum_received\":$small}}"
[ "$(udp_result "$modern")" = "200.0 0.01" ] || fail "modern UDP receiver summary"
run udp_result "$(jq -c 'del(.end.sum_received)' <<<"$modern")"
[ "$RC" != 0 ] && [ ! -s "$OUT" ] || fail "accepted modern UDP report without receiver"

# Sender and aggregate values must never patch an invalid receiver.
for edit in 'del(.lost_percent)' '.lost_percent=null' '.lost_percent=false' '.lost_percent="0"' \
            '.lost_percent=-1' '.lost_percent=101' '.lost_packets=1' '.lost_packets=-1' \
            '.lost_packets=10001' 'del(.lost_packets)' '.packets=0' '.packets=null' \
            '.bits_per_second=0' '.sender=true' 'null'; do
    invalid="$(jq -c "$edit" <<<"$valid")"
    run udp_result "{\"end\":{\"sum_received\":$invalid,\"sum\":$valid,\"sum_sent\":$valid}}"
    [ "$RC" != 0 ] && [ ! -s "$OUT" ] || fail "accepted bad UDP result ($edit)"
done

echo "==> high-RTT UDP summaries"
# All unavailable, measured zero and a partial series must stay distinct.
cat > "$TEMP_DIR/runs.json" <<'JSON'
{"results":[
    {"contender":"yip","tcp_mbps":"80.0","udp_mbps":"N/A"},
    {"contender":"yip","tcp_mbps":"90.0","udp_mbps":null},
    {"contender":"wireguard","tcp_mbps":"20.0","udp_mbps":0},
    {"contender":"netmaker","tcp_mbps":"30.0"},
    {"contender":"netmaker","tcp_mbps":"30.0","udp_mbps":"24.2"}
]}
JSON
python3 "$TESTS_DIR/reduce_high_rtt.py" --input "100:$TEMP_DIR/runs.json" \
    --csv "$TEMP_DIR/runs.csv" --md "$TEMP_DIR/runs.md" >/dev/null
python3 - "$TEMP_DIR" <<'PY'
import csv
from pathlib import Path
import sys

root = Path(sys.argv[1])
with (root / "runs.csv").open() as f:
    rows = {r["contender"]: r for r in csv.DictReader(f)}
assert rows["yip"]["median_tcp_mbps"] == "85.0"
assert rows["yip"]["median_udp_mbps"] == "N/A"
assert rows["wireguard"]["median_udp_mbps"] == "0.0"
assert rows["netmaker"]["median_udp_mbps"] == "24.2"
md = (root / "runs.md").read_text()
assert "| 80.0–90.0 | N/A |" in md
assert "| 20.0–20.0 | 0.0 |" in md
assert "| 30.0–30.0 | 24.2 |" in md
PY

echo "==> warm_tunnel"
run strict 'warm_tunnel t ns 10.0.0.1; echo went on'
[ "$RC" = 0 ] && [ "$(pings)" = 1 ] && [ "$(cat "$OUT")" = "went on" ] && [ ! -s "$ERR" ] || fail "answer to the first ping"
[ "$(cat "$TEMP_DIR/pings")" = "-c 1 -W 1 10.0.0.1" ] || fail "ping arguments"

PING_OK_AT=7 run strict 'warm_tunnel t ns 10.0.0.1; echo went on'
[ "$RC" = 0 ] && [ "$(pings)" = 7 ] && [ ! -s "$ERR" ] || fail "answer to the 7th ping"

PING_OK_AT=20 run strict 'warm_tunnel t ns 10.0.0.1'
[ "$RC" = 0 ] && [ "$(pings)" = 20 ] || fail "answer to the last ping"

PING_OK_AT=0 run strict "warm_tunnel 'my tunnel' ns 10.0.0.1 '$LOG' /nonexistent; echo went on"
[ "$RC" = 1 ] && [ "$(pings)" = 20 ] || fail "no answer must end a set -e script after 20 pings"
[ ! -s "$OUT" ] || fail "a failure must print nothing on stdout"
grep -q "my tunnel: tunnel did not answer a ping within 20 tries" "$ERR" || fail "no message"
grep -q "log line of the daemon" "$ERR" || fail "log not printed"

PING_OK_AT=0 run strict 'WARMUP_TRIES=2 WARMUP_WAIT=4 warm_tunnel t ns fd00::1 || echo "caller decides"'
[ "$RC" = 0 ] && [ "$(pings)" = 2 ] && [ "$(cat "$OUT")" = "caller decides" ] || fail "caller handling the failure"
[ "$(head -1 "$TEMP_DIR/pings")" = "-6 -c 1 -W 4 fd00::1" ] || fail "IPv6 ping arguments"

echo "==> run-pipeline-compare.sh"
pipeline() { OUTPUT_JSON="$TEMP_DIR/out.json" bash "$TESTS_DIR/run-pipeline-compare.sh" "$TEMP_DIR/bin/yipd"; }
run pipeline
[ "$RC" = 0 ] || fail "a good run"
grep -q "| 123.4 Mbps (0 retx) |" "$OUT" || fail "TCP cell of a good run"
grep -q "| 0.312 ± 0.045 ms |" "$OUT" || fail "ping cell of a good run"
[ "$(jq .clean_0pct.tcp1_mbps.on "$TEMP_DIR/out.json")" = 123.4 ] || fail "JSON of a good run"
rm "$TEMP_DIR/out.json"

# stops <message> <script function>: the run must fail with it, the daemons'
# logs, and no results.
stops() {
    run "$2"
    [ "$RC" != 0 ] || fail "$1: the script went on"
    grep -q "$1" "$ERR" || fail "$1: no message"
    grep -q "fake yipd started" "$ERR" || fail "$1: no daemon logs"
    ! grep -q "^|" "$OUT" && [ ! -e "$TEMP_DIR/out.json" ] || fail "$1: results written"
}
PING_OK_AT=0 stops "did not answer a ping within 20 tries" pipeline
PING_MEASURE=fail stops "measurement failed: measure_ping" pipeline
IPERF=fail stops "measurement failed: measure_tcp 1" pipeline
grep -q "iperf3: unable to connect to server" "$ERR" || fail "iperf3's own error not shown"
IPERF=empty stops "measurement failed: measure_tcp 1" pipeline

echo "==> run-quic-vs-raw.sh"
quic() { bash "$TESTS_DIR/run-quic-vs-raw.sh" "$TEMP_DIR/bin/yipd"; }
PING_OK_AT=0 stops "did not answer a ping within 20 tries" quic
PING_MEASURE=fail stops "RTT measurement failed in mode=raw" quic
IPERF=fail stops "iperf3 measurement failed in mode=raw" quic

echo "==> UDP loss reporting in the iperf and driver sweeps"
# Fake the privileged setup, including the comparator's global cleanup.
fake sysctl <<< $'#!/bin/sh\nexit 0'
fake sleep <<< $'#!/bin/sh\nexit 0'
fake id <<'SH'
#!/usr/bin/env bash
if [ "${DRIVER_TEST:-}" = yes ]; then echo 0; else echo "$UID"; fi
SH
cp "$TESTS_DIR"/{run-iperf-compare.sh,run-driver-matrix.sh,iperf_tcp.py,iperf_udp.py,netem-lib.sh,measure-lib.sh} "$TEMP_DIR/"
cat > "$TEMP_DIR/contenders-lib.sh" <<'SH'
source "$REAL_TESTS/contenders-lib.sh"
stop_all_contenders() { :; }
SH
fake iperf3 <<'SH'
#!/usr/bin/env bash
if [ "$1" = -s ]; then
    [[ " $* " == *" -1 "* ]] || exit 1
    echo "$$" >> "$FAKE_DIR/servers"
    if [ "${SERVER_EXIT:-0}" = 1 ]; then exit 1; fi
    echo "$$" > "$FAKE_DIR/iperf-server"
    exec tail -f /dev/null
fi
echo "$*" >> "$FAKE_DIR/clients"
case " $* " in
    *" -u "*)
        echo "$*" >> "$FAKE_DIR/udp-tries"
        if [[ " $* " != *" -6 "* && -z "${DRIVER_TEST:-}" ]]; then
            echo "$SMALL_LOSS"
        else
            echo '{"end":{"sum_received":{"bits_per_second":123400000,"packets":10000,"lost_packets":0}}}'
        fi ;;
    *) echo "$TCP_RESULT"; exit "${TCP_EXIT:-0}" ;;
esac
SH
export TCP_CC=cubic CONTENDER_ISOLATION=true NETEM_WIRE=0 TMPDIR_TEST="$TEMP_DIR/matrix"
export REAL_TESTS="$TESTS_DIR" LOSS_RATES=0 OUTPUT_JSON="$TEMP_DIR/udp.json"
export SMALL_LOSS="{\"end\":{\"sum_received\":$small}}"
CONTENDERS=yip ASSERT_THRESHOLDS=true THRESH_YIP_TCP_MAX_LOSS_0=0 THRESH_YIP_UDP_MAX_LOSS_0=0 THRESH_YIP_UDP_MIN_MBPS_0=1 \
    run bash "$TEMP_DIR/run-iperf-compare.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 1 ] && grep -q "udp_max_loss at loss=0% was 0.01" "$OUT" || fail "small loss passed a zero threshold"
grep -q "tcp_max_loss at loss=0% was 0.009" "$OUT" || fail "small TCP retransmit ratio passed a zero threshold"
grep -q "udp_max_loss at loss=0% was N/A" "$OUT" || fail "missing loss passed a zero threshold"
[ "$(wc -l < "$TEMP_DIR/udp-tries")" = 4 ] || fail "expected one IPv4 measurement and three IPv6 attempts"
jq -e '[.results[] | select(.contender | startswith("yip")) | [.tcp_mbps, .udp_mbps, .udp_loss_pct]] ==
    [["1400.0","200.0","0.01"],["1400.0","N/A","N/A"]]' "$OUTPUT_JSON" >/dev/null || fail "invalid UDP affected TCP or appeared as zero"
DRIVER_TEST=yes DRIVERS=epoll SHARD_COUNTS=1 run bash "$TEMP_DIR/run-driver-matrix.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 1 ] && jq -e '.results[0] | .udp_loss_percent == null and .udp_mbps == null and .tcp_mbps == 1400' \
    "$OUTPUT_JSON" >/dev/null || fail "driver matrix accepted missing loss"

echo "==> TCP retries and listener isolation"
: > "$TEMP_DIR/clients"
run bash -c '
    set -euo pipefail
    source "$REAL_TESTS/measure-lib.sh"
    sleep() { echo "$1" >> "$FAKE_DIR/sleeps"; }
    measure_iperf nsA "" nsB 1
    measure_iperf_udp nsA "" nsB
'
[ "$RC" = 0 ] && [ "$(cat "$OUT")" = $'N/A N/A\nN/A N/A N/A N/A' ] && [ ! -e "$TEMP_DIR/sleeps" ] || fail "retried an empty server address"
SERVER_EXIT=1 run bash -c '
    set -euo pipefail
    source "$REAL_TESTS/measure-lib.sh"
    # A terminated child can still have a PID until it is reaped.
    kill() { [[ "$1" = -0 ]] || builtin kill "$@"; }
    sleep() { echo "$1" >> "$FAKE_DIR/sleeps"; }
    measure_iperf nsA 127.0.0.1 nsB 1
'
[ "$RC" = 0 ] && [ "$(cat "$OUT")" = "N/A N/A" ] && [ ! -s "$TEMP_DIR/clients" ] || fail "used an exited listener"
[ "$(grep -c '^0\.5$' "$TEMP_DIR/sleeps")" = 2 ] || fail "expected delays only between the three server attempts"
[ "$(grep -c '^0\.05$' "$TEMP_DIR/sleeps")" -lt 40 ] || fail "polled a dead listener for the full readiness window"
# A failed client with a valid-looking JSON body must still be rejected.
TCP_EXIT=1 CONTENDERS=yip ASSERT_THRESHOLDS=true run bash "$TEMP_DIR/run-iperf-compare.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 1 ] && grep -q "tcp_min_mbps at loss=0% was N/A" "$OUT" || fail "missing TCP passed threshold"
[ "$(grep -c ' -C cubic ' "$TEMP_DIR/clients")" = 6 ] || fail "TCP retry count"
jq -e '[.results[] | select(.contender | startswith("yip")) | [.tcp_mbps, .tcp_loss_pct, .udp_mbps]] ==
    [["N/A","N/A","200.0"],["N/A","N/A","N/A"]]' "$OUTPUT_JSON" >/dev/null || fail "failed client contributed TCP data"
TCP_CC=bbr DRIVER_TEST=yes DRIVERS=epoll SHARD_COUNTS=1 run bash "$TEMP_DIR/run-driver-matrix.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 1 ] && jq -e '.requested_tcp_cc == "bbr" and .results[0].tcp_mbps == null and .results[0].tcp_loss_percent == null' \
    "$OUTPUT_JSON" >/dev/null || fail "driver matrix accepted CUBIC as BBR"
[ "$(grep -c ' -C bbr ' "$TEMP_DIR/clients")" = 3 ] || fail "TCP did not request BBR"

: > "$TEMP_DIR/clients"
FOREIGN_PID="$$" run bash -c '
    set -euo pipefail
    SCRIPT_DIR=$REAL_TESTS
    source "$SCRIPT_DIR/measure-lib.sh"
    measure_iperf nsA 127.0.0.1 nsB 1
'
[ "$RC" = 0 ] && [ "$(cat "$OUT")" = "N/A N/A" ] && [ ! -s "$TEMP_DIR/clients" ] || fail "used a foreign listener"
[ ! -e "$TEMP_DIR/global-kills" ] || fail "unscoped iperf3 cleanup"
while read -r pid; do
    if kill -0 "$pid" 2>/dev/null; then fail "leaked iperf3 server $pid"; fi
done < "$TEMP_DIR/servers"

echo "==> chaos sweep repetition counts"
cp "$TESTS_DIR/run-chaos-compare.sh" "$TEMP_DIR/"
cat >> "$TEMP_DIR/contenders-lib.sh" <<'SH'
start_contender() { :; }
stop_contender() { :; }
verify_isolation() { :; }
clean_netns() { :; }
netem_begin() { :; }
netem_end() {
    if [ "$PROFILE" = loss-1 ]; then NETEM_INVALID["$CONTENDER_CANONICAL/$PROFILE"]=1; fi
}
SH
# Each call represents one repetition after any internal retries. The first
# stream count has only a middle sample, the second has none, the third all.
cat >> "$TEMP_DIR/measure-lib.sh" <<'SH'
measure_iperf() {
    echo "$4" >> "$FAKE_DIR/repeats"
    case "$4:$(wc -l < "$FAKE_DIR/repeats")" in
        1:2|1:11) echo "2716.5 0.01" ;;
        8:7) echo "300 0.03" ;;
        8:8) echo "100 0.01" ;;
        8:9) echo "200 0.02" ;;
        *) echo "N/A N/A" ;;
    esac
}
SH
OUTPUT_MD="$TEMP_DIR/chaos.md" CONTENDERS=wireguard PROFILES="corrupt-1 loss-1" STREAMS="1 4 8" REPEATS=3 \
    UL_ROUNDS=0 WARMUP_SECONDS=0 BERT_CHECK=0 SCP_SIZE_MB=0 \
    run bash "$TEMP_DIR/run-chaos-compare.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 0 ] || fail "chaos sweep with missing contender samples"
grep -Fq 'valid=1/3' "$OUT" || fail "console omitted partial sample count"
grep -Fq '| 2716.5 (1/3) | N/A (0/3) | 200 |' "$TEMP_DIR/chaos.md" || fail "wrong chaos medians or counts"
grep -Fq '| iperf-P1 | 2716.5 (1/3) |' "$TEMP_DIR/chaos.md" || fail "daemon table hid partial sample count"
grep -Fq '| 1 | corrupt-1 | wireguard | N/A | 2716.5 (1/3) |' "$TEMP_DIR/chaos.md" || fail "pair table hid partial sample count"
grep -Fq '| 1 | loss-1 | wireguard | - | INVALID |' "$TEMP_DIR/chaos.md" || fail "pair table leaked invalid measurements"
jq -e '[.results[] | select(.netem_valid and (.test | startswith("iperf-"))) |
    [.throughput_mbps, .tcp_retx_pct, .valid_runs, .attempted_runs]] ==
    [[2716.5,0.01,1,3],[null,null,0,3],[200,0.02,3,3]]' "$OUTPUT_JSON" >/dev/null || fail "wrong chaos JSON"
jq -e '.results[] | select(.profile == "loss-1" and .test == "iperf-P1") |
    .throughput_mbps == null and .valid_runs == null and .attempted_runs == null' "$OUTPUT_JSON" >/dev/null || fail "invalid chaos data in JSON"

# A successful second repetition must not hide the first YIP failure.
: > "$TEMP_DIR/repeats"
CONTENDERS=yip PROFILES=corrupt-1 STREAMS=1 REPEATS=2 \
    UL_ROUNDS=0 WARMUP_SECONDS=0 BERT_CHECK=0 SCP_SIZE_MB=0 \
    run bash "$TEMP_DIR/run-chaos-compare.sh" "$TEMP_DIR/bin/yipd"
[ "$RC" = 1 ] && [ "$(grep '^\[fail\]' "$ERR")" = '[fail] yip/corrupt-1: iperf3 -P 1 gave no result' ] || fail "missing YIP repetition did not fail the sweep"
jq -e '.results[] | select(.contender == "yip" and .test == "iperf-P1") |
    .throughput_mbps == 2716.5 and .valid_runs == 1 and .attempted_runs == 2' "$OUTPUT_JSON" >/dev/null || fail "failed YIP sweep lost partial counts"

echo "ALL TESTS PASSED!"
