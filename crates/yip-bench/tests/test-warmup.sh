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
    case "${1##*/}" in ping|iperf3|yipd) exec "$@" ;; esac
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

echo "ALL TESTS PASSED!"
