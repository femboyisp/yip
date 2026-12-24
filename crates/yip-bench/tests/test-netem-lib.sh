#!/usr/bin/env bash
# test-netem-lib.sh — netem-lib.sh and netem_probe.py: measured loss and
# reorder against a profile's stated rates, and the invalid mark. Needs no
# root: ip and tc are fakes, the probe runs on loopback. With
# NETEM_REAL=1 (or when `unshare -Urn` works) it also measures real netem
# in a user network namespace.
set -euo pipefail
TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./netem-lib.sh
source "$TESTS_DIR/netem-lib.sh"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "==> private_dir (the bookkeeping folder of a root script)"
d="$(TMPDIR="$TEMP_DIR" private_dir)" || fail "private_dir failed"
[ "$(stat -c '%a %u %F' "$d")" = "700 $(id -u) directory" ] || fail "private_dir: $(stat -c '%a %u %F' "$d")"
d2="$(private_dir "$TEMP_DIR")"; [ "$d2" != "$d" ] && [ "$(stat -c %a "$d2")" = 700 ] || fail "private_dir <base>"
umask 000; d3="$(private_dir "$TEMP_DIR")"; umask 022
[ "$(stat -c %a "$d3")" = 700 ] || fail "private_dir under umask 000: $(stat -c %a "$d3")"
# run-chaos-compare.sh keeps its bookkeeping there, and nothing world-writable.
chaos="$TESTS_DIR/run-chaos-compare.sh"
grep -q '^TMPDIR_TEST="$(private_dir ' "$chaos" || fail "run-chaos-compare.sh: TMPDIR_TEST is not a private_dir"
! grep -nE 'chmod +(0?7[0-7]7|1777|[ao]\+w)' "$chaos" || fail "run-chaos-compare.sh makes a directory world-writable"
grep -q '^SCP_DIR="$(private_dir ' "$chaos" && grep -q '^chmod 0755 "$SCP_DIR"$' "$chaos" || fail "run-chaos-compare.sh: SCP_DIR"
for f in RECORDS NETEM_RECORDS; do grep -q "^$f=\"\$TMPDIR_TEST/" "$chaos" || fail "$f is not in TMPDIR_TEST"; done

echo "==> netem_probe.py"
python3 "$TESTS_DIR/netem_probe.py" selftest >/dev/null || fail "netem_probe selftest"
line="$(python3 "$TESTS_DIR/netem_probe.py" loop 500 5000)"
[[ "$line" =~ ^received=500\ of\ 500\ lost_pct=0.000\ reordered_pct=0.000\ duplicates=0$ ]] || fail "clean loopback: $line"
[ "$(probe_field "$line" reordered_pct)" = 0.000 ] && [ "$(probe_field "$line" received)" = 500 ] || fail "probe_field"

echo "==> qdisc_counts / counted_loss / netem_check"
printf 'qdisc netem 1: root refcnt 2 limit 50000\n Sent 99000 bytes 990 pkt (dropped 30, overlimits 0 requeues 0)\nqdisc tbf 10: parent 1:1 rate 20Mbit\n Sent 99000 bytes 990 pkt (dropped 20, overlimits 4 requeues 0)\n' >"$TEMP_DIR/tc"
c="$(qdisc_counts cat "$TEMP_DIR/tc")"
[ "$c" = "990 30 20" ] || fail "qdisc_counts: $c"
# 10 lost to netem (30 - the tbf's 20) of 1000.
[ "$(counted_loss "0 0 0" "$c")" = "1.000 1000" ] || fail "counted_loss: $(counted_loss "0 0 0" "$c")"
[ "$(counted_loss "$c" "$c")" = "N/A 0" ] || fail "counted_loss without packets"
check() { [ "$(NETEM_TOL_PCT="${4:-20}" netem_check "$1" "$2" "$3")" = "$5" ] || fail "netem_check $1 $2 $3 tol ${4:-20}: want $5"; }
check 1 0.985 300000 20 ok
check 1 0.000 300000 20 INVALID          # loss 1% 25%, measured
check 3 0.033 300000 20 INVALID          # loss 3% 25%, measured
check 1 1.25 300000 20 INVALID           # 25% off, more than 20% and 3 sd
check 1 1.25 1000 20 ok                  # 3 sd of 1000 packets is 0.94%
check 12.5 5.19 20000 20 INVALID         # reorder 25% 50% gap 5, measured
check 0 0.000 5000 20 ok
check 0 0.020 5000 20 INVALID            # a lossless profile that lost
check - 3.1 5000 20 n/a
check 1 N/A 0 20 n/a

echo "==> netem_begin / netem_end with fake ip and tc"
mkdir "$TEMP_DIR/bin"
cat >"$TEMP_DIR/bin/ip" <<'SH'
#!/usr/bin/env bash
# netns exec runs the command here, with underlay addresses on loopback.
if [ "$1 $2" = "netns exec" ]; then
    ns="$3"; shift 3
    args=()
    for a in "$@"; do [[ "$a" =~ ^10\.[0-9.]+$ ]] && a=127.0.0.1; args+=("$a"); done
    NS="$ns" exec "${args[@]}"
fi
exit 0
SH
# Each reading adds 1000 packets offered; nsA loses 1% of them, nsB none.
cat >"$TEMP_DIR/bin/tc" <<'SH'
#!/usr/bin/env bash
f="$FAKE_DIR/tc-$NS"; n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$f"
case "$NS" in nsA) d=$((n * 10)) ;; *) d=$((n / 5)) ;; esac
echo "qdisc netem 1: root refcnt 2 limit 50000"
echo " Sent $((n * 100000)) bytes $((n * 1000 - d)) pkt (dropped $d, overlimits 0 requeues 0)"
SH
chmod +x "$TEMP_DIR/bin/ip" "$TEMP_DIR/bin/tc"
export FAKE_DIR="$TEMP_DIR"
(
    PATH="$TEMP_DIR/bin:$PATH"
    NS_A=nsA NS_B=nsB VETH_A=va VETH_B=vb VETH_A_IP=10.9.0.1 VETH_B_IP=10.9.0.2
    CONTENDER_CANONICAL=yip PROFILE=starlink PROBE_N=300 PROBE_PPS=3000 TMPDIR_TEST="$TEMP_DIR"
    declare -A PROFILE_LOSS=([starlink]=1) PROFILE_REORDER=([starlink]=0)
    NETEM_RECORDS="$TEMP_DIR/netem.tsv"; : >"$NETEM_RECORDS"
    declare -A NETEM_INVALID
    netem_begin
    netem_end >"$TEMP_DIR/end.out"
    [ "${NETEM_INVALID[yip/starlink]:-}" = 1 ] || fail "B-A lost nothing of a stated 1%: not marked invalid"
    netem_md >"$TEMP_DIR/md"
    netem_json >"$TEMP_DIR/json"
) || exit 1
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t' "$TEMP_DIR/netem.tsv" || fail "A-B row: $(cat "$TEMP_DIR/netem.tsv")"
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t[0-9]*\tok\t0\t0.000\t300\tok$' "$TEMP_DIR/netem.tsv" || fail "A-B checks: $(cat "$TEMP_DIR/netem.tsv")"
grep -q $'^yip\tstarlink\tB-A\t1\t0.0[0-9]*\t[0-9]*\tINVALID\t' "$TEMP_DIR/netem.tsv" || fail "B-A row: $(cat "$TEMP_DIR/netem.tsv")"
grep -q "| yip | starlink | B-A | 1 | 0.0" "$TEMP_DIR/md" && grep -q "| INVALID |" "$TEMP_DIR/md" || fail "md: $(cat "$TEMP_DIR/md")"
{ cat "$TEMP_DIR/json"; echo '"x": {}}}'; } | sed '1s/^/{/' | python3 -c '
import json, sys
d = json.load(sys.stdin)
rows = {r["direction"]: r for r in d["netem_checks"]}
assert rows["A-B"]["loss_check"] == "ok" and rows["A-B"]["loss_measured_pct"] == 1.0, rows
assert rows["B-A"]["loss_check"] == "INVALID", rows
' || fail "json: $(cat "$TEMP_DIR/json")"

echo "==> netem-check.sh with real netem in a user namespace"
if unshare -Urn true 2>/dev/null && unshare -Urn tc qdisc add dev lo root netem delay 1ms 2>/dev/null; then
    out="$TEMP_DIR/real"
    N_LOSS=100000 N_REORDER=4000 bash "$TESTS_DIR/netem-check.sh" \
        "1|-|loss gemodel 0.7576% 75% 100% 0%" "3|-|loss gemodel 2.3196% 75% 100% 0%" \
        "-|12.5|delay 10ms reorder 25% gap 5" "-|2|delay 15ms reorder 2%" >"$out" \
        || fail "a profile spec is off its stated rate: $(cat "$out")"
    N_LOSS=100000 bash "$TESTS_DIR/netem-check.sh" "1|-|loss 1% 25%" >"$out" \
        && fail "loss 1% 25% kept its rate: $(cat "$out")"
    grep -q "| \`loss 1% 25%\` | 1 | 0.0" "$out" || fail "correlated loss row: $(cat "$out")"
else
    echo "SKIP: no user namespaces with netem here"
fi
echo "test-netem-lib: ok"
