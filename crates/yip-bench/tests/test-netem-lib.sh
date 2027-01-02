#!/usr/bin/env bash
# test-netem-lib.sh — netem-lib.sh and netem_probe.py: measured loss, batch
# size and reorder against a profile's stated rates, and the invalid mark.
# Needs no root: ip and tc are fakes, the probe runs on loopback. Where netem
# works (as root, or in a user namespace) it also measures every profile of
# run-chaos-compare.sh on a real wire, and the batch check's positive control.
# NETEM_REAL=1 makes that part required: the test fails if it can't run (CI
# runs it so, as root).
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
# ZeroTier's homes are not in the 0700 folder (its daemon drops to its own user).
grep -q 'ZT_ROOT="${TMPDIR_TEST}-zt"' "$TESTS_DIR/contenders-lib.sh" && grep -q 'mkdir -m 0711 "$ZT_ROOT"' "$TESTS_DIR/contenders-lib.sh" \
    || fail "contenders-lib.sh: ZeroTier's folder"
grep -q 'mkdir -m 0700 "$zt_dir_a" "$zt_dir_b"' "$TESTS_DIR/contenders-lib.sh" && grep -q 'umask 077$' "$TESTS_DIR/contenders-lib.sh" \
    || fail "contenders-lib.sh: ZeroTier homes not 0700, or their keys not under umask 077"
# The DPI oracle works as root in a fresh folder of its own and hands the
# results to the output folder as the user who ran sudo (behaviour tested in test-multi-dpi-oracle-parsers.sh);
# CI gives it no fixed /tmp path.
oracle="$TESTS_DIR/../../../bin/yipd/tests/run-multi-dpi-oracle.sh"
grep -q 'oracle_as_caller tar -xf -' "$oracle" && grep -q 'oracle_publish "$work_dir" "$out_dir"' "$oracle" \
    || fail "run-multi-dpi-oracle.sh: work folder"
! grep -n '/tmp/multi-dpi-artifacts' "$TESTS_DIR/../../../.github/workflows/integration.yml" || fail "integration.yml: fixed /tmp output folder for the oracle"
# Nor do the other root benchmark scripts, and none writes a fixed name in /tmp.
for f in run-compare.sh run-iperf-compare.sh run-scp-compare.sh; do
    grep -q '^TMPDIR_TEST="$(private_dir ' "$TESTS_DIR/$f" || fail "$f: TMPDIR_TEST is not a private_dir"
done
for f in "$TESTS_DIR"/*.sh "$TESTS_DIR"/../../../bin/yipd/tests/*.sh; do
    # The parser test makes root-owned world-writable folders on purpose (in
    # a private mktemp folder) to check that the oracle refuses them.
    case "$f" in */test-netem-lib.sh|*/test-multi-dpi-oracle-parsers.sh) continue ;; esac
    ! grep -nE 'chmod +(-R +)?(0?7[0-7]7|1777|a\+rwX?|[ao]\+w)' "$f" || fail "$f makes something world-writable"
    ! grep -nE '="?/(tmp|dev/shm)/[A-Za-z0-9_${}.-]+"?$' "$f" | grep -v mktemp || fail "$f uses a fixed path in /tmp"
done

echo "==> run-chaos-compare.sh: the wire, its profile list, its workflow"
grep -q '^NETEM_WIRE=1$' "$chaos" || fail "run-chaos-compare.sh does not link its pairs through a wire"
grep -q 'read -r ns dev <<<"$(netem_where $pair)"' "$chaos" || fail "apply_profile does not shape on the wire"
! grep -nE '^ +make_pair "\$NS_[A-Z]+" .*_IP"$' "$TESTS_DIR/contenders-lib.sh" || fail "a make_pair failure is ignored"
grep -q 'netem_wire_link "$NS_A" e0 "$NS_B" e0' "$TESTS_DIR/run-high-rtt.sh" || fail "run-high-rtt.sh has no wire"
echo "==> run-high-rtt.sh: reject malformed settings before starting a tunnel"
if err="$(TCP_INTERVALS=2 bash "$TESTS_DIR/run-high-rtt.sh" /bin/false 2>&1)"; then
    fail "TCP_INTERVALS=2 accepted"
fi
[[ $err == *"TCP_INTERVALS must be 0 or 1"* ]] || fail "TCP_INTERVALS=2: $err"
for setting in NETEM_SEED VETH_NETEM_LIMIT; do
    for value in 0 08 1.2 -1 1000000000; do
        if err="$(env NETEM_SEED= VETH_NETEM_LIMIT= TCP_INTERVALS=0 "$setting=$value" \
            bash "$TESTS_DIR/run-high-rtt.sh" /bin/false 2>&1)"; then
            fail "$setting=$value accepted"
        fi
        [[ $err == *"$setting must be a positive decimal"* ]] || fail "$setting=$value: $err"
    done
done
python3 "$TESTS_DIR/test_high_rtt.py"
list="$(bash "$chaos" --list-profiles)"
[ "$(wc -l <<<"$list")" = 11 ] || fail "--list-profiles: $list"
grep -qP '^starlink\t1\t-\tdelay 20ms 6ms distribution normal loss gemodel 0.7576% 75% 100% 0%\trate 100mbit' <<<"$list" || fail "--list-profiles starlink: $list"
grep -qP '^reorder\t0\t12.5\t.*\t-$' <<<"$list" || fail "--list-profiles reorder: $list"
wf="$TESTS_DIR/../../../.github/workflows/chaos-benchmark.yml"
for f in netem-lib.sh netem_probe.py; do grep -q "crates/yip-bench/tests/$f" "$wf" || fail "chaos-benchmark.yml paths: $f"; done
grep -q 'ethtool' "$wf" || fail "chaos-benchmark.yml does not install ethtool"

echo "==> netem_probe.py"
python3 "$TESTS_DIR/netem_probe.py" selftest >/dev/null || fail "netem_probe selftest"
line="$(python3 "$TESTS_DIR/netem_probe.py" loop 500 5000)"
[[ "$line" =~ ^received=500\ of\ 500\ lost_pct=0.000\ reordered_pct=0.000\ duplicates=0$ ]] || fail "clean loopback: $line"
[ "$(probe_field "$line" reordered_pct)" = 0.000 ] && [ "$(probe_field "$line" received)" = 500 ] || fail "probe_field"

echo "==> qdisc_counts / counted_loss / netem_check"
printf 'qdisc netem 1: root refcnt 2 limit 50000\n Sent 99000 bytes 990 pkt (dropped 30, overlimits 0 requeues 0)\n backlog 1500b 5p requeues 0\nqdisc tbf 10: parent 1:1 rate 20Mbit\n Sent 99000 bytes 990 pkt (dropped 20, overlimits 4 requeues 0)\n' >"$TEMP_DIR/tc"
c="$(qdisc_counts cat "$TEMP_DIR/tc")"
[ "$c" = "990 30 20 5" ] || fail "qdisc_counts: $c"
# 10 lost to netem (30 - the tbf's 20) of the 1020 netem took in.
[ "$(counted_loss "0 0 0" "$c")" = "0.980 1020" ] || fail "counted_loss: $(counted_loss "0 0 0" "$c")"
# Drops on the path outside netem count as loss: 10 + 5 of 1025.
[ "$(counted_loss "0 0 0" "$c" 5)" = "1.463 1025" ] || fail "counted_loss with path drops: $(counted_loss "0 0 0" "$c" 5)"
[ "$(counted_loss "$c" "$c")" = "N/A 0" ] || fail "counted_loss without packets"
# A child that dropped more than netem counted: never a negative loss.
[ "$(counted_loss "0 0 0" "100 5 10")" = "N/A 105" ] || fail "negative loss: $(counted_loss "0 0 0" "100 5 10")"
[ "$(netem_check 0 N/A 105)" = INVALID ] || fail "a negative count is not INVALID"
[ "$(netem_sd_factor "delay 20ms 6ms distribution normal loss gemodel 0.7576% 75% 100% 0%")" = 1.281 ] || fail "sd factor starlink"
[ "$(netem_sd_factor "loss gemodel 2.3196% 75% 100% 0% duplicate 0.5%")" = 1.260 ] || fail "sd factor wifi-lossy"
[ "$(netem_sd_factor "delay 5ms loss 0.5%")" = 1 ] || fail "sd factor without gemodel"
check() { [ "$(NETEM_TOL_PCT="${4:-20}" netem_check "$1" "$2" "$3" "${6:-1}")" = "$5" ] || fail "netem_check $1 $2 $3 tol ${4:-20} factor ${6:-1}: want $5"; }
check 1 0.985 300000 20 ok
check 1 0.000 300000 20 INVALID          # loss 1% 25%, measured
check 3 0.033 300000 20 INVALID          # loss 3% 25%, measured
check 1 1.25 300000 20 INVALID           # 25% off, more than 20% and 4 sd
check 1 1.25 1600 20 ok                  # 4 sd of 1600 packets is 0.99%
# Too few packets: below netem_min_packets a measured 0% could pass.
[ "$(netem_min_packets 0.5)" = 3185 ] || fail "netem_min_packets 0.5: $(netem_min_packets 0.5)"
[ "$(netem_min_packets 1)" = 1585 ] || fail "netem_min_packets 1: $(netem_min_packets 1)"
[ "$(netem_min_packets 1 1.281)" = 2600 ] || fail "netem_min_packets 1 1.281: $(netem_min_packets 1 1.281)"
[ "$(netem_min_packets 0)" = 1 ] && [ "$(netem_min_packets -)" = 0 ] || fail "netem_min_packets 0 / -"
check 0.5 0.500 3000 20 INVALID          # right rate, too few packets to tell
check 0.5 0.000 3100 20 INVALID          # without the floor, 0% passed here
check 0.5 0.000 3184 20 INVALID          # exactly 16(1-p)/p: 4 sd equals the rate, and 0% passed (d <= tol)
check 1 0.000 1584 20 INVALID            # the same at 1%
check 0.5 0.000 3185 20 INVALID          # at the floor, 0% fails on the tolerance too
check 0.5 0.500 3200 20 ok
check 1 1.25 1000 20 INVALID             # below 1584 packets for 1%
check 12.5 5.19 20000 20 INVALID         # reorder 25% 50% gap 5, measured
check 0 0.000 5000 20 ok
check 0 0.020 5000 20 INVALID            # a lossless profile that lost
check - 3.1 5000 20 n/a
check - N/A 0 20 n/a                     # nothing stated, nothing measured
check 1 N/A 0 20 INVALID                 # stated, and the probe or counters gave nothing
check 0 N/A 0 20 INVALID
check 1 0.55 10000 20 INVALID            # 0.45 off; 4 sd of 10000 independent drops is 0.40
check 1 0.55 10000 20 ok 1.281           # bursty (starlink): 4 sd is 0.51
# The broken old specs still fail at the counts a run gets: 5000 packets for
# loss (a profile's traffic is far more), the 4000-packet probe for reorder.
check 1 0.001 5000 20 INVALID 1.281      # starlink's loss 1% 25%
check 3 0.033 5000 20 INVALID 1.260      # wifi-lossy's loss 3% 25%
check 12.5 5.19 4000 20 INVALID          # reorder 25% 50% gap 5
check 2 0.010 4000 20 INVALID            # metro-congested's reorder 2% 25%

echo "==> netem_begin / netem_end with fake ip and tc"
mkdir "$TEMP_DIR/bin"
cat >"$TEMP_DIR/bin/ip" <<'SH'
#!/usr/bin/env bash
# netns exec runs the command here, with underlay addresses on loopback, and
# device statistics from counters: each reading of rx_packets adds
# FAKE_RX (10000, as many as the fake tc offers), of rx_bytes FAKE_RX skbs of
# FAKE_SKB_BYTES. Drops stay 0, except FAKE_DROP=<dev>/statistics/<stat>,
# which adds 7 per reading. FAKE_UNREADABLE=<dev>/statistics/<stat> fails to
# read. ethtool -k shows every offload off, except on FAKE_OFFLOAD_ON=<dev>.
if [ "$1 $2" = "netns exec" ]; then
    ns="$3"; shift 3
    if [ "$1" = ethtool ] && [ "$2" = -k ]; then
        for f in generic-segmentation-offload tcp-segmentation-offload tx-udp-segmentation generic-receive-offload; do
            if [ "${FAKE_OFFLOAD_ON:-}" = "$3" ]; then echo "$f: on"; else echo "$f: off"; fi
        done
        exit 0
    fi
    if [ "$1" = cat ] && [[ "$2" == /sys/class/net/* ]]; then
        [ "${FAKE_UNREADABLE:-}" = "${2#/sys/class/net/}" ] && exit 1
        stat="${2##*/}"
        case "$stat" in
            mtu) echo 1500 ;;
            rx_packets|rx_bytes)
                f="$FAKE_DIR/stat-$ns-$(tr / _ <<<"$2")"; n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$f"
                if [ "$stat" = rx_packets ]; then echo $((n * ${FAKE_RX:-10000})); else echo $((n * ${FAKE_RX:-10000} * ${FAKE_SKB_BYTES:-1300})); fi ;;
            *) f="$FAKE_DIR/stat-$ns-$(tr / _ <<<"$2")"; n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$f"
               if [ "${FAKE_DROP:-}" = "${2#/sys/class/net/}" ]; then echo $((n * 7)); else echo 0; fi ;;
        esac
        exit 0
    fi
    args=()
    for a in "$@"; do [[ "$a" =~ ^10\.[0-9.]+$ ]] && a=127.0.0.1; args+=("$a"); done
    NS="$ns" exec "${args[@]}"
fi
exit 0
SH
# Each reading adds 10000 packets offered; the wire's port towards B (A-B)
# loses 1% of them, the one towards A almost none.
cat >"$TEMP_DIR/bin/tc" <<'SH'
#!/usr/bin/env bash
dev="${*: -1}"
f="$FAKE_DIR/tc-$NS-$dev"; n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$f"
case "$dev" in wb) d=$((n * 100)) ;; *) d=$((n / 5)) ;; esac
echo "qdisc netem 1: root refcnt 2 limit 50000"
echo " Sent $((n * 1000000)) bytes $((n * 10000 - d)) pkt (dropped $d, overlimits 0 requeues 0)"
SH
chmod +x "$TEMP_DIR/bin/ip" "$TEMP_DIR/bin/tc"
export FAKE_DIR="$TEMP_DIR"
# fake_profile <records file>: one profile through the fake wire.
fake_profile() (
    PATH="$TEMP_DIR/bin:$PATH"
    NS_A=nsA NS_B=nsB VETH_A=va VETH_B=vb VETH_A_IP=10.9.0.1 VETH_B_IP=10.9.0.2
    NETEM_AT=([nsA/va]="nsW wb" [nsB/vb]="nsW wa"); NETEM_INGRESS=([nsA/va]="nsW wa" [nsB/vb]="nsW wb")
    CONTENDER_CANONICAL=yip PROFILE=starlink PROBE_N=300 PROBE_PPS=3000 TMPDIR_TEST="$TEMP_DIR"
    declare -A PROFILE_LOSS=([starlink]=1) PROFILE_REORDER=([starlink]=0) PROFILE_NETEM=([starlink]="loss gemodel 0.7576% 75% 100% 0%")
    NETEM_RECORDS="$1"; : >"$NETEM_RECORDS"
    declare -A NETEM_INVALID
    netem_begin
    netem_end >"$TEMP_DIR/end.out"
    # Two cells, at least B-A voided, and the summary says so.
    [ "$NETEM_CELLS_CHECKED" = 2 ] && [ "$NETEM_CELLS_INVALID" -ge 1 ] || fail "cell counts: $NETEM_CELLS_CHECKED $NETEM_CELLS_INVALID"
    [[ "$(netem_void_summary)" == "netem: $NETEM_CELLS_INVALID of 2 cells INVALID (voided)" ]] || fail "void summary: $(netem_void_summary)"
    [ "$NETEM_CELL_QUEUE_DROPS" = 0 ] || fail "queue drops without a tbf: $NETEM_CELL_QUEUE_DROPS"
    [ "${NETEM_INVALID[yip/starlink]:-}" = 1 ] || fail "B-A lost nothing of a stated 1%: not marked invalid: $(cat "$TEMP_DIR/end.out")"
    netem_md >"$TEMP_DIR/md"
    netem_json >"$TEMP_DIR/json"
)
fake_profile "$TEMP_DIR/netem.tsv" || exit 1
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t' "$TEMP_DIR/netem.tsv" || fail "A-B row: $(cat "$TEMP_DIR/netem.tsv")"
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t[0-9]*\tok\t0\t0.000\t300\tok\t1300\tok\t0\t-$' "$TEMP_DIR/netem.tsv" || fail "A-B checks: $(cat "$TEMP_DIR/netem.tsv")"
grep -q $'^yip\tstarlink\tB-A\t1\t0.0[0-9]*\t[0-9]*\tINVALID\t' "$TEMP_DIR/netem.tsv" || fail "B-A row: $(cat "$TEMP_DIR/netem.tsv")"
grep -q "| yip | starlink | B-A | 1 | 0.0" "$TEMP_DIR/md" && grep -q "| INVALID |" "$TEMP_DIR/md" || fail "md: $(cat "$TEMP_DIR/md")"
{ cat "$TEMP_DIR/json"; echo '"x": {}}}'; } | sed '1s/^/{/' | python3 -c '
import json, sys
d = json.load(sys.stdin)
rows = {r["direction"]: r for r in d["netem_checks"]}
assert rows["A-B"]["loss_check"] == "ok" and rows["A-B"]["loss_measured_pct"] == 1.0, rows
assert rows["A-B"]["skb_mean_bytes"] == 1300 and rows["A-B"]["skb_check"] == "ok", rows
assert rows["A-B"]["drops_outside_netem"] == 0, rows
assert rows["B-A"]["loss_check"] == "INVALID", rows
' || fail "json: $(cat "$TEMP_DIR/json")"
# GSO batches into netem: the A-B loss is right, but its batch check fails.
rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
FAKE_SKB_BYTES=28000 fake_profile "$TEMP_DIR/netem-gso.tsv" || exit 1
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t[0-9]*\tok\t.*\t28000\tINVALID\t0\tbatches$' "$TEMP_DIR/netem-gso.tsv" || fail "GSO batches: $(cat "$TEMP_DIR/netem-gso.tsv")"
# Batches of small packets: the mean size is under one frame, but netem saw
# ten packets for each that entered the wire.
rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
FAKE_RX=1000 FAKE_SKB_BYTES=600 fake_profile "$TEMP_DIR/netem-small.tsv" || exit 1
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t[0-9]*\tok\t.*\t600\tINVALID\t0\tbatches$' "$TEMP_DIR/netem-small.tsv" || fail "small-packet batches: $(cat "$TEMP_DIR/netem-small.tsv")"
# An offload found on again, or a counter that can't be read, voids the cell.
rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
FAKE_OFFLOAD_ON=wb fake_profile "$TEMP_DIR/netem-off.tsv" 2>/dev/null || exit 1
grep -q $'^yip\tstarlink\tA-B\t.*\toffloads$' "$TEMP_DIR/netem-off.tsv" || fail "offload on: $(cat "$TEMP_DIR/netem-off.tsv")"
rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
FAKE_UNREADABLE=wb/statistics/tx_dropped fake_profile "$TEMP_DIR/netem-unread.tsv" || exit 1
grep -q $'^yip\tstarlink\tA-B\t1\t1.000\t.*\tN/A\tdrops-outside-netem$' "$TEMP_DIR/netem-unread.tsv" || fail "unreadable counter: $(cat "$TEMP_DIR/netem-unread.tsv")"
# A drop on the wire counts in its own direction only, never in both: A-B
# enters at wa (rx) and leaves at wb (tx), B-A enters at wb and leaves at wa.
# It is reported apart from the loss (A-B stays at netem's 1.000%) and voids
# the cell even though the loss would pass.
for drop in "wb/statistics/tx_dropped A-B" "wa/statistics/rx_dropped A-B" "wb/statistics/rx_dropped B-A" "wa/statistics/tx_dropped B-A"; do
    read -r path dir <<<"$drop"
    rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
    FAKE_DROP="$path" fake_profile "$TEMP_DIR/netem-drop.tsv" || exit 1
    for d in A-B B-A; do
        want=0; [ "$d" = "$dir" ] && want=7
        awk -F'\t' -v d="$d" -v w="$want" '$3 == d && ($14 != w || (w != 0) != ($15 ~ /drops-outside-netem/)) { exit 1 }
            $3 == "A-B" && $5 != "1.000" { exit 1 }' "$TEMP_DIR/netem-drop.tsv" \
            || fail "a drop at $path: $d should count $want and be voided for it: $(cat "$TEMP_DIR/netem-drop.tsv")"
    done
done
# Without a wire netem can't be checked: every cell is INVALID.
(
    PATH="$TEMP_DIR/bin:$PATH"
    netem_cell_begin x nsA va
    netem_cell_end x nsA va 0 "delay 5ms"
    [ "$NETEM_CELL_SKB_CHECK" = INVALID ] && [ "$NETEM_CELL_VALID" = false ] || fail "no wire: $NETEM_CELL_SKB_CHECK $NETEM_CELL_VALID"
) || exit 1
# STRICT=1 turns any INVALID into a failure.
( NETEM_ANY_INVALID=1; STRICT=1 netem_strict_status 2>/dev/null ) && fail "STRICT=1 passed an INVALID cell"
( NETEM_ANY_INVALID=1; STRICT=0 netem_strict_status ) || fail "STRICT=0 failed"
( NETEM_ANY_INVALID=0; STRICT=1 netem_strict_status ) || fail "STRICT=1 failed without an INVALID cell"
# A driver voids a round with INVALID cells and reruns it: STRICT=1 passes,
# the voids are still counted and printed; an INVALID cell outside a voided
# round still fails.
(
    PATH="$TEMP_DIR/bin:$PATH"; rm -f "$TEMP_DIR"/stat-* "$TEMP_DIR"/tc-*
    NETEM_AT=([nsA/va]="nsW wb" [nsB/vb]="nsW wa"); NETEM_INGRESS=([nsA/va]="nsW wa" [nsB/vb]="nsW wb")
    netem_round_begin
    netem_cell_begin r nsB vb; netem_cell_end r nsB vb 1 "loss 1%"     # B-A loses ~0 of a stated 1%
    netem_round_invalid || fail "round with an INVALID cell not seen"
    netem_round_void "yip/lte round 1"
    netem_round_begin
    netem_cell_begin r nsA va; netem_cell_end r nsA va 1 "loss 1%"     # the rerun: right
    netem_round_invalid && fail "clean rerun seen as INVALID"
    STRICT=1 netem_strict_status || fail "STRICT=1 failed after the INVALID round was voided and rerun"
    [ "$(netem_void_summary)" = "netem: 1 of 2 cells INVALID (voided); 1 round(s) voided and rerun, holding 1 of them: yip/lte round 1" ] \
        || fail "void summary with a voided round: $(netem_void_summary)"
    netem_cell_begin r nsB vb; netem_cell_end r nsB vb 1 "loss 1%"     # INVALID, not voided
    ( STRICT=1 netem_strict_status 2>/dev/null ) && fail "STRICT=1 passed an INVALID cell outside a voided round"
    true
) || exit 1

echo "==> netem-check.sh: every profile of run-chaos-compare.sh on a real wire"
if bash "$TESTS_DIR/netem-check.sh" --can-run; then
    out="$TEMP_DIR/real"
    bash "$TESTS_DIR/netem-check.sh" --gso-control >"$out" || fail "the batch check missed GSO batches: $(cat "$out")"
    cat "$out"
    # 20000 probe packets: reorder's 12.5% is then about 10 standard deviations
    # from the 20% tolerance.
    N_LOSS=100000 N_REORDER=20000 bash "$TESTS_DIR/netem-check.sh" --profiles >"$out" \
        || fail "a profile is off its stated rates: $(cat "$out")"
    cat "$out"
    # metro-congested's reorder argument on its own, with enough packets that
    # the 20% tolerance is about 4 standard deviations.
    N_REORDER=40000 PPS=8000 bash "$TESTS_DIR/netem-check.sh" "-|2|delay 15ms reorder 2%" >"$out" \
        || fail "reorder 2% is off its rate: $(cat "$out")"
    cat "$out"
    N_LOSS=100000 bash "$TESTS_DIR/netem-check.sh" "1|-|loss 1% 25%" >"$out" \
        && fail "loss 1% 25% kept its rate: $(cat "$out")"
    grep -q "| \`loss 1% 25%\` | - | 1 | 0.0" "$out" || fail "correlated loss row: $(cat "$out")"
elif [ "${NETEM_REAL:-0}" = 1 ]; then
    fail "NETEM_REAL=1, but netem on a wire does not work here (root, or user namespaces with netem, needed)"
else
    echo "SKIP: netem on a wire does not work here (no root, no user namespaces with netem); NETEM_REAL=1 makes this a failure"
fi
echo "test-netem-lib: ok"
