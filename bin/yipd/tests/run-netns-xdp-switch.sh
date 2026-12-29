#!/usr/bin/env bash
# `yipctl xdp set` reattaches the XDP program at runtime (#564).
#
#   A (10.51.0.1/24, a0) ---- one veth pair ---- B (10.51.0.2/24, b0)
#
# Both run driver=xdp, xdp_mode=generic. For each shard count (SHARD_COUNTS,
# default "1 2"; A's veth gets one RX queue per shard) it passes when:
# - while an iperf3 TCP session runs through the tunnel, A switches
#   generic -> native -> generic; after each switch `yipctl xdp status`
#   reports the new mode and a prog id, and `ip link` shows the same
#   program in the same mode (and bpftool, when installed); the prog id
#   changes with each switch;
# - the iperf3 session survives every switch (it ends without an error);
# - a 200-per-second ping across the tunnel runs through the switches: the
#   script prints the longest gap between replies and how many were lost
#   (the pause a switch causes), and fails only on a gap over 2 s;
# - under the iperf3 load, A's free UMEM chunks (`umem_free_chunks`, at
#   least 8 known samples) stay above 0, drop below the total at least
#   once, and never exceed it;
# - offload is refused, naming the driver (veth), and nothing changes;
# - after each switch A's AF_XDP rx and tx counts rise;
# - two `xdp set` at once are both answered, and status and the link agree
#   on the mode served last;
# - SIGTERM during an `xdp set` stops A through its handler (not by killing
#   it), and after the daemons stop no XDP program is left on a0.
#
# Then (rollback): a0 has 1 RX queue and its peer b0 has 2 TX queues, which
# veth refuses native XDP for ("XDP expects number of rx queues not less than
# peer tx queues"). `xdp set native` must fail, roll back to generic and say
# so; status, `ip link` and the tunnel stay as they were in generic mode.
#
# Then (link down), in generic and in native mode: with pings going into
# the tunnel, a0 is set down (and then, separately, its peer b0, which takes
# a0's carrier away) for 5 s. A must use under LINK_DOWN_CPU_PCT (default 20)
# percent of one core meanwhile (CPU time of the whole process, from
# /proc/<pid>/stat), not spin a shard on frames the ring cannot send; once
# the link is back, pings must cross the tunnel again within 10 s and A's
# AF_XDP tx count must rise. b0 goes down twice:
#   - with B's neighbour entry in A pinned (permanent), so yipd keeps its
#     next hop and its copy-mode TX ring keeps handing frames to a0, which
#     refuses each (no carrier; the kick answers EBUSY): A's
#     yip_udp_send_dropped_total{reason="refused"} (`yipctl metrics`) must
#     rise meanwhile, and its AF_XDP tx_packets must not;
#   - unpinned: the kernel evicts the entry at carrier loss
#     (arp_evict_nocarrier), yipd has no next hop and sends on the kernel
#     socket (tx_kernel_fallbacks must rise, tx_packets must not), and the
#     ring carries traffic again once b0 is up.
# With a0 itself down the kick fails with ENETDOWN instead, which stalls the
# ring; that case checks CPU only.
#
# Last (link gone): a0 is deleted under a running A; within 2 s status must
# show no program attached, with a reason (inactive_reason), and A must keep
# answering.
#
# Usage: run-netns-xdp-switch.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?usage: run-netns-xdp-switch.sh <path-to-yipd>}"
YIPD="$(readlink -f "$YIPD")"
SHARD_COUNTS="${SHARD_COUNTS:-1 2}"
IPERF_SECS="${IPERF_SECS:-18}"
LINK_DOWN_CPU_PCT="${LINK_DOWN_CPU_PCT:-20}"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-xdp-switch: needs root"
    exit 0
fi
for tool in ip ping iperf3 python3 timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-xdp-switch: $tool not installed"
        exit 0
    fi
done

NS_A=x564a NS_B=x564b
PORT=4564
TUN=yx564
PID_A="" PID_B="" PID_I="" PID_P="" PID_C=""
TMP="$(mktemp -d)"
FAILED=0
ln -s "$YIPD" "$TMP/yipctl"

stop_daemons() {
    for p in $PID_C $PID_P $PID_I $PID_A $PID_B; do kill "$p" 2>/dev/null || true; done
    for p in $PID_C $PID_P $PID_I $PID_A $PID_B; do wait "$p" 2>/dev/null || true; done
    PID_A="" PID_B="" PID_I="" PID_P="" PID_C=""
}
del_ns() {
    for n in $NS_A $NS_B; do ip netns del "$n" 2>/dev/null || true; done
}
cleanup() {
    stop_daemons
    del_ns
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
    echo "[FAIL] $*"
    FAILED=1
}

# setup <a rx/tx queues> <b rx queues> <b tx queues>
setup() {
    del_ns
    for n in $NS_A $NS_B; do
        ip netns add "$n"
        ip -n "$n" link set lo up
    done
    ip link add a0 netns $NS_A numrxqueues "$1" numtxqueues "$1" \
        type veth peer name b0 netns $NS_B numrxqueues "$2" numtxqueues "$3"
    ip -n $NS_A addr add 10.51.0.1/24 dev a0
    ip -n $NS_B addr add 10.51.0.2/24 dev b0
    ip -n $NS_A link set a0 up
    ip -n $NS_B link set b0 up
}

k() { sed -n "s/^$1=//p" <<<"$2"; }
# conf <private> <public> <ifname> <shards> <peer public> <peer endpoint> <peer pq> <sock> <pq seed>
conf() {
    printf '%s\n' \
        "local_private=$1" "local_public=$2" "local_pq_seed=$9" "listen=0.0.0.0:$PORT" \
        "device=$TUN" "device_kind=tun" "mtu=1380" \
        "driver=xdp" "xdp_ifname=$3" "xdp_mode=generic" "shards=$4" \
        "control_socket=$8" \
        "[peer]" "public_key=$5" "endpoint=$6:$PORT" "pq_public_key=$7"
}

# status <field>: a field of A's `yipctl xdp status --json` (empty if none).
status() {
    ip netns exec $NS_A "$TMP/yipctl" xdp status -c "$TMP/a.sock" --json 2>/dev/null \
        | python3 -c 'import json,sys
v=json.load(sys.stdin).get(sys.argv[1])
print("" if v is None else v)' "$1" 2>/dev/null || true
}

# status_path <field>: a field of the `path` counters in A's
# `yipctl xdp status --json` (empty if none).
status_path() {
    ip netns exec $NS_A "$TMP/yipctl" xdp status -c "$TMP/a.sock" --json 2>/dev/null \
        | python3 -c 'import json,sys
v=json.load(sys.stdin).get("path", {}).get(sys.argv[1])
print("" if v is None else v)' "$1" 2>/dev/null || true
}

# send_drops: A's yip_udp_send_dropped_total{reason="refused"} (empty if not
# found).
send_drops() {
    ip netns exec $NS_A "$TMP/yipctl" metrics -c "$TMP/a.sock" 2>/dev/null \
        | awk '$1 == "yip_udp_send_dropped_total{reason=\"refused\"}" { print $2 }' || true
}

# xdp_set <mode>: A's `yipctl xdp set <mode> --json`; prints the reply.
xdp_set() {
    ip netns exec $NS_A "$TMP/yipctl" xdp set "$1" -c "$TMP/a.sock" --json 2>&1 || true
}

# link_xdp: "<mode> <prog id>" of the program iproute2 shows on a0, in
# its own names ("xdpgeneric", "xdp" for native, "xdpoffload"), or nothing.
# Read from `ip -j link`: the text form puts the mode on the first line and
# the id on a separate `prog/xdp id N` line (iproute2 6.1 to 7.1 alike;
# `/id:N` is `ip addr` only). Several programs at once (mode 4, one per
# attach mode) show as "xdpmulti generic:N,drv:M".
link_xdp() {
    ip -n $NS_A -j link show a0 | python3 -c '
import json, sys
names = {1: "xdp", 2: "xdpgeneric", 3: "xdpoffload", 4: "xdpmulti"}
short = {1: "drv", 2: "generic", 3: "offload"}
x = (json.load(sys.stdin) or [{}])[0].get("xdp")
if not x:
    sys.exit(0)
mode = x.get("mode")
att = x.get("attached") or []
if mode == 4:
    ids = ",".join("%s:%s" % (short.get(a.get("mode"), a.get("mode")),
                              (a.get("prog") or {}).get("id")) for a in att)
else:
    pid = (x.get("prog") or {}).get("id")
    if pid is None and len(att) == 1:
        pid = (att[0].get("prog") or {}).get("id")
    ids = "" if pid is None else str(pid)
print(names.get(mode, "xdp[%s]" % mode), ids)
'
}

# link_raw: what iproute2 prints for a0, for a failed comparison.
link_raw() {
    echo "      ip -d link show a0:"
    ip -n $NS_A -d link show a0 2>&1 | sed 's/^/        /'
    echo "      ip -j link show a0:"
    ip -n $NS_A -j link show a0 2>&1 | sed 's/^/        /'
}

# check_mode <tag> <mode> <ip-link-mode>: status and the link agree.
check_mode() {
    local tag="$1" want="$2" link_mode="$3" got id lm lid
    got="$(status attached_mode)"
    id="$(status prog_id)"
    read -r lm lid <<<"$(link_xdp)"
    if [ "$got" = "$want" ] && [ -n "$id" ] && [ "${lm:-}" = "$link_mode" ] \
        && [ "${lid:-}" = "$id" ]; then
        echo "[PASS] $tag: status says $want, prog id $id; ip link shows $lm id $lid"
    else
        fail "$tag: status says ${got:-?} prog id ${id:-?}; ip link shows ${lm:-nothing} id ${lid:-?} (want $want / $link_mode)"
        link_raw
    fi
    local why
    why="$(status inactive_reason)"
    [ -z "$why" ] || fail "$tag: attached, yet status gives a reason for nothing attached: $why"
    if command -v bpftool >/dev/null 2>&1 && [ -n "$id" ]; then
        if ip netns exec $NS_A bpftool net show dev a0 2>/dev/null | grep -q "id $id"; then
            echo "[PASS] $tag: bpftool shows prog id $id on a0"
        else
            fail "$tag: bpftool does not show prog id $id on a0"
        fi
    fi
    LAST_ID="$id"
}

start_daemons() {
    local shards="$1" ka kb ok=0
    ka="$("$YIPD" --genkey)"
    kb="$("$YIPD" --genkey)"
    conf "$(k private "$ka")" "$(k public "$ka")" a0 "$shards" \
        "$(k public "$kb")" 10.51.0.2 "$(k pq_public "$kb")" "$TMP/a.sock" \
        "$(k local_pq_seed "$ka")" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$shards" \
        "$(k public "$ka")" 10.51.0.1 "$(k pq_public "$ka")" "$TMP/b.sock" \
        "$(k local_pq_seed "$kb")" >"$TMP/b.conf"
    rm -f "$TMP/a.sock" "$TMP/b.sock"
    ip netns exec $NS_A "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
    PID_A=$!
    ip netns exec $NS_B "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 &
    PID_B=$!
    for _ in $(seq 1 50); do
        ip -n $NS_A link show $TUN >/dev/null 2>&1 \
            && ip -n $NS_B link show $TUN >/dev/null 2>&1 && break
        sleep 0.2
    done
    ip -n $NS_A addr add 10.52.0.1/24 dev $TUN && ip -n $NS_A link set $TUN up || true
    ip -n $NS_B addr add 10.52.0.2/24 dev $TUN && ip -n $NS_B link set $TUN up || true
    for _ in $(seq 1 15); do
        if ip netns exec $NS_A ping -c 1 -W 1 10.52.0.2 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    return $((1 - ok))
}

# sample_free <n>: n samples of A's free UMEM chunks, 0.3 s apart, into
# FREE_MIN, FREE_MAX and FREE_N. An unknown count (`null`: a shard's
# sockets have not reported yet) is not a sample.
FREE_MIN="" FREE_MAX="" FREE_N=0
sample_free() {
    local f
    for _ in $(seq 1 "$1"); do
        sleep 0.3
        f="$(status umem_free_chunks)"
        [ -n "$f" ] || continue
        FREE_N=$((FREE_N + 1))
        if [ -z "$FREE_MIN" ] || [ "$f" -lt "$FREE_MIN" ]; then FREE_MIN="$f"; fi
        if [ -z "$FREE_MAX" ] || [ "$f" -gt "$FREE_MAX" ]; then FREE_MAX="$f"; fi
    done
}

# rings_move <tag>: while traffic runs, A's AF_XDP rx and tx counts both
# rise within 1.5 s (status refreshes them once a second).
rings_move() {
    local rx0 tx0 rx1 tx1
    rx0="$(status rx_packets)"
    tx0="$(status tx_packets)"
    sleep 1.5
    rx1="$(status rx_packets)"
    tx1="$(status tx_packets)"
    if [ -n "$rx0" ] && [ -n "$rx1" ] && [ -n "$tx0" ] && [ -n "$tx1" ] \
        && [ "$rx1" -gt "$rx0" ] && [ "$tx1" -gt "$tx0" ]; then
        echo "[PASS] $1: the AF_XDP rings carry traffic (rx +$((rx1 - rx0)), tx +$((tx1 - tx0)))"
    else
        fail "$1: the AF_XDP rings do not carry traffic (rx ${rx0:-?} -> ${rx1:-?}, tx ${tx0:-?} -> ${tx1:-?})"
    fi
}

# ping_report <file> <tag>: the longest gap between replies, the losses, the
# pings sent and when (epoch seconds) the longest gap began
# of a `ping -D` log.
ping_report() {
    python3 - "$1" "$2" <<'EOF'
import re, sys
path, tag = sys.argv[1], sys.argv[2]
ts, sent = [], 0
for line in open(path):
    m = re.match(r"\[(\d+\.\d+)\].*icmp_seq=(\d+)", line)
    if m:
        ts.append(float(m.group(1)))
    m = re.search(r"(\d+) packets transmitted, (\d+) received", line)
    if m:
        sent = int(m.group(1))
gap, at = max(((b - a, a) for a, b in zip(ts, ts[1:])), default=(0.0, 0.0))
print(f"{gap * 1000:.0f} {sent - len(ts)} {sent} {at:.3f}")
EOF
}

run_switch_case() {
    local shards="$1" tag="switch shards=$1"
    echo "--- $tag"
    setup "$shards" "$shards" "$shards"
    if ! start_daemons "$shards"; then
        fail "$tag: no ping across the tunnel within 15 s"
        cat "$TMP/a.log" "$TMP/b.log"
        stop_daemons
        del_ns
        return
    fi
    echo "[PASS] $tag: ping crosses the tunnel"
    check_mode "$tag start" generic xdpgeneric
    local id0="$LAST_ID"
    local total
    total="$(status umem_total_chunks)"

    ip netns exec $NS_B iperf3 -s -1 -B 10.52.0.2 >"$TMP/iperf-s.log" 2>&1 &
    PID_I=$!
    sleep 0.5
    ip netns exec $NS_A iperf3 -c 10.52.0.2 -t "$IPERF_SECS" >"$TMP/iperf-c.log" 2>&1 &
    PID_C=$!
    ip netns exec $NS_A ping -D -i 0.005 -W 1 -w $((IPERF_SECS + 1)) 10.52.0.2 \
        >"$TMP/ping.log" 2>&1 &
    PID_P=$!

    # Free chunks under load: sampled while iperf3 runs.
    FREE_MIN="" FREE_MAX="" FREE_N=0
    sample_free 8
    rings_move "$tag generic"

    local r id1 id2 s1 e1 s2 e2
    sleep 1
    s1="$(date +%s.%N)"
    r="$(xdp_set native)"
    e1="$(date +%s.%N)"
    if grep -q '"ok": *true' <<<"$r"; then
        echo "[PASS] $tag: xdp set native: $(grep -o '"message": *"[^"]*"' <<<"$r")"
    else
        fail "$tag: xdp set native failed: $r"
    fi
    check_mode "$tag native" native xdp
    id1="$LAST_ID"
    rings_move "$tag native"
    sample_free 6

    s2="$(date +%s.%N)"
    r="$(xdp_set generic)"
    e2="$(date +%s.%N)"
    if grep -q '"ok": *true' <<<"$r"; then
        echo "[PASS] $tag: xdp set generic: $(grep -o '"message": *"[^"]*"' <<<"$r")"
    else
        fail "$tag: xdp set generic failed: $r"
    fi
    check_mode "$tag generic again" generic xdpgeneric
    id2="$LAST_ID"
    rings_move "$tag generic again"
    if [ -n "$id0" ] && [ "$id0" != "$id1" ] && [ "$id1" != "$id2" ]; then
        echo "[PASS] $tag: each switch attached a new program ($id0 -> $id1 -> $id2)"
    else
        fail "$tag: prog ids did not change with each switch ($id0 -> $id1 -> $id2)"
    fi

    # Offload is refused and changes nothing.
    r="$(xdp_set offload)"
    if grep -q '"ok": *false' <<<"$r" && grep -q 'not supported by veth' <<<"$r"; then
        echo "[PASS] $tag: xdp set offload is refused for veth"
    else
        fail "$tag: xdp set offload was not refused naming veth: $r"
    fi
    check_mode "$tag after offload" generic xdpgeneric
    [ "$LAST_ID" = "$id2" ] || fail "$tag: the refused offload changed the program ($id2 -> $LAST_ID)"

    if wait "$PID_C"; then
        echo "[PASS] $tag: the iperf3 session survived both switches ($(grep -E 'sender$' "$TMP/iperf-c.log" | tail -n1 | awk '{print $7, $8}'))"
    else
        fail "$tag: the iperf3 session broke"
        cat "$TMP/iperf-c.log"
    fi
    PID_C=""
    wait "$PID_P" 2>/dev/null || true
    PID_P=""
    wait "$PID_I" 2>/dev/null || true
    PID_I=""
    local gap lost sent at
    read -r gap lost sent at <<<"$(ping_report "$TMP/ping.log" "$tag")"
    echo "      $tag: 200/s ping across two switches: longest gap between replies $gap ms, $lost of $sent lost"
    # Where the gap fell, against the two sets (sent .. answered), in ms
    # from the native set being sent; and the load the run had.
    python3 -c 'import sys; s1,e1,s2,e2,at=map(float,sys.argv[1:]); r=lambda t: round((t-s1)*1000); print(f"      timeline (ms): set native {r(s1)}..{r(e1)}, set generic {r(s2)}..{r(e2)}, longest gap from {r(at)}")' \
        "$s1" "$e1" "$s2" "$e2" "$at"
    echo "      load: $(cut -d' ' -f1-3 /proc/loadavg) on $(nproc) CPUs"
    grep "xdp set" "$TMP/a.log" | sed 's/^/      yipd-a: /'
    if [ "${gap:-99999}" -gt 2000 ]; then
        fail "$tag: the tunnel paused for $gap ms"
    fi

    local min="$FREE_MIN" max="$FREE_MAX"
    echo "      $tag: free UMEM chunks under load: $FREE_N samples, min ${min:-?} max ${max:-?} of $total"
    if [ "$FREE_N" -ge 8 ] && [ -n "$total" ] && [ "$min" -gt 0 ] && [ "$min" -lt "$total" ] \
        && [ "$max" -le "$total" ]; then
        echo "[PASS] $tag: free chunks move under load, stay above 0 and within the UMEM"
    else
        fail "$tag: free chunks: $FREE_N samples, min ${min:-?} max ${max:-?} of ${total:-?} (want 8 or more, 0 < min < total, max <= total)"
    fi

    # Two `xdp set` at once: both are answered, one after the other, and
    # status and the link agree on the one served last.
    xdp_set native >"$TMP/set1.json" &
    local p1=$!
    xdp_set generic >"$TMP/set2.json" &
    local p2=$!
    wait "$p1" "$p2" || true
    if grep -q '"ok": *true' "$TMP/set1.json" && grep -q '"ok": *true' "$TMP/set2.json"; then
        echo "[PASS] $tag: two xdp set at once were both answered"
    else
        fail "$tag: two xdp set at once: $(cat "$TMP/set1.json") / $(cat "$TMP/set2.json")"
    fi
    local last
    last="$(status mode)"
    case "$last" in
        native) check_mode "$tag after two sets at once" native xdp ;;
        generic) check_mode "$tag after two sets at once" generic xdpgeneric ;;
        *) fail "$tag: after two sets at once status mode is ${last:-?}" ;;
    esac
    if ip netns exec $NS_A ping -c 3 -i 0.2 -W 1 10.52.0.2 >/dev/null 2>&1; then
        echo "[PASS] $tag: the tunnel carries pings after two sets at once"
    else
        fail "$tag: the tunnel stopped after two sets at once"
    fi

    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    # SIGTERM during an `xdp set` must stop yipd-a through its handler, so
    # it detaches whatever program it has. A yipd the signal killed exits
    # 128+15, and a BPF-link attachment would vanish with it anyway, so the
    # no-program check below alone would not tell.
    local to=native
    [ "$last" = native ] && to=generic
    xdp_set "$to" >"$TMP/set-term.json" &
    local ps=$!
    sleep 0.02
    kill -TERM "$PID_A"
    local st=0
    wait "$PID_A" || st=$?
    PID_A=""
    wait "$ps" || true
    if [ "$st" -lt 128 ]; then
        echo "[PASS] $tag: SIGTERM during xdp set $to stopped yipd-a through its handler (exit $st)"
    else
        fail "$tag: SIGTERM during xdp set $to killed yipd-a (exit $st): no handler installed"
    fi
    echo "      $tag: xdp set $to cut short by SIGTERM answered: $(tr -d '\n' <"$TMP/set-term.json" | head -c 300)"
    stop_daemons
    if [ -n "$(link_xdp)" ]; then
        fail "$tag: an XDP program is still attached to a0 after SIGTERM"
    else
        echo "[PASS] $tag: the XDP program is gone after SIGTERM"
    fi
    del_ns
}

run_rollback_case() {
    local tag="rollback"
    echo "--- $tag"
    # a0: 1 RX queue; b0: 2 TX queues. veth refuses native XDP on a0.
    setup 1 2 2
    if ! start_daemons 1; then
        fail "$tag: no ping across the tunnel within 15 s"
        cat "$TMP/a.log" "$TMP/b.log"
        stop_daemons
        del_ns
        return
    fi
    check_mode "$tag start" generic xdpgeneric
    local id0="$LAST_ID" r
    r="$(xdp_set native)"
    if grep -q '"ok": *false' <<<"$r" && grep -q 'rolled back to xdp_mode=generic' <<<"$r"; then
        echo "[PASS] $tag: xdp set native fails and rolls back: $(grep -o '"error": *"[^"]*"' <<<"$r")"
    else
        fail "$tag: xdp set native did not fail and roll back: $r"
    fi
    check_mode "$tag after" generic xdpgeneric
    [ "$(status mode)" = generic ] || fail "$tag: status mode is $(status mode), not generic"
    if [ -n "$id0" ] && [ "$LAST_ID" != "$id0" ]; then
        echo "[PASS] $tag: the rollback attached a program again ($id0 -> $LAST_ID)"
    fi
    if ip netns exec $NS_A ping -c 3 -i 0.2 -W 1 10.52.0.2 >/dev/null 2>&1; then
        echo "[PASS] $tag: the tunnel still carries pings"
    else
        fail "$tag: the tunnel stopped after the rollback"
    fi
    local rx0 rx1
    rx0="$(status rx_packets)"
    ip netns exec $NS_A ping -f -c 200 -W 1 10.52.0.2 >/dev/null 2>&1 || true
    sleep 1.5
    rx1="$(status rx_packets)"
    if [ $((rx1 - rx0)) -ge 200 ]; then
        echo "[PASS] $tag: the AF_XDP rings carry the traffic again (rx +$((rx1 - rx0)))"
    else
        fail "$tag: the AF_XDP rings did not carry the traffic after the rollback (rx +$((rx1 - rx0)))"
    fi
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
    fi
    stop_daemons
    [ -z "$(link_xdp)" ] || fail "$tag: an XDP program is still attached to a0 after SIGTERM"
    del_ns
}

# cpu_ticks <pid>: user + system CPU time of the process, all threads, in
# clock ticks.
cpu_ticks() {
    awk '{ sub(/^.*\) /, ""); print $12 + $13 }' "/proc/$1/stat"
}

# link_down_once <tag> <netns> <ifname> [pinned|unpinned]: with pings going
# into the tunnel, set <ifname> down for 5 s, measure A's CPU meanwhile, set
# it up again and require the tunnel and the AF_XDP TX ring to carry traffic
# again. "pinned" (b0 down, B's neighbour entry in A permanent): the frames
# a0 refused meanwhile count as failed sends, not under tx_packets.
# "unpinned" (b0 down): the datagrams go on the kernel socket once the
# entry is evicted, not under tx_packets.
link_down_once() {
    local tag="$1" ns="$2" dev="$3" check="${4:-}" hz t0 t1 c0 c1 pct ok=0 tx0 tx1 d0 d1 k0 k1 mac
    hz="$(getconf CLK_TCK)"
    if [ "$check" = pinned ]; then
        mac="$(ip netns exec $NS_B cat /sys/class/net/b0/address)"
        ip -n $NS_A neigh replace 10.51.0.2 lladdr "$mac" dev a0 nud permanent
    fi
    ip netns exec $NS_A ping -i 0.05 -W 1 10.52.0.2 >/dev/null 2>&1 &
    PID_P=$!
    sleep 0.5
    ip -n "$ns" link set "$dev" down
    # Status refreshes the traffic counts once a second: let what was sent
    # before the link went down show first.
    sleep 1.2
    c0="$(cpu_ticks "$PID_A")"
    t0="$(date +%s.%N)"
    tx0="$(status tx_packets)"
    d0="$(send_drops)"
    k0="$(status_path tx_kernel_fallbacks)"
    sleep 5
    c1="$(cpu_ticks "$PID_A")"
    t1="$(date +%s.%N)"
    tx1="$(status tx_packets)"
    d1="$(send_drops)"
    k1="$(status_path tx_kernel_fallbacks)"
    if [ "$check" = unpinned ]; then
        if ip -n $NS_A neigh show 10.51.0.2 dev a0 | grep -qE 'REACHABLE|STALE|DELAY|PROBE|PERMANENT'; then
            echo "[INFO] $tag: the neighbour entry outlived the carrier (arp_evict_nocarrier off?): $(ip -n $NS_A neigh show 10.51.0.2 dev a0)"
        elif [ -n "$k0" ] && [ -n "$k1" ] && [ "$k1" -gt "$k0" ]; then
            echo "[PASS] $tag: with no neighbour the datagrams go on the kernel socket (+$((k1 - k0)))"
        else
            fail "$tag: tx_kernel_fallbacks did not rise while $dev was down (${k0:-?} -> ${k1:-?})"
        fi
    fi
    if [ -n "$check" ]; then
        if [ "$check" = pinned ]; then
            if [ -n "$d0" ] && [ -n "$d1" ] && [ "$d1" -gt "$d0" ]; then
                echo "[PASS] $tag: frames a0 refused count as failed sends (+$((d1 - d0)))"
            else
                fail "$tag: yip_udp_send_dropped_total (refused) did not rise while $dev was down (${d0:-?} -> ${d1:-?})"
            fi
            # Pinned, the next hop stays known: the frames go to the ring
            # and are refused there, none moves to the kernel socket.
            if [ -n "$k0" ] && [ -n "$k1" ] && [ "$k1" -eq "$k0" ]; then
                echo "[PASS] $tag: tx_kernel_fallbacks stayed at $k1 (the frames went to the ring)"
            else
                fail "$tag: tx_kernel_fallbacks moved while $dev was down with the neighbour pinned (${k0:-?} -> ${k1:-?})"
            fi
        fi
        if [ -n "$tx0" ] && [ -n "$tx1" ] && [ "$tx1" -eq "$tx0" ]; then
            echo "[PASS] $tag: tx_packets stayed at $tx1 while nothing could be sent"
        else
            fail "$tag: tx_packets moved while $dev was down (${tx0:-?} -> ${tx1:-?})"
        fi
    fi
    pct="$(python3 -c 'import sys; c0,c1,hz,t0,t1=map(float,sys.argv[1:]); print(int(round((c1-c0)/hz/(t1-t0)*100)))' \
        "$c0" "$c1" "$hz" "$t0" "$t1")"
    if [ "$pct" -lt "$LINK_DOWN_CPU_PCT" ]; then
        echo "[PASS] $tag: A used ${pct}% of one core while $dev was down"
    else
        fail "$tag: A used ${pct}% of one core while $dev was down (limit ${LINK_DOWN_CPU_PCT}%)"
    fi
    ip -n "$ns" link set "$dev" up
    if [ "$check" = pinned ]; then
        ip -n $NS_A neigh del 10.51.0.2 dev a0 2>/dev/null || true
    fi
    kill "$PID_P" 2>/dev/null || true
    wait "$PID_P" 2>/dev/null || true
    PID_P=""
    for _ in $(seq 1 10); do
        if ip netns exec $NS_A ping -c 1 -W 1 10.52.0.2 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    if [ "$ok" -eq 1 ]; then
        echo "[PASS] $tag: pings cross the tunnel again once $dev is up"
    else
        fail "$tag: no ping across the tunnel within 10 s of $dev coming back"
    fi
    tx0="$(status tx_packets)"
    ip netns exec $NS_A ping -f -c 200 -W 1 10.52.0.2 >/dev/null 2>&1 || true
    sleep 1.5
    tx1="$(status tx_packets)"
    if [ -n "$tx0" ] && [ -n "$tx1" ] && [ "$tx1" -gt "$tx0" ]; then
        echo "[PASS] $tag: the AF_XDP TX ring sends again (tx +$((tx1 - tx0)))"
    else
        fail "$tag: the AF_XDP TX ring does not send after $dev came back (tx ${tx0:-?} -> ${tx1:-?})"
    fi
}

# The link under a running yipd goes down and comes back, in <mode>.
run_link_down_case() {
    local mode="$1" tag="link down ($1)" r
    echo "--- $tag"
    setup 1 1 1
    if ! start_daemons 1; then
        fail "$tag: no ping across the tunnel within 15 s"
        cat "$TMP/a.log" "$TMP/b.log"
        stop_daemons
        del_ns
        return
    fi
    if [ "$mode" = native ]; then
        r="$(xdp_set native)"
        grep -q '"ok": *true' <<<"$r" || fail "$tag: xdp set native failed: $r"
        check_mode "$tag start" native xdp
    else
        check_mode "$tag start" generic xdpgeneric
    fi
    link_down_once "$tag, a0 down" $NS_A a0
    link_down_once "$tag, carrier off (b0 down), neighbour pinned" $NS_B b0 pinned
    link_down_once "$tag, carrier off (b0 down), neighbour not pinned" $NS_B b0 unpinned
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
    fi
    stop_daemons
    del_ns
}

# The interface goes away under a running yipd: status must stop showing
# the program within 2 s (it checks once a second), and yipd must keep
# answering.
run_link_gone_case() {
    local tag="link gone"
    echo "--- $tag"
    setup 1 1 1
    if ! start_daemons 1; then
        fail "$tag: no ping across the tunnel within 15 s"
        cat "$TMP/a.log" "$TMP/b.log"
        stop_daemons
        del_ns
        return
    fi
    check_mode "$tag start" generic xdpgeneric
    ip -n $NS_A link del a0
    sleep 2.5
    local am pid
    am="$(status attached_mode)"
    pid="$(status prog_id)"
    if [ "$am" = none ] && [ -z "$pid" ]; then
        echo "[PASS] $tag: status shows no program once a0 is gone"
    else
        fail "$tag: a0 is gone but status shows attached_mode ${am:-?} prog id ${pid:-none}"
    fi
    local why
    why="$(status inactive_reason)"
    if [ -n "$why" ]; then
        echo "[PASS] $tag: status says why: $why"
    else
        fail "$tag: status shows nothing attached without a reason (inactive_reason)"
    fi
    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
    fi
    stop_daemons
    del_ns
}

for s in $SHARD_COUNTS; do
    run_switch_case "$s"
done
run_rollback_case
run_link_down_case generic
run_link_down_case native
run_link_gone_case

if [ "$FAILED" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
