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
# - under the iperf3 load, A's free UMEM chunks (`umem_free_chunks`) drop
#   below the total at least once, and never exceed it;
# - offload is refused, naming the driver (veth), and nothing changes;
# - SIGTERM stops A through its handler (not by killing it), and after the
#   daemons stop no XDP program is left on a0.
#
# Then (rollback): a0 has 1 RX queue and its peer b0 has 2 TX queues, which
# veth refuses native XDP for ("XDP expects number of rx queues not less than
# peer tx queues"). `xdp set native` must fail, roll back to generic and say
# so; status, `ip link` and the tunnel stay as they were in generic mode.
#
# Usage: run-netns-xdp-switch.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?usage: run-netns-xdp-switch.sh <path-to-yipd>}"
YIPD="$(readlink -f "$YIPD")"
SHARD_COUNTS="${SHARD_COUNTS:-1 2}"
IPERF_SECS="${IPERF_SECS:-14}"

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
# conf <private> <public> <ifname> <shards> <peer public> <peer endpoint> <peer pq> <sock>
conf() {
    printf '%s\n' \
        "local_private=$1" "local_public=$2" "listen=0.0.0.0:$PORT" \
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
        "$(k public "$kb")" 10.51.0.2 "$(k pq_public "$kb")" "$TMP/a.sock" >"$TMP/a.conf"
    conf "$(k private "$kb")" "$(k public "$kb")" b0 "$shards" \
        "$(k public "$ka")" 10.51.0.1 "$(k pq_public "$ka")" "$TMP/b.sock" >"$TMP/b.conf"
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

# ping_report <file> <tag>: the longest gap between replies and the losses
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
gap = max((b - a for a, b in zip(ts, ts[1:])), default=0.0)
print(f"{gap * 1000:.0f} {sent - len(ts)} {sent}")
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
    local min="" max="" f
    for _ in $(seq 1 8); do
        sleep 0.3
        f="$(status umem_free_chunks)"
        [ -n "$f" ] || continue
        if [ -z "$min" ] || [ "$f" -lt "$min" ]; then min="$f"; fi
        if [ -z "$max" ] || [ "$f" -gt "$max" ]; then max="$f"; fi
    done

    local r id1 id2
    sleep 1
    r="$(xdp_set native)"
    if grep -q '"ok": *true' <<<"$r"; then
        echo "[PASS] $tag: xdp set native: $(grep -o '"message": *"[^"]*"' <<<"$r")"
    else
        fail "$tag: xdp set native failed: $r"
    fi
    check_mode "$tag native" native xdp
    id1="$LAST_ID"

    for _ in $(seq 1 6); do
        sleep 0.3
        f="$(status umem_free_chunks)"
        [ -n "$f" ] || continue
        if [ -z "$min" ] || [ "$f" -lt "$min" ]; then min="$f"; fi
        if [ -z "$max" ] || [ "$f" -gt "$max" ]; then max="$f"; fi
    done

    sleep 1
    r="$(xdp_set generic)"
    if grep -q '"ok": *true' <<<"$r"; then
        echo "[PASS] $tag: xdp set generic: $(grep -o '"message": *"[^"]*"' <<<"$r")"
    else
        fail "$tag: xdp set generic failed: $r"
    fi
    check_mode "$tag generic again" generic xdpgeneric
    id2="$LAST_ID"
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
    local gap lost sent
    read -r gap lost sent <<<"$(ping_report "$TMP/ping.log" "$tag")"
    echo "      $tag: 200/s ping across two switches: longest gap between replies $gap ms, $lost of $sent lost"
    grep "xdp set" "$TMP/a.log" | sed 's/^/      yipd-a: /'
    if [ "${gap:-99999}" -gt 2000 ]; then
        fail "$tag: the tunnel paused for $gap ms"
    fi

    echo "      $tag: free UMEM chunks under load: min $min max $max of $total"
    if [ -n "$min" ] && [ -n "$total" ] && [ "$min" -lt "$total" ] && [ "$max" -le "$total" ]; then
        echo "[PASS] $tag: free chunks move under load and stay within the UMEM"
    else
        fail "$tag: free chunks did not move under load (min ${min:-?} max ${max:-?} of ${total:-?})"
    fi

    if [ "$FAILED" -ne 0 ]; then
        echo "--- yipd-a log"; cat "$TMP/a.log"
        echo "--- yipd-b log"; cat "$TMP/b.log"
    fi
    # SIGTERM must stop yipd-a through its handler, which the switch keeps
    # installed, so it detaches the program itself. A yipd the signal
    # killed exits 128+15, and a BPF-link attachment would vanish with it
    # anyway, so the check below alone would not tell.
    kill -TERM "$PID_A"
    local st=0
    wait "$PID_A" || st=$?
    PID_A=""
    if [ "$st" -lt 128 ]; then
        echo "[PASS] $tag: yipd-a stopped on SIGTERM through its handler (exit $st)"
    else
        fail "$tag: SIGTERM killed yipd-a (exit $st): no SIGTERM handler was installed"
    fi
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

for s in $SHARD_COUNTS; do
    run_switch_case "$s"
done
run_rollback_case

if [ "$FAILED" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
