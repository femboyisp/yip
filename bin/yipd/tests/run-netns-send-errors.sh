#!/usr/bin/env bash
# yipd keeps running when the network goes away, and the tunnel works again
# when it is back.
# Usage: run-netns-send-errors.sh <path-to-yipd-binary>
# Needs root, iproute2 and ping; prints "SKIP run-netns-send-errors: ..."
# and exits 0 without them.
#
# Topology: A --10.239.1.0/24-- B, one veth pair. For each data path
# (pipeline=off, which is not the default: that is pipeline=auto; pipeline=on,
# 2 shards, io_uring) A pings B through the tunnel without a pause while A
#   1. loses its route to B for 4 s (sends fail with ENETUNREACH), over a
#      rekey, then
#   2. loses its address for 2 s (the socket is bound to it, so sends fail
#      with EINVAL).
# After each, with the network back:
#   - A is still the process that was started;
#   - a ping through the tunnel gets an answer within 10 s.
# And at the end:
#   - A logged the dropped datagrams, in a few lines rather than one each;
#   - each run used the data path it is named after (threads, io_uring fd).
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
skip() { echo "SKIP run-netns-send-errors: $*"; exit 0; }
[ "$(id -u)" -eq 0 ] || skip "needs root"
for t in ip ping; do
    command -v "$t" >/dev/null 2>&1 || skip "needs $t"
done
TMP="$(mktemp -d /tmp/yipd-netns-send-errors.XXXXXX)"
NS_A=yipseA; NS_B=yipseB
A_IP=10.239.1.1; B_IP=10.239.1.2
TA=10.240.0.1; TB=10.240.0.2
PIDS=()
FAILED=0

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.2
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    for p in "${PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
    PIDS=()
    for n in "$NS_A" "$NS_B"; do ip netns del "$n" 2>/dev/null || true; done
}
trap 'cleanup; rm -rf "$TMP"' EXIT

pass() { echo "[PASS] $*"; }
fail() {
    echo "[FAIL] $*"; FAILED=1
    for side in A B; do
        tail -n 15 "$TMP/yip$side.log" 2>/dev/null | sed "s/^/  yip$side: /" || true
    done
}

KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"
g() { echo "$1" | grep "^$2=" | cut -d= -f2; }
conf() { # self peer listen endpoint (unused: initiate= is refused) extra-line
    cat <<EOF
local_private=$(g "$1" private)
local_public=$(g "$1" public)
local_pq_seed=$(g "$1" local_pq_seed)
peer_public=$(g "$2" public)
pq_public_key=$(g "$2" pq_public)
listen=$3:443
peer_endpoint=$4:443
device=yip0
$6
EOF
}

# answered <seconds>: a ping A->B through the tunnel gets an answer in time.
answered() {
    local end=$((SECONDS + $1))
    while [ "$SECONDS" -lt "$end" ]; do
        ip netns exec "$NS_A" ping -c 1 -W 1 "$TB" >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    return 1
}
alive() { # <pid>: still running, and not a zombie
    [ -r "/proc/$1/stat" ] && [ "$(sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f1)" != Z ]
}
# back <mode> <pid> <what was lost>
back() {
    if ! alive "$2"; then
        fail "$1: yipd stopped after losing its $3"
        return 1
    fi
    pass "$1: yipd still runs after losing its $3"
    if answered 10; then
        pass "$1: the tunnel works again"
    else
        fail "$1: no answer through the tunnel within 10 s"
        return 1
    fi
}

run_mode() { # <config line of the data path>
    local mode="$1" a_pid lines threads proof
    echo "== $mode"
    cleanup
    conf "$KA" "$KB" "$A_IP" "$B_IP" true "$mode" > "$TMP/a.conf"
    conf "$KB" "$KA" "$B_IP" "$A_IP" false "$mode" > "$TMP/b.conf"
    for n in "$NS_A" "$NS_B"; do ip netns add "$n"; ip -n "$n" link set lo up; done
    ip link add yipsea netns "$NS_A" type veth peer name yipseb netns "$NS_B"
    ip -n "$NS_A" addr add "$A_IP/24" dev yipsea; ip -n "$NS_A" link set yipsea up
    ip -n "$NS_B" addr add "$B_IP/24" dev yipseb; ip -n "$NS_B" link set yipseb up
    # A rekey every 2 s, so that one falls into the outage. `exec` keeps the
    # daemon's own pid.
    (exec ip netns exec "$NS_A" env YIP_REKEY_INTERVAL_MS=2000 "$YIPD" "$TMP/a.conf") \
        >"$TMP/yipA.log" 2>&1 & a_pid=$!; PIDS+=("$a_pid")
    (exec ip netns exec "$NS_B" env YIP_REKEY_INTERVAL_MS=2000 "$YIPD" "$TMP/b.conf") \
        >"$TMP/yipB.log" 2>&1 & PIDS+=($!)
    for _ in $(seq 1 100); do
        ip -n "$NS_A" link show yip0 >/dev/null 2>&1 && ip -n "$NS_B" link show yip0 >/dev/null 2>&1 && break
        sleep 0.1
    done
    ip -n "$NS_A" addr add "$TA/24" dev yip0; ip -n "$NS_B" addr add "$TB/24" dev yip0
    ip -n "$NS_A" link set yip0 up; ip -n "$NS_B" link set yip0 up
    if ! answered 10; then fail "$mode: the tunnel did not come up"; return; fi
    pass "$mode: the tunnel is up"
    # Traffic all through the outages: 100 packets/s, most of them large.
    ip netns exec "$NS_A" ping -q -i 0.01 -s 1300 "$TB" >/dev/null 2>&1 & PIDS+=($!)
    sleep 0.5

    ip -n "$NS_A" route del 10.239.1.0/24 dev yipsea
    sleep 4
    ip -n "$NS_A" route add 10.239.1.0/24 dev yipsea src "$A_IP"
    back "$mode" "$a_pid" route || return 0

    ip -n "$NS_A" addr del "$A_IP/24" dev yipsea
    # The route through another address, so that the lost one is what fails.
    ip -n "$NS_A" addr add 10.239.1.3/24 dev yipsea
    sleep 2
    ip -n "$NS_A" addr del 10.239.1.3/24 dev yipsea
    ip -n "$NS_A" addr add "$A_IP/24" dev yipsea
    back "$mode" "$a_pid" address || return 0

    # At most one line per error every 10 s; hundreds of sends failed.
    lines="$(grep -c "not sent and dropped" "$TMP/yipA.log" || true)"
    if [ "$lines" -ge 1 ] && [ "$lines" -le 8 ]; then
        pass "$mode: $lines log line(s) for the dropped datagrams"
    else
        fail "$mode: $lines log lines for the dropped datagrams"
    fi
    # The run is about the data path it is named after.
    threads="$(cat /proc/"$a_pid"/task/*/comm)"
    case "$mode" in
        pipeline=on) proof="$(grep -c '^yip-udp-tx$' <<<"$threads" || true)" ;;
        shards=2) proof="$(( $(grep -c '^yipd-shard-' <<<"$threads" || true) / 2 ))" ;;
        *) proof="$(( $(grep -c '^yip-udp-tx$\|^yipd-shard-' <<<"$threads" || true) == 0 ))" ;;
    esac
    if [ "$proof" -eq 1 ]; then
        pass "$mode: that data path is the one running"
    else
        fail "$mode: yipd runs another data path: $(tr '\n' ' ' <<<"$threads")"
    fi
    if [ "$mode" = driver=uring ]; then
        if grep -q "falling back" "$TMP/yipA.log" ||
            ! find "/proc/$a_pid/fd" -lname '*io_uring*' | grep -q .; then
            fail "uring: yipd left io_uring"
        else
            pass "uring: yipd still uses io_uring"
        fi
    fi
}

run_mode pipeline=off
run_mode pipeline=on
run_mode shards=2
run_mode driver=uring

if [ "$FAILED" -ne 0 ]; then echo "[FAIL] run-netns-send-errors"; exit 1; fi
echo "[PASS] run-netns-send-errors"
