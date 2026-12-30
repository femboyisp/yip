#!/usr/bin/env bash
# End-to-end bit error rate test (#557) between two yipd nodes in netns.
# Usage: run-netns-bert.sh <path-to-yipd-binary>
#
# Two namespaces joined by a veth pair, a yipd in each. yipA allows tests
# (bert_allow=true); yipB keeps the default (refuse). yipB then runs
# `yipd bert` towards yipA with netem on yipB's veth egress, so only the
# B->A direction (the test stream) is shaped:
#
#   1. yipA asks yipB: refused (default deny), nothing measured.
#   2. clean path: no bit errors, no loss.
#   3. netem `corrupt 5%`: the measured bit errors must match the expected
#      count within a 99.9% interval, every errored packet must carry exactly
#      one errored bit (netem flips one bit per corrupted packet), and almost
#      nothing may be lost.
#   4. netem `loss 5%` (the same packet error rate as 3, as drops): about 5%
#      lost and not one bit error.
#
# Expected BER under `corrupt p`: netem flips one random bit of the frame as
# it sits on the veth qdisc (Ethernet header included), so a corrupted
# packet's bit lands in the tested bits with probability P/F, where P is the
# bytes tested and F the frame length, and the BER is
# p * (P/F) / (8 P) = p / (8 F). With udp0 the whole 1200-byte UDP payload
# is tested (both 24-byte header copies included), and
# F = 14 + 20 + 8 + 1200 = 1242 bytes.
#
# Prints a one-line summary per case, never addresses or keys.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-bert: needs root"
    exit 0
fi
for tool in ip tc python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-bert: $tool not found"
        exit 0
    fi
done

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-bert.XXXXXX)"
NS_A="yipBertA"
NS_B="yipBertB"
VETH_A="vbertA"
VETH_B="vbertB"
VETH_A_IP="10.57.0.1"
VETH_B_IP="10.57.0.2"
PORT="51820"
TUN_DEV="yip0"
CTL_A="$TMPDIR_TEST/a.sock"
CTL_B="$TMPDIR_TEST/b.sock"
LOG_A="$TMPDIR_TEST/yipA.log"
LOG_B="$TMPDIR_TEST/yipB.log"
PAYLOAD=1200
FRAME=$((14 + 20 + 8 + PAYLOAD))
RATE_KBPS=8000
DURATION=15
PID_A=""
PID_B=""
FAILED=0

cleanup() {
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    sleep 0.2
    [ -n "$PID_A" ] && kill -9 "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill -9 "$PID_B" 2>/dev/null || true
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip link del "$VETH_A" 2>/dev/null || true
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

dump_logs() {
    echo "=== yipA log ==="; cat "$LOG_A" || true
    echo "=== yipB log ==="; cat "$LOG_B" || true
}

key() { echo "$1" | grep "^$2=" | cut -d= -f2; }
GEN_A="$("$YIPD" --genkey)"
GEN_B="$("$YIPD" --genkey)"
PUB_A="$(key "$GEN_A" public)"
PUB_B="$(key "$GEN_B" public)"

cat > "$TMPDIR_TEST/a.conf" <<EOF
local_private=$(key "$GEN_A" private)
local_public=${PUB_A}
local_pq_seed=$(key "$GEN_A" local_pq_seed)
peer_public=${PUB_B}
pq_public_key=$(key "$GEN_B" pq_public)
listen=${VETH_A_IP}:${PORT}
peer_endpoint=${VETH_B_IP}:${PORT}
device=${TUN_DEV}
control_socket=${CTL_A}
bert_allow=true
bert_max_rate_kbps=${RATE_KBPS}
bert_max_duration_secs=${DURATION}
EOF
cat > "$TMPDIR_TEST/b.conf" <<EOF
local_private=$(key "$GEN_B" private)
local_public=${PUB_B}
local_pq_seed=$(key "$GEN_B" local_pq_seed)
peer_public=${PUB_A}
pq_public_key=$(key "$GEN_A" pq_public)
listen=${VETH_B_IP}:${PORT}
peer_endpoint=${VETH_A_IP}:${PORT}
device=${TUN_DEV}
control_socket=${CTL_B}
EOF

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$VETH_A" type veth peer name "$VETH_B"
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"
ip netns exec "$NS_A" ip addr add "${VETH_A_IP}/24" dev "$VETH_A"
ip netns exec "$NS_B" ip addr add "${VETH_B_IP}/24" dev "$VETH_B"
for ns in "$NS_A" "$NS_B"; do
    ip netns exec "$ns" ip link set lo up
done
ip netns exec "$NS_A" ip link set "$VETH_A" up
ip netns exec "$NS_B" ip link set "$VETH_B" up

ip netns exec "$NS_A" "$YIPD" "$TMPDIR_TEST/a.conf" >"$LOG_A" 2>&1 </dev/null &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$TMPDIR_TEST/b.conf" >"$LOG_B" 2>&1 </dev/null &
PID_B=$!

# The session is up once both TUN devices exist (yipd creates them after
# the handshake).
for _ in $(seq 1 120); do
    if ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 \
        && ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "$PID_A" 2>/dev/null || ! kill -0 "$PID_B" 2>/dev/null; then
        echo "[FAIL] a yipd exited during start-up"; dump_logs; exit 1
    fi
    sleep 0.25
done
if ! ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1; then
    echo "[FAIL] no session after 30s"; dump_logs; exit 1
fi

# Bring up overlay addresses and trigger the lazy Noise-IK handshake.
ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
ip netns exec "$NS_A" ip -6 addr replace "${ADDR_A}/128" dev "$TUN_DEV"
ip netns exec "$NS_A" ip link set "$TUN_DEV" up
ip netns exec "$NS_A" ip -6 route replace fd00::/8 dev "$TUN_DEV"
ip netns exec "$NS_B" ip -6 addr replace "${ADDR_B}/128" dev "$TUN_DEV"
ip netns exec "$NS_B" ip link set "$TUN_DEV" up
ip netns exec "$NS_B" ip -6 route replace fd00::/8 dev "$TUN_DEV"
if ! ip netns exec "$NS_B" ping -6 -c 5 -i 0.5 -W 2 "$ADDR_A" >/dev/null 2>&1; then
    echo "[FAIL] tunnel did not establish on initial ping"; dump_logs; exit 1
fi

# bert <ns> <ctl> <peer> <out.json> [args...]: run a test, JSON to <out>.
# Retries while the session is still coming up.
bert() {
    local ns="$1" ctl="$2" peer="$3" out="$4" rc=0
    shift 4
    for _ in 1 2 3 4 5; do
        rc=0
        ip netns exec "$ns" "$YIPD" bert "$peer" --control "$ctl" --json "$@" \
            >"$out" 2>"$out.err" </dev/null || rc=$?
        if grep -q "no established session" "$out.err" "$out" 2>/dev/null; then
            sleep 1
            continue
        fi
        break
    done
    return "$rc"
}

# counts <json>: "<bits_tested> <bit_errors> <packets_lost>" of a report.
counts() {
    python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["bert"]["report"]
print(r["bits_tested"], r["bit_errors"], r["packets_lost"])
PY
}

shape() {
    ip netns exec "$NS_B" tc qdisc del dev "$VETH_B" root 2>/dev/null || true
    if [ -n "$1" ]; then
        # shellcheck disable=SC2086 # netem argument list
        ip netns exec "$NS_B" tc qdisc add dev "$VETH_B" root netem $1
    fi
}

fail() {
    echo "[FAIL] $*"
    FAILED=1
}

# ── 1. default deny ─────────────────────────────────────────────────────────
OUT="$TMPDIR_TEST/deny.json"
if bert "$NS_A" "$CTL_A" "$PUB_B" "$OUT" --duration 2; then
    fail "deny: yipB (bert_allow unset) accepted a test"
elif ! grep -q "bert_allow" "$OUT" "$OUT.err"; then
    fail "deny: refused, but not for bert_allow: $(cat "$OUT.err")"
else
    echo "[PASS] deny: a node without bert_allow refuses"
fi

common=(--rate "$RATE_KBPS" --duration "$DURATION" --size "$PAYLOAD" --pattern prbs31)

# ── 2. clean ────────────────────────────────────────────────────────────────
shape ""
OUT="$TMPDIR_TEST/clean.json"
if bert "$NS_B" "$CTL_B" "$PUB_A" "$OUT" "${common[@]}"; then
    read -r bits errs lost <<<"$(counts "$OUT")"
    echo "[info] clean: bits=$bits errors=$errs lost=$lost"
    if [ "$bits" -le 0 ] || [ "$errs" -ne 0 ] || [ "$lost" -gt 5 ]; then
        fail "clean path measured errors or loss"
    else
        echo "[PASS] clean path: no bit errors"
    fi
else
    fail "clean test did not complete: $(cat "$OUT.err")"
fi
sleep 6 # the receiver's cooldown

# ── 3. corrupt 5% ───────────────────────────────────────────────────────────
P_CORRUPT=0.05
shape "corrupt 5%"
OUT="$TMPDIR_TEST/corrupt.json"
if bert "$NS_B" "$CTL_B" "$PUB_A" "$OUT" "${common[@]}"; then
    verdict="$(python3 - "$OUT" "$P_CORRUPT" "$FRAME" <<'PY'
import json, math, sys
r = json.load(open(sys.argv[1]))["bert"]["report"]
p, frame = float(sys.argv[2]), int(sys.argv[3])
expected_ber = p / (8 * frame)
lam = expected_ber * r["bits_tested"]
e = r["bit_errors"]
# 99.9% two-sided, normal approximation to the Poisson count (lam >> 100).
tol = 3.29 * math.sqrt(lam) + 1
h = r["errors_per_packet"]
sent = r["packets_sent"] or 0
ok = (
    lam > 100
    and abs(e - lam) <= tol
    and h["one"] == r["packets_errored"]
    and h["two_to_seven"] == h["eight_to_63"] == h["sixty_four_plus"] == 0
    and sent > 0
    and r["packets_lost"] <= 0.01 * sent
)
print(("PASS" if ok else "FAIL") +
      f" measured BER {r['ber']:.3e} (95% {r['ber_lower_95']:.2e}..{r['ber_upper_95']:.2e}),"
      f" expected {expected_ber:.3e}; errors {e} vs {lam:.0f} +- {tol:.0f};"
      f" errored {r['packets_errored']} (1-bit {h['one']}), header-errored {r['packets_header_errored']},"
      f" lost {r['packets_lost']} of {sent}")
PY
)"
    echo "[info] corrupt 5%: ${verdict#* }"
    case "$verdict" in
        PASS*) echo "[PASS] corrupt 5%: measured BER matches netem's" ;;
        *) fail "corrupt 5%: measured BER outside tolerance" ;;
    esac
else
    fail "corrupt test did not complete: $(cat "$OUT.err")"
fi
sleep 6

# ── 4. loss 5% ──────────────────────────────────────────────────────────────
shape "loss 5%"
OUT="$TMPDIR_TEST/loss.json"
if bert "$NS_B" "$CTL_B" "$PUB_A" "$OUT" "${common[@]}"; then
    verdict="$(python3 - "$OUT" <<'PY'
import json, math, sys
r = json.load(open(sys.argv[1]))["bert"]["report"]
sent = r["packets_sent"] or 0
exp = 0.05 * sent
tol = 3.29 * math.sqrt(exp * 0.95) + 1
ok = sent > 0 and r["bit_errors"] == 0 and r["packets_errored"] == 0 and abs(r["packets_lost"] - exp) <= tol
print(("PASS" if ok else "FAIL") +
      f" lost {r['packets_lost']} of {sent} (expected {exp:.0f} +- {tol:.0f}), bit errors {r['bit_errors']}")
PY
)"
    echo "[info] loss 5%: ${verdict#* }"
    case "$verdict" in
        PASS*) echo "[PASS] loss 5%: drops are loss, not bit errors" ;;
        *) fail "loss 5%: wrong loss or bit errors from drops" ;;
    esac
else
    fail "loss test did not complete: $(cat "$OUT.err")"
fi
shape ""

if [ "$FAILED" -ne 0 ]; then
    dump_logs
    exit 1
fi
echo "[PASS] run-netns-bert"
