#!/usr/bin/env bash
# run-arq-integrity.sh — End-to-end ARQ integrity test.
#
# Proves that reactive ARQ fires and hides link loss from an inner TCP flow:
#
#   1. Set up two yipd in separate netns over a veth pair (no loss yet).
#   2. Complete the Noise handshake and confirm baseline connectivity on a
#      CLEAN link (loss during handshake breaks establishment).
#   3. THEN apply tc netem loss 5% delay 5ms on both veth ends.
#   4. Push a TCP stream through the tunnel. Large TCP flows are Bulk, the class
#      with ARQ (large UDP flows are not).
#   5. Assert every byte arrived intact.
#   6. Assert the sending daemon counted retransmissions (yip_arq_retransmits_total).
#      The sender is paced, so loss is the link's and not a full TUN queue.
#   7. Assert the inner TCP retransmitted far less than the link lost.
#
# Usage: run-arq-integrity.sh [<path-to-yipd>]
#
# Skips cleanly (exit 0) if required tools are missing.
set -euo pipefail

# ── tool checks ───────────────────────────────────────────────────────────────
for tool in ip tc python3 awk grep; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[SKIP] run-arq-integrity: required tool '$tool' not found"
        exit 0
    fi
done

# ── binary ────────────────────────────────────────────────────────────────────
if [ $# -ge 1 ] && [ -n "${1:-}" ]; then
    YIPD="$1"
else
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
    echo "[build] running cargo build --release -p yipd --quiet in $WORKSPACE_ROOT"
    cargo build --release -p yipd --quiet --manifest-path "$WORKSPACE_ROOT/Cargo.toml"
    YIPD="$WORKSPACE_ROOT/target/release/yipd"
fi

if [ ! -x "$YIPD" ]; then
    echo "[SKIP] run-arq-integrity: yipd binary not found or not executable: $YIPD"
    exit 0
fi

# ── parameters ────────────────────────────────────────────────────────────────
MIB="${MIB:-32}"
LOSS_PCT="${LOSS_PCT:-5}"
PACE_MBIT="${PACE_MBIT:-100}"
# Inner TCP retransmissions as a share of segments sent. Without ARQ this would
# be about LOSS_PCT.
MAX_TCP_RETRANS_PCT="0.5"

# ── netns / veth names ────────────────────────────────────────────────────────
NS_A="arqA"
NS_B="arqB"
VETH_A="arqvA"
VETH_B="arqvB"
VETH_A_IP="10.50.0.1"
VETH_B_IP="10.50.0.2"
TUN_A_IP="10.51.0.1"
TUN_B_IP="10.51.0.2"
PORT_A="51860"
PORT_B="51861"
TUN_DEV="yip0"

TMPDIR_TEST="$(mktemp -d /tmp/yip-arq-integrity.XXXXXX)"
PID_A=""
PID_B=""

# ── cleanup ───────────────────────────────────────────────────────────────────
cleanup() {
    echo "[cleanup] killing daemons and removing namespaces"
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    sleep 0.2
    [ -n "$PID_A" ] && kill -9 "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill -9 "$PID_B" 2>/dev/null || true
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

# ── 1. generate keypairs ──────────────────────────────────────────────────────
echo "[setup] generating keypairs"
GENKEY_A="$("$YIPD" --genkey)"
GENKEY_B="$("$YIPD" --genkey)"
PRIV_A="$(echo "$GENKEY_A" | grep '^private=' | cut -d= -f2)"
PQ_SEED_A="$(echo "$GENKEY_A" | grep '^local_pq_seed=' | cut -d= -f2)"
PUB_A="$(echo "$GENKEY_A" | grep '^public=' | cut -d= -f2)"
PQ_PUB_A="$(echo "$GENKEY_A" | grep '^pq_public=' | cut -d= -f2)"
PRIV_B="$(echo "$GENKEY_B" | grep '^private=' | cut -d= -f2)"
PQ_SEED_B="$(echo "$GENKEY_B" | grep '^local_pq_seed=' | cut -d= -f2)"
PUB_B="$(echo "$GENKEY_B" | grep '^public=' | cut -d= -f2)"
PQ_PUB_B="$(echo "$GENKEY_B" | grep '^pq_public=' | cut -d= -f2)"

# ── 2. write config files ─────────────────────────────────────────────────────
CFG_A="$TMPDIR_TEST/arqA.conf"
CFG_B="$TMPDIR_TEST/arqB.conf"
cat > "$CFG_A" <<EOF
local_private=${PRIV_A}
local_pq_seed=${PQ_SEED_A}
local_public=${PUB_A}
peer_public=${PUB_B}
pq_public_key=${PQ_PUB_B}
listen=${VETH_A_IP}:${PORT_A}
peer_endpoint=${VETH_B_IP}:${PORT_B}
device=${TUN_DEV}
EOF
cat > "$CFG_B" <<EOF
local_private=${PRIV_B}
local_pq_seed=${PQ_SEED_B}
local_public=${PUB_B}
peer_public=${PUB_A}
pq_public_key=${PQ_PUB_A}
listen=${VETH_B_IP}:${PORT_B}
peer_endpoint=${VETH_A_IP}:${PORT_A}
device=${TUN_DEV}
metrics_listen=127.0.0.1:9184
EOF

# Extra config lines for both peers (`\n` separates lines), e.g.
# YIP_EXTRA_CONFIG='pipeline = on'.
if [ -n "${YIP_EXTRA_CONFIG:-}" ]; then
    printf '%b\n' "$YIP_EXTRA_CONFIG" >> "$CFG_A"
    printf '%b\n' "$YIP_EXTRA_CONFIG" >> "$CFG_B"
fi

# ── 3. create namespaces and veth pair (NO loss yet) ─────────────────────────
echo "[setup] creating network namespaces"
ip netns add "$NS_A"
ip netns add "$NS_B"

echo "[setup] creating veth pair"
ip link add "$VETH_A" type veth peer name "$VETH_B"
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"

ip netns exec "$NS_A" ip addr add "${VETH_A_IP}/24" dev "$VETH_A"
ip netns exec "$NS_A" ip link set "$VETH_A" up
ip netns exec "$NS_A" ip link set lo up

ip netns exec "$NS_B" ip addr add "${VETH_B_IP}/24" dev "$VETH_B"
ip netns exec "$NS_B" ip link set "$VETH_B" up
ip netns exec "$NS_B" ip link set lo up

# ── 4. start daemons on CLEAN link ───────────────────────────────────────────
LOG_A="$TMPDIR_TEST/arqA.log"
LOG_B="$TMPDIR_TEST/arqB.log"

echo "[start] starting arqA (responder)"
ip netns exec "$NS_A" "$YIPD" "$CFG_A" >"$LOG_A" 2>&1 &
PID_A=$!

echo "[start] starting arqB (initiator)"
ip netns exec "$NS_B" "$YIPD" "$CFG_B" >"$LOG_B" 2>&1 &
PID_B=$!

# ── 5. wait for TUN devices ───────────────────────────────────────────────────
TUN_WAIT=20
INTERVAL=0.25
echo "[wait] waiting for TUN devices to appear (up to ${TUN_WAIT}s)"
elapsed=0
while true; do
    A_UP=0; B_UP=0
    ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 && A_UP=1 || true
    ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1 && B_UP=1 || true
    if [ "$A_UP" -eq 1 ] && [ "$B_UP" -eq 1 ]; then
        echo "[wait] both TUN devices are up"; break
    fi
    if ! kill -0 "$PID_A" 2>/dev/null; then
        echo "[error] arqA daemon died"; cat "$LOG_A" || true; exit 1
    fi
    if ! kill -0 "$PID_B" 2>/dev/null; then
        echo "[error] arqB daemon died"; cat "$LOG_B" || true; exit 1
    fi
    elapsed=$(awk "BEGIN {print $elapsed + $INTERVAL}")
    if awk "BEGIN {exit ($elapsed >= $TUN_WAIT) ? 0 : 1}"; then
        echo "[error] timed out waiting for TUN devices"
        cat "$LOG_A" "$LOG_B" || true; exit 1
    fi
    sleep "$INTERVAL"
done

# ── 6. assign tunnel IPs ──────────────────────────────────────────────────────
echo "[setup] assigning tunnel IPs"
ip netns exec "$NS_A" ip addr add "${TUN_A_IP}/24" dev "$TUN_DEV"
ip netns exec "$NS_B" ip addr add "${TUN_B_IP}/24" dev "$TUN_DEV"
ip netns exec "$NS_A" ip link set "$TUN_DEV" up
ip netns exec "$NS_B" ip link set "$TUN_DEV" up
sleep 0.5

# ── 7. baseline connectivity check on CLEAN link ─────────────────────────────
echo "[check] baseline ping on clean link"
ip netns exec "$NS_B" ping -c 3 -W 5 "$TUN_A_IP" >/dev/null || {
    echo "[error] baseline ping failed (clean link)"; cat "$LOG_A" "$LOG_B" || true; exit 1
}
echo "[check] baseline connectivity OK"

# ── 8. NOW apply netem loss ───────────────────────────────────────────────────
# CRITICAL: handshake must complete BEFORE applying loss.
echo "[netem] applying ${LOSS_PCT}% loss + 5ms delay on veth pair"
ip netns exec "$NS_A" tc qdisc replace dev "$VETH_A" root netem loss "${LOSS_PCT}%" delay 5ms
ip netns exec "$NS_B" tc qdisc replace dev "$VETH_B" root netem loss "${LOSS_PCT}%" delay 5ms

# Brief settle: let the first feedback cycles run under the lossy link so the
# controller knows there is loss before we start the bulk blast.
sleep 0.5

# ── 9. push a TCP stream through the tunnel ──────────────────────────────────
tcp_counter() { # <netns> <field> -> value
    ip netns exec "$1" awk -v f="$2" '
        $1 == "Tcp:" && !n { n = split($0, names); next }
        $1 == "Tcp:" { for (i = 1; i <= n; i++) if (names[i] == f) print $i }' /proc/net/snmp
}
arq_retransmits() {
    ip netns exec "$NS_B" python3 - <<'PY'
import socket
# The server closes without reading headers, so send none.
sock = socket.create_connection(("127.0.0.1", 9184), timeout=5)
sock.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
body = b""
try:
    while chunk := sock.recv(65536):
        body += chunk
except ConnectionResetError:
    pass
body = body.decode()
for line in body.splitlines():
    if line.startswith("yip_arq_retransmits_total "):
        print(int(float(line.split()[1])))
PY
}

ARQ_BEFORE="$(arq_retransmits)"
OUT_SEGS_0="$(tcp_counter "$NS_B" OutSegs)"
RETRANS_0="$(tcp_counter "$NS_B" RetransSegs)"

echo "[blast] sending ${MIB} MiB over TCP through the tunnel"
ip netns exec "$NS_A" timeout 90 python3 - "$TUN_A_IP" >"$TMPDIR_TEST/rx.out" 2>&1 <<'PY' &
import hashlib, socket, sys
srv = socket.create_server((sys.argv[1], 7890))
conn, _ = srv.accept()
digest, total = hashlib.sha256(), 0
while chunk := conn.recv(1 << 16):
    digest.update(chunk)
    total += len(chunk)
print(total, digest.hexdigest())
PY
RX_PID=$!
sleep 0.5
TX="$(ip netns exec "$NS_B" timeout 90 python3 - "$TUN_A_IP" "$MIB" "$PACE_MBIT" <<'PY'
import hashlib, os, socket, sys
block = os.urandom(1 << 20)
digest, sock = hashlib.sha256(), socket.create_connection((sys.argv[1], 7890), timeout=30)
sock.settimeout(60)
# Pace well below the tunnel's capacity. Unpaced, TCP overflows the TUN queue, and
# those drops never reach yip, so they say nothing about its recovery.
SO_MAX_PACING_RATE = 47
sock.setsockopt(socket.SOL_SOCKET, SO_MAX_PACING_RATE, int(sys.argv[3]) * 125_000)
for i in range(int(sys.argv[2])):
    chunk = i.to_bytes(8, "big") + block[8:]
    sock.sendall(chunk)
    digest.update(chunk)
sock.shutdown(socket.SHUT_WR)
sock.recv(1)  # the receiver closes once it has everything
print(int(sys.argv[2]) << 20, digest.hexdigest())
PY
)" || true
wait "$RX_PID" || true
RX="$(cat "$TMPDIR_TEST/rx.out")"

ARQ_COUNT=$(($(arq_retransmits) - ARQ_BEFORE))
SEGS=$(($(tcp_counter "$NS_B" OutSegs) - OUT_SEGS_0))
RETRANS=$(($(tcp_counter "$NS_B" RetransSegs) - RETRANS_0))
RETRANS_PCT="$(awk -v r="$RETRANS" -v s="$SEGS" 'BEGIN { printf "%.2f", (s > 0 ? 100 * r / s : 100) }')"

# ── 10. assertions ────────────────────────────────────────────────────────────
PASS=1
if [ -n "$TX" ] && [ "$TX" = "$RX" ]; then
    echo "[PASS] ${MIB} MiB arrived intact"
else
    echo "[FAIL] data mismatch: sent '$TX', received '$RX'"
    PASS=0
fi
if [ "$ARQ_COUNT" -gt 0 ]; then
    echo "[PASS] ARQ fired: ${ARQ_COUNT} objects retransmitted"
else
    echo "[FAIL] ARQ did not fire (retransmit count = 0)"
    PASS=0
fi
if awk -v a="$RETRANS_PCT" -v b="$MAX_TCP_RETRANS_PCT" 'BEGIN { exit !(a <= b) }'; then
    echo "[PASS] inner TCP retransmitted ${RETRANS_PCT}% of ${SEGS} segments (max ${MAX_TCP_RETRANS_PCT}%)"
else
    echo "[FAIL] inner TCP retransmitted ${RETRANS_PCT}% of ${SEGS} segments (max ${MAX_TCP_RETRANS_PCT}%)"
    PASS=0
fi

if [ "$PASS" -eq 1 ]; then
    echo "[PASS] run-arq-integrity: all assertions passed"
    exit 0
fi
echo "[FAIL] run-arq-integrity: one or more assertions failed"
tail -30 "$LOG_A" "$LOG_B" || true
exit 1
