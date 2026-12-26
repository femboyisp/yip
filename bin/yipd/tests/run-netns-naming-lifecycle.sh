#!/usr/bin/env bash
# End-to-end naming lifecycle test across Linux network namespaces (Track 1, #383).
# Exercises CA-pinned device names, default sanitized names, live gossip rename
# convergence (`yipctl rename`), and CA-pin tamper refusal — without a controller.
#
# Usage: run-netns-naming-lifecycle.sh <path-to-yipd-binary> <path-to-yip-ca-binary>
#
# Topology: two netns, A / B, connected by a direct veth pair.
#   - Node A is minted with `yip-ca sign-cert --device-name alpha` (CA-pinned)
#     and acts as the CA-signed seed root.
#   - Node B is minted with an unpinned cert (no `--device-name`, no `device_name=`
#     in config) and bootstraps against Node A via mesh gossip.
#
# Assertions (non-zero exit on failure, [PASS]/[FAIL] markers):
#   1. Node B's `yipctl peers --json` shows Node A as `alpha` (`ca_pinned`), and
#      Node A's `yipctl peers --json` shows Node B with its default sanitized name.
#   2. `yipctl rename beta` on unpinned Node B succeeds and Node A's
#      `yipctl peers --json` converges to `beta` (`gossip_hint`).
#   3. `yipctl rename evil` on CA-pinned Node A fails cleanly (non-zero exit).
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-ca-binary>}"
YIPCA="${2:?Usage: $0 <yipd-binary> <yip-ca-binary>}"

# ── 0. root + tool preflight ──────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-naming-lifecycle: needs root (netns + TUN)"
    exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "SKIP run-netns-naming-lifecycle: required tool 'python3' not found"
    exit 0
fi

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-naming-lifecycle-test.XXXXXX)"

NS_A="yipNameA"
NS_B="yipNameB"
VETH_A="vNameA"
VETH_B="vNameB"

IP_A="10.94.0.1"
IP_B="10.94.0.2"
VETH_PREFIX="24"
PORT="443"
TUN_DEV="yip0"
NETWORK_ID="a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

PID_A=""
PID_B=""

cleanup() {
    echo "[cleanup] killing daemons and removing namespaces"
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

# Multicall symlink so invocations exercise the `yipctl` CLI entrypoint.
YIPCTL="$TMPDIR_TEST/yipctl"
ln -s "$(realpath "$YIPD")" "$YIPCTL"

# ── 1. offline CA + per-node keys/certs + signed root set ────────────────────
echo "[setup] minting CA"
CA_OUT="$("$YIPCA" genkey)"
CA_PRIV="$(echo "$CA_OUT" | grep '^ca_private=' | cut -d= -f2)"
CA_PUB="$(echo "$CA_OUT" | grep '^ca_public=' | cut -d= -f2)"

gen_node() {
    local gk sk priv pub signpriv signpub pq_pub pq_seed
    gk="$("$YIPD" --genkey)"
    sk="$("$YIPCA" genkey)"
    priv="$(echo "$gk" | grep '^private=' | cut -d= -f2)"
    pub="$(echo "$gk" | grep '^public=' | cut -d= -f2)"
    pq_pub="$(echo "$gk" | grep '^pq_public=' | cut -d= -f2)"
    pq_seed="$(echo "$gk" | grep '^local_pq_seed=' | cut -d= -f2)"
    signpriv="$(echo "$sk" | grep '^ca_private=' | cut -d= -f2)"
    signpub="$(echo "$sk" | grep '^ca_public=' | cut -d= -f2)"
    echo "$priv $pub $signpriv $signpub $pq_pub $pq_seed"
}

echo "[setup] generating per-node data-plane + record-signing keypairs"
read -r PRIV_A PUB_A SIGNPRIV_A SIGNPUB_A PQ_PUB_A PQ_SEED_A <<<"$(gen_node)"
read -r PRIV_B PUB_B SIGNPRIV_B SIGNPUB_B PQ_PUB_B PQ_SEED_B <<<"$(gen_node)"

ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
echo "[setup] node_addr A=$ADDR_A B=$ADDR_B"

# Node A: CA-pinned to `alpha`.
CERT_A_FILE="$TMPDIR_TEST/certA.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_A" --member-sign "$SIGNPUB_A" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_A" \
    --device-name alpha > "$CERT_A_FILE"

# Node B: unpinned cert (no --device-name).
CERT_B_FILE="$TMPDIR_TEST/certB.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_B" --member-sign "$SIGNPUB_B" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_B" > "$CERT_B_FILE"

ROOTS_IN="$TMPDIR_TEST/roots.in"
echo "$PUB_A ${IP_A}:${PORT}" > "$ROOTS_IN"
ROOTS_FILE="$TMPDIR_TEST/roots.hex"
echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$ROOTS_IN" --version 1 > "$ROOTS_FILE"

# ── 2. write mesh configs (CA + gossip, no controller) ───────────────────────
CFG_A="$TMPDIR_TEST/yipA.conf"
CFG_B="$TMPDIR_TEST/yipB.conf"
SOCK_A="$TMPDIR_TEST/yipA.sock"
SOCK_B="$TMPDIR_TEST/yipB.sock"

cat > "$CFG_A" <<EOF
local_private=${PRIV_A}
local_public=${PUB_A}
local_pq_seed=${PQ_SEED_A}
listen=${IP_A}:${PORT}
device=${TUN_DEV}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGNPRIV_A}
network_id=${NETWORK_ID}
cert=${CERT_A_FILE}
roots=${ROOTS_FILE}
control_socket=${SOCK_A}
EOF

cat > "$CFG_B" <<EOF
local_private=${PRIV_B}
local_public=${PUB_B}
local_pq_seed=${PQ_SEED_B}
listen=${IP_B}:${PORT}
device=${TUN_DEV}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGNPRIV_B}
network_id=${NETWORK_ID}
cert=${CERT_B_FILE}
roots=${ROOTS_FILE}
peer_public=${PUB_A}
peer_endpoint=${IP_A}:${PORT}
pq_public_key=${PQ_PUB_A}
control_socket=${SOCK_B}
EOF

# ── 3. create namespaces + direct veth underlay ──────────────────────────────
echo "[setup] creating network namespaces and veth pair"
ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$VETH_A" type veth peer name "$VETH_B"
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"

ip netns exec "$NS_A" ip addr add "${IP_A}/${VETH_PREFIX}" dev "$VETH_A"
ip netns exec "$NS_A" ip link set "$VETH_A" up
ip netns exec "$NS_A" ip link set lo up

ip netns exec "$NS_B" ip addr add "${IP_B}/${VETH_PREFIX}" dev "$VETH_B"
ip netns exec "$NS_B" ip link set "$VETH_B" up
ip netns exec "$NS_B" ip link set lo up

# ── 4. start both yipd instances ─────────────────────────────────────────────
LOG_A="$TMPDIR_TEST/yipA.log"
LOG_B="$TMPDIR_TEST/yipB.log"

dump_logs() {
    echo "=== yipNameA log ==="
    cat "$LOG_A" || true
    echo "=== yipNameB log ==="
    cat "$LOG_B" || true
}

echo "[start] starting yipNameA (CA-pinned alpha)"
ip netns exec "$NS_A" "$YIPD" "$CFG_A" >"$LOG_A" 2>&1 &
PID_A=$!

echo "[start] starting yipNameB (unpinned)"
ip netns exec "$NS_B" "$YIPD" "$CFG_B" >"$LOG_B" 2>&1 &
PID_B=$!

# ── 5. wait for TUN devices and control sockets ──────────────────────────────
echo "[wait] waiting for TUN devices and control sockets (up to 20s)"
ready=0
for _ in $(seq 1 80); do
    if ! kill -0 "$PID_A" 2>/dev/null || ! kill -0 "$PID_B" 2>/dev/null; then
        echo "[FAIL] a yipd process exited prematurely"
        dump_logs
        exit 1
    fi
    if ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 \
        && ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1 \
        && [ -S "$SOCK_A" ] && [ -S "$SOCK_B" ]; then
        ready=1
        break
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then
    echo "[FAIL] timed out waiting for TUN devices and control sockets"
    dump_logs
    exit 1
fi
echo "[wait] both TUN devices and control sockets are up"

# Helper: extract `<name> <name_source>` for a peer matching `node_addr` from `yipctl peers --json`.
query_peer_name() {
    local sock="$1" target_addr="$2"
    local raw
    raw="$("$YIPCTL" peers --json --control "$sock" 2>/dev/null || true)"
    [ -z "$raw" ] && return 1
    python3 -c '
import json, sys
target = sys.argv[1].lower()
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for p in data.get("peers", []):
    if str(p.get("node_addr", "")).lower() == target:
        name = p.get("name") or ""
        src = p.get("name_source") or ""
        if name:
            print(f"{name} {src}")
            sys.exit(0)
sys.exit(1)
' "$target_addr" <<<"$raw"
}

# ── 6. verify initial CA-pinned name on A and default sanitized name on B ────
echo "[check 1] waiting for initial peer naming convergence (up to 30s)"
A_SEEN_NAME=""
A_SEEN_SRC=""
B_SEEN_NAME=""
B_SEEN_SRC=""

for _ in $(seq 1 60); do
    if out_a="$(query_peer_name "$SOCK_B" "$ADDR_A")"; then
        read -r A_SEEN_NAME A_SEEN_SRC <<<"$out_a"
    fi
    if out_b="$(query_peer_name "$SOCK_A" "$ADDR_B")"; then
        read -r B_SEEN_NAME B_SEEN_SRC <<<"$out_b"
    fi
    if [ "$A_SEEN_NAME" = "alpha" ] && [ "$A_SEEN_SRC" = "ca_pinned" ] \
        && [ -n "$B_SEEN_NAME" ] && [ -n "$B_SEEN_SRC" ]; then
        break
    fi
    sleep 0.5
done

if [ "$A_SEEN_NAME" != "alpha" ] || [ "$A_SEEN_SRC" != "ca_pinned" ]; then
    echo "[FAIL] expected Node A to appear on Node B as alpha (ca_pinned), got '${A_SEEN_NAME}' (${A_SEEN_SRC})"
    "$YIPCTL" peers --json --control "$SOCK_B" || true
    dump_logs
    exit 1
fi
if [ -z "$B_SEEN_NAME" ] || [ -z "$B_SEEN_SRC" ]; then
    echo "[FAIL] expected Node B to appear on Node A with default sanitized name, got empty"
    "$YIPCTL" peers --json --control "$SOCK_A" || true
    dump_logs
    exit 1
fi
echo "[PASS] initial names: Node A='${A_SEEN_NAME}' (${A_SEEN_SRC}), Node B='${B_SEEN_NAME}' (${B_SEEN_SRC})"

# ── 7. rename unpinned Node B -> beta and verify gossip convergence on A ─────
echo "[check 2] running 'yipctl rename beta' on Node B"
if ! "$YIPCTL" rename beta --control "$SOCK_B"; then
    echo "[FAIL] 'yipctl rename beta' failed on unpinned Node B"
    dump_logs
    exit 1
fi

echo "[check 2] waiting for Node A's peers view to converge to beta (gossip_hint)"
CONVERGED=0
for _ in $(seq 1 60); do
    if out_b="$(query_peer_name "$SOCK_A" "$ADDR_B")"; then
        read -r B_SEEN_NAME B_SEEN_SRC <<<"$out_b"
        if [ "$B_SEEN_NAME" = "beta" ] && [ "$B_SEEN_SRC" = "gossip_hint" ]; then
            CONVERGED=1
            break
        fi
    fi
    sleep 0.5
done

if [ "$CONVERGED" -ne 1 ]; then
    echo "[FAIL] Node A did not converge to beta (gossip_hint); last seen '${B_SEEN_NAME}' (${B_SEEN_SRC})"
    "$YIPCTL" peers --json --control "$SOCK_A" || true
    dump_logs
    exit 1
fi
echo "[PASS] Node A converged to Node B='${B_SEEN_NAME}' (${B_SEEN_SRC})"

# ── 8. verify rename fails cleanly on CA-pinned Node A ───────────────────────
echo "[check 3] verifying 'yipctl rename evil' fails cleanly on CA-pinned Node A"
set +e
RENAME_A_OUT="$("$YIPCTL" rename evil --control "$SOCK_A" 2>&1)"
RENAME_A_RC=$?
set -e
if [ "$RENAME_A_RC" -eq 0 ]; then
    echo "[FAIL] 'yipctl rename evil' unexpectedly succeeded on CA-pinned Node A: $RENAME_A_OUT"
    dump_logs
    exit 1
fi
echo "[PASS] CA-pinned Node A refused rename (exit ${RENAME_A_RC}): ${RENAME_A_OUT}"

echo "[PASS] run-netns-naming-lifecycle completed successfully"
