#!/usr/bin/env bash
# ==============================================================================
# One TCP stream over a lossy local link: plain, over WireGuard, over yip (#146)
#
# Two network namespaces joined by a link with 50 ms delay and 5% random loss
# in each direction (100 ms round trip), set with tc netem. One 5 s iperf3 run
# each. Every figure printed was measured in this run; a run that fails says
# so. One short run varies: for benchmarks see crates/yip-bench/RESULTS.md.
#
# Usage:
#   sudo ./scripts/demo-loss.sh
# ==============================================================================

set -euo pipefail

# Re-execute under sudo if not already root
if [ "$(id -u)" -ne 0 ]; then
    echo "[*] Elevating to root privileges via sudo..."
    exec sudo bash "$0" "$@"
fi

# Constants
NS_A="ns-yip-a"
NS_B="ns-yip-b"
VETH_A="veth-a"
VETH_B="veth-b"
IP_A="10.42.0.1"
IP_B="10.42.0.2"
WG_IP_A="10.99.0.1"
WG_IP_B="10.99.0.2"
DELAY_MS="50ms"
LOSS_PCT="5%"
TEST_DURATION_SECS="${TEST_DURATION_SECS:-5}"

WORK_DIR="$(mktemp -d /tmp/yip-demo-loss.XXXXXX)"
CLEANUP_PIDS=()

cleanup() {
    echo ""
    echo "[*] Cleaning up network namespaces and background processes..."
    for pid in "${CLEANUP_PIDS[@]+"${CLEANUP_PIDS[@]}"}"; do
        kill -9 "$pid" 2>/dev/null || true
    done
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    rm -rf "$WORK_DIR"
    echo "[*] Cleanup complete."
}
trap cleanup EXIT INT TERM

# 1. Dependency checks
echo "========================================================================"
echo " yip demo: one TCP stream, 5% loss each way, 100 ms round trip"
echo "========================================================================"

for tool in ip tc iperf3 python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[ERROR] Required tool '$tool' not found. Please install iproute2, iperf3 and python3."
        exit 1
    fi
done

# Resolve yipd binary
YIPD_BIN="${YIPD_BIN:-}"
if [ -n "$YIPD_BIN" ]; then
    :
elif [ -x "target/release/yipd" ]; then
    YIPD_BIN="target/release/yipd"
elif [ -x "target/debug/yipd" ]; then
    YIPD_BIN="target/debug/yipd"
elif command -v yipd >/dev/null 2>&1; then
    YIPD_BIN="$(command -v yipd)"
else
    echo "[*] Building yipd in release mode..."
    cargo build --release --bin yipd
    YIPD_BIN="target/release/yipd"
fi
YIPD_BIN="$(readlink -f "$YIPD_BIN")"

# iperf3's JSON on stdin: goodput at the receiver in Mbit/s, or "failed".
goodput() {
    python3 -c '
import json, sys
try:
    print("%.1f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e6))
except Exception:
    print("failed")'
}

# Check WireGuard capability
HAS_WG=0
if command -v wg >/dev/null 2>&1; then
    modprobe wireguard 2>/dev/null || true
    if ip link add dev wgdemo_test type wireguard 2>/dev/null; then
        ip link del dev wgdemo_test 2>/dev/null || true
        HAS_WG=1
    fi
fi

if [ "$HAS_WG" -eq 1 ]; then
    echo "[INFO] Environment: Linux netns with WireGuard kernel module support"
else
    echo "[INFO] WireGuard kernel module not found or unavailable."
    echo "       Comparing plain TCP and yip only."
fi

# 2. Provision network namespaces
echo "[*] Provisioning isolated network namespaces ($NS_A <-> $NS_B)..."
ip netns add "$NS_A"
ip netns add "$NS_B"

ip link add "$VETH_A" type veth peer name "$VETH_B"
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"

ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_A" ip addr add "${IP_A}/24" dev "$VETH_A"
ip netns exec "$NS_A" ip link set "$VETH_A" up

ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_B" ip addr add "${IP_B}/24" dev "$VETH_B"
ip netns exec "$NS_B" ip link set "$VETH_B" up

# 3. Inject Packet Loss & Latency via tc netem
echo "[*] Link: ${LOSS_PCT} loss and ${DELAY_MS} delay in each direction (tc netem)"
ip netns exec "$NS_A" tc qdisc add dev "$VETH_A" root netem delay "$DELAY_MS" loss "$LOSS_PCT"
ip netns exec "$NS_B" tc qdisc add dev "$VETH_B" root netem delay "$DELAY_MS" loss "$LOSS_PCT"

# Start iperf3 server in NS_B
ip netns exec "$NS_B" iperf3 -s -D >/dev/null 2>&1
sleep 0.5

# 4. Benchmark 1: Baseline Unencapsulated TCP
echo "[*] [1/3] Plain TCP, no tunnel..."
BASELINE_MBPS="$(ip netns exec "$NS_A" iperf3 -c "$IP_B" -t "$TEST_DURATION_SECS" -J 2>/dev/null | goodput || true)"
echo "    -> Plain TCP: ${BASELINE_MBPS} Mbit/s"

# 5. Benchmark 2: WireGuard Tunnel (if available)
WG_MBPS="N/A"
if [ "$HAS_WG" -eq 1 ]; then
    echo "[*] [2/3] WireGuard (kernel)..."
    WG_KEY_A="$(wg genkey)"
    WG_PUB_A="$(echo "$WG_KEY_A" | wg pubkey)"
    WG_KEY_B="$(wg genkey)"
    WG_PUB_B="$(echo "$WG_KEY_B" | wg pubkey)"

    ip netns exec "$NS_A" ip link add dev wg0 type wireguard
    ip netns exec "$NS_A" ip addr add "${WG_IP_A}/24" dev wg0
    ip netns exec "$NS_A" wg set wg0 listen-port 51820 private-key <(echo "$WG_KEY_A") peer "$WG_PUB_B" endpoint "${IP_B}:51820" allowed-ips 0.0.0.0/0
    ip netns exec "$NS_A" ip link set wg0 up

    ip netns exec "$NS_B" ip link add dev wg0 type wireguard
    ip netns exec "$NS_B" ip addr add "${WG_IP_B}/24" dev wg0
    ip netns exec "$NS_B" wg set wg0 listen-port 51820 private-key <(echo "$WG_KEY_B") peer "$WG_PUB_A" endpoint "${IP_A}:51820" allowed-ips 0.0.0.0/0
    ip netns exec "$NS_B" ip link set wg0 up

    # Warm up handshake
    for _ in $(seq 1 15); do
        if ip netns exec "$NS_A" ping -c 1 -W 1 "$WG_IP_B" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done

    WG_MBPS="$(ip netns exec "$NS_A" iperf3 -c "$WG_IP_B" -t "$TEST_DURATION_SECS" -J 2>/dev/null | goodput || true)"
    echo "    -> WireGuard: ${WG_MBPS} Mbit/s"

    # Remove WireGuard interfaces
    ip netns exec "$NS_A" ip link del dev wg0 2>/dev/null || true
    ip netns exec "$NS_B" ip link del dev wg0 2>/dev/null || true
fi

# 6. Benchmark 3: yip Tunnel
echo "[*] [3/3] $("$YIPD_BIN" --version)..."
GEN_A="$("$YIPD_BIN" --genkey)"
GEN_B="$("$YIPD_BIN" --genkey)"

PRIV_A="$(echo "$GEN_A" | grep '^private=' | cut -d= -f2)"
PUB_A="$(echo "$GEN_A" | grep '^public=' | cut -d= -f2)"
PQ_SEED_A="$(echo "$GEN_A" | grep '^local_pq_seed=' | cut -d= -f2)"
PQ_PUB_A="$(echo "$GEN_A" | grep '^pq_public=' | cut -d= -f2)"
PRIV_B="$(echo "$GEN_B" | grep '^private=' | cut -d= -f2)"
PUB_B="$(echo "$GEN_B" | grep '^public=' | cut -d= -f2)"
PQ_SEED_B="$(echo "$GEN_B" | grep '^local_pq_seed=' | cut -d= -f2)"
PQ_PUB_B="$(echo "$GEN_B" | grep '^pq_public=' | cut -d= -f2)"

ADDR_A="$("$YIPD_BIN" --addr "$PUB_A")"
ADDR_B="$("$YIPD_BIN" --addr "$PUB_B")"

CFG_A="$WORK_DIR/yipA.conf"
CFG_B="$WORK_DIR/yipB.conf"

cat > "$CFG_A" <<EOF
local_private=${PRIV_A}
local_public=${PUB_A}
local_pq_seed=${PQ_SEED_A}
listen=${IP_A}:51821
device=yip0
device_kind=tun
control_socket=${WORK_DIR}/yipA.sock
[peer]
public_key=${PUB_B}
pq_public_key=${PQ_PUB_B}
endpoint=${IP_B}:51821
EOF

cat > "$CFG_B" <<EOF
local_private=${PRIV_B}
local_public=${PUB_B}
local_pq_seed=${PQ_SEED_B}
listen=${IP_B}:51821
device=yip0
device_kind=tun
control_socket=${WORK_DIR}/yipB.sock
[peer]
public_key=${PUB_A}
pq_public_key=${PQ_PUB_A}
endpoint=${IP_A}:51821
EOF

ip netns exec "$NS_A" "$YIPD_BIN" "$CFG_A" >"$WORK_DIR/yipA.log" 2>&1 &
PID_YIP_A=$!
CLEANUP_PIDS+=("$PID_YIP_A")

ip netns exec "$NS_B" "$YIPD_BIN" "$CFG_B" >"$WORK_DIR/yipB.log" 2>&1 &
PID_YIP_B=$!
CLEANUP_PIDS+=("$PID_YIP_B")

# Wait for yip0 interfaces to appear
for _ in $(seq 1 40); do
    if ip netns exec "$NS_A" ip link show yip0 >/dev/null 2>&1 && \
       ip netns exec "$NS_B" ip link show yip0 >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

# Assign mesh addresses
ip netns exec "$NS_A" ip -6 addr add "${ADDR_A}/128" dev yip0 2>/dev/null || true
ip netns exec "$NS_A" ip -6 route add fd00::/8 dev yip0 2>/dev/null || true
ip netns exec "$NS_A" ip link set yip0 up 2>/dev/null || true

ip netns exec "$NS_B" ip -6 addr add "${ADDR_B}/128" dev yip0 2>/dev/null || true
ip netns exec "$NS_B" ip -6 route add fd00::/8 dev yip0 2>/dev/null || true
ip netns exec "$NS_B" ip link set yip0 up 2>/dev/null || true

# Verify ping across yip tunnel
for _ in $(seq 1 30); do
    if ip netns exec "$NS_A" ping -6 -c 1 -W 1 "$ADDR_B" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

YIP_MBPS="$(ip netns exec "$NS_A" iperf3 -6 -c "$ADDR_B" -t "$TEST_DURATION_SECS" -J 2>/dev/null | goodput || true)"
echo "    -> yip: ${YIP_MBPS} Mbit/s"

# 7. Results, as measured
echo ""
echo "========================================================================"
echo " One TCP stream, ${TEST_DURATION_SECS} s, ${LOSS_PCT} loss each way, 100 ms round trip"
echo "------------------------------------------------------------------------"
unit() { [ "$1" = failed ] && echo "failed" || echo "$1 Mbit/s"; }
printf " %-26s %s\n" "Plain TCP, no tunnel" "$(unit "$BASELINE_MBPS")"
if [ "$HAS_WG" -eq 1 ]; then
    printf " %-26s %s\n" "WireGuard (kernel)" "$(unit "$WG_MBPS")"
fi
printf "\033[1;32m %-26s %s\033[0m\n" "yip" "$(unit "$YIP_MBPS")"
echo "========================================================================"
