#!/usr/bin/env bash
# 3-peer mesh IPv4 routing + ingress RPF netns test for yipd.
# Usage: run-netns-mesh-ipv4.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
YIP_BIN_DIR="$(dirname "$YIPD")"
if [ -x "${YIP_BIN_DIR}/yip-ca" ]; then
    YIP_CA="${YIP_BIN_DIR}/yip-ca"
elif [ -x "$(pwd)/target/release/yip-ca" ]; then
    YIP_CA="$(pwd)/target/release/yip-ca"
elif [ -x "$(pwd)/target/debug/yip-ca" ]; then
    YIP_CA="$(pwd)/target/debug/yip-ca"
else
    echo "SKIP run-netns-mesh-ipv4: yip-ca binary not found"
    exit 0
fi

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-mesh-ipv4.XXXXXX)"

BR="brM4"
NS_A="yipM4A"
NS_B="yipM4B"
NS_C="yipM4C"

VETH_A_H="vM4A0"; VETH_A_N="vM4A1"
VETH_B_H="vM4B0"; VETH_B_N="vM4B1"
VETH_C_H="vM4C0"; VETH_C_N="vM4C1"

IP_A="10.19.0.1"
IP_B="10.19.0.2"
IP_C="10.19.0.3"
VETH_PREFIX="24"
PORT="443"
TUN_DEV="yip0"

PID_A=""
PID_B=""
PID_C=""

cleanup() {
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "$PID_C" ] && kill "$PID_C" 2>/dev/null || true
    sleep 0.2
    [ -n "$PID_A" ] && kill -9 "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill -9 "$PID_B" 2>/dev/null || true
    [ -n "$PID_C" ] && kill -9 "$PID_C" 2>/dev/null || true
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip netns del "$NS_C" 2>/dev/null || true
    ip link del "$BR" 2>/dev/null || true
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

CA_OUT="$("$YIP_CA" genkey)"
CA_PRIV="$(echo "$CA_OUT" | grep '^ca_private=' | cut -d= -f2)"
CA_PUB="$(echo "$CA_OUT" | grep '^ca_public=' | cut -d= -f2)"
NET_ID="00112233445566778899aabbccddeeff"

GENKEY_A="$("$YIPD" --genkey)"
GENKEY_B="$("$YIPD" --genkey)"
GENKEY_C="$("$YIPD" --genkey)"

PRIV_A="$(echo "$GENKEY_A" | grep '^private=' | cut -d= -f2)"
PQ_SEED_A="$(echo "$GENKEY_A" | grep '^local_pq_seed=' | cut -d= -f2)"
PUB_A="$(echo "$GENKEY_A" | grep '^public=' | cut -d= -f2)"
SIGNKEY_A="$("$YIP_CA" genkey)"
SIGN_PUB_A="$(echo "$SIGNKEY_A" | grep '^ca_public=' | cut -d= -f2)"
SIGN_PRIV_A="$(echo "$SIGNKEY_A" | grep '^ca_private=' | cut -d= -f2)"
PQ_PUB_A="$(echo "$GENKEY_A" | grep '^pq_public=' | cut -d= -f2)"

PRIV_B="$(echo "$GENKEY_B" | grep '^private=' | cut -d= -f2)"
PQ_SEED_B="$(echo "$GENKEY_B" | grep '^local_pq_seed=' | cut -d= -f2)"
PUB_B="$(echo "$GENKEY_B" | grep '^public=' | cut -d= -f2)"
SIGNKEY_B="$("$YIP_CA" genkey)"
SIGN_PUB_B="$(echo "$SIGNKEY_B" | grep '^ca_public=' | cut -d= -f2)"
SIGN_PRIV_B="$(echo "$SIGNKEY_B" | grep '^ca_private=' | cut -d= -f2)"
PQ_PUB_B="$(echo "$GENKEY_B" | grep '^pq_public=' | cut -d= -f2)"

PRIV_C="$(echo "$GENKEY_C" | grep '^private=' | cut -d= -f2)"
PQ_SEED_C="$(echo "$GENKEY_C" | grep '^local_pq_seed=' | cut -d= -f2)"
PUB_C="$(echo "$GENKEY_C" | grep '^public=' | cut -d= -f2)"
SIGNKEY_C="$("$YIP_CA" genkey)"
SIGN_PUB_C="$(echo "$SIGNKEY_C" | grep '^ca_public=' | cut -d= -f2)"
SIGN_PRIV_C="$(echo "$SIGNKEY_C" | grep '^ca_private=' | cut -d= -f2)"
PQ_PUB_C="$(echo "$GENKEY_C" | grep '^pq_public=' | cut -d= -f2)"

POOL_STATE="$TMPDIR_TEST/pool.txt"
CERT_A="$("$YIP_CA" sign-cert --member "$PUB_A" --member-sign "$SIGN_PUB_A" --pq-key "$PQ_PUB_A" --network "$NET_ID" --days 1 --ca-private "$CA_PRIV" --ipv4-pool 10.42.0.0/24 --pool-state "$POOL_STATE")"
CERT_B="$("$YIP_CA" sign-cert --member "$PUB_B" --member-sign "$SIGN_PUB_B" --pq-key "$PQ_PUB_B" --network "$NET_ID" --days 1 --ca-private "$CA_PRIV" --ipv4-pool 10.42.0.0/24 --pool-state "$POOL_STATE")"
CERT_C="$("$YIP_CA" sign-cert --member "$PUB_C" --member-sign "$SIGN_PUB_C" --pq-key "$PQ_PUB_C" --network "$NET_ID" --days 1 --ca-private "$CA_PRIV" --ipv4-pool 10.42.0.0/24 --pool-state "$POOL_STATE")"

ROOTS_FILE="$TMPDIR_TEST/roots.txt"
cat > "$ROOTS_FILE" <<EOF
${PUB_A} ${IP_A}:${PORT}
EOF
ROOTS_HEX_FILE="$TMPDIR_TEST/roots.hex"
"$YIP_CA" sign-roots --roots "$ROOTS_FILE" --version 1 --ca-private "$CA_PRIV" >"$ROOTS_HEX_FILE"
for n in A B C; do
    cert="CERT_$n"
    echo "${!cert}" >"$TMPDIR_TEST/cert$n.hex"
done

CFG_A="$TMPDIR_TEST/yipA.conf"
CFG_B="$TMPDIR_TEST/yipB.conf"
CFG_C="$TMPDIR_TEST/yipC.conf"

cat > "$CFG_A" <<EOF
local_private=${PRIV_A}
local_pq_seed=${PQ_SEED_A}
local_public=${PUB_A}
listen=${IP_A}:${PORT}
device=${TUN_DEV}
shards=${YIP_TEST_SHARDS:-auto}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGN_PRIV_A}
network_id=${NET_ID}
cert=${TMPDIR_TEST}/certA.hex
roots=${ROOTS_HEX_FILE}
[peer]
public_key=${PUB_B}
pq_public_key=${PQ_PUB_B}
endpoint=${IP_B}:${PORT}
[peer]
public_key=${PUB_C}
pq_public_key=${PQ_PUB_C}
endpoint=${IP_C}:${PORT}
EOF

cat > "$CFG_B" <<EOF
local_private=${PRIV_B}
local_pq_seed=${PQ_SEED_B}
local_public=${PUB_B}
listen=${IP_B}:${PORT}
device=${TUN_DEV}
shards=${YIP_TEST_SHARDS:-auto}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGN_PRIV_B}
network_id=${NET_ID}
cert=${TMPDIR_TEST}/certB.hex
roots=${ROOTS_HEX_FILE}
[peer]
public_key=${PUB_A}
pq_public_key=${PQ_PUB_A}
endpoint=${IP_A}:${PORT}
[peer]
public_key=${PUB_C}
pq_public_key=${PQ_PUB_C}
endpoint=${IP_C}:${PORT}
EOF

cat > "$CFG_C" <<EOF
local_private=${PRIV_C}
local_pq_seed=${PQ_SEED_C}
local_public=${PUB_C}
listen=${IP_C}:${PORT}
device=${TUN_DEV}
shards=${YIP_TEST_SHARDS:-auto}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGN_PRIV_C}
network_id=${NET_ID}
cert=${TMPDIR_TEST}/certC.hex
roots=${ROOTS_HEX_FILE}
[peer]
public_key=${PUB_A}
pq_public_key=${PQ_PUB_A}
endpoint=${IP_A}:${PORT}
[peer]
public_key=${PUB_B}
pq_public_key=${PQ_PUB_B}
endpoint=${IP_B}:${PORT}
EOF

ip netns add "$NS_A"
ip netns add "$NS_B"
ip netns add "$NS_C"

ip link add "$BR" type bridge
ip link set "$BR" up

setup_leg() {
    local ns="$1" veth_h="$2" veth_n="$3" ip_addr="$4"
    ip link add "$veth_h" type veth peer name "$veth_n"
    ip link set "$veth_n" netns "$ns"
    ip link set "$veth_h" master "$BR"
    ip link set "$veth_h" up
    ip netns exec "$ns" ip addr add "${ip_addr}/${VETH_PREFIX}" dev "$veth_n"
    ip netns exec "$ns" ip link set "$veth_n" up
    ip netns exec "$ns" ip link set lo up
}

setup_leg "$NS_A" "$VETH_A_H" "$VETH_A_N" "$IP_A"
setup_leg "$NS_B" "$VETH_B_H" "$VETH_B_N" "$IP_B"
setup_leg "$NS_C" "$VETH_C_H" "$VETH_C_N" "$IP_C"

LOG_A="$TMPDIR_TEST/yipA.log"
LOG_B="$TMPDIR_TEST/yipB.log"
LOG_C="$TMPDIR_TEST/yipC.log"

dump_logs() {
    echo "=== yipM4A log ==="; cat "$LOG_A" || true
    echo "=== yipM4B log ==="; cat "$LOG_B" || true
    echo "=== yipM4C log ==="; cat "$LOG_C" || true
}

ip netns exec "$NS_A" "$YIPD" "$CFG_A" >"$LOG_A" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$CFG_B" >"$LOG_B" 2>&1 &
PID_B=$!
ip netns exec "$NS_C" "$YIPD" "$CFG_C" >"$LOG_C" 2>&1 &
PID_C=$!

TUN_WAIT=20
INTERVAL=0.25
elapsed=0
while true; do
    A_UP=0; B_UP=0; C_UP=0
    ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 && A_UP=1 || true
    ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1 && B_UP=1 || true
    ip netns exec "$NS_C" ip link show "$TUN_DEV" >/dev/null 2>&1 && C_UP=1 || true
    if [ "$A_UP" -eq 1 ] && [ "$B_UP" -eq 1 ] && [ "$C_UP" -eq 1 ]; then
        break
    fi
    elapsed=$(awk "BEGIN {print $elapsed + $INTERVAL}")
    if awk "BEGIN {exit ($elapsed >= $TUN_WAIT) ? 0 : 1}"; then
        echo "[error] timed out waiting for TUN devices"
        dump_logs
        exit 1
    fi
    sleep "$INTERVAL"
done

sleep 0.5

# Verify yipd auto-assigned the cert's node_ipv4 onto yip0
ip netns exec "$NS_A" ip -4 addr show "$TUN_DEV" | grep -q "10.42.0.1/24"
ip netns exec "$NS_B" ip -4 addr show "$TUN_DEV" | grep -q "10.42.0.2/24"
ip netns exec "$NS_C" ip -4 addr show "$TUN_DEV" | grep -q "10.42.0.3/24"

# First establish handshakes via node_addr IPv6 ping so cert tags are exchanged
ADDR_B="$("$YIPD" --addr "$PUB_B")"
ADDR_C="$("$YIPD" --addr "$PUB_C")"
ip netns exec "$NS_A" ping -6 -c 1 -W 5 "$ADDR_B" >/dev/null 2>&1 || true
ip netns exec "$NS_A" ping -6 -c 1 -W 5 "$ADDR_C" >/dev/null 2>&1 || true
ip netns exec "$NS_B" ping -6 -c 1 -W 5 "$ADDR_C" >/dev/null 2>&1 || true

ping_v4_leg() {
    local from_ns="$1" target="$2" leg_name="$3"
    local out status
    set +e
    out="$(ip netns exec "$from_ns" ping -4 -c 5 -W 5 "$target" 2>&1)"
    status=$?
    set -e
    echo "$out"
    if [ "$status" -ne 0 ] || ! echo "$out" | grep -q '0% packet loss'; then
        echo "[FAIL] $leg_name: IPv4 ping did not achieve 0% loss (exit $status)"
        dump_logs
        exit 1
    fi
    echo "[PASS] $leg_name: 0% loss"
}

ping_v4_leg "$NS_A" "10.42.0.2" "A->B (10.42.0.2)"
ping_v4_leg "$NS_A" "10.42.0.3" "A->C (10.42.0.3)"
ping_v4_leg "$NS_B" "10.42.0.3" "B->C (10.42.0.3)"

# Verify RPF drops spoofed source IPv4 from B claiming 10.42.0.99
ip netns exec "$NS_B" ip -4 addr add 10.42.0.99/24 dev "$TUN_DEV"
set +e
SPOOF_OUT="$(ip netns exec "$NS_B" ping -4 -c 2 -W 1 -I 10.42.0.99 10.42.0.1 2>&1)"
SPOOF_STATUS=$?
set -e
if [ "$SPOOF_STATUS" -eq 0 ]; then
    echo "[FAIL] spoofed source IPv4 from B was not dropped by RPF"
    echo "$SPOOF_OUT"
    dump_logs
    exit 1
fi
echo "[PASS] RPF dropped spoofed source IPv4 from B"
