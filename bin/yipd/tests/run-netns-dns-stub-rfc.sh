#!/usr/bin/env bash
# End-to-end RFC & CLI verification for the unified yipd DNS stub resolver (Track 2, #383 + #375).
# Standalone CA + gossip two-node netns test (no controller):
#   - UDP + TCP `dig` for A / AAAA / IPv4 PTR / IPv6 PTR
#   - NODATA + SOA on TXT and HTTPS
#   - NXDOMAIN + SOA on unknown mesh names
#   - EDNS0 OPT echo and BADVERS on EDNS version 1
#   - RFC 4343 case preservation in question/answer
#   - `yipctl dns status` and `yipctl dns lookup`
#
# Usage: run-netns-dns-stub-rfc.sh <path-to-yipd-binary> <path-to-yip-ca-binary>
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-ca-binary>}"
YIPCA="${2:?Usage: $0 <yipd-binary> <yip-ca-binary>}"

# ── 0. root + tool preflight ──────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-dns-stub-rfc: needs root (netns + TUN)"
    exit 0
fi
for tool in python3 dig ip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-dns-stub-rfc: required tool '$tool' not found"
        exit 0
    fi
done

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-dns-stub-rfc.XXXXXX)"

NS_A="yipDnsA"
NS_B="yipDnsB"
VETH_A="vDnsA"
VETH_B="vDnsB"

IP_A="10.95.0.1"
IP_B="10.95.0.2"
VETH_PREFIX="24"
PORT="443"
DNS_PORT="15353"
TUN_DEV="yip0"
NETWORK_ID="b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"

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

echo "[setup] generating per-node keypairs"
read -r PRIV_A PUB_A SIGNPRIV_A SIGNPUB_A PQ_PUB_A PQ_SEED_A <<<"$(gen_node)"
read -r PRIV_B PUB_B SIGNPRIV_B SIGNPUB_B PQ_PUB_B PQ_SEED_B <<<"$(gen_node)"

ADDR_A="$("$YIPD" --addr "$PUB_A")"
ADDR_B="$("$YIPD" --addr "$PUB_B")"
echo "[setup] node_addr A=$ADDR_A B=$ADDR_B"

CERT_A_FILE="$TMPDIR_TEST/certA.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_A" --member-sign "$SIGNPUB_A" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_A" \
    --node-ipv4 10.99.0.1/24 --device-name alpha > "$CERT_A_FILE"

CERT_B_FILE="$TMPDIR_TEST/certB.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_B" --member-sign "$SIGNPUB_B" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_B" \
    --node-ipv4 10.99.0.2/24 --device-name beta > "$CERT_B_FILE"

ROOTS_IN="$TMPDIR_TEST/roots.in"
echo "$PUB_A ${IP_A}:${PORT}" > "$ROOTS_IN"
ROOTS_FILE="$TMPDIR_TEST/roots.hex"
echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$ROOTS_IN" --version 1 > "$ROOTS_FILE"

# ── 2. write mesh configs (CA + gossip, DNS stub enabled, dns_mode=none) ─────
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
shards=${YIP_TEST_SHARDS:-auto}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${SIGNPRIV_A}
network_id=${NETWORK_ID}
cert=${CERT_A_FILE}
roots=${ROOTS_FILE}
control_socket=${SOCK_A}
dns=true
dns_listen=127.0.0.1:${DNS_PORT}
dns_mode=none
EOF

cat > "$CFG_B" <<EOF
local_private=${PRIV_B}
local_public=${PUB_B}
local_pq_seed=${PQ_SEED_B}
listen=${IP_B}:${PORT}
device=${TUN_DEV}
shards=${YIP_TEST_SHARDS:-auto}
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
dns=true
dns_listen=127.0.0.1:${DNS_PORT}
dns_mode=none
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
    echo "=== yipDnsA log ==="
    cat "$LOG_A" || true
    echo "=== yipDnsB log ==="
    cat "$LOG_B" || true
}

echo "[start] starting yipDnsA (alpha) and yipDnsB (beta)"
ip netns exec "$NS_A" "$YIPD" "$CFG_A" >"$LOG_A" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$CFG_B" >"$LOG_B" 2>&1 &
PID_B=$!

# ── 5. wait for TUN devices, control sockets, and NameTable convergence ──────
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

echo "[wait] waiting for alpha to appear in Node B's NameTable via gossip (up to 30s)"
converged=0
for _ in $(seq 1 60); do
    raw="$("$YIPCTL" dns lookup alpha --json --control "$SOCK_B" 2>/dev/null || true)"
    if [ -n "$raw" ] && python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("found") is True and d.get("canonical_name") == "alpha" else 1)
' <<<"$raw"; then
        converged=1
        break
    fi
    sleep 0.5
done
if [ "$converged" -ne 1 ]; then
    echo "[FAIL] timed out waiting for alpha in Node B NameTable"
    "$YIPCTL" dns lookup alpha --json --control "$SOCK_B" || true
    dump_logs
    exit 1
fi
echo "[PASS] gossip NameTable converged (alpha visible on Node B)"

dig_b() {
    ip netns exec "$NS_B" dig @127.0.0.1 -p "$DNS_PORT" +tries=1 +time=2 "$@"
}

# ── 6. UDP & TCP A / AAAA / PTR checks ───────────────────────────────────────
echo "[check 1] UDP and TCP A/AAAA/PTR lookups"
for proto in "+notcp" "+tcp"; do
    a_ans="$(dig_b "$proto" +short A alpha.yip.internal)"
    if [ "$a_ans" != "10.99.0.1" ]; then
        echo "[FAIL] dig $proto A alpha.yip.internal: expected 10.99.0.1, got '$a_ans'"
        dump_logs
        exit 1
    fi

    aaaa_ans="$(dig_b "$proto" +short AAAA alpha.yip.internal)"
    if [ "${aaaa_ans,,}" != "${ADDR_A,,}" ]; then
        echo "[FAIL] dig $proto AAAA alpha.yip.internal: expected $ADDR_A, got '$aaaa_ans'"
        dump_logs
        exit 1
    fi

    ptr4_ans="$(dig_b "$proto" +short PTR 1.0.99.10.in-addr.arpa)"
    if [ "$ptr4_ans" != "alpha.yip.internal." ]; then
        echo "[FAIL] dig $proto PTR 1.0.99.10.in-addr.arpa: expected alpha.yip.internal., got '$ptr4_ans'"
        dump_logs
        exit 1
    fi
done

REV6="$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv6Address(sys.argv[1]).reverse_pointer)' "$ADDR_A")"
ptr6_ans="$(dig_b +notcp +short PTR "$REV6")"
if [ "$ptr6_ans" != "alpha.yip.internal." ]; then
    echo "[FAIL] dig PTR $REV6: expected alpha.yip.internal., got '$ptr6_ans'"
    dump_logs
    exit 1
fi
echo "[PASS] UDP + TCP A/AAAA/PTR lookups succeeded"

# ── 7. NODATA + SOA on TXT & HTTPS; NXDOMAIN + SOA ───────────────────────────
echo "[check 2] NODATA + SOA on TXT and HTTPS; NXDOMAIN + SOA"
for rr in TXT HTTPS; do
    out="$(dig_b +notcp "$rr" alpha.yip.internal)"
    if ! grep -q "status: NOERROR" <<<"$out" || ! grep -q "ANSWER: 0" <<<"$out" || ! grep -q "SOA" <<<"$out"; then
        echo "[FAIL] expected NODATA (NOERROR, ANSWER: 0, SOA) for $rr alpha.yip.internal:"
        echo "$out"
        exit 1
    fi
done

nx_out="$(dig_b +notcp A doesnotexist.yip.internal)"
if ! grep -q "status: NXDOMAIN" <<<"$nx_out" || ! grep -q "SOA" <<<"$nx_out"; then
    echo "[FAIL] expected NXDOMAIN + SOA for doesnotexist.yip.internal:"
    echo "$nx_out"
    exit 1
fi
echo "[PASS] NODATA + SOA (TXT/HTTPS) and NXDOMAIN + SOA verified"

# ── 8. EDNS0 OPT echo, BADVERS, and RFC 4343 case preservation ───────────────
echo "[check 3] EDNS0 OPT, BADVERS, and RFC 4343 case preservation"
edns_out="$(dig_b +notcp +edns=0 A alpha.yip.internal)"
if ! grep -q "OPT PSEUDOSECTION" <<<"$edns_out" || ! grep -q "EDNS: version: 0" <<<"$edns_out"; then
    echo "[FAIL] expected EDNS0 OPT echo:"
    echo "$edns_out"
    exit 1
fi

# Without +noednsnegotiation dig asks again with version 0 and shows that answer.
badvers_out="$(dig_b +notcp +edns=1 +noednsnegotiation A alpha.yip.internal)"
if ! grep -q "status: BADVERS" <<<"$badvers_out"; then
    echo "[FAIL] expected BADVERS on EDNS version 1:"
    echo "$badvers_out"
    exit 1
fi

case_out="$(dig_b +notcp A AlPhA.YiP.InTeRnAl)"
if ! grep -q "AlPhA\.YiP\.InTeRnAl\." <<<"$case_out"; then
    echo "[FAIL] expected RFC 4343 case preservation for AlPhA.YiP.InTeRnAl:"
    echo "$case_out"
    exit 1
fi
echo "[PASS] EDNS0 OPT, BADVERS, and RFC 4343 case preservation verified"

# ── 9. yipctl dns status & yipctl dns lookup CLI verification ────────────────
echo "[check 4] yipctl dns status and yipctl dns lookup"
status_json="$("$YIPCTL" dns status --json --control "$SOCK_B")"
python3 -c '
import json, sys
expected_port = sys.argv[1]
d = json.load(sys.stdin)
assert d.get("ok") is True, d
assert d.get("enabled") is True, d
assert d.get("os_backend") == "none", d
assert d.get("mesh_domain") == "yip.internal", d
assert d.get("listen_addr") == f"127.0.0.1:{expected_port}", d
' "$DNS_PORT" <<<"$status_json"

lookup_json="$("$YIPCTL" dns lookup alpha.yip.internal --json --control "$SOCK_B")"
python3 -c '
import json, sys
expected_v6 = sys.argv[1].lower()
d = json.load(sys.stdin)
assert d.get("ok") is True, d
assert d.get("found") is True, d
assert d.get("canonical_name") == "alpha", d
assert d.get("fqdn") == "alpha.yip.internal", d
assert str(d.get("ipv6", "")).lower() == expected_v6, d
assert d.get("ipv4") == "10.99.0.1", d
assert d.get("source") == "ca_pinned", d
' "$ADDR_A" <<<"$lookup_json"

echo "[PASS] yipctl dns status & yipctl dns lookup verified"
echo "[PASS] run-netns-dns-stub-rfc completed successfully"
