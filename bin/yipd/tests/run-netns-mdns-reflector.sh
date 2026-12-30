#!/usr/bin/env bash
# End-to-end verification for the opt-in mDNS / DNS-SD mesh reflector (Track 3, #383).
# Two-namespace CA + gossip netns test with isolated per-node LANs:
#   - Collision scenario: Node A is CA-pinned `desktop`, Node B uses `device_name=desktop`
#     and deterministically resolves to `desktop-2`.
#   - `<device>.local` AAAA resolution on Node A (`desktop-2.local` -> Node B overlay IPv6,
#     `0x8000` cache-flush set, IP TTL == 255).
#   - Interest-driven `_ssh._tcp` reflection with collision-safe `SRV.target = desktop-2.local.`
#     and un-allowlisted `_printer._tcp` filtered out.
#   - `yipctl mdns status --json` inspection.
#   - Track 2 unicast DNS-SD (`_services._dns-sd._udp.yip.internal`).
#   - Avahi #203 spoofed non-link-local source silent drop.
#   - RFC 6762 `TTL = 0` goodbye emission on peer disconnect.
#
# The reflector is not ready yet, and a normal build refuses mdns=on: build with
# `cargo build --release -p yipd --features unstable-mdns`.
#
# Usage: run-netns-mdns-reflector.sh <path-to-yipd-binary> <path-to-yip-ca-binary>
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-ca-binary>}"
YIPCA="${2:?Usage: $0 <yipd-binary> <yip-ca-binary>}"

# ── 0. root + tool preflight ──────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-mdns-reflector: needs root (netns + TUN)"
    exit 0
fi
for tool in python3 dig ip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-mdns-reflector: required tool '$tool' not found"
        exit 0
    fi
done

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-mdns.XXXXXX)"

NS_A="yipMdnsA"
NS_B="yipMdnsB"
VETH_A="vMdnsA"
VETH_B="vMdnsB"
LAN_A="lanA"
LAN_B="lanB"

IP_A="10.96.0.1"
IP_B="10.96.0.2"
LAN_IP_A="192.168.61.1"
LAN_IP_B="192.168.62.1"
SPOOF_IP_A="198.51.100.77"
VETH_PREFIX="24"
PORT="443"
DNS_PORT="15354"
TUN_DEV="yip0"
NETWORK_ID="c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"

PID_A=""
PID_B=""
PID_RESP_B=""
PID_GOODBYE_A=""

cleanup() {
    echo "[cleanup] killing daemons and removing namespaces"
    for p in "$PID_GOODBYE_A" "$PID_RESP_B" "$PID_A" "$PID_B"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    sleep 0.2
    for p in "$PID_GOODBYE_A" "$PID_RESP_B" "$PID_A" "$PID_B"; do
        [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
    done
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

# Node A gets CA-pinned `desktop`; Node B has no CA-pinned name and sets
# `device_name=desktop` in config, so Node B deterministically resolves to `desktop-2`.
CERT_A_FILE="$TMPDIR_TEST/certA.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_A" --member-sign "$SIGNPUB_A" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_A" \
    --node-ipv4 10.99.0.1/24 --device-name desktop > "$CERT_A_FILE"

CERT_B_FILE="$TMPDIR_TEST/certB.hex"
echo "$CA_PRIV" | "$YIPCA" sign-cert \
    --member "$PUB_B" --member-sign "$SIGNPUB_B" \
    --network "$NETWORK_ID" --days 30 --pq-key "$PQ_PUB_B" \
    --node-ipv4 10.99.0.2/24 > "$CERT_B_FILE"

ROOTS_IN="$TMPDIR_TEST/roots.in"
echo "$PUB_A ${IP_A}:${PORT}" > "$ROOTS_IN"
ROOTS_FILE="$TMPDIR_TEST/roots.hex"
echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$ROOTS_IN" --version 1 > "$ROOTS_FILE"

# ── 2. write mesh configs (mdns=on, mdns_services=_ssh._tcp) ─────────────────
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
mdns=on
mdns_services=_ssh._tcp
mdns_interfaces=${LAN_A}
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
device_name=desktop
peer_public=${PUB_A}
peer_endpoint=${IP_A}:${PORT}
pq_public_key=${PQ_PUB_A}
control_socket=${SOCK_B}
dns=false
mdns=on
mdns_services=_ssh._tcp
mdns_interfaces=${LAN_B}
EOF

# ── 3. create namespaces, underlay veth, and isolated LAN dummy interfaces ───
echo "[setup] creating network namespaces, underlay veth, and isolated LANs"
ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$VETH_A" type veth peer name "$VETH_B"
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"

ip netns exec "$NS_A" ip addr add "${IP_A}/${VETH_PREFIX}" dev "$VETH_A"
ip netns exec "$NS_A" ip link set "$VETH_A" up
ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_A" ip link add "$LAN_A" type dummy
ip netns exec "$NS_A" ip addr add "${LAN_IP_A}/24" dev "$LAN_A"
ip netns exec "$NS_A" ip link set "$LAN_A" multicast on up
ip netns exec "$NS_A" ip route add 224.0.0.0/4 dev "$LAN_A"
# Secondary off-subnet IP on lo for Avahi #203 non-link-local spoof test:
ip netns exec "$NS_A" ip addr add "${SPOOF_IP_A}/32" dev lo

ip netns exec "$NS_B" ip addr add "${IP_B}/${VETH_PREFIX}" dev "$VETH_B"
ip netns exec "$NS_B" ip link set "$VETH_B" up
ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_B" ip link add "$LAN_B" type dummy
ip netns exec "$NS_B" ip addr add "${LAN_IP_B}/24" dev "$LAN_B"
ip netns exec "$NS_B" ip link set "$LAN_B" multicast on up
ip netns exec "$NS_B" ip route add 224.0.0.0/4 dev "$LAN_B"

# ── 4. start both yipd instances ─────────────────────────────────────────────
LOG_A="$TMPDIR_TEST/yipA.log"
LOG_B="$TMPDIR_TEST/yipB.log"

dump_logs() {
    echo "=== yipMdnsA log ==="
    cat "$LOG_A" || true
    echo "=== yipMdnsB log ==="
    cat "$LOG_B" || true
}

echo "[start] starting yipMdnsA (desktop) and yipMdnsB (desktop -> desktop-2)"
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

echo "[wait] waiting for desktop-2 to appear in Node A NameTable (up to 30s)"
converged=0
for _ in $(seq 1 60); do
    raw="$("$YIPCTL" dns lookup desktop-2 --json --control "$SOCK_A" 2>/dev/null || true)"
    if [ -n "$raw" ] && python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("found") is True and d.get("canonical_name") == "desktop-2" else 1)
' <<<"$raw"; then
        converged=1
        break
    fi
    sleep 0.5
done
if [ "$converged" -ne 1 ]; then
    echo "[FAIL] timed out waiting for desktop-2 in Node A NameTable"
    "$YIPCTL" dns lookup desktop-2 --json --control "$SOCK_A" || true
    dump_logs
    exit 1
fi
echo "[PASS] NameTable converged with collision resolution (desktop + desktop-2)"

# ── 6. helper Python module for mDNS wire encode/decode ──────────────────────
MDNS_HELPER="$TMPDIR_TEST/mdns_helper.py"
cat > "$MDNS_HELPER" <<'PYEOF'
import ipaddress
import socket
import struct
import sys

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353

def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)

def decode_name(buf: bytes, off: int):
    labels = []
    jumped = False
    orig_off = off
    seen = set()
    while True:
        if off in seen or off >= len(buf):
            raise ValueError("corrupt dns name")
        seen.add(off)
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if (ln & 0xC0) == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                orig_off = off + 2
                jumped = True
            off = ptr
            continue
        off += 1
        labels.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
    return ".".join(labels), (orig_off if jumped else off)

def build_query(qname: str, qtype: int, qu: bool = False) -> bytes:
    hdr = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    qclass = 1 | (0x8000 if qu else 0)
    return hdr + encode_name(qname) + struct.pack("!HH", qtype, qclass)

def build_rr(name: str, rtype: int, rclass: int, ttl: int, rdata: bytes) -> bytes:
    return encode_name(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata

def parse_packet(buf: bytes):
    if len(buf) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    is_resp = bool(flags & 0x8000)
    off = 12
    questions = []
    for _ in range(qd):
        name, off = decode_name(buf, off)
        qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
        off += 4
        questions.append((name.lower(), qtype, qclass))
    records = []
    for _ in range(an + ns + ar):
        name, off = decode_name(buf, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        rstart = off
        off += rdlen
        val = rdata
        if rtype == 1 and rdlen == 4:
            val = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and rdlen == 16:
            val = str(ipaddress.IPv6Address(rdata))
        elif rtype == 12:
            val, _ = decode_name(buf, rstart)
            val = val.lower()
        elif rtype == 33 and rdlen >= 6:
            prio, weight, port = struct.unpack("!HHH", buf[rstart:rstart + 6])
            tgt, _ = decode_name(buf, rstart + 6)
            val = (prio, weight, port, tgt.lower())
        records.append({
            "name": name.lower(),
            "type": rtype,
            "class": rclass & 0x7FFF,
            "flush": bool(rclass & 0x8000),
            "ttl": ttl,
            "rdata": val,
        })
    return {"id": txid, "is_resp": is_resp, "questions": questions, "records": records}

def open_mcast_sock(iface_ip: str, timeout: float = 3.0) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", MDNS_PORT))
    mreq = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(iface_ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface_ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    # socket.IP_RECVTTL is in Python 3.14 and later; 12 is its Linux value.
    s.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_RECVTTL", 12), 1)
    s.settimeout(timeout)
    return s
PYEOF

# ── 7. Check 1: `<device>.local` resolution on Node A ────────────────────────
echo "[check 1] desktop-2.local AAAA resolution on Node A"
ip netns exec "$NS_A" python3 - "$MDNS_HELPER" "$LAN_IP_A" "$ADDR_B" <<'PYEOF'
import importlib.util, ipaddress, socket, struct, sys, time

spec = importlib.util.spec_from_file_location("mdns_helper", sys.argv[1])
mh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mh)

iface_ip = sys.argv[2]
expected_v6 = str(ipaddress.IPv6Address(sys.argv[3]))

s = mh.open_mcast_sock(iface_ip, timeout=3.0)
s.sendto(mh.build_query("desktop-2.local", 28), (mh.MDNS_GROUP, mh.MDNS_PORT))

deadline = time.time() + 4.0
found = False
while time.time() < deadline:
    try:
        data, ancdata, _, _ = s.recvmsg(4096, 256)
    except socket.timeout:
        break
    pkt = mh.parse_packet(data)
    if not pkt or not pkt["is_resp"]:
        continue
    ttl_val = None
    for level, ctype, cdata in ancdata:
        if level == socket.IPPROTO_IP and ctype == socket.IP_TTL and len(cdata) >= 4:
            ttl_val = struct.unpack("i", cdata[:4])[0]
    for rr in pkt["records"]:
        if rr["name"] == "desktop-2.local" and rr["type"] == 28 and rr["rdata"] == expected_v6:
            assert rr["flush"], f"expected cache-flush bit on AAAA: {rr}"
            if ttl_val is not None:
                assert ttl_val == 255, f"expected IP_TTL=255, got {ttl_val}"
            found = True
            break
    if found:
        break

assert found, f"did not receive desktop-2.local AAAA={expected_v6}"
PYEOF
echo "[PASS] desktop-2.local resolved to $ADDR_B (0x8000 set, IP_TTL=255)"

# ── 8. Check 2: Avahi #203 spoofed non-link-local source silent drop ─────────
echo "[check 2] Avahi #203 spoofed non-link-local source silent drop"
ip netns exec "$NS_A" python3 - "$MDNS_HELPER" "$SPOOF_IP_A" <<'PYEOF'
import importlib.util, socket, sys

spec = importlib.util.spec_from_file_location("mdns_helper", sys.argv[1])
mh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mh)

spoof_ip = sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
s.bind((spoof_ip, 45353))
s.settimeout(0.8)
s.sendto(mh.build_query("desktop-2.local", 28), ("192.168.61.1", mh.MDNS_PORT))
try:
    data, _ = s.recvfrom(4096)
    raise AssertionError(f"expected silent drop for non-link-local source {spoof_ip}, got {len(data)} bytes")
except socket.timeout:
    pass
PYEOF
echo "[PASS] spoofed non-link-local query silently dropped"

# ── 9. Check 3: Interest-driven _ssh._tcp reflection + collision-safe rewrite ─
echo "[check 3] starting LAN responder on Node B (_ssh._tcp + _printer._tcp)"
ip netns exec "$NS_B" python3 - "$MDNS_HELPER" "$LAN_IP_B" <<'PYEOF' &
import importlib.util, socket, struct, sys

spec = importlib.util.spec_from_file_location("mdns_helper", sys.argv[1])
mh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mh)

iface_ip = sys.argv[2]
s = mh.open_mcast_sock(iface_ip, timeout=30.0)

ptr_ssh = mh.build_rr("_ssh._tcp.local", 12, 1, 120, mh.encode_name("host-b._ssh._tcp.local"))
ptr_prt = mh.build_rr("_printer._tcp.local", 12, 1, 120, mh.encode_name("hp._printer._tcp.local"))
srv_ssh = mh.build_rr(
    "host-b._ssh._tcp.local",
    33,
    1 | 0x8000,
    120,
    struct.pack("!HHH", 0, 0, 22) + mh.encode_name("desktop.local"),
)
a_host = mh.build_rr("desktop.local", 1, 1 | 0x8000, 120, socket.inet_aton(iface_ip))
resp_pkt = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 2) + ptr_ssh + ptr_prt + srv_ssh + a_host

while True:
    try:
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        break
    pkt = mh.parse_packet(data)
    if pkt and not pkt["is_resp"]:
        if any(q[0] == "_ssh._tcp.local" for q in pkt["questions"]):
            s.sendto(resp_pkt, (mh.MDNS_GROUP, mh.MDNS_PORT))
PYEOF
PID_RESP_B=$!
sleep 0.3

echo "[check 3] querying _ssh._tcp.local on Node A and verifying reflection"
ip netns exec "$NS_A" python3 - "$MDNS_HELPER" "$LAN_IP_A" "$ADDR_B" <<'PYEOF'
import importlib.util, ipaddress, socket, sys, time

spec = importlib.util.spec_from_file_location("mdns_helper", sys.argv[1])
mh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mh)

iface_ip = sys.argv[2]
expected_v6 = str(ipaddress.IPv6Address(sys.argv[3]))
s = mh.open_mcast_sock(iface_ip, timeout=4.0)
s.sendto(mh.build_query("_ssh._tcp.local", 12, qu=True), (mh.MDNS_GROUP, mh.MDNS_PORT))

deadline = time.time() + 5.0
saw_ptr = False
saw_srv = False
saw_aaaa = False
while time.time() < deadline:
    try:
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        break
    pkt = mh.parse_packet(data)
    if not pkt or not pkt["is_resp"]:
        continue
    for rr in pkt["records"]:
        assert "_printer" not in rr["name"], f"un-allowlisted _printer leaked: {rr}"
        if rr["name"] == "_ssh._tcp.local" and rr["type"] == 12 and rr["rdata"] == "host-b._ssh._tcp.local":
            assert not rr["flush"], f"PTR must not set cache-flush bit: {rr}"
            saw_ptr = True
        if rr["name"] == "host-b._ssh._tcp.local" and rr["type"] == 33:
            prio, weight, port, tgt = rr["rdata"]
            assert port == 22, f"unexpected SRV port: {rr}"
            assert tgt == "desktop-2.local", f"expected collision-safe SRV.target=desktop-2.local, got {tgt}"
            # A host on this LAN may have a service of the same name.
            assert not rr["flush"], f"SRV from a peer must not set cache-flush bit: {rr}"
            saw_srv = True
        if rr["name"] == "desktop-2.local" and rr["type"] == 28 and rr["rdata"] == expected_v6:
            assert rr["flush"], f"AAAA must set cache-flush bit: {rr}"
            saw_aaaa = True
    if saw_ptr and saw_srv and saw_aaaa:
        break

assert saw_ptr and saw_srv and saw_aaaa, f"incomplete reflection: ptr={saw_ptr} srv={saw_srv} aaaa={saw_aaaa}"
PYEOF
echo "[PASS] _ssh._tcp reflected with SRV.target=desktop-2.local (0x8000 hygiene verified, _printer filtered)"

# ── 10. Check 4: yipctl mdns status --json ───────────────────────────────────
echo "[check 4] yipctl mdns status --json"
mdns_json="$("$YIPCTL" mdns status --json --control "$SOCK_A")"
python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True, d
assert d.get("enabled") is True, d
assert d.get("services") == ["_ssh._tcp"], d
assert "lanA" in d.get("interfaces", []), d
svcs = d.get("reflected_services", [])
assert any(
    s.get("service_type") == "_ssh._tcp"
    and s.get("instance") == "host-b._ssh._tcp.local"
    and s.get("host") == "desktop-2.local"
    and s.get("port") == 22
    for s in svcs
), f"missing reflected service in {svcs}"
' <<<"$mdns_json"
echo "[PASS] yipctl mdns status --json verified"

# ── 11. Check 5: Track 2 unicast DNS-SD over stub resolver ───────────────────
echo "[check 5] Track 2 unicast DNS-SD (_services._dns-sd._udp.yip.internal)"
sd_ans="$(ip netns exec "$NS_A" dig @127.0.0.1 -p "$DNS_PORT" +notcp +tries=1 +time=2 +short PTR _services._dns-sd._udp.yip.internal)"
if ! grep -q "_ssh\._tcp\.yip\.internal\." <<<"$sd_ans"; then
    echo "[FAIL] expected _ssh._tcp.yip.internal. from unicast DNS-SD, got '$sd_ans'"
    dump_logs
    exit 1
fi
echo "[PASS] Track 2 unicast DNS-SD returned _ssh._tcp.yip.internal."

# ── 12. Check 6: TTL=0 goodbye emitted on peer disconnect / shutdown ─────────
echo "[check 6] verifying TTL=0 goodbye emission on Node A shutdown / peer eviction"
GOODBYE_OUT="$TMPDIR_TEST/goodbye.ok"
ip netns exec "$NS_A" python3 - "$MDNS_HELPER" "$LAN_IP_A" "$GOODBYE_OUT" <<'PYEOF' &
import importlib.util, socket, sys, time

spec = importlib.util.spec_from_file_location("mdns_helper", sys.argv[1])
mh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mh)

iface_ip = sys.argv[2]
out_path = sys.argv[3]
s = mh.open_mcast_sock(iface_ip, timeout=5.0)
deadline = time.time() + 5.0
while time.time() < deadline:
    try:
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        break
    pkt = mh.parse_packet(data)
    if not pkt or not pkt["is_resp"]:
        continue
    goodbyes = [rr for rr in pkt["records"] if rr["ttl"] == 0]
    if goodbyes:
        assert all(not rr["flush"] for rr in goodbyes), f"goodbye must clear cache-flush: {goodbyes}"
        with open(out_path, "w") as f:
            f.write("ok\n")
        break
PYEOF
PID_GOODBYE_A=$!
sleep 0.2

kill "$PID_B" 2>/dev/null || true
kill "$PID_A" 2>/dev/null || true
wait "$PID_GOODBYE_A" 2>/dev/null || true

if [ ! -f "$GOODBYE_OUT" ]; then
    echo "[FAIL] did not observe TTL=0 goodbye packet on disconnect/shutdown"
    dump_logs
    exit 1
fi
echo "[PASS] TTL=0 goodbye emitted cleanly (cache-flush cleared)"
echo "[PASS] run-netns-mdns-reflector completed successfully"
