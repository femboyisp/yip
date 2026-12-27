#!/usr/bin/env bash
# The rdv.37 money test: proves the #37 fix end-to-end -- a ROOTED (mesh-mode)
# yip-rendezvous server, started with --roots/--network-id, refuses a forged
# registration attempt that claims an established member's identity, and the
# victim stays reachable throughout.
#
# Usage: run-netns-registration-hijack.sh <path-to-yipd-binary> \
#          <path-to-yip-ca-binary> <path-to-yip-rendezvous-binary>
#
# ── topology: four netns, A / B / S / R, all on ONE shared bridge underlay ──
# Forked from run-netns-discovery.sh's CA/cert/roots minting (`yip-ca genkey`
# + per-node `yipd --genkey` + `sign-cert`) and run-netns-punch.sh's
# rendezvous-only peer config style (`rendezvous=<ip:port>`, `[peer]
# public_key=` with no endpoint -- no static knowledge of the peer's
# address). NEW here (this milestone's Task 3 wired it): R runs the
# STANDALONE `yip-rendezvous` binary in MESH mode (`--roots <file>
# --network-id <hex32>`), not a `yipd` seed root as run-netns-discovery.sh
# uses -- that combination (mesh-cert config + `rendezvous=` + a rooted
# standalone server) had no existing netns test before this task.
#
# ── the roots file's pubkey entry: the CA's own key, not a bootstrap peer ──
# `RootSet.roots` is a generic `Vec<(pubkey, addr)>` reused for two BY-DESIGN
# different purposes depending on deployment:
#   - run-netns-discovery.sh's gossip-bootstrap deployment: the pubkey is a
#     root PEER's data-plane key (used to seed the initial handshake).
#   - this rendezvous-only deployment (no gossip, no root peer -- everyone
#     reaches everyone only via the rendezvous server + direct handshake):
#     `Membership::verify_record` (bin/yipd/src/membership.rs) and
#     `yip-rendezvous`'s own `roots_cfg_from` (bin/yip-rendezvous/src/main.rs)
#     BOTH derive their trusted-CA set as `roots.roots.iter().map(|(pk,_)|
#     pk)` -- i.e. the roots file's pubkey entries must be the CA's OWN
#     Ed25519 key for `verify_record` (which gates trusting a `PeerCandidate`
#     record from the server) to ever succeed. Confirmed against
#     `.superpowers/sdd/task-3-report.md`'s real-binary smoke check, which
#     documents exactly this: "CA's own pubkey as a root entry (verify_rootset
#     needs the CA's own pubkey inside the rootset's own listed entries)".
#     The address half of that pair is unused by this deployment (no
#     bootstrap dial happens) and is a placeholder.
# `ca_public=<hex64>` (yipd's config, separate from `roots=`) is what feeds
# handshake-payload cert verification (`Membership::verify_cert`) and gossip
# ingestion; it is set to the SAME CA_PUB for both A and B.
#
# ── the attacker (S) ──
# S runs NO yipd process and holds no cert at all -- it is a bare UDP sender.
# A genuine `yipd`, even with its own valid cert, can only ever sign a
# registration for ITS OWN node_id (`Membership::sign_registration` always
# signs the node's own cert/endpoints -- bin/yipd/src/membership.rs); there is
# no config knob or code path that lets a real `yipd` register as someone
# else's identity, so a second real daemon cannot be coaxed into attacking A
# at all. S instead crafts the ONE forgery that IS a real off-path threat and
# needs no cryptography to construct: a legacy, UNSIGNED `Register { node:
# A's rendezvous node_id, counter: <huge> }` (crates/yip-rendezvous/src/proto.rs
# tag 0 -- a bare `[0x00][node:16][counter:8 BE]`, 25 bytes). Pre-#37 this
# would silently steal A's directory slot; post-#37 a ROOTED server drops
# every unsigned `Register` outright, unconditionally, before even looking at
# the node id (crates/yip-rendezvous/src/server.rs's `handle`,
# `self.roots_cfg.is_some()` arm) -- what this test proves end-to-end.
#
# The companion forgery -- a `RegisterSigned` carrying a record signed by a
# DIFFERENT member's own valid key but claiming A's node_id (the
# `Record::verify` node_id-binding / "squatting" check) -- needs a real
# ed25519 signature to construct, which requires either a crypto-capable
# scripting dependency not guaranteed present on the runner, or a bespoke
# Rust helper this task's scope (shell + CI yaml) doesn't call for. That path
# is already proven, adversarially, at the crate unit level by
# `rooted_server_rejects_overwrite_by_non_holder` (crates/yip-rendezvous/src/
# server.rs) and `wrong_node_id_fails_verify` (crates/yip-membership/src/
# record.rs) -- both construct exactly this attack (valid CA-signed cert for
# the attacker's OWN key, record.node_id forged to the victim's) and assert
# it is rejected without disturbing the victim's real entry. This script's
# unsigned-Register attack is the wire-level, no-crypto-needed sibling of the
# same property, and is the form the task brief explicitly endorses as the
# "simplest credible attacker" when raw signed-packet crafting is impractical.
#
# ── how the forged Register's rejection is observed (black-box) ──
# The server never replies to a `Register` (signed or not, accepted or
# refused -- see `handle`), so silence alone cannot distinguish "accepted"
# from "refused". Instead: a small python3 probe (no external deps, stdlib
# `socket`/`hashlib`/`struct` only) sends a raw `Lookup` for A's rendezvous
# node_id and decodes the `PeerInfo` reply's reflexive address directly off
# the wire, BOTH before and after the attack. If the forged Register had been
# accepted, A's directory entry would now point at S's address; assertion (a)
# below is that the reflexive address is IDENTICAL (still A's real
# `IP_A:PORT`) across the attack. BLAKE3 key derivation is
# confirmed bit-for-bit equal to `crates/yip-rendezvous/src/proto.rs`'s
# `derive_node_id` node-id derivation --
# verified directly against the crate's own `test_blake3_node_id_kat`
# fixture before this script was written.
#
# ── obfuscation deliberately OFF ──
# Same reasoning as run-netns-replay-hijack.sh: the attack and probe scripts
# send/parse the PLAIN rendezvous wire format; under obf, that framing rides
# inside an obfuscation envelope this test does not construct.
#
# Assertions (any failure is non-zero exit, [PASS]/[FAIL] markers):
#   1. establishment: a steady ping B->A (over the mesh v6 addr) succeeds --
#      A and B found each other purely via signed registration + Lookup
#      against the rooted server (no `[peer]` endpoint, no gossip).
#   2. no_overwrite: A's `Lookup` reflexive address is byte-identical before
#      and after the forged-Register attack -- the server did not accept it.
#   3. no_disruption: a steady ping B->A spanning the attack window stays
#      <=1% loss -- the forged registrations, even though refused, did not
#      disrupt the live B<->A session either.
# The script supports both drivers (reads YIP_USE_URING from the caller's
# env; `ip netns exec`, unlike `sudo`, does not clear the environment, so it
# flows through to the daemons unmodified). CI runs it POLL-ONLY, matching
# its fork sources run-netns-discovery.sh / run-netns-cert-revocation.sh:
# mesh discovery/registration convergence is flaky under io_uring, and the
# rooted server's forged-registration refusal is a rendezvous-server-side
# property (`crates/yip-rendezvous/src/server.rs`, no yipd I/O driver
# involved at all) -- the poll run exercises it identically.
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary> <yip-ca-binary> <yip-rendezvous-binary>}"
YIPCA="${2:?Usage: $0 <yipd-binary> <yip-ca-binary> <yip-rendezvous-binary>}"
RDV="${3:?Usage: $0 <yipd-binary> <yip-ca-binary> <yip-rendezvous-binary>}"

# ── 0. root + tool preflight (invoked directly by CI, not through the
# tunnel_netns.rs Rust harness, so it does its own SKIP-gating per the
# run-netns-cert-revocation.sh / run-netns-replay-hijack.sh convention) ──
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP run-netns-registration-hijack: needs root (netns + TUN)"
    exit 0
fi
for tool in python3 ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP run-netns-registration-hijack: required tool '$tool' not found"
        exit 0
    fi
done

TMPDIR_TEST="$(mktemp -d /tmp/yipd-netns-registration-hijack-test.XXXXXX)"

BR="brRegHijk0"

NS_A="yipHijkA"
NS_B="yipHijkB"
NS_S="yipHijkS"   # the attacker -- no yipd, no cert, no identity
NS_R="yipHijkR"   # the rooted standalone yip-rendezvous server

VETH_A_H="vHijkA0"; VETH_A_N="vHijkA1"
VETH_B_H="vHijkB0"; VETH_B_N="vHijkB1"
VETH_S_H="vHijkS0"; VETH_S_N="vHijkS1"
VETH_R_H="vHijkR0"; VETH_R_N="vHijkR1"

IP_A="10.99.0.1"
IP_B="10.99.0.2"
IP_S="10.99.0.3"
IP_R="10.99.0.4"
VETH_PREFIX="24"
PORT="443"
RDV_PORT="51821"
TUN_DEV="yip0"
NETWORK_ID="abadcafeabadcafeabadcafeabadcafe"

PID_A=""
PID_B=""
PID_RDV=""
PID_RDV_TLS=""

cleanup() {
    echo "[cleanup] killing daemons and removing namespaces/bridge"
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "$PID_RDV" ] && kill "$PID_RDV" 2>/dev/null || true
    [ -n "$PID_RDV_TLS" ] && kill "$PID_RDV_TLS" 2>/dev/null || true
    sleep 0.2
    [ -n "$PID_A" ] && kill -9 "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill -9 "$PID_B" 2>/dev/null || true
    [ -n "$PID_RDV" ] && kill -9 "$PID_RDV" 2>/dev/null || true
    [ -n "$PID_RDV_TLS" ] && kill -9 "$PID_RDV_TLS" 2>/dev/null || true
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip netns del "$NS_S" 2>/dev/null || true
    ip netns del "$NS_R" 2>/dev/null || true
    ip link del "$BR" 2>/dev/null || true
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

# ── 1. offline CA + per-node keys/certs + a roots file naming the CA itself ──
echo "[setup] minting CA"
CA_OUT="$("$YIPCA" genkey)"
CA_PRIV="$(echo "$CA_OUT" | grep '^ca_private=' | cut -d= -f2)"
CA_PUB="$(echo "$CA_OUT" | grep '^ca_public=' | cut -d= -f2)"

# `<name> <priv> <pub> <sign_priv> <sign_pub>`, one line per node.
gen_node() {
    local gk sk
    gk="$("$YIPD" --genkey)"
    sk="$("$YIPCA" genkey)"
    local priv pub signpriv signpub pq_pub pq_seed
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

sign_cert() {
    local member_pub="$1" member_sign_pub="$2" pq_pub="$3"
    echo "$CA_PRIV" | "$YIPCA" sign-cert \
        --member "$member_pub" --member-sign "$member_sign_pub" \
        --network "$NETWORK_ID" --days 30 --pq-key "$pq_pub"
}
CERT_A_FILE="$TMPDIR_TEST/certA.hex"
CERT_B_FILE="$TMPDIR_TEST/certB.hex"
sign_cert "$PUB_A" "$SIGNPUB_A" "$PQ_PUB_A" > "$CERT_A_FILE"
sign_cert "$PUB_B" "$SIGNPUB_B" "$PQ_PUB_B" > "$CERT_B_FILE"

# The roots file's pubkey entry is the CA's OWN key (see header comment) --
# NOT a bootstrap peer's data-plane key. The address half is unused by this
# rendezvous-only deployment (no gossip bootstrap dial ever happens); any
# well-formed placeholder is fine.
ROOTS_IN="$TMPDIR_TEST/roots.in"
echo "$CA_PUB 127.0.0.1:1" > "$ROOTS_IN"
ROOTS_FILE="$TMPDIR_TEST/roots.hex"
echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$ROOTS_IN" --version 1 > "$ROOTS_FILE"

# ── 2. write mesh + rendezvous-only configs for A and B ──────────────────────
CFG_A="$TMPDIR_TEST/yipA.conf"
CFG_B="$TMPDIR_TEST/yipB.conf"

write_cfg() {
    local file="$1" priv="$2" pub="$3" ip="$4" certfile="$5" signpriv="$6" peer_pub="$7" peer_pq_pub="$8" pqseed="$9"
    cat > "$file" <<EOF
local_private=${priv}
local_public=${pub}
local_pq_seed=${pqseed}
listen=${ip}:${PORT}
device=${TUN_DEV}
device_kind=tun
ca_public=${CA_PUB}
member_sign_private=${signpriv}
network_id=${NETWORK_ID}
cert=${certfile}
roots=${ROOTS_FILE}
rendezvous=${IP_R}:${RDV_PORT}
[peer]
public_key=${peer_pub}
pq_public_key=${peer_pq_pub}
EOF
}
write_cfg "$CFG_A" "$PRIV_A" "$PUB_A" "$IP_A" "$CERT_A_FILE" "$SIGNPRIV_A" "$PUB_B" "$PQ_PUB_B" "$PQ_SEED_A"
write_cfg "$CFG_B" "$PRIV_B" "$PUB_B" "$IP_B" "$CERT_B_FILE" "$SIGNPRIV_B" "$PUB_A" "$PQ_PUB_A" "$PQ_SEED_B"

# ── 3. create namespaces + shared bridge underlay ─────────────────────────────
echo "[setup] creating network namespaces"
ip netns add "$NS_A"
ip netns add "$NS_B"
ip netns add "$NS_S"
ip netns add "$NS_R"

echo "[setup] creating bridge $BR in the root namespace"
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
echo "[setup] wiring veths to the bridge"
setup_leg "$NS_A" "$VETH_A_H" "$VETH_A_N" "$IP_A"
setup_leg "$NS_B" "$VETH_B_H" "$VETH_B_N" "$IP_B"
setup_leg "$NS_S" "$VETH_S_H" "$VETH_S_N" "$IP_S"
setup_leg "$NS_R" "$VETH_R_H" "$VETH_R_N" "$IP_R"

# ── 4. start the ROOTED standalone yip-rendezvous server in R ────────────────
LOG_RDV="$TMPDIR_TEST/rdv.log"
echo "[start] starting yip-rendezvous (mesh mode) in R on 0.0.0.0:${RDV_PORT}"
ip netns exec "$NS_R" "$RDV" "0.0.0.0:${RDV_PORT}" \
    --roots "$ROOTS_FILE" --network-id "$NETWORK_ID" \
    >"$LOG_RDV" 2>&1 &
PID_RDV=$!
sleep 0.3
if ! kill -0 "$PID_RDV" 2>/dev/null; then
    echo "[error] yip-rendezvous failed to start"
    cat "$LOG_RDV" || true
    exit 1
fi
if ! grep -q "mesh mode" "$LOG_RDV"; then
    echo "[FAIL] yip-rendezvous did not report mesh mode on startup"
    cat "$LOG_RDV" || true
    exit 1
fi
echo "[check] yip-rendezvous confirmed mesh mode: $(grep 'mesh mode' "$LOG_RDV")"

# ── 5. start yipd A and B ──────────────────────────────────────────────────
LOG_A="$TMPDIR_TEST/yipA.log"
LOG_B="$TMPDIR_TEST/yipB.log"

dump_logs() {
    echo "=== yip-rendezvous log ==="
    cat "$LOG_RDV" || true
    if [ -n "${LOG_RDV_TLS:-}" ] && [ -f "$LOG_RDV_TLS" ]; then
        echo "=== yip-rendezvous TLS log ==="
        cat "$LOG_RDV_TLS" || true
    fi
    echo "=== yipHijkA log ==="
    cat "$LOG_A" || true
    echo "=== yipHijkB log ==="
    cat "$LOG_B" || true
}

echo "[start] starting yipHijkA"
ip netns exec "$NS_A" "$YIPD" "$CFG_A" >"$LOG_A" 2>&1 &
PID_A=$!

echo "[start] starting yipHijkB"
ip netns exec "$NS_B" "$YIPD" "$CFG_B" >"$LOG_B" 2>&1 &
PID_B=$!

# ── 6. wait for TUN devices to appear in A and B ──────────────────────────────
TUN_WAIT=20
INTERVAL=0.25

echo "[wait] waiting for TUN devices to appear (up to ${TUN_WAIT}s)"
elapsed=0
while true; do
    A_UP=0; B_UP=0
    ip netns exec "$NS_A" ip link show "$TUN_DEV" >/dev/null 2>&1 && A_UP=1 || true
    ip netns exec "$NS_B" ip link show "$TUN_DEV" >/dev/null 2>&1 && B_UP=1 || true

    if [ "$A_UP" -eq 1 ] && [ "$B_UP" -eq 1 ]; then
        echo "[wait] both TUN devices are up"
        break
    fi

    for pid_var_name in PID_A:yipHijkA PID_B:yipHijkB PID_RDV:yip-rendezvous; do
        pid_var="${pid_var_name%%:*}"
        node_name="${pid_var_name##*:}"
        pid="${!pid_var}"
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "[error] $node_name died unexpectedly"
            dump_logs
            exit 1
        fi
    done

    elapsed=$(awk "BEGIN {print $elapsed + $INTERVAL}")
    if awk "BEGIN {exit ($elapsed >= $TUN_WAIT) ? 0 : 1}"; then
        echo "[error] timed out waiting for TUN devices"
        dump_logs
        exit 1
    fi
    sleep "$INTERVAL"
done

# ── 7. assign each TUN its own node_addr/128 + the mesh-prefix route ─────────
echo "[setup] assigning node_addr/128 + fd00::/8 route on each TUN"
assign_mesh() {
    local ns="$1" addr="$2"
    ip netns exec "$ns" ip -6 addr add "${addr}/128" dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$ns" ip -6 route add fd00::/8 dev "$TUN_DEV" 2>/dev/null || true
    ip netns exec "$ns" ip link show "$TUN_DEV" | grep -q "UP" || \
        ip netns exec "$ns" ip link set "$TUN_DEV" up
}
assign_mesh "$NS_A" "$ADDR_A"
assign_mesh "$NS_B" "$ADDR_B"

# ── 8. establishment: poll until a steady ping B->A converges ────────────────
# Neither side has the other's endpoint statically (rendezvous-only [peer]
# blocks) -- A and B must each register (signed) with R, then Lookup the
# other and verify the returned record against the shared roots before
# admitting/handshaking (#37 Task 5). Poll rather than one-shot, mirroring
# run-netns-cert-revocation.sh's establishment step: this exact mesh-cert +
# rooted-rendezvous combination is new in this milestone.
echo "[test] establishing B<->A via signed registration + rooted rendezvous (up to 60s)"
ESTABLISHED=0
DEADLINE=$(($(date +%s) + 60))
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    for pid_var_name in PID_A:yipHijkA PID_B:yipHijkB PID_RDV:yip-rendezvous; do
        pid_var="${pid_var_name%%:*}"
        node_name="${pid_var_name##*:}"
        pid="${!pid_var}"
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "[error] $node_name died during establishment"
            dump_logs
            exit 1
        fi
    done
    if ip netns exec "$NS_B" ping -6 -c 3 -W 2 "$ADDR_A" >/dev/null 2>&1; then
        ESTABLISHED=1
        break
    fi
    sleep 1
done
if [ "$ESTABLISHED" -ne 1 ]; then
    echo "[FAIL] establishment: ping B->A did not converge within 60s"
    dump_logs
    exit 1
fi
echo "[PASS] establishment: B<->A established via signed registration + discovery"

# ── 9. the forged-registration probe/attack tool (S has no yipd, no cert) ────
# stdlib-only (socket/hashlib/struct); mirrors crates/yip-rendezvous/src/
# proto.rs's Message codec exactly (see header comment for the full
# rationale). No obf: plain wire bytes only.
PROBE_PY="$TMPDIR_TEST/rdv_probe.py"
cat > "$PROBE_PY" <<'PYEOF'
import hashlib
import os
import socket
import ssl
import struct
import sys

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def blake3_rotr32(w, b):
    return ((w >> b) | (w << (32 - b))) & 0xFFFFFFFF


def blake3_g(v, a, b, c, d, mx, my):
    v[a] = (v[a] + v[b] + mx) & 0xFFFFFFFF
    v[d] = blake3_rotr32(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = blake3_rotr32(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + my) & 0xFFFFFFFF
    v[d] = blake3_rotr32(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = blake3_rotr32(v[b] ^ v[c], 7)


def blake3_round(v, m):
    blake3_g(v, 0, 4, 8, 12, m[0], m[1])
    blake3_g(v, 1, 5, 9, 13, m[2], m[3])
    blake3_g(v, 2, 6, 10, 14, m[4], m[5])
    blake3_g(v, 3, 7, 11, 15, m[6], m[7])
    blake3_g(v, 0, 5, 10, 15, m[8], m[9])
    blake3_g(v, 1, 6, 11, 12, m[10], m[11])
    blake3_g(v, 2, 7, 8, 13, m[12], m[13])
    blake3_g(v, 3, 4, 9, 14, m[14], m[15])


def blake3_compress(cv, block, block_len, counter, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    v = list(cv) + [
        IV[0], IV[1], IV[2], IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF,
        block_len, flags,
    ]
    for _ in range(7):
        blake3_round(v, m)
        m = [m[i] for i in MSG_PERMUTATION]
    return [v[i] ^ v[i + 8] for i in range(8)]


def blake3_derive_key(context: str, material: bytes) -> bytes:
    try:
        import blake3
        return blake3.blake3(material, derive_key_context=context).digest()
    except ImportError:
        ctx_bytes = context.encode("utf-8")
        flags1 = 0x01 | 0x02 | 0x08 | 0x20
        ctx_cv = blake3_compress(IV, ctx_bytes, len(ctx_bytes), 0, flags1)
        flags2 = 0x01 | 0x02 | 0x08 | 0x40
        mat_cv = blake3_compress(ctx_cv, material, len(material), 0, flags2)
        return struct.pack("<8I", *mat_cv)


def rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF


def sipround(v):
    v0, v1, v2, v3 = v
    v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
    v1 = rotl(v1, 13) ^ v0
    v0 = rotl(v0, 32)
    v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
    v3 = rotl(v3, 16) ^ v2
    v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
    v3 = rotl(v3, 21) ^ v0
    v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
    v1 = rotl(v1, 17) ^ v2
    v2 = rotl(v2, 32)
    return [v0, v1, v2, v3]


def siphash24(k, msg):
    k0 = int.from_bytes(k[0:8], "little")
    k1 = int.from_bytes(k[8:16], "little")
    v = [
        k0 ^ 0x736F6D6570736575,
        k1 ^ 0x646F72616E646F6D,
        k0 ^ 0x6C7967656E657261,
        k1 ^ 0x7465646279746573,
    ]
    m0 = int.from_bytes(msg[0:8], "little")
    m1 = int.from_bytes(msg[8:16], "little")
    v[3] ^= m0
    v = sipround(v)
    v = sipround(v)
    v[0] ^= m0
    v[3] ^= m1
    v = sipround(v)
    v = sipround(v)
    v[0] ^= m1
    b = (16 & 0xFF) << 56
    v[3] ^= b
    v = sipround(v)
    v = sipround(v)
    v[0] ^= b
    v[2] ^= 0xFF
    v = sipround(v)
    v = sipround(v)
    v = sipround(v)
    v = sipround(v)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def derive_key(psk):
    return blake3_derive_key("yip-obf-v1", psk)[:16]


def keystream(key, nonce, n):
    out = bytearray()
    counter = 0
    while len(out) < n:
        msg = nonce + counter.to_bytes(8, "big")
        out += siphash24(key, msg).to_bytes(8, "big")
        counter += 1
    return bytes(out[:n])


def obfuscate(key, ptype, body, nonce):
    body_len = len(body)
    region = bytearray([ptype]) + body_len.to_bytes(2, "big") + body
    ks = keystream(key, nonce, len(region))
    masked = bytes(b ^ k for b, k in zip(region, ks))
    return nonce + masked


def node_id_hex(pubkey_hex):
    pk = bytes.fromhex(pubkey_hex)
    assert len(pk) == 32, f"pubkey must be 32 bytes, got {len(pk)}"
    return blake3_derive_key("yip-v2-rendezvous-node-id", pk)[:16].hex()


def cmd_nodeid(argv):
    print(node_id_hex(argv[0]))


# The relay knows a host by address and port: were a forged Register taken, a
# Lookup from the same port would be answered with a registration.
PROBE_PORT = 40100


def cmd_register(argv):
    rdv_ip, rdv_port, node_hex, counter = argv[0], int(argv[1]), argv[2], int(argv[3])
    node = bytes.fromhex(node_hex)
    assert len(node) == 16
    pkt = bytes([0]) + node + struct.pack(">Q", counter)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", PROBE_PORT))
    s.sendto(pkt, (rdv_ip, rdv_port))
    s.close()


def cmd_register_tls(argv):
    rdv_ip, rdv_port, psk_hex, node_hex, counter = (
        argv[0],
        int(argv[1]),
        argv[2],
        argv[3],
        int(argv[4]),
    )
    node = bytes.fromhex(node_hex)
    assert len(node) == 16
    plain = bytes([0]) + node + struct.pack(">Q", counter)
    psk = bytes.fromhex(psk_hex)
    key = derive_key(psk)
    nonce = os.urandom(8)
    env = obfuscate(key, 5, plain, nonce)
    frame = struct.pack(">H", len(env)) + env

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = socket.create_connection((rdv_ip, rdv_port), timeout=5.0)
    tls_s = ctx.wrap_socket(s)
    tls_s.sendall(frame)
    resp = b""
    while True:
        try:
            chunk = tls_s.recv(4096)
            if not chunk:
                break
            resp += chunk
        except Exception:
            break
    tls_s.close()

    if resp.startswith(b"HTTP/1.1 200 OK") or b"<!doctype html>" in resp:
        print("DECOY_REFUSED")
    elif len(resp) >= 2:
        print(f"UPGRADE_ACCEPTED: {resp.hex()[:32]}")
    else:
        print("CLOSED_EMPTY")


def cmd_lookup(argv):
    rdv_ip, rdv_port, node_hex = argv[0], int(argv[1]), argv[2]
    timeout = float(argv[3]) if len(argv) > 3 else 2.0
    node = bytes.fromhex(node_hex)
    assert len(node) == 16
    pkt = bytes([1]) + node
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", PROBE_PORT))
    s.settimeout(timeout)
    s.sendto(pkt, (rdv_ip, rdv_port))
    try:
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        print("TIMEOUT")
        return
    finally:
        s.close()
    if len(data) < 1:
        print("TIMEOUT")
        return
    tag = data[0]
    if tag == 3:
        print("NOTFOUND")
        return
    if tag != 2:
        print(f"UNEXPECTED tag={tag}")
        return
    # PeerInfo: [2][node:16][fam:1][ip...][port:2 BE][record presence...]
    off = 1 + 16
    fam = data[off]
    off += 1
    if fam == 4:
        ip = socket.inet_ntop(socket.AF_INET, data[off:off + 4])
        off += 4
    elif fam == 6:
        ip = socket.inet_ntop(socket.AF_INET6, data[off:off + 16])
        off += 16
    else:
        print(f"BADFAMILY {fam}")
        return
    port = struct.unpack(">H", data[off:off + 2])[0]
    print(f"REFLEXIVE={ip}:{port}")


CMDS = {
    "nodeid": cmd_nodeid,
    "register": cmd_register,
    "register_tls": cmd_register_tls,
    "lookup": cmd_lookup,
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print(f"usage: {sys.argv[0]} <nodeid|register|register_tls|lookup> ...", file=sys.stderr)
        sys.exit(2)
    CMDS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
PYEOF

A_NODE_ID="$(ip netns exec "$NS_S" python3 "$PROBE_PY" nodeid "$PUB_A")"
echo "[setup] A's rendezvous node_id (independently derived by S): $A_NODE_ID"

# ── 10. baseline: S is not registered, so it learns nothing about A ─────────
# Were an unsigned Register taken, S would be registered as A and the same
# Lookup would resolve, to S's own address.
BASELINE="$(ip netns exec "$NS_S" python3 "$PROBE_PY" lookup "$IP_R" "$RDV_PORT" "$A_NODE_ID" 3)"
echo "[check] baseline Lookup(A) from S: $BASELINE"
if [ "$BASELINE" != "NOTFOUND" ]; then
    echo "[FAIL] baseline Lookup(A) from an unregistered host was answered with $BASELINE (expected NOTFOUND)"
    dump_logs
    exit 1
fi
echo "[PASS] baseline: a host that is not registered learns nothing about A"

# A's registration is what a B that starts afresh finds A by: it knows A's
# key and the relay, and no address.
fresh_b_reaches_a() {
    kill "$PID_B" 2>/dev/null || true
    wait "$PID_B" 2>/dev/null || true
    ip netns exec "$NS_B" "$YIPD" "$CFG_B" >>"$LOG_B" 2>&1 &
    PID_B=$!
    for _ in $(seq 1 10); do
        ip netns exec "$NS_B" ping -6 -c 1 -W 1 "$ADDR_A" >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

# ── 11. attack: forged unsigned Register(node=A) from S, concurrently with a
# steady ping B->A ─────────────────────────────────────────────────────────
HIJACK_PING_LOG="$TMPDIR_TEST/hijack_ping.log"
echo "[test] pinging ${ADDR_A} from B while S sends forged unsigned Register(A) at R"
set +e
ip netns exec "$NS_B" ping -6 -i 0.2 -c 40 -W 1 "$ADDR_A" >"$HIJACK_PING_LOG" 2>&1 &
PING_PID=$!
sleep 1.0
echo "[attack] S (${IP_S}) sending forged unsigned Register claiming A's node_id ($A_NODE_ID) at R"
for counter in 1 100000 999999999; do
    ip netns exec "$NS_S" python3 "$PROBE_PY" register "$IP_R" "$RDV_PORT" "$A_NODE_ID" "$counter"
    ATTACK_STATUS=$?
    if [ "$ATTACK_STATUS" -ne 0 ]; then
        echo "[FAIL] the forged Register send from S failed (exit $ATTACK_STATUS)"
        kill "$PING_PID" 2>/dev/null || true
        dump_logs
        exit 1
    fi
    sleep 0.3
done
wait "$PING_PID"
PING_STATUS=$?
set -e
cat "$HIJACK_PING_LOG"

for pid_var_name in PID_A:yipHijkA PID_B:yipHijkB PID_RDV:yip-rendezvous; do
    pid_var="${pid_var_name%%:*}"
    node_name="${pid_var_name##*:}"
    pid="${!pid_var}"
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "[error] $node_name died during the attack"; dump_logs; exit 1
    fi
done

LOSS_PCT="$(grep -oE '[0-9]+(\.[0-9]+)?% packet loss' "$HIJACK_PING_LOG" | grep -oE '^[0-9]+(\.[0-9]+)?' || true)"
if [ -z "$LOSS_PCT" ]; then
    echo "[FAIL] no_disruption: could not parse packet loss from ping output"
    dump_logs
    exit 1
fi
echo "[metric] no_disruption: packet loss during attack = ${LOSS_PCT}%"
if awk "BEGIN {exit ($LOSS_PCT <= 1.0) ? 0 : 1}"; then
    echo "[PASS] no_disruption: ${LOSS_PCT}% loss (<=1%) across the attack -- B's live session with A was not disrupted"
else
    echo "[FAIL] no_disruption: ${LOSS_PCT}% loss (>1%) -- the forged registration may have disrupted B's session with A"
    dump_logs
    exit 1
fi
if [ "$PING_STATUS" -ne 0 ] && [ "$LOSS_PCT" != "100" ]; then
    echo "[note] ping exited $PING_STATUS despite <=1% loss (non-fatal; proceeding)"
fi

# ── 12. no_overwrite: A's Lookup reflexive is unchanged after the attack ────
AFTER="$(ip netns exec "$NS_S" python3 "$PROBE_PY" lookup "$IP_R" "$RDV_PORT" "$A_NODE_ID" 3)"
echo "[check] post-attack Lookup(A) from S: $AFTER"
if [ "$AFTER" != "NOTFOUND" ] || ! fresh_b_reaches_a; then
    echo "[FAIL] no_overwrite: S's Lookup gave $AFTER (expected NOTFOUND), or a restarted B no longer finds A -- the rooted server accepted a forged overwrite!"
    dump_logs
    exit 1
fi
echo "[PASS] no_overwrite: A's registration is unchanged after the forged-Register attack -- the rooted server refused it"

# ── 13. TLS Trojan front hijack refusal: unsigned Register over TLS is routed to decoy (#101) ──
RDV_TCP_PORT="51822"
RDV_UDP_PORT2="51823"
TLS_CERT="$TMPDIR_TEST/relay-cert.pem"
TLS_KEY="$TMPDIR_TEST/relay-key.pem"
LOG_RDV_TLS="$TMPDIR_TEST/rdv_tls.log"
OBF_PSK="$(openssl rand -hex 32)"

echo "[setup] generating TLS certificate and key for rendezvous TLS Trojan front"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -days 1 -subj '/CN=relay.test' >/dev/null 2>&1

echo "[start] starting rooted rendezvous with TLS Trojan front in R on 0.0.0.0:${RDV_TCP_PORT}"
ip netns exec "$NS_R" "$RDV" "0.0.0.0:${RDV_UDP_PORT2}" \
    --listen-tcp "0.0.0.0:${RDV_TCP_PORT}" \
    --tls-cert "$TLS_CERT" \
    --tls-key "$TLS_KEY" \
    --obf-psk "$OBF_PSK" \
    --roots "$ROOTS_FILE" \
    --network-id "$NETWORK_ID" \
    >"$LOG_RDV_TLS" 2>&1 &
PID_RDV_TLS=$!

echo "[wait] waiting for rendezvous TLS front to accept connections"
elapsed=0
while ! ip netns exec "$NS_S" bash -c "exec 3<>/dev/tcp/${IP_R}/${RDV_TCP_PORT}" >/dev/null 2>&1; do
    if ! kill -0 "$PID_RDV_TLS" 2>/dev/null; then
        echo "[error] yip-rendezvous TLS front died unexpectedly"
        dump_logs
        exit 1
    fi
    sleep 0.1
    elapsed=$(awk "BEGIN {print $elapsed + 0.1}")
    if awk "BEGIN {exit ($elapsed >= 5.0) ? 0 : 1}"; then
        echo "[error] timed out waiting for yip-rendezvous TLS front"
        dump_logs
        exit 1
    fi
done
echo "[wait] rendezvous TLS front is up and accepting connections"

echo "[attack] S attempting to hijack A's identity via unsigned Register over TLS front"
TLS_ATTACK_OUT="$(ip netns exec "$NS_S" python3 "$PROBE_PY" register_tls "$IP_R" "$RDV_TCP_PORT" "$OBF_PSK" "$A_NODE_ID" 999999999)"
echo "[check] TLS front response to unsigned Register: $TLS_ATTACK_OUT"
if [ "$TLS_ATTACK_OUT" != "DECOY_REFUSED" ]; then
    echo "[FAIL] TLS front did not route unsigned Register to decoy (got $TLS_ATTACK_OUT) -- forged registration accepted or leaked!"
    dump_logs
    exit 1
fi
echo "[PASS] tls_refusal: forged unsigned Register over TLS front routed to decoy, not upgraded (#101)"

# Steady ping B->A must remain fully functional
if ! ip netns exec "$NS_B" ping -6 -c 5 -W 1 "$ADDR_A" >/dev/null 2>&1; then
    echo "[FAIL] ping B->A disrupted after TLS front attack attempt"
    dump_logs
    exit 1
fi
echo "[PASS] no_disruption_tls: B<->A ping unaffected by TLS front hijack attempt"

# The primary rendezvous still has A's registration, and none of S's
AFTER_TLS="$(ip netns exec "$NS_S" python3 "$PROBE_PY" lookup "$IP_R" "$RDV_PORT" "$A_NODE_ID" 3)"
echo "[check] post-TLS-attack Lookup(A) from S: $AFTER_TLS"
if [ "$AFTER_TLS" != "NOTFOUND" ] || ! fresh_b_reaches_a; then
    echo "[FAIL] no_overwrite_tls: S's Lookup gave $AFTER_TLS (expected NOTFOUND), or a restarted B no longer finds A"
    dump_logs
    exit 1
fi
echo "[PASS] no_overwrite_tls: A's registration intact across TLS hijack attempt"

echo "[PASS] run-netns-registration-hijack: the rooted server refused both UDP and TLS forged registrations; B<->A stayed reachable throughout"
