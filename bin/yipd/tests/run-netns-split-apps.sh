#!/usr/bin/env bash
# Split-tunnel app rules (#563): an app in an excluded cgroup reaches its
# destination over the underlay while another app goes through the tunnel.
#
# Usage: run-netns-split-apps.sh <path-to-yipd-binary>
#
# Two namespaces (A, B) joined by a veth; yipd in each. B holds the target
# 192.0.2.100 on lo and a UDP server that answers with the source address it
# saw. A routes the target into the tunnel (192.0.2.100/32 dev yip0) and has
# a default route over the veth. So from A:
#   - through the tunnel, B sees A's tunnel address (10.9.0.1);
#   - over the underlay (masqueraded), B sees A's veth address (10.0.0.1).
#
# yipd A runs under `nsenter --net` (not `ip netns exec`, which remounts /sys
# and hides cgroup2), and so does each client, after moving itself into its
# cgroup. Checks:
#   1. the excluded app's packets arrive over the underlay, the other app's
#      through the tunnel;
#   2. after the excluded cgroup is recreated (new cgroup id), its traffic is
#      on the underlay again within a second (the poll reloads nft);
#   3. with the app table emptied (the underlay route gone), the excluded
#      app's traffic is blocked: refused, and nothing reaches B;
#   4. `split set --disable` takes the nft table and rules out.
set -euo pipefail

YIPD="${1:?usage: run-netns-split-apps.sh <path-to-yipd>}"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP split_app_cgroup_excluded: needs root"
    exit 0
fi
for tool in nft python3 nsenter; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP split_app_cgroup_excluded: $tool not installed"
        exit 0
    fi
done
CG=/sys/fs/cgroup
if [ ! -e "$CG/cgroup.controllers" ]; then
    echo "SKIP split_app_cgroup_excluded: no cgroup v2 at $CG"
    exit 0
fi

TMP="$(mktemp -d /tmp/yipd-split-apps.XXXXXX)"
NS_A=yipSplitA
NS_B=yipSplitB
TEST_CG="yip-split-test-$$"
TARGET=192.0.2.100
PORT_UDP=5555
PID_A=""
PID_B=""
PID_SRV=""

cleanup() {
    for p in "$PID_SRV" "$PID_A" "$PID_B"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    sleep 0.3
    for p in "$PID_SRV" "$PID_A" "$PID_B"; do
        [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
    done
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    rmdir "$CG/$TEST_CG/excl" "$CG/$TEST_CG/tun" "$CG/$TEST_CG" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
    echo "[FAIL] $*"
    echo "--- yipd A"; cat "$TMP/a.log" || true
    echo "--- yipd B"; cat "$TMP/b.log" || true
    echo "--- server"; cat "$TMP/srv.log" || true
    echo "--- nft (A)"; nsenter --net="/run/netns/$NS_A" nft list ruleset || true
    echo "--- rules (A)"; ip -n "$NS_A" rule || true
    echo "--- table 5970 (A)"; ip -n "$NS_A" route show table 5970 || true
    exit 1
}

ln -s "$YIPD" "$TMP/yipctl"
k() { sed -n "s/^$1=//p" <<<"$2"; }
GA="$("$YIPD" --genkey)"
GB="$("$YIPD" --genkey)"

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add vsplA type veth peer name vsplB
ip link set vsplA netns "$NS_A"
ip link set vsplB netns "$NS_B"
ip -n "$NS_A" addr add 10.0.0.1/24 dev vsplA
ip -n "$NS_B" addr add 10.0.0.2/24 dev vsplB
for ns in "$NS_A" "$NS_B"; do
    ip -n "$ns" link set lo up
done
ip -n "$NS_A" link set vsplA up
ip -n "$NS_B" link set vsplB up
ip -n "$NS_A" route add default via 10.0.0.2 dev vsplA
ip -n "$NS_B" addr add "$TARGET/32" dev lo

cat >"$TMP/a.conf" <<EOF
local_private=$(k private "$GA")
local_public=$(k public "$GA")
peer_public=$(k public "$GB")
pq_public_key=$(k pq_public "$GB")
listen=10.0.0.1:443
peer_endpoint=10.0.0.2:443
device=yip0
initiate=false
control_socket=$TMP/a.sock
EOF
cat >"$TMP/b.conf" <<EOF
local_private=$(k private "$GB")
local_public=$(k public "$GB")
peer_public=$(k public "$GA")
pq_public_key=$(k pq_public "$GA")
listen=10.0.0.2:443
peer_endpoint=10.0.0.1:443
device=yip0
initiate=true
control_socket=$TMP/b.sock
EOF

nsenter --net="/run/netns/$NS_A" "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 &
PID_B=$!

for _ in $(seq 1 80); do
    if ip -n "$NS_A" link show yip0 >/dev/null 2>&1 && ip -n "$NS_B" link show yip0 >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done
ip -n "$NS_A" link show yip0 >/dev/null 2>&1 || fail "no yip0 in A"
ip -n "$NS_B" link show yip0 >/dev/null 2>&1 || fail "no yip0 in B"
ip -n "$NS_A" addr add 10.9.0.1/24 dev yip0
ip -n "$NS_B" addr add 10.9.0.2/24 dev yip0
ip -n "$NS_A" link set yip0 up
ip -n "$NS_B" link set yip0 up
# The target goes into the tunnel by default.
ip -n "$NS_A" route add "$TARGET/32" dev yip0

# The UDP server in B: answers with the source address it saw, and logs it.
cat >"$TMP/srv.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, addr = s.recvfrom(2048)
    print(f"{data.decode(errors='replace')} from {addr[0]}", flush=True)
    s.sendto(f"via {addr[0]}".encode(), addr)
EOF
ip netns exec "$NS_B" python3 "$TMP/srv.py" "$TARGET" "$PORT_UDP" >"$TMP/srv.log" 2>&1 &
PID_SRV=$!

# The client: sends a tag, prints the reply ("via <addr>") or the error.
cat >"$TMP/cli.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.sendto(sys.argv[3].encode(), (sys.argv[1], int(sys.argv[2])))
    print(s.recvfrom(2048)[0].decode())
except OSError as e:
    print(f"error {e.__class__.__name__} {e.errno}")
EOF

mkdir -p "$CG/$TEST_CG/excl" "$CG/$TEST_CG/tun"

# app <cgroup> <tag>: one exchange from a process in that cgroup, in A.
app() {
    bash -c 'echo $$ > "$1/cgroup.procs" && exec nsenter --net="$2" python3 "$3" "$4" "$5" "$6"' \
        _ "$CG/$TEST_CG/$1" "/run/netns/$NS_A" "$TMP/cli.py" "$TARGET" "$PORT_UDP" "$2"
}

# The tunnel works (retry while the handshake settles).
ok=0
for _ in $(seq 1 20); do
    if [ "$(app tun warmup)" = "via 10.9.0.1" ]; then
        ok=1
        break
    fi
    sleep 0.5
done
[ "$ok" = 1 ] || fail "the tunnel does not carry the target"

ip netns exec "$NS_A" "$TMP/yipctl" split set -c "$TMP/a.sock" --enable --mode exclude \
    --apps "cgroup:$TEST_CG/excl" || fail "split set refused"

# 1. Excluded app over the underlay; the other through the tunnel.
r="$(app excl one-excl)"
[ "$r" = "via 10.0.0.1" ] || fail "excluded app: got '$r', want 'via 10.0.0.1'"
grep -q "one-excl from 10.0.0.1" "$TMP/srv.log" || fail "B did not see the excluded app on the underlay"
r="$(app tun one-tun)"
[ "$r" = "via 10.9.0.1" ] || fail "tunnelled app: got '$r', want 'via 10.9.0.1'"
echo "[PASS] excluded app on the underlay, the other through the tunnel"

# 2. Recreate the excluded cgroup: a new id, picked up by the next poll.
rmdir "$CG/$TEST_CG/excl"
mkdir "$CG/$TEST_CG/excl"
sleep 1.2
r="$(app excl two-excl)"
[ "$r" = "via 10.0.0.1" ] || fail "recreated cgroup: got '$r', want 'via 10.0.0.1'"
echo "[PASS] a recreated cgroup is excluded again within a second"

# 3. No underlay route in the app table: blocked, never tunnelled.
ip -n "$NS_A" route flush table 5970
r="$(app excl three-excl)"
case "$r" in
    error*) ;;
    *) fail "with an empty app table: got '$r', want an error" ;;
esac
if grep -q "three-excl" "$TMP/srv.log"; then
    fail "with an empty app table, the excluded app's packet reached B: $(grep three-excl "$TMP/srv.log")"
fi
echo "[PASS] with no route in the app table, the excluded app is blocked ($r)"
r="$(app tun three-tun)"
[ "$r" = "via 10.9.0.1" ] || fail "tunnelled app after the flush: got '$r'"

# 4. Disabling takes the policy out.
ip netns exec "$NS_A" "$TMP/yipctl" split set -c "$TMP/a.sock" --disable || fail "split set --disable"
if nsenter --net="/run/netns/$NS_A" nft list table inet yip_split >/dev/null 2>&1; then
    fail "the nft table is still there after --disable"
fi
if ip -n "$NS_A" rule | grep -q "^5970:"; then
    fail "the fwmark rule is still there after --disable"
fi
r="$(app excl four-excl)"
[ "$r" = "via 10.9.0.1" ] || fail "after --disable: got '$r', want 'via 10.9.0.1'"
echo "[PASS] --disable takes the app policy out"
echo "PASS split_app_cgroup_excluded"
