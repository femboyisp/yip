#!/usr/bin/env bash
# Split-tunnel app and DNS rules (#563). Check the source address received
# at the destination for both directions of the policy.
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
#   4. `split set --disable` takes the nft table and rules out;
#   5. only matching DNS answers change the path. A refused address yields
#      SERVFAIL. The upstream and the stub both live inside the fixture;
#   6. include mode sends a selected app and a learned host into the tunnel.
set -euo pipefail

YIPD="${1:?usage: run-netns-split-apps.sh <path-to-yipd>}"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP split_app_cgroup_excluded: needs root"
    exit 0
fi
for tool in ip nft python3 nsenter unshare mount; do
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

# Keep even setup/cleanup in a private network namespace. A private /run
# owns the named netns mounts and yipd's locks. Hide persistent DNS state
# so neither daemon can recover or change an existing installation.
unshare --mount --net --propagation private bash -euo pipefail -s \
    "$(realpath "$YIPD")" "$CG" <<'SPLIT_FIXTURE'
YIPD="$1"
CG="$2"
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib
mount --bind /etc /etc
mount -o remount,bind,ro /etc
TMP="$(mktemp -d /run/yipd-split-apps.XXXXXX)"
NS_A=yipSplitA
NS_B=yipSplitB
TEST_CG="$(mktemp -d "$CG/yip-split-test.XXXXXX")"
TEST_CG="${TEST_CG##*/}"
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
ip -n "$NS_A" link add vsplA type veth peer name vsplB netns "$NS_B"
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
local_pq_seed=$(k local_pq_seed "$GA")
local_public=$(k public "$GA")
peer_public=$(k public "$GB")
pq_public_key=$(k pq_public "$GB")
listen=10.0.0.1:443
peer_endpoint=10.0.0.2:443
device=yip0
control_socket=$TMP/a.sock
dns=true
dns_mode=none
dns_listen=127.0.0.1:15353
split_dns=example.test:10.0.0.2:15353
EOF
cat >"$TMP/b.conf" <<EOF
local_private=$(k private "$GB")
local_pq_seed=$(k local_pq_seed "$GB")
local_public=$(k public "$GB")
peer_public=$(k public "$GA")
pq_public_key=$(k pq_public "$GA")
listen=10.0.0.2:443
peer_endpoint=10.0.0.1:443
device=yip0
control_socket=$TMP/b.sock
EOF

nsenter --net="/run/netns/$NS_A" "$YIPD" "$TMP/a.conf" >"$TMP/a.log" 2>&1 </dev/null &
PID_A=$!
ip netns exec "$NS_B" "$YIPD" "$TMP/b.conf" >"$TMP/b.log" 2>&1 </dev/null &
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

# B answers probes with the source address it saw. Its DNS server returns
# the same target for every query except "blocked", which names the peer's
# underlay address. The large TTL must be capped for a matching domain.
cat >"$TMP/srv.py" <<'EOF'
import select, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns.bind(("10.0.0.2", 15353))
while True:
    for sock in select.select([s, dns], [], [])[0]:
        data, addr = sock.recvfrom(2048)
        if sock is dns:
            target = "10.0.0.2" if data[12:].startswith(b"\x07blocked") else sys.argv[1]
            print(f"DNS {data[12:]!r} -> {target}", flush=True)
            header = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
            answer = struct.pack("!3HIH", 0xc00c, 1, 1, 7200, 4) + socket.inet_aton(target)
            dns.sendto(header + data[12:] + answer, addr)
        else:
            print(f"{data.decode(errors='replace')} from {addr[0]}", flush=True)
            s.sendto(f"via {addr[0]}".encode(), addr)
EOF
ip netns exec "$NS_B" python3 "$TMP/srv.py" "$TARGET" "$PORT_UDP" >"$TMP/srv.log" 2>&1 </dev/null &
PID_SRV=$!

# A single IN A query with no EDNS options. Verify the answer before
# opening a fresh socket to the destination, without waiting for a poll.
resolve() {
    ip netns exec "$NS_A" python3 - "$1" "$2" "$TARGET" <<'PY' || fail "DNS query for $1"
import socket, struct, sys
name, expected, target = sys.argv[1:]
question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
question += b"\0" + struct.pack("!HH", 1, 1)
query = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + question
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.connect(("127.0.0.1", 15353))
    s.send(query)
    reply = s.recv(2048)
txid, flags, qd, an, _, _ = struct.unpack_from("!6H", reply)
if txid != 42 or not flags & 0x8000 or qd != 1 or not reply[12:].startswith(question):
    sys.exit(f"invalid response: {reply!r}")
if expected == "SERVFAIL":
    if flags & 15 != 2 or an != 0:
        sys.exit(f"wanted SERVFAIL without answers: {reply!r}")
else:
    answer = struct.pack("!3HIH", 0xc00c, 1, 1, int(expected), 4) + socket.inet_aton(target)
    if flags & 15 or an != 1 or reply[12:] != question + answer:
        sys.exit(f"wanted {target} TTL {expected}: {reply!r}")
PY
}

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

split_set() {
    ip netns exec "$NS_A" "$TMP/yipctl" split set -c "$TMP/a.sock" "$@" || fail "split set $*"
}

expect_path() {
    local reply
    reply="$(app "$1" "$2")"
    [ "$reply" = "via $3" ] || fail "$2: got '$reply', want 'via $3'"
}

expect_blocked() {
    local reply
    reply="$(app "$1" "$2")"
    [[ "$reply" == error* ]] || fail "$2: got '$reply', want an error"
    if grep -qF "$2 from " "$TMP/srv.log"; then
        fail "$2: the packet reached B despite the empty policy table"
    fi
}

disable() {
    split_set --disable
    local tables rules family
    tables="$(nsenter --net="/run/netns/$NS_A" nft list tables)" || fail "cannot read nft tables"
    if grep -qx 'table inet yip_split' <<<"$tables"; then
        fail "the nft table is still there after --disable"
    fi
    for family in -4 -6; do
        rules="$(ip -n "$NS_A" "$family" rule)" || fail "cannot read $family rules"
        if grep -Eq '^597[01]:' <<<"$rules"; then
            fail "a $family fwmark rule is still there after --disable"
        fi
    done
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

split_set --enable --mode exclude --apps "cgroup:$TEST_CG/excl"

# 1. Excluded app over the underlay; the other through the tunnel.
expect_path excl one-excl 10.0.0.1
grep -q "one-excl from 10.0.0.1" "$TMP/srv.log" || fail "B did not see the excluded app on the underlay"
expect_path tun one-tun 10.9.0.1
echo "[PASS] excluded app on the underlay, the other through the tunnel"

# 2. Recreate the excluded cgroup: a new id, picked up by the next poll.
rmdir "$CG/$TEST_CG/excl"
mkdir "$CG/$TEST_CG/excl"
sleep 1.2
expect_path excl two-excl 10.0.0.1
echo "[PASS] a recreated cgroup is excluded again within a second"

# 3. No underlay route in the app table: blocked, never tunnelled.
ip -n "$NS_A" route flush table 5970
expect_blocked excl three-excl
expect_path tun three-tun 10.9.0.1
echo "[PASS] with no route in the app table, the excluded app is blocked"

# 4. Disabling takes the policy out.
disable
expect_path excl four-excl 10.9.0.1
echo "[PASS] --disable takes the app policy out"

# 5. The non-matching name returns the very same IP. The first probe
# after the matching answer must already use the underlay.
split_set --enable --mode exclude --apps "" --domains work.example.test
resolve notwork.example.test 7200
expect_path tun nonmatch 10.9.0.1
resolve blocked.work.example.test SERVFAIL
resolve api.work.example.test 3600
expect_path tun domain-excluded 10.0.0.1
disable
expect_path tun domain-cleared 10.9.0.1
echo "[PASS] domain exclusion matches a label boundary, caps TTL and refuses a peer address"

# 6. Reverse the default path. The cgroup alone includes one app. Once
# the apex resolves, both apps use the tunnel. Losing the marked route
# must never send either back over the still-working underlay.
ip -n "$NS_A" route del "$TARGET/32" dev yip0
split_set --enable --mode include --apps "cgroup:$TEST_CG/excl" --domains work.example.test
expect_path tun before-lookup 10.0.0.1
expect_path excl app-included 10.9.0.1
resolve work.example.test 3600
expect_path tun domain-included 10.9.0.1
ip -n "$NS_A" route flush table 5970
expect_blocked tun domain-blocked
expect_blocked excl app-blocked
disable
expect_path tun underlay-restored 10.0.0.1
echo "[PASS] app and domain inclusion fail closed without a tunnel route"
echo "PASS split_app_cgroup_excluded"
SPLIT_FIXTURE
