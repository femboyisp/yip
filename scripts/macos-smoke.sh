#!/bin/sh
# Two-node macOS utun tunnel smoke test (#571).
# Runs two yipd instances on loopback with kernel-assigned utun devices,
# verifies control-socket LOCAL_PEERCRED auth (`yipd status` / `peers`),
# injects a packet into utunA to trigger the Noise handshake across loopback
# UDP, and confirms `yipd ping` succeeds through the tunnel.
#
# Usage: sudo sh scripts/macos-smoke.sh target/debug/yipd
set -eu

YIPD="${1:-target/debug/yipd}"
[ -x "$YIPD" ] || { echo "missing executable: $YIPD" >&2; exit 1; }

# Use /tmp directly so Unix socket paths stay well under macOS's 104-byte sun_path limit.
TMP="$(mktemp -d /tmp/yip-macos-smoke.XXXXXX)"
PID_A=""
PID_B=""

cleanup() {
    [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "$PID_A" ] && wait "$PID_A" 2>/dev/null || true
    [ -n "$PID_B" ] && wait "$PID_B" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

"$YIPD" --genkey >"$TMP/a.key"
"$YIPD" --genkey >"$TMP/b.key"
field() { sed -n "s/^$2=//p" "$TMP/$1.key"; }

PUB_B="$(field b public)"
SOCK_A="$TMP/a.sock"
SOCK_B="$TMP/b.sock"
LOG_A="$TMP/a.log"
LOG_B="$TMP/b.log"

# Use /32 host addresses so both utun interfaces do not collide on a shared /24
# route in the single macOS routing table, and route a non-local address
# (10.201.1.2/32) through utunA to deterministically trigger a Noise handshake.
cat >"$TMP/a.conf" <<EOF
local_private=$(field a private)
local_public=$(field a public)
local_pq_seed=$(field a local_pq_seed)
device=utun
device_kind=tun
listen=127.0.0.1:41511
ipv4=10.201.0.1/32
control_socket=$SOCK_A

[peer]
public_key=$(field b public)
pq_public_key=$(field b pq_public)
endpoint=127.0.0.1:41512
allowed_ips=10.201.1.2/32
EOF

cat >"$TMP/b.conf" <<EOF
local_private=$(field b private)
local_public=$(field b public)
local_pq_seed=$(field b local_pq_seed)
device=utun
device_kind=tun
listen=127.0.0.1:41512
ipv4=10.201.0.2/32
control_socket=$SOCK_B

[peer]
public_key=$(field a public)
pq_public_key=$(field a pq_public)
endpoint=127.0.0.1:41511
allowed_ips=10.201.0.1/32
EOF

"$YIPD" "$TMP/a.conf" >"$LOG_A" 2>&1 &
PID_A=$!
"$YIPD" "$TMP/b.conf" >"$LOG_B" 2>&1 &
PID_B=$!

# Wait for both control sockets to come up.
i=0
while [ "$i" -lt 50 ]; do
    if [ -S "$SOCK_A" ] && [ -S "$SOCK_B" ]; then
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
if [ ! -S "$SOCK_A" ] || [ ! -S "$SOCK_B" ]; then
    echo "control sockets did not appear" >&2
    cat "$LOG_A" "$LOG_B" >&2 || true
    exit 1
fi

# Verify LOCAL_PEERCRED control socket auth and auto-assigned utunN reporting.
"$YIPD" status -c "$SOCK_A"
"$YIPD" status -c "$SOCK_B"

# Trigger handshake by sending traffic into utunA (routed via allowed_ips=10.201.1.2/32)
# and wait up to 15 s for Established.
i=0
ESTABLISHED=0
while [ "$i" -lt 75 ]; do
    if [ $((i % 5)) -eq 0 ]; then
        ping -c 1 -t 1 10.201.1.2 >/dev/null 2>&1 || true
    fi
    if "$YIPD" peers -c "$SOCK_A" | grep -qi 'established'; then
        ESTABLISHED=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done

if [ "$ESTABLISHED" -ne 1 ]; then
    echo "handshake did not establish on macOS utun" >&2
    "$YIPD" peers -c "$SOCK_A" >&2 || true
    cat "$LOG_A" "$LOG_B" >&2 || true
    exit 1
fi

# Verify tunnel ping through yipctl.
"$YIPD" ping -c "$SOCK_A" "$PUB_B" --count 2

echo "macos-smoke: OK"
