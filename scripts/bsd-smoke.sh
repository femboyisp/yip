#!/bin/sh
# Two yipd nodes on one FreeBSD or OpenBSD host, each in its own network
# stack, and a ping through the tunnel between them (#415).
#
# Node A runs in the host's stack; node B in a VNET jail (FreeBSD) or
# routing domain 1 (OpenBSD). Their underlay is an epair(4) / pair(4) link,
# 10.99.0.1 <-> 10.99.0.2, so B's tunnel address is not local to A: a ping
# that answers went through both tun devices and both daemons. The tun
# packet counters are checked as well.
#
# Usage, as root: scripts/bsd-smoke.sh path/to/yipd
set -eu

YIPD=$(realpath "${1:?usage: $0 path/to/yipd}")
OS=$(uname -s)
WORK=$(mktemp -d /tmp/yip-smoke.XXXXXX)
PORT=4430

log() { printf '== %s\n' "$*"; }

cleanup() {
	set +e
	for p in "$WORK"/*.pid; do
		[ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
	done
	sleep 1
	case "$OS" in
	FreeBSD)
		jail -r yipb 2>/dev/null
		ifconfig epair90a destroy 2>/dev/null
		;;
	OpenBSD)
		ifconfig pair90 destroy 2>/dev/null
		ifconfig pair91 destroy 2>/dev/null
		ifconfig tun90 destroy 2>/dev/null
		ifconfig tun91 destroy 2>/dev/null
		;;
	esac
	for f in "$WORK"/*.log; do
		[ -f "$f" ] && { echo "--- $f"; tail -n 40 "$f"; }
	done
	rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

key() { "$YIPD" --genkey >"$WORK/$1.key"; }
field() { sed -n "s/^$2=//p" "$WORK/$1.key"; }
key a
key b

case "$OS" in
FreeBSD)
	DEV_A=yipa0
	DEV_B=yipb0
	kldload -n if_tuntap if_epair 2>/dev/null || true
	ifconfig epair90 create >/dev/null
	ifconfig epair90a inet 10.99.0.1/24 up
	# A VNET jail sharing the host's file system (and so /dev).
	jail -c name=yipb path=/ vnet persist host.hostname=yipb
	ifconfig epair90b vnet yipb
	jexec yipb ifconfig epair90b inet 10.99.0.2/24 up
	jexec yipb ifconfig lo0 inet 127.0.0.1/8 up
	IN_B="jexec yipb"
	PING_A="ping"
	;;
OpenBSD)
	DEV_A=tun90
	DEV_B=tun91
	ifconfig pair90 create inet 10.99.0.1/24 up
	ifconfig pair91 create rdomain 1 inet 10.99.0.2/24 up
	ifconfig pair90 patch pair91
	ifconfig lo1 create rdomain 1 inet 127.0.0.1/8 up 2>/dev/null || true
	# Created in their domains first: yipd opens /dev/tunN as it is.
	ifconfig tun90 create
	ifconfig tun91 create rdomain 1
	IN_B="route -T 1 exec"
	PING_A="ping -V 0"
	;;
*)
	echo "unsupported: $OS" >&2
	exit 2
	;;
esac

$PING_A -c 1 -t 5 10.99.0.2 >/dev/null 2>&1 || $PING_A -c 1 10.99.0.2 >/dev/null
log "underlay up"

conf() { # name dev listen v4 peer peer_endpoint peer_v4
	cat >"$WORK/$1.conf" <<EOF
local_private=$(field "$1" private)
local_public=$(field "$1" public)
listen=$3:$PORT
device=$2
device_kind=tun
ipv4=$4/24
control_socket=$WORK/$1.sock
[peer]
public_key=$(field "$5" public)
endpoint=$6:$PORT
allowed_ips=$7/32
EOF
}
conf a "$DEV_A" 10.99.0.1 10.77.0.1 b 10.99.0.2 10.77.0.2
conf b "$DEV_B" 10.99.0.2 10.77.0.2 a 10.99.0.1 10.77.0.1

"$YIPD" "$WORK/a.conf" >"$WORK/a.log" 2>&1 &
echo $! >"$WORK/a.pid"
$IN_B "$YIPD" "$WORK/b.conf" >"$WORK/b.log" 2>&1 &
echo $! >"$WORK/b.pid"

tun_packets() { # dev: packets yipd wrote into dev (Ipkts, column 5 on both)
	netstat -I "$1" -n | awk 'NR == 2 { print $5 }'
}

# The handshake takes a moment; the first pings may be lost.
ok=0
for _ in $(seq 1 30); do
	if $PING_A -c 1 10.77.0.2 >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 1
done
[ "$ok" = 1 ] || { echo "FAIL: no IPv4 reply through the tunnel"; exit 1; }
log "IPv4 through the tunnel"

before=$(tun_packets "$DEV_A")
$PING_A -c 5 10.77.0.2
after=$(tun_packets "$DEV_A")
log "$DEV_A packets: $before -> $after"
[ "$after" -ge $((before + 5)) ] || { echo "FAIL: $DEV_A counters did not move"; exit 1; }

# The mesh IPv6 addresses (from the public keys) work too.
V6_B=$("$YIPD" addr "$(field b public)")
PING6="ping6"
[ "$OS" = OpenBSD ] && PING6="ping6 -V 0"
ok=0
for _ in $(seq 1 10); do
	if $PING6 -c 1 "$V6_B" >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 1
done
[ "$ok" = 1 ] || { echo "FAIL: no IPv6 reply from $V6_B"; exit 1; }
log "IPv6 $V6_B through the tunnel"

# The control socket answers its owner (root).
YIPCTL="$(dirname "$YIPD")/yipctl"
if [ -x "$YIPCTL" ]; then
	"$YIPCTL" --socket "$WORK/a.sock" status
	log "control socket answers"
fi
log "PASS"
