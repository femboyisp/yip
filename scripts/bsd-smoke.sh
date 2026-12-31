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

OS=$(uname -s)
WORK=$(mktemp -d /tmp/yip-smoke.XXXXXX)
chmod 0755 "$WORK"
# A copy every test user can run.
cp "${1:?usage: $0 path/to/yipd}" "$WORK/yipd"
chmod 0755 "$WORK/yipd"
YIPD="$WORK/yipd"
PORT=4430

log() { printf '== %s\n' "$*"; }

cleanup() {
	set +e
	for p in "$WORK"/*.pid; do
		[ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
	done
	sleep 1
	route -n delete -inet 10.88.0.0/24 >/dev/null 2>&1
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
	case "$OS" in
	FreeBSD)
		pw userdel yipsmoke 2>/dev/null
		pw userdel yipnone 2>/dev/null
		;;
	OpenBSD)
		userdel yipsmoke 2>/dev/null
		userdel yipnone 2>/dev/null
		;;
	esac
}
trap cleanup EXIT INT TERM

# Control socket roles: `yipsmoke` has `yip` (the read role) as a
# supplementary group, `yipnone` has no role.
case "$OS" in
FreeBSD)
	pw groupadd yip 2>/dev/null || true
	pw useradd yipsmoke -g nobody -G yip -s /bin/sh
	pw useradd yipnone -g nobody -s /bin/sh
	;;
OpenBSD)
	groupadd yip 2>/dev/null || true
	useradd -g nobody -G yip -s /bin/sh yipsmoke
	useradd -g nobody -s /bin/sh yipnone
	;;
esac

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
	ifconfig pair90 create
	ifconfig pair90 inet 10.99.0.1/24 up
	ifconfig pair91 create
	ifconfig pair91 rdomain 1
	ifconfig pair91 inet 10.99.0.2/24 up
	ifconfig pair90 patch pair91
	ifconfig lo1 create 2>/dev/null || true
	ifconfig lo1 rdomain 1 2>/dev/null || true
	ifconfig lo1 inet 127.0.0.1/8 up 2>/dev/null || true
	# Only /dev/tun0-3 exist by default.
	(cd /dev && sh MAKEDEV tun90 tun91)
	# Created in their domains first: yipd opens /dev/tunN as it is.
	ifconfig tun90 create
	ifconfig tun91 create
	ifconfig tun91 rdomain 1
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

# An operator's route that node A's config also names (allowed_ips): yipd
# must leave it on lo0, through its start and its stop.
route -n add -inet 10.88.0.0/24 127.0.0.1 >/dev/null
route_if() { route -n get -inet "$1" | awk '/interface:/ { print $2 }'; }
[ "$(route_if 10.88.0.1)" = lo0 ] || { echo "FAIL: setup of the operator route"; exit 1; }

conf() { # name dev listen v4 peer peer_endpoint peer_v4 [extra allowed_ips]
	cat >"$WORK/$1.conf" <<EOF
local_private=$(field "$1" private)
local_public=$(field "$1" public)
local_pq_seed=$(field "$1" local_pq_seed)
listen=$3:$PORT
device=$2
device_kind=tun
ipv4=$4/24
control_socket=$WORK/$1.sock
[peer]
public_key=$(field "$5" public)
pq_public_key=$(field "$5" pq_public)
endpoint=$6:$PORT
allowed_ips=$7/32
EOF
	[ -n "${8:-}" ] && echo "allowed_ips=$8" >>"$WORK/$1.conf"
	return 0
}
conf a "$DEV_A" 10.99.0.1 10.77.0.1 b 10.99.0.2 10.77.0.2 10.88.0.0/24
conf b "$DEV_B" 10.99.0.2 10.77.0.2 a 10.99.0.1 10.77.0.1

# Anyone may connect to A's socket: only the roles keep them out.
YIP_CONTROL_SOCKET_MODE=0666 "$YIPD" "$WORK/a.conf" >"$WORK/a.log" 2>&1 &
echo $! >"$WORK/a.pid"
$IN_B "$YIPD" "$WORK/b.conf" >"$WORK/b.log" 2>&1 &
echo $! >"$WORK/b.pid"

tun_packets() { # dev: packets yipd wrote into dev (Ipkts of its link row)
	# Found by the header's name, counted from the end of the line: a tun's
	# link row may have no Address, which shifts the columns before it.
	netstat -I "$1" -n | awk '
		NR == 1 { for (i = 1; i <= NF; i++) if ($i == "Ipkts") back = NF - i; next }
		NR == 2 { print $(NF - back) }'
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
V6_B=$("$YIPD" --addr "$(field b public)")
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

# Handshakes go out with DF clear; none may have been dropped (#415).
if grep -h 'DF-clear send' "$WORK/a.log" "$WORK/b.log"; then
	echo "FAIL: a DF-clear send was dropped"
	exit 1
fi
log "no DF-clear send dropped"

# The control socket answers by role, from the peer's credentials.
"$YIPD" status -c "$WORK/a.sock" >/dev/null
log "control socket answers root"
su yipsmoke -c "$YIPD status -c $WORK/a.sock" >/dev/null
log "control socket answers a member of yip (supplementary group)"
if su yipnone -c "$YIPD status -c $WORK/a.sock" >"$WORK/none.out" 2>&1; then
	cat "$WORK/none.out"
	echo "FAIL: a user with no role was answered"
	exit 1
fi
grep -q 'permission denied' "$WORK/none.out" || {
	cat "$WORK/none.out"
	echo "FAIL: no role, but not refused by role"
	exit 1
}
log "control socket refuses a user with no role"

# The operator's route stayed, and yipd said why it did not take it.
[ "$(route_if 10.88.0.1)" = lo0 ] || { echo "FAIL: yipd replaced the operator's route"; exit 1; }
grep -q 'not touching the route for' "$WORK/a.log" || {
	echo "FAIL: yipd did not report the conflicting route"
	exit 1
}
kill "$(cat "$WORK/a.pid")"
rm -f "$WORK/a.pid"
sleep 2
[ "$(route_if 10.88.0.1)" = lo0 ] || { echo "FAIL: the operator's route went with yipd"; exit 1; }
log "an operator's route survives yipd's start and stop"
# The interface yipd created went with it (SIGTERM).
if [ "$OS" = FreeBSD ] && ifconfig "$DEV_A" >/dev/null 2>&1; then
	echo "FAIL: $DEV_A is still there after SIGTERM"
	exit 1
fi
log "$DEV_A went with yipd"
log "PASS"
