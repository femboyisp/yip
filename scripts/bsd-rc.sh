#!/bin/sh
# FreeBSD (#415): contrib/freebsd/rc.d/yipd starts, reports and stops yipd
# under daemon(8), and the interface yipd created goes with it.
#
# Usage, as root: scripts/bsd-rc.sh path/to/yipd
set -eu

YIPD="${1:?usage: $0 path/to/yipd}"
DEV=yiprc0
CONF=/usr/local/etc/yip/yipd.conf

log() { printf '== %s\n' "$*"; }

cleanup() {
	set +e
	service yipd onestop >/dev/null 2>&1
	ifconfig "$DEV" destroy 2>/dev/null
	[ -f /var/log/yipd.log ] && { echo "--- /var/log/yipd.log"; tail -n 40 /var/log/yipd.log; }
	rm -f /usr/local/etc/rc.d/yipd "$CONF"
}
trap cleanup EXIT INT TERM

install -m 0555 "$YIPD" /usr/local/bin/yipd
install -m 0555 contrib/freebsd/rc.d/yipd /usr/local/etc/rc.d/yipd
install -d -m 0755 /usr/local/etc/yip
KEY=$(/usr/local/bin/yipd --genkey)
PEER=$(/usr/local/bin/yipd --genkey)
{
	echo "$KEY" | grep -E '^(private|public)=' | sed 's/^/local_/'
	echo "listen=127.0.0.1:4440"
	echo "device=$DEV"
	echo "device_kind=tun"
	echo "ipv4=10.66.0.1/24"
	echo "[peer]"
	echo "$PEER" | sed -n 's/^public=/public_key=/p'
	echo "$PEER" | sed -n 's/^pq_public=/pq_public_key=/p'
	echo "endpoint=127.0.0.1:4441"
} >"$CONF"

service yipd onestart
ok=0
for _ in $(seq 1 20); do
	if ifconfig "$DEV" >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 1
done
[ "$ok" = 1 ] || { echo "FAIL: $DEV did not appear after service yipd start"; exit 1; }
log "service yipd start: $DEV is up"

service yipd onestatus
log "service yipd status"

service yipd onestop
ok=0
for _ in $(seq 1 10); do
	if ! ifconfig "$DEV" >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 1
done
[ "$ok" = 1 ] || { echo "FAIL: $DEV is still there after service yipd stop"; exit 1; }
if service yipd onestatus >/dev/null 2>&1; then
	echo "FAIL: service yipd status says it still runs"
	exit 1
fi
log "service yipd stop: yipd and $DEV are gone"
log "PASS"
