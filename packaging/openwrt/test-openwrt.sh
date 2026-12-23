#!/usr/bin/env bash
# Install, check and remove the OpenWrt packages in an OpenWrt rootfs container.
#
#   test-openwrt.sh <rootfs-image> <pkg-dir>
#
#   rootfs-image  e.g. openwrt/rootfs:x86-64-24.10.5 (opkg) or
#                 openwrt/rootfs:x86-64-25.12.0 (apk)
#   pkg-dir       holds openwrt-yip_*.ipk/.apk and openwrt-yip-rendezvous_*
#
# kmod-tun comes from the release's package feed, so this needs network.
set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 <rootfs-image> <pkg-dir>" >&2
	exit 2
fi
image=$1 pkgs=$(realpath "$2")
image=$(sh "$(dirname "$0")/../scripts/pinned-image.sh" "$image")

# procd cannot run in the container, so the init scripts are checked and
# yip-rendezvous is started in the foreground instead. No TTY, stdin closed
# and its own session: nothing in the container can reach the terminal.
setsid -w docker run --rm -v "$pkgs:/pkgs:ro" "$image" sh -euc '
	mkdir -p /var/lock /var/run
	if command -v opkg >/dev/null; then
		opkg update >/dev/null
		opkg install /pkgs/openwrt-yip_*.ipk /pkgs/openwrt-yip-rendezvous_*.ipk
		remove() { opkg remove yip-rendezvous yip; }
		ext=ipk
	else
		apk update >/dev/null
		apk add --allow-untrusted /pkgs/openwrt-yip_*.apk /pkgs/openwrt-yip-rendezvous_*.apk
		remove() { apk del yip-rendezvous yip; }
		ext=apk
	fi

	for b in yipd yip-ca yip-rendezvous; do
		test -x /usr/bin/$b || { echo "FAIL: /usr/bin/$b missing"; exit 1; }
	done
	/usr/bin/yipd --version
	/usr/bin/yip-rendezvous --version
	test -f /etc/yip/example.config || { echo "FAIL: example config missing"; exit 1; }
	test "$(uci get yip.main.enabled)" = 0 || { echo "FAIL: yipd enabled by default"; exit 1; }
	test "$(uci get yip.main.config)" = /etc/yip/yipd.conf
	test "$(uci get yip-rendezvous.main.enabled)" = 0
	test "$(uci get yip-rendezvous.main.listen_udp)" = 0.0.0.0:443
	for s in yipd yip-rendezvous; do
		sh -n /etc/init.d/$s
		/etc/init.d/$s enable
		ls /etc/rc.d/ | grep -q "S95$s" || { echo "FAIL: $s not enabled"; exit 1; }
		/etc/init.d/$s disable
	done
	ls /lib/modules/*/tun.ko >/dev/null 2>&1 || { echo "FAIL: kmod-tun not installed"; exit 1; }

	# Foreground start, with the arguments the init script would pass.
	/usr/bin/yip-rendezvous --listen-udp 127.0.0.1:4433 --allow-unsigned >/tmp/rv.log 2>&1 &
	rv=$!
	sleep 3
	kill -0 "$rv" 2>/dev/null || { echo "FAIL: yip-rendezvous exited"; cat /tmp/rv.log; exit 1; }
	kill "$rv"
	wait "$rv" 2>/dev/null || true

	remove
	test ! -e /usr/bin/yipd || { echo "FAIL: yipd left after removal"; exit 1; }
	echo "PASS openwrt $ext"
'
