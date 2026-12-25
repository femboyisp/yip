#!/usr/bin/env bash
# Install, check and remove the OpenWrt packages in an OpenWrt rootfs container.
#
#   test-openwrt.sh <rootfs-image> <pkg-dir> [<previous-dir>]
#
#   rootfs-image  e.g. openwrt/rootfs:x86-64-24.10.5 (opkg) or
#                 openwrt/rootfs:x86-64-25.12.0 (apk)
#   pkg-dir       holds openwrt-yip_*.ipk/.apk and openwrt-yip-rendezvous_*
#   previous-dir  the previous release's x86_64 OpenWrt packages
#                 (packaging/scripts/fetch-upgrade-from.sh): then also install
#                 those, start their yipd and upgrade to <pkg-dir>'s, which
#                 must leave it running and say so
#
# kmod-tun comes from the release's package feed, so this needs network.
set -euo pipefail

if [ $# -ne 2 ] && [ $# -ne 3 ]; then
	echo "usage: $0 <rootfs-image> <pkg-dir> [<previous-dir>]" >&2
	exit 2
fi
image=$1 pkgs=$(realpath "$2")
if [ $# -eq 3 ]; then
	old=$(realpath "$3")
else
	old=$(mktemp -d)
	trap 'rmdir "$old"' EXIT
fi
image=$(sh "$(dirname "$0")/../scripts/pinned-image.sh" "$image")
# The version the packages were built for, as their file names spell it
# (the tag's version), and as opkg and apk spell it once installed
# (0.3.0-rc1 is 0.3.0~rc1 and 0.3.0_rc1).
version=$(ls "$pkgs"/openwrt-yip_* | head -n 1 | sed 's#.*/openwrt-yip_##; s#-r[0-9][0-9]*_.*##')
ver_ipk=$(sh "$(dirname "$0")/../scripts/pkg-version.sh" openwrt-ipk "$version")
ver_apk=$(sh "$(dirname "$0")/../scripts/pkg-version.sh" openwrt-apk "$version")

# procd cannot run in the container, so the init scripts are checked and
# yip-rendezvous (and for the upgrade, yipd) is started in the foreground
# instead. yipd gets its TUN device and capabilities, nothing more. No TTY,
# stdin closed and its own session: nothing in the container can reach the
# terminal.
setsid -w docker run --rm -v "$pkgs:/pkgs:ro" -v "$old:/old:ro" \
	-e VER_IPK="$ver_ipk" -e VER_APK="$ver_apk" \
	--device /dev/net/tun --cap-add NET_ADMIN --cap-add BPF --cap-add IPC_LOCK \
	--ulimit memlock=-1:-1 "$image" sh -euc '
	# As /etc/init.d/boot does on a device: /run is a link to /var/run.
	mkdir -p /var/lock /var/run
	[ -e /run ] || ln -s /var/run /run
	# A /usr/bin/yipctl made by hand before the package (no previous
	# package): a plain install must take it over.
	ln -s yipd /usr/bin/yipctl
	if command -v opkg >/dev/null; then
		opkg update >/dev/null
		opkg install /pkgs/openwrt-yip_*.ipk /pkgs/openwrt-yip-rendezvous_*.ipk
		remove() { opkg remove yip-rendezvous yip; }
		owner() { opkg search "$1" | grep "^yip "; }
		installed() { opkg list-installed yip; }
		ext=ipk
		newver=$VER_IPK
	else
		apk update >/dev/null
		apk add --allow-untrusted /pkgs/openwrt-yip_*.apk /pkgs/openwrt-yip-rendezvous_*.apk
		remove() { apk del yip-rendezvous yip; }
		owner() { apk info --who-owns "$1" | grep "owned by yip-"; }
		installed() { apk list --installed yip; }
		ext=apk
		newver=$VER_APK
	fi
	owner /usr/bin/yipctl >/dev/null || { echo "FAIL: /usr/bin/yipctl is not the package file after a plain install over a hand-made link"; owner /usr/bin/yipctl; exit 1; }
	echo "PASS openwrt $ext: a plain install takes over a hand-made /usr/bin/yipctl"

	for b in yipd yip-ca yip-rendezvous; do
		test -x /usr/bin/$b || { echo "FAIL: /usr/bin/$b missing"; exit 1; }
	done
	test "$(readlink /usr/bin/yipctl)" = yipd || { echo "FAIL: /usr/bin/yipctl is not a link to yipd"; exit 1; }
	grep -q "procd_append_param command --control-default" /etc/init.d/yipd || { echo "FAIL: the init script opens no control socket"; exit 1; }
	/usr/bin/yipd --version
	/usr/bin/yip-rendezvous --version
	test -f /etc/yip/example.config || { echo "FAIL: example config missing"; exit 1; }
	test "$(uci get yip.main.enabled)" = 0 || { echo "FAIL: yipd enabled by default"; exit 1; }
	test "$(uci get yip.main.config)" = /etc/yip/yipd.conf
	test "$(uci get yip-rendezvous.main.enabled)" = 0
	test "$(uci get yip-rendezvous.main.listen_udp)" = 0.0.0.0:443
	# OpenWrt upgrades run the installed init script stop with
	# PKG_UPGRADE=1: it must leave the service running.
	for s in yipd yip-rendezvous; do
		out=$(PKG_UPGRADE=1 /etc/init.d/$s stop 2>&1) || { echo "FAIL: $s stop on upgrade failed: $out"; exit 1; }
		echo "$out" | grep -q "leaving the running service alone" || { echo "FAIL: $s stop on upgrade did not skip: $out"; exit 1; }
	done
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

	# yipd with the control socket the init script passes by default:
	# yipctl must answer root right after install. OpenWrt has no yip group,
	# so the socket is root-only (0600).
	cp /etc/yip/example.config /etc/yip/yipd.conf
	mkdir -p /var/run/yipd
	/usr/bin/yipd /etc/yip/yipd.conf --control-default /var/run/yipd/yip.sock >/tmp/yipd.log 2>&1 &
	yp=$!
	i=0
	until [ -S /var/run/yipd/yip.sock ]; do
		i=$((i + 1))
		[ "$i" -lt 20 ] || { echo "FAIL: no control socket"; cat /tmp/yipd.log; exit 1; }
		sleep 1
	done
	mode=$(ls -l /var/run/yipd/yip.sock | cut -c1-10)
	[ "$mode" = srw------- ] || { echo "FAIL: control socket mode $mode, expected srw-------"; exit 1; }
	yipctl status >/tmp/yipctl.log 2>&1 || { echo "FAIL: yipctl status as root"; cat /tmp/yipctl.log /tmp/yipd.log; exit 1; }
	kill "$yp"
	wait "$yp" 2>/dev/null || true

	# start_service with procd stubbed: the command it gives procd, for the
	# default control socket, a custom one and none.
	cat >/tmp/start-service.sh <<-"EOS"
	. /lib/functions.sh
	procd_open_instance() { cmd=; }
	procd_set_param() { [ "$1" != command ] || { shift; cmd="$*"; }; }
	procd_append_param() { [ "$1" != command ] || { shift; cmd="$cmd $*"; }; }
	procd_close_instance() { echo "$cmd"; }
	. /etc/init.d/yipd
	start_service
	EOS
	uci set yip.main.enabled=1
	want="/usr/bin/yipd /etc/yip/yipd.conf --control-default /var/run/yipd/yip.sock"
	got=$(sh /tmp/start-service.sh)
	[ "$got" = "$want" ] || { echo "FAIL: default command: $got"; exit 1; }
	uci set yip.main.control_socket=/tmp/other.sock
	got=$(sh /tmp/start-service.sh)
	[ "$got" = "/usr/bin/yipd /etc/yip/yipd.conf --control-default /tmp/other.sock" ] || { echo "FAIL: custom socket command: $got"; exit 1; }
	uci set yip.main.control_socket=none
	got=$(sh /tmp/start-service.sh)
	[ "$got" = "/usr/bin/yipd /etc/yip/yipd.conf" ] || { echo "FAIL: control_socket none command: $got"; exit 1; }
	uci delete yip.main.control_socket
	uci set yip.main.enabled=0

	# On upgrade, start is skipped only while procd runs the yipd service:
	# a stand-in ubus answers procd for that case. Without it (procd not
	# running yipd) start runs.
	mkdir -p /tmp/fakeubus
	cat >/tmp/fakeubus/ubus <<-"EOS"
	#!/bin/sh
	case "$*" in
	"call service list"*) echo "{\"yipd\":{\"instances\":{\"instance1\":{\"running\":true}}}}" ;;
	*) echo "{}" ;;
	esac
	EOS
	chmod +x /tmp/fakeubus/ubus
	out=$(PATH=/tmp/fakeubus:$PATH PKG_UPGRADE=1 /etc/init.d/yipd start 2>&1) || { echo "FAIL: yipd start on upgrade failed: $out"; exit 1; }
	echo "$out" | grep -q "leaving the running service alone" || { echo "FAIL: yipd start on upgrade did not skip while running: $out"; exit 1; }
	# procd running no yipd (a stand-in ubus that lists no instance and
	# records its calls): start must run and hand procd the service.
	mkdir -p /tmp/idleubus
	cat >/tmp/idleubus/ubus <<-"EOS"
	#!/bin/sh
	echo "$*" >>/tmp/ubus-calls
	echo "{}"
	EOS
	chmod +x /tmp/idleubus/ubus
	: >/tmp/ubus-calls
	uci set yip.main.enabled=1
	out=$(PATH=/tmp/idleubus:$PATH PKG_UPGRADE=1 /etc/init.d/yipd start 2>&1) || { echo "FAIL: yipd start on upgrade, yipd not running: $out"; exit 1; }
	uci set yip.main.enabled=0
	if echo "$out" | grep -q "leaving the running service alone"; then
		echo "FAIL: yipd start on upgrade skipped although yipd is not running"; exit 1
	fi
	grep -q "^call service set" /tmp/ubus-calls || { echo "FAIL: start did not hand procd the service"; cat /tmp/ubus-calls; exit 1; }
	rm -f /etc/yip/yipd.conf
	echo "PASS openwrt $ext: yipctl answers root on the default control socket"

	remove
	test ! -e /usr/bin/yipd || { echo "FAIL: yipd left after removal"; exit 1; }
	echo "PASS openwrt $ext"

	# The upgrade from the previous release, if given: with the previous
	# yipd running, and a /usr/bin/yipctl made by hand beforehand, as a link
	# to yipd, as a regular file and as a link elsewhere. Each time the
	# upgrade must succeed (the command a user runs, no force option), take
	# the file over, and leave yipd running.
	ls /old/openwrt-yip_*."$ext" >/dev/null 2>&1 || exit 0
	grep -q "force" /etc/opkg.conf 2>/dev/null && { echo "FAIL: /etc/opkg.conf sets a force option"; exit 1; }
	if [ "$ext" = ipk ]; then
		install_old() { opkg install /old/openwrt-yip_*.ipk /old/openwrt-yip-rendezvous_*.ipk >/dev/null; }
		upgrade() { opkg install /pkgs/openwrt-yip_*.ipk /pkgs/openwrt-yip-rendezvous_*.ipk; }
	else
		install_old() { apk add --allow-untrusted /old/openwrt-yip_*.apk /old/openwrt-yip-rendezvous_*.apk >/dev/null; }
		upgrade() { apk add --allow-untrusted /pkgs/openwrt-yip_*.apk /pkgs/openwrt-yip-rendezvous_*.apk; }
	fi
	real_ubus=$(command -v ubus)
	for handmade in link file elsewhere; do
		install_old
		test ! -e /usr/bin/yipctl || { echo "FAIL: the previous package has a yipctl"; exit 1; }
		case "$handmade" in
		link) ln -s yipd /usr/bin/yipctl ;;
		file) echo "made by hand" >/usr/bin/yipctl ;;
		elsewhere) ln -s /bin/busybox /usr/bin/yipctl ;;
		esac
		cp /etc/yip/example.config /etc/yip/yipd.conf
		/usr/bin/yipd /etc/yip/yipd.conf >/tmp/old-yipd.log 2>&1 &
		pid=$!
		sleep 3
		kill -0 "$pid" 2>/dev/null || { echo "FAIL: the previous yipd did not start"; cat /tmp/old-yipd.log; exit 1; }
		# procd (the stand-in) runs the service: the new start must skip.
		# apk runs package scripts with its own PATH, so the stand-in takes
		# the real ubus place for the upgrade.
		mv "$real_ubus" /tmp/ubus.real
		cp /tmp/fakeubus/ubus "$real_ubus"
		rc=0
		upgrade >/tmp/upgrade.log 2>&1 || rc=$?
		mv /tmp/ubus.real "$real_ubus"
		cat /tmp/upgrade.log
		[ "$rc" = 0 ] || { echo "FAIL: the upgrade over a hand-made yipctl ($handmade) exited $rc"; exit 1; }
		installed | grep -qF "$newver" || { echo "FAIL: version $newver is not installed ($handmade)"; installed; exit 1; }
		owner /usr/bin/yipctl >/dev/null || { echo "FAIL: /usr/bin/yipctl is not the package file ($handmade)"; owner /usr/bin/yipctl; exit 1; }
		test "$(readlink /usr/bin/yipctl)" = yipd || { echo "FAIL: /usr/bin/yipctl is not a link to yipd ($handmade)"; exit 1; }
		grep -q "yipd: package upgrade: leaving the running service alone" /tmp/upgrade.log || { echo "FAIL: the upgrade did not skip start"; exit 1; }
		kill -0 "$pid" 2>/dev/null || { echo "FAIL: the upgrade stopped the running yipd ($handmade)"; exit 1; }
		readlink "/proc/$pid/exe" | grep -q "(deleted)" || { echo "FAIL: yipd was restarted, or not upgraded"; exit 1; }
		grep -qF "still running the version it was started with: yipd(pid $pid)" /tmp/upgrade.log || { echo "FAIL: no restart notice"; exit 1; }
		kill "$pid"
		wait "$pid" 2>/dev/null || true
		remove >/dev/null
		echo "PASS openwrt $ext upgrade from the previous release over a hand-made yipctl ($handmade)"
	done
	echo "PASS openwrt $ext upgrade from the previous release"
'
