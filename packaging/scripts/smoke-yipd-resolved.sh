#!/usr/bin/env bash
# Runs yipd with dns_mode=systemd-resolved as contrib/systemd/yipd.service,
# sandbox and all, against the host's own systemd-resolved: mesh names must
# resolve through it, and its settings must be the host's again after a stop.
# kill -9 and a restart are covered too. The other tests only have a stand-in
# for resolvectl.
#
# Usage (as root, on a machine booted with systemd and systemd-resolved; the
# CI runners are):
#   smoke-yipd-resolved.sh <path-to-yipd>
# Installs the binary to /usr/local/bin and the unit to /run/systemd/system
# (gone on reboot). Meant for throwaway machines: it changes the DNS settings
# of the interface yipd makes, and writes /etc/yip/yipd.conf.
set -euo pipefail

bin="${1:?usage: smoke-yipd-resolved.sh <path-to-yipd>}"
repo="$(cd "$(dirname "$0")/../.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root" >&2
    exit 1
fi
if [ ! -d /run/systemd/system ] || ! systemctl is-active --quiet systemd-resolved; then
    echo "error: systemd-resolved is not running here" >&2
    exit 1
fi
if [ -e /etc/yip/yipd.conf ] || [ -e /var/lib/yip/dns ]; then
    echo "error: yipd is in use on this machine" >&2
    exit 1
fi

unit=/run/systemd/system/yipd.service
dev=yipsmoke0
name=smoke.yip.internal
mesh=yip.internal

cleanup() {
    systemctl stop yipd.service 2>/dev/null || true
    rm -f "$unit" /etc/yip/yipd.conf
    systemctl daemon-reload || true
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    systemctl status yipd.service --no-pager >&2 || true
    journalctl -u yipd.service --no-pager -n 50 >&2 || true
    resolvectl status --no-pager >&2 || true
    exit 1
}

install -m 0755 "$bin" /usr/local/bin/yipd
getent group yip >/dev/null || groupadd -r yip
key="$(/usr/local/bin/yipd --genkey)"
peer="$(/usr/local/bin/yipd --genkey | sed -n 's/^public=//p')"
install -d -m 0755 /etc/yip
(
    umask 077
    cat >/etc/yip/yipd.conf <<CONF
local_private=$(sed -n 's/^private=//p' <<<"$key")
local_public=$(sed -n 's/^public=//p' <<<"$key")
listen=127.0.0.1:51831
device=$dev
device_kind=tun
device_name=smoke
peer_public=$peer
peer_endpoint=127.0.0.1:9
dns_mode=systemd-resolved
CONF
)
install -m 0644 "$repo/contrib/systemd/yipd.service" "$unit"
systemctl daemon-reload

# What the host had: the settings of all links but yipd's, and resolv.conf.
host_dns() {
    resolvectl dns --no-pager | grep -v "($dev)" || true
    resolvectl domain --no-pager | grep -v "($dev)" || true
    resolvectl default-route --no-pager | grep -v "($dev)" || true
    ls -l /etc/resolv.conf
    cat /etc/resolv.conf
}
before="$(host_dns)"

start() {
    # Not refused for starting too often (5 times in 10 s).
    systemctl reset-failed yipd.service 2>/dev/null || true
    systemctl start yipd.service
}
applied() {
    systemctl is-active --quiet yipd.service || return 1
    # From yipd's stub, over yipd's link, and nowhere else.
    resolvectl query --cache=no --legend=yes "$name" 2>/dev/null >/tmp/yipd-query || return 1
    grep -q "^$name: fd.* link: $dev" /tmp/yipd-query || return 1
    grep -q ': no$' <<<"$(resolvectl default-route "$dev" --no-pager)" || return 1
    [ -s /var/lib/yip/dns/dns-state.json ]
}
wait_applied() {
    for _ in $(seq 100); do
        applied && return 0
        sleep 0.2
    done
    cat /tmp/yipd-query >&2 || true
    fail "$1: $name does not resolve within 20 s"
}
unchanged() {
    [ "$(host_dns)" = "$before" ] || fail "$1: the host's settings changed: $(host_dns)"
}
# resolv.conf's search line; with $1 = 1, without the mesh domain. A line
# with no domain left, or only `.` (resolved's line when there is none), is
# left out.
search_line() {
    awk -v mesh="$mesh" -v drop="$1" '
        /^search([ \t]|$)/ {
            out = ""
            for (i = 2; i <= NF; i++) if (!(drop && $i == mesh)) out = out " " $i
            if (out == "" || out == " .") next
            print "search" out
            next
        }
        { print }'
}
# While yipd runs: as before, except that resolved may add the mesh domain,
# and nothing else, to resolv.conf's search list. yipd gives it as a search
# domain, so short names work.
unchanged_while_running() {
    local now
    now="$(host_dns)"
    [ "$(search_line 1 <<<"$now")" = "$(search_line 0 <<<"$before")" ] \
        || fail "$1: the host's settings changed: $now"
}
stopped() {
    systemctl stop yipd.service
    [ "$(systemctl show -p Result --value yipd.service)" = success ] \
        && [ "$(systemctl show -p ExecMainStatus --value yipd.service)" = 0 ] \
        || fail "$1: the stop was not clean"
    [ ! -e /var/lib/yip/dns/dns-state.json ] || fail "$1: the record is still there"
    if grep -q "($dev)" <<<"$(resolvectl status --no-pager)"; then
        fail "$1: resolved still has $dev"
    fi
    resolvectl flush-caches
    if resolvectl query --cache=no "$name" >/dev/null 2>&1; then
        fail "$1: $name still resolves"
    fi
    unchanged "$1"
}

start
wait_applied "start"
unchanged_while_running "start"
stopped "stop"

start
wait_applied "second start"
pid="$(systemctl show -p MainPID --value yipd.service)"
kill -9 "$pid"
# The unit starts it again after 3 s.
for _ in $(seq 100); do
    now="$(systemctl show -p MainPID --value yipd.service)"
    [ "$now" != "$pid" ] && [ "$now" != 0 ] && break
    sleep 0.2
done
[ "$now" != "$pid" ] && [ "$now" != 0 ] || fail "not started again after kill -9"
wait_applied "after kill -9"
unchanged_while_running "after kill -9"

systemctl reset-failed yipd.service 2>/dev/null || true
systemctl restart yipd.service
wait_applied "restart"
stopped "stop after a restart"

# Crashed and not started again, then started with DNS off.
start
wait_applied "third start"
sed -i 's/^dns_mode=.*/dns=off/' /etc/yip/yipd.conf
kill -9 "$(systemctl show -p MainPID --value yipd.service)"
for _ in $(seq 100); do
    [ ! -e /var/lib/yip/dns/dns-state.json ] && break
    sleep 0.2
done
[ ! -e /var/lib/yip/dns/dns-state.json ] || fail "kill -9, start with DNS off: the record is still there"
systemctl is-active --quiet yipd.service || fail "does not run with DNS off"
unchanged "kill -9, start with DNS off"

echo "OK: yipd.service resolves mesh names through systemd-resolved and leaves it as it was."
