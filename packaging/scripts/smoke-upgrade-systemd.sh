#!/usr/bin/env bash
# smoke-upgrade-systemd.sh <previous.deb> <new.deb>
#
# On a host booted with systemd (the release workflow's runner VM; never in a
# container), as root: installs the previous release's .deb, starts yipd
# through its unit, upgrades to <new.deb> and checks that yipd was left
# running (the same main PID, still the old, now deleted, binary) and that the
# upgrade said so, then restarts it into the new version and checks its
# control socket. Then removes the package, which must stop yipd. Changes
# the host: run it on a throwaway machine only.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 <previous.deb> <new.deb>" >&2
    exit 2
fi
old=$1
new=$2
[ -d /run/systemd/system ] || { echo "systemd is not running here" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

cleanup() {
    systemctl stop yipd.service 2>/dev/null || true
    dpkg -r yip >/dev/null 2>&1 || true
    rm -f /etc/yip/yipd.conf
}
trap cleanup EXIT

dpkg -i "$old" >/dev/null
cp /usr/share/yip/example.config /etc/yip/yipd.conf
systemctl start yipd.service
sleep 3
pid=$(systemctl show -p MainPID --value yipd.service)
[ "$pid" -gt 0 ] || { echo "the previous yipd did not start"; journalctl -u yipd --no-pager | tail -20; exit 1; }
echo "previous yipd runs as pid $pid"

dpkg -i "$new" 2>&1 | tee /tmp/upgrade.log
sleep 2
now=$(systemctl show -p MainPID --value yipd.service)
[ "$now" = "$pid" ] || { echo "FAIL: the upgrade restarted yipd (pid $pid, now $now)"; exit 1; }
grep -qF '(deleted)' <<<"$(readlink "/proc/$pid/exe")" || { echo "FAIL: yipd is not the previous binary"; exit 1; }
grep -qF "still running the version it was started with: yipd(pid $pid)" /tmp/upgrade.log || { echo "FAIL: no restart notice"; exit 1; }
grep -qF 'When convenient: systemctl restart <service>' /tmp/upgrade.log || { echo "FAIL: no restart command"; exit 1; }
echo "PASS upgrade left yipd (pid $pid) running and said so"

# Restarted into the new version under the real unit (its sandbox and
# capabilities, CAP_CHOWN included), yipd opens the control socket:
# 0660 root:yip, and yipctl works as root and as a member of yip.
systemctl restart yipd.service
sock=/run/yipd/yip.sock
for _ in $(seq 1 20); do
    [ -S "$sock" ] && break
    sleep 1
done
[ -S "$sock" ] || { echo "FAIL: no control socket after the restart"; journalctl -u yipd --no-pager | tail -20; exit 1; }
perm=$(stat -c '%a %U:%G' "$sock")
[ "$perm" = "660 root:yip" ] || { echo "FAIL: control socket is $perm, expected 660 root:yip"; exit 1; }
yipctl status >/dev/null || { echo "FAIL: yipctl status as root"; exit 1; }
useradd -M -s /bin/sh -G yip yipsmoke
trap 'userdel yipsmoke 2>/dev/null || true; cleanup' EXIT
runuser -u yipsmoke -- yipctl status >/dev/null || { echo "FAIL: yipctl status as a member of yip"; exit 1; }
pid=$(systemctl show -p MainPID --value yipd.service)
echo "PASS the restarted yipd (pid $pid) serves yipctl on its control socket"
# The example config names no port: 443, or 8443 if yipd may not bind that.
ss -Hulnp 'sport = :443' | grep -q "pid=$pid," || { echo "FAIL: yipd does not listen on UDP port 443"; ss -Hulnp; journalctl -u yipd --no-pager | tail -20; exit 1; }
echo "PASS yipd listens on UDP port 443 under its unit"

dpkg -r yip
sleep 1
if systemctl is-active --quiet yipd.service || kill -0 "$pid" 2>/dev/null; then
    echo "FAIL: yipd still runs after removal"
    exit 1
fi
echo "PASS removal stopped yipd"
