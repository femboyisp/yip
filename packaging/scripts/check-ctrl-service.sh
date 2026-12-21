#!/bin/sh
# check-ctrl-service.sh
#
# Run by test-packages.sh inside each distro container, after installing the
# package. The yip-ctrl service user and its directories must exist with the
# right owners, and yip-ctrl must run as that user (as the service files run
# it) with the database and keys it creates owned by it.
set -eu

getent passwd yip-ctrl >/dev/null
getent group yip-ctrl >/dev/null
test "$(stat -c '%U:%G %a' /var/lib/yip-ctrl)" = "yip-ctrl:yip-ctrl 700"
test "$(stat -c '%U:%G %a' /etc/yip-ctrl)" = "root:yip-ctrl 750"

# The admin token as the docs say: root:yip-ctrl, 0440.
(umask 077; echo 0123456789abcdef0123456789abcdef >/etc/yip-ctrl/admin-token)
chown root:yip-ctrl /etc/yip-ctrl/admin-token
chmod 0440 /etc/yip-ctrl/admin-token

serve='umask 077; exec yip-ctrl serve --listen 127.0.0.1:18080 --db /var/lib/yip-ctrl/ctrl.db --admin-token-file /etc/yip-ctrl/admin-token'
# coreutils chroot drops to a user where su is missing (Fedora's base image);
# BusyBox (Alpine) has su.
if chroot --help 2>&1 | grep -q userspec; then
    chroot --userspec=yip-ctrl:yip-ctrl / sh -c "$serve" 2>/tmp/ctrl.err &
else
    su -s /bin/sh yip-ctrl -c "$serve" 2>/tmp/ctrl.err &
fi
sleep 2
pid=
for p in /proc/[0-9]*; do
    [ "$(cat "$p/comm" 2>/dev/null)" = yip-ctrl ] && pid=${p#/proc/}
done
if [ -z "$pid" ]; then
    echo "yip-ctrl is not running as the service user:" >&2
    cat /tmp/ctrl.err >&2
    exit 1
fi
test "$(stat -c %U "/proc/$pid")" = yip-ctrl
test "$(stat -c %U /var/lib/yip-ctrl/ctrl.db)" = yip-ctrl
test "$(stat -c %U /var/lib/yip-ctrl/ctrl.db.netmap-key)" = yip-ctrl
kill "$pid"
wait 2>/dev/null || true
rm -f /etc/yip-ctrl/admin-token /var/lib/yip-ctrl/ctrl.db*
