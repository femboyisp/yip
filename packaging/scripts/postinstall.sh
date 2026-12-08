#!/bin/sh
# The control socket's groups: yip reads, yip-operators also runs the
# tunnel. Run on install and on upgrade.
for group in yip yip-operators; do
    getent group "$group" >/dev/null 2>&1 && continue
    if [ -f /usr/lib/sysusers.d/yip.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/yip.conf || true
    elif command -v groupadd >/dev/null 2>&1; then
        groupadd -r "$group" || true
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup -S "$group" || true
    fi
done
# Make systemd see the new or updated units. Nothing is enabled or started:
# yipd needs a config first.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
exit 0
