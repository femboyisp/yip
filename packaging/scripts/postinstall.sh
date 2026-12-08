#!/bin/sh
# The yip group: its members may use yipd's control socket without root.
if ! getent group yip >/dev/null 2>&1; then
    if [ -f /usr/lib/sysusers.d/yip.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/yip.conf || true
    elif command -v groupadd >/dev/null 2>&1; then
        groupadd -r yip || true
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup -S yip || true
    fi
fi
# Make systemd see the new or updated units. Nothing is enabled or started:
# yipd needs a config first.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
exit 0
