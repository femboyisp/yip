#!/bin/sh
# Make systemd see the new or updated units. Nothing is enabled or started:
# yipd needs a config first.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
exit 0
