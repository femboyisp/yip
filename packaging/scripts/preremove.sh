#!/bin/sh
# Stops the services when the package is removed, not when it is upgraded
# (an upgrade leaves them running; postinstall.sh says so):
#   deb  prerm remove (upgrade, failed-upgrade and deconfigure keep them)
#   rpm  %preun 0 (1 or more means an upgrade)
#   apk  pre-deinstall, which apk runs on removal only (its argument is the
#        version, not a count)
case "${1:-}" in
upgrade | failed-upgrade | deconfigure) exit 0 ;;
'' | *[!0-9]*) ;;
*) [ "$1" -gt 0 ] && exit 0 ;;
esac
for s in yipd yip-rendezvous yip-ctrl; do
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "$s.service" 2>/dev/null || true
    elif command -v rc-service >/dev/null 2>&1; then
        if rc-service "$s" status >/dev/null 2>&1; then
            rc-service "$s" stop || true
        fi
    fi
done
exit 0
