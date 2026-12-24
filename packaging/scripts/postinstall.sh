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
# The yip-ctrl service user (contrib/sysusers/yip-ctrl.conf), which owns
# /var/lib/yip-ctrl and, as a group, may read /etc/yip-ctrl/admin-token.
if ! getent passwd yip-ctrl >/dev/null 2>&1; then
    nologin=$(command -v nologin 2>/dev/null || echo /bin/false)
    if [ -f /usr/lib/sysusers.d/yip-ctrl.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/yip-ctrl.conf || true
    elif command -v useradd >/dev/null 2>&1; then
        # -U fails if a yip-ctrl group is already there; join it instead.
        if getent group yip-ctrl >/dev/null 2>&1; then
            useradd -r -g yip-ctrl -d /var/lib/yip-ctrl -M -s "$nologin" -c "yip coordination service" yip-ctrl || true
        else
            useradd -r -U -d /var/lib/yip-ctrl -M -s "$nologin" -c "yip coordination service" yip-ctrl || true
        fi
    elif command -v adduser >/dev/null 2>&1; then
        getent group yip-ctrl >/dev/null 2>&1 || addgroup -S yip-ctrl || true
        adduser -S -D -H -h /var/lib/yip-ctrl -s "$nologin" -G yip-ctrl -g "yip coordination service" yip-ctrl || true
    fi
fi
if getent passwd yip-ctrl >/dev/null 2>&1; then
    [ -d /etc/yip-ctrl ] || install -d -m 0750 -o root -g yip-ctrl /etc/yip-ctrl || true
    [ -d /var/lib/yip-ctrl ] || install -d -m 0700 -o yip-ctrl -g yip-ctrl /var/lib/yip-ctrl || true
fi
# Make systemd see the new or updated units. Nothing is enabled or started:
# yipd needs a config first.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
# Nothing is restarted either, on upgrade too: restarting yipd drops its
# tunnels. Say what is still running the old binaries, and how to restart.
running=
# Only a process whose binary was just replaced (its exe is "(deleted)") is
# still on the old version.
for p in /proc/[0-9]*; do
    comm=$(cat "$p/comm" 2>/dev/null) || continue
    case "$comm" in
    yipd | yip-rendezvous | yip-ctrl)
        case "$(readlink "$p/exe" 2>/dev/null)" in
        *" (deleted)") running="$running $comm(pid ${p#/proc/})" ;;
        esac
        ;;
    esac
done
if [ -n "$running" ]; then
    if [ -d /run/systemd/system ]; then
        restart="systemctl restart <service>"
    elif command -v rc-service >/dev/null 2>&1; then
        restart="rc-service <service> restart"
    else
        restart="restart it the way it was started"
    fi
    echo "yip: still running the version it was started with:$running."
    echo "yip: not restarted, since restarting yipd drops its tunnels. When convenient: $restart"
fi
exit 0
