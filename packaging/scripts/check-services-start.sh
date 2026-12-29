#!/bin/sh
# check-services-start.sh <systemd|openrc|runit>
#
# Run by test-packages.sh inside a distro container, after installing the
# package. Starts the packaged services and checks that they stay up:
#
#   systemd  systemd is never booted in the container. Each unit is checked
#            with systemd-analyze verify, then its ExecStart is run in the
#            foreground as the unit would: EnvironmentFile read, as its
#            User/Group, with its UMask and RuntimeDirectory.
#   openrc   through rc-service (OpenRC needs no init, only a softlevel).
#   runit    through runsvdir on /var/service, started by the caller.
#
# The services:
#
#   yip-ctrl        with an admin token; runs as yip-ctrl and listens
#   yip-rendezvous  with --allow-unsigned on 127.0.0.1:4433
#   yipd            with the example config, when /dev/net/tun exists; it
#                   must bring up yip0 and open its control socket, which
#                   yipctl uses as root and as a member of yip, and which
#                   refuses anyone else
#
# Then stops them and removes what it wrote, unless YIP_KEEP_RUNNING=1: then
# they are left running for the caller to check that removing the package
# stops them.
set -eu

init=${1:?usage: $0 <systemd|openrc|runit>}

if [ "$init" = openrc ]; then
    defaults=/etc/conf.d
else
    defaults=/etc/default
fi

# The settings the services need before they will start.
(umask 077; echo 0123456789abcdef0123456789abcdef >/etc/yip-ctrl/admin-token)
chown root:yip-ctrl /etc/yip-ctrl/admin-token
chmod 0440 /etc/yip-ctrl/admin-token
cp "$defaults/yip-rendezvous" /tmp/yip-rendezvous.orig
echo 'YIP_RENDEZVOUS_ARGS="--allow-unsigned --listen-udp 127.0.0.1:4433"' >>"$defaults/yip-rendezvous"
services="yip-ctrl yip-rendezvous"
if [ -c /dev/net/tun ]; then
    cp /usr/share/yip/example.config /etc/yip/yipd.conf
    services="$services yipd"
fi

# systemd: run the unit's ExecStart in the background, as the unit would.
unit_start() {
    unit=/usr/lib/systemd/system/$1.service
    systemd-analyze verify --man=no "$unit"
    env=$(sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$unit")
    cmd=$(sed -n 's/^ExecStart=//p' "$unit")
    user=$(sed -n 's/^User=//p' "$unit")
    group=$(sed -n 's/^Group=//p' "$unit")
    um=$(sed -n 's/^UMask=//p' "$unit")
    rt=$(sed -n 's/^RuntimeDirectory=//p' "$unit")
    [ -z "$rt" ] || install -d -m 0755 ${user:+-o "$user"} ${group:+-g "$group"} "/run/$rt"
    (
        if [ -n "$env" ] && [ -r "$env" ]; then
            set -a
            # shellcheck disable=SC1090 # the unit's EnvironmentFile
            . "$env"
            set +a
        fi
        umask "${um:-0022}"
        # Word-split as systemd splits an unquoted $VAR; an unset one is empty.
        set +u
        eval "set -- $cmd"
        if [ -n "$user" ]; then
            exec chroot --userspec="$user:${group:-$user}" / "$@"
        fi
        exec "$@"
    ) >"/tmp/$1.log" 2>&1 &
}

start() {
    case "$init" in
    systemd) unit_start "$1" ;;
    openrc) rc-service "$1" start ;;
    runit)
        ln -s "/etc/sv/$1" "/var/service/$1"
        # runsvdir scans every 5 seconds; wait for the supervisor.
        i=0
        until sv status "/var/service/$1" >/dev/null 2>&1; do
            i=$((i + 1))
            [ "$i" -lt 30 ] || return 1
            sleep 1
        done
        sv up "/var/service/$1"
        ;;
    esac
}

running() {
    case "$init" in
    systemd) pid_of "$1" >/dev/null ;;
    openrc) rc-service "$1" status >/dev/null 2>&1 ;;
    runit) sv status "/var/service/$1" | grep -q '^run:' ;;
    esac
}

stop() {
    case "$init" in
    systemd) pid=$(pid_of "$1") && kill "$pid" ;;
    openrc) rc-service "$1" stop ;;
    runit)
        sv down "/var/service/$1" || true
        rm -f "/var/service/$1"
        ;;
    esac
}

logs() {
    case "$init" in
    systemd) tail -n 30 "/tmp/$1.log" 2>/dev/null || true ;;
    openrc) tail -n 30 /var/log/messages 2>/dev/null || true ;;
    runit) tail -n 30 "/var/log/$1/current" 2>/dev/null || true ;;
    esac
}

pid_of() {
    for p in /proc/[0-9]*; do
        if [ "$(cat "$p/comm" 2>/dev/null)" = "$1" ]; then
            echo "${p#/proc/}"
            return 0
        fi
    done
    return 1
}

fail=0
for s in $services; do
    start "$s" || { echo "service $s ($init): start failed" >&2; fail=1; }
done
# Long enough for a service that exits at once (a bad token, a missing
# setting) to have done so, and for a restart loop to show.
sleep 5
for s in $services; do
    if running "$s" && pid_of "$s" >/dev/null; then
        echo "service $s ($init): running"
    else
        echo "service $s ($init): NOT running" >&2
        logs "$s" >&2
        fail=1
    fi
done

if pid=$(pid_of yip-ctrl); then
    if [ "$(stat -c %U "/proc/$pid")" != yip-ctrl ]; then
        echo "yip-ctrl runs as $(stat -c %U "/proc/$pid"), not yip-ctrl" >&2
        fail=1
    fi
    # 127.0.0.1:8080 in /proc/net/tcp, state 0A (LISTEN).
    if ! grep -q '0100007F:1F90 00000000:0000 0A' /proc/net/tcp; then
        echo "yip-ctrl is not listening on 127.0.0.1:8080" >&2
        fail=1
    fi
fi
# Runs a command as a user, with the user's supplementary groups.
as_user() {
    u=$1
    shift
    if chroot --help 2>&1 | grep -q -- --userspec; then
        chroot --userspec="$u:$u" / "$@"
    else
        su -s /bin/sh -c "$*" "$u"
    fi
}

# A system user, in the given extra group if any.
add_user() {
    if command -v useradd >/dev/null 2>&1; then
        useradd -M -U -s /bin/sh ${2:+-G "$2"} "$1"
    else
        adduser -D -H -s /bin/sh "$1"
        [ -z "${2:-}" ] || addgroup "$1" "$2"
    fi
}

# yipd's control socket is on by default: yipctl answers root and members of
# yip right after install, and refuses anyone else.
check_control() {
    sock=/run/yipd/yip.sock
    i=0
    until [ -S "$sock" ]; do
        i=$((i + 1))
        if [ "$i" -ge 20 ]; then
            echo "yipd opened no control socket at $sock" >&2
            logs yipd >&2
            return 1
        fi
        sleep 1
    done
    perm=$(stat -c '%a %U:%G' "$sock")
    if [ "$perm" != "660 root:yip" ]; then
        echo "control socket is $perm, expected 660 root:yip" >&2
        return 1
    fi
    yipctl=$(command -v yipctl) || { echo "yipctl is not on PATH" >&2; return 1; }
    if ! "$yipctl" status >/tmp/yipctl-root.log 2>&1; then
        echo "yipctl status failed as root:" >&2
        cat /tmp/yipctl-root.log >&2
        return 1
    fi
    add_user yipmember yip || { echo "could not create a member of yip" >&2; return 1; }
    add_user yipother || { echo "could not create a user outside yip" >&2; return 1; }
    if ! as_user yipmember "$yipctl" status >/tmp/yipctl-member.log 2>&1; then
        echo "yipctl status failed for a member of yip:" >&2
        cat /tmp/yipctl-member.log >&2
        return 1
    fi
    if as_user yipother "$yipctl" status >/tmp/yipctl-other.log 2>&1; then
        echo "yipctl status worked for a user outside yip:" >&2
        cat /tmp/yipctl-other.log >&2
        return 1
    fi
    # Refused by the socket's permissions, not by something else going wrong.
    if ! grep -q "no permission to use the yipd control socket" /tmp/yipctl-other.log; then
        echo "yipctl status failed for a user outside yip, but not with the permission error:" >&2
        cat /tmp/yipctl-other.log >&2
        return 1
    fi
    echo "control socket ($init): yipctl answers root and yip, refuses others"
}

case " $services " in
*" yipd "*)
    if [ ! -e /sys/class/net/yip0 ]; then
        echo "yipd did not bring up yip0" >&2
        fail=1
    fi
    check_control || fail=1
    ;;
esac

if [ "${YIP_KEEP_RUNNING:-}" = 1 ]; then
    exit "$fail"
fi
for s in $services; do
    stop "$s" || true
done
rm -f /etc/yip-ctrl/admin-token /etc/yip/yipd.conf
for u in yipmember yipother; do
    if getent passwd "$u" >/dev/null 2>&1; then
        userdel "$u" 2>/dev/null || deluser "$u" 2>/dev/null || true
    fi
done
rm -f /var/lib/yip-ctrl/ctrl.db*
cp /tmp/yip-rendezvous.orig "$defaults/yip-rendezvous"
exit "$fail"
