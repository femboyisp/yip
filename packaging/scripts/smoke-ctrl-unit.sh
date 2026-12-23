#!/usr/bin/env bash
# Starts contrib/systemd/yip-ctrl.service, sandbox and all, under the host's
# systemd and checks that yip-ctrl serves, runs as yip-ctrl and stops
# cleanly on SIGTERM. Catches a hardening option (SystemCallFilter,
# ProtectProc, MemoryDenyWriteExecute, ...) that the binary cannot live with.
#
# Usage (as root, on a host or VM booted with systemd; CI runners are):
#   smoke-ctrl-unit.sh <path-to-yip-ctrl>
# Installs the binary to /usr/local/bin and the unit to /run/systemd/system
# (gone on reboot). Meant for throwaway machines; never run it in a container.
set -euo pipefail

bin="${1:?usage: smoke-ctrl-unit.sh <path-to-yip-ctrl>}"
repo="$(cd "$(dirname "$0")/../.." && pwd)"

if [ ! -d /run/systemd/system ]; then
    echo "systemd is not running here; skipping the unit smoke test."
    exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root" >&2
    exit 1
fi

unit=/run/systemd/system/yip-ctrl.service
cleanup() {
    systemctl stop yip-ctrl.service 2>/dev/null || true
    rm -f "$unit"
    systemctl daemon-reload || true
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    systemctl status yip-ctrl.service --no-pager || true
    journalctl -u yip-ctrl.service --no-pager -n 50 || true
    exit 1
}

install -m 0755 "$bin" /usr/local/bin/yip-ctrl
systemd-sysusers "$repo/contrib/sysusers/yip-ctrl.conf"
systemd-tmpfiles --create "$repo/contrib/tmpfiles/yip-ctrl.conf"
if [ ! -s /etc/yip-ctrl/admin-token ]; then
    (umask 0227 && head -c 32 /dev/urandom | base64 > /etc/yip-ctrl/admin-token)
fi
chown root:yip-ctrl /etc/yip-ctrl/admin-token
chmod 0440 /etc/yip-ctrl/admin-token

install -m 0644 "$repo/contrib/systemd/yip-ctrl.service" "$unit"
systemctl daemon-reload
systemctl start yip-ctrl.service

listening=0
for _ in $(seq 100); do
    systemctl is-active --quiet yip-ctrl.service || fail "the service is not active"
    if grep -q '127.0.0.1:8080' <<<"$(ss -Hltn 'sport = :8080')" && [ -f /var/lib/yip-ctrl/ctrl.db ]; then
        listening=1
        break
    fi
    sleep 0.2
done
[ "$listening" -eq 1 ] || fail "yip-ctrl did not listen on 127.0.0.1:8080 within 20 s"

pid="$(systemctl show -p MainPID --value yip-ctrl.service)"
user="$(ps -o user= -p "$pid" | tr -d ' ')"
[ "$user" = yip-ctrl ] || fail "runs as '$user', not yip-ctrl"

# Still up a moment later: a syscall the filter blocks often comes late.
sleep 2
systemctl is-active --quiet yip-ctrl.service || fail "the service died after starting"

systemctl stop yip-ctrl.service
result="$(systemctl show -p Result --value yip-ctrl.service)"
status="$(systemctl show -p ExecMainStatus --value yip-ctrl.service)"
[ "$result" = success ] && [ "$status" = 0 ] \
    || fail "stop was not clean (Result=$result, ExecMainStatus=$status)"

echo "OK: yip-ctrl.service starts sandboxed as yip-ctrl, serves, and stops cleanly on SIGTERM."
