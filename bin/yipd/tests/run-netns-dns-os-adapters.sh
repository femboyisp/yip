#!/usr/bin/env bash
# What yipd does to the host's DNS settings, and that it undoes all of it:
#   1. For each backend (raw /etc/resolv.conf, openresolv, systemd-resolved):
#      apply; SIGTERM; SIGINT; kill -9 and a start with DNS off; kill -9, a
#      reboot (empty /run) and a start with DNS off; kill -9 and a start with
#      the same config.
#   2. openresolv: killed halfway through removing yipd's entry, a VPN's
#      exclusive entry before and after yipd's, private entries, a local
#      resolver in its configuration.
#   3. resolv.conf: a DHCP client's overwrite, a bind mount, loop addresses,
#      a symlink, no upstreams, a stub port other than 53.
#   4. SIGTERM ends every event loop and restores resolv.conf; SIGHUP reloads.
#
# openresolv is the real one (OPENRESOLV_ROOT: an unpacked package, else the
# installed one). systemd-resolved needs a running systemd, so `resolvectl` is
# a stand-in that keeps the settings of each link in a file.
#
# /etc, /run and /var/lib are private to a mount namespace, and yipd is not
# started unless they are: the host's files are never touched.
#
# Usage: run-netns-dns-os-adapters.sh <path-to-yipd-binary>
set -euo pipefail

YIPD="${1:?Usage: $0 <yipd-binary>}"
NAME=run-netns-dns-os-adapters

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP $NAME: needs root (mount and network namespaces, TUN)"
    exit 0
fi
for tool in python3 unshare mount ip timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP $NAME: required tool '$tool' not found"
        exit 0
    fi
done

YIPD_ABS="$(realpath "$YIPD")"
WORK="$(mktemp -d /tmp/yipd-dns-os.XXXXXX)"
trap 'rm -r -- "$WORK"' EXIT

timeout -k 10 600 unshare --mount --net bash -euo pipefail -s \
    "$YIPD_ABS" "$WORK" "${OPENRESOLV_ROOT:-}" <<'INNER_EOF'
YIPD="$1"
WORK="$2"
OPENRESOLV_ROOT="$3"

fail() {
    echo "[FAIL] $*"
    echo "=== /etc/resolv.conf"; ls -l /etc/resolv.conf; cat /etc/resolv.conf || true
    echo "=== /var/lib/yip/dns"; ls -la /var/lib/yip/dns 2>/dev/null || true
    echo "=== yipd"; cat "$WORK/log" 2>/dev/null || true
    exit 1
}

# ── a private host ────────────────────────────────────────────────────────────
mount --make-rprivate /
mount -t tmpfs tmpfs "$WORK"
mkdir -p "$WORK"/{etc-upper,etc-work,bin,resolved}
mount -t overlay overlay \
    -o "lowerdir=/etc,upperdir=$WORK/etc-upper,workdir=$WORK/etc-work" /etc
mount -t tmpfs tmpfs /var/lib
# The links of this network namespace.
mount -t sysfs sysfs /sys
fake_run() {
    mount -t tmpfs tmpfs /run
    : >/run/.yip-dns-test
}
fake_run
: >/etc/.yip-dns-test
: >/var/lib/.yip-dns-test
[ -e "$WORK/etc-upper/.yip-dns-test" ] || { echo "[FAIL] /etc is not private"; exit 1; }
ip link set lo up

if [ -n "$OPENRESOLV_ROOT" ]; then
    mount -t overlay overlay -o "lowerdir=$OPENRESOLV_ROOT/usr:/usr" /usr
    export PATH="$OPENRESOLV_ROOT/usr/sbin:$PATH"
fi
rm -f /etc/resolv.conf /etc/resolvconf.conf
echo 'resolv_conf=/etc/resolv.conf' >/etc/resolvconf.conf
hash -r
resolvconf --version 2>/dev/null | grep -q '^openresolv' \
    || { echo "SKIP run-netns-dns-os-adapters: openresolv not found"; exit 0; }

# The stand-in for resolvectl. As with the real one, the settings are those of
# a link's index: a link that is gone has none, asking for one is an error,
# and a new link of the same name starts without any.
cat >"$WORK/bin/resolvectl" <<EOF
#!/usr/bin/env bash
set -eu
dir="$WORK/resolved"
[ "\${1:-}" = status ] && exit 0
[ -e "/sys/class/net/\$2" ] || { echo "Failed to resolve interface \"\$2\"" >&2; exit 1; }
link="\$(cat "/sys/class/net/\$2/ifindex")"
if [ "\$1" = revert ]; then rm -f "\$dir/\$link".*; exit 0; fi
echo "\${*:3}" >"\$dir/\$link.\$1"
EOF
chmod +x "$WORK/bin/resolvectl"
export PATH="$WORK/bin:$PATH"

YIPCTL="$WORK/yipctl"
ln -s "$YIPD" "$YIPCTL"
GK="$("$YIPD" --genkey)"
PRIV="$(sed -n 's/^private=//p' <<<"$GK")"
PUB="$(sed -n 's/^public=//p' <<<"$GK")"
PQ_SEED="$(sed -n 's/^local_pq_seed=//p' <<<"$GK")"
GK_PEER="$("$YIPD" --genkey)"
PEER="$(sed -n 's/^public=//p' <<<"$GK_PEER")"
PEER_PQ="$(sed -n 's/^pq_public=//p' <<<"$GK_PEER")"

# ── yipd ─────────────────────────────────────────────────────────────────────
PID=""
SOCK="$WORK/sock"
CFG="$WORK/conf"
trap '[ -z "$PID" ] || kill -9 "$PID" 2>/dev/null || true' EXIT

# config <line>...: the node with a peer that is away, plus these lines.
config() {
    {
        printf '%s\n' "local_private=$PRIV" "local_public=$PUB" "local_pq_seed=$PQ_SEED" device=yip0 \
            device_kind=tun "control_socket=$SOCK" \
            "peer_public=$PEER" peer_endpoint=127.0.0.1:9 "pq_public_key=$PEER_PQ"
        printf '%s\n' "$@"
    } >"$CFG"
}
BASIC=(listen=127.0.0.1:51831)
STUB=(dns_listen=127.0.0.1:53)

start() {
    for d in /etc /run /var/lib; do
        [ -e "$d/.yip-dns-test" ] || { echo "[FAIL] $d is the host's"; exit 1; }
    done
    rm -f "$SOCK"
    "$YIPD" "$CFG" >"$WORK/log" 2>&1 </dev/null &
    PID=$!
    local i
    for i in $(seq 1 100); do
        kill -0 "$PID" 2>/dev/null || fail "yipd exited at its start"
        [ -S "$SOCK" ] && "$YIPCTL" dns status --json --control "$SOCK" >"$WORK/status" 2>/dev/null \
            && return 0
        sleep 0.1
    done
    fail "yipd did not answer on its control socket"
}

# ended <signal> [seconds]: PID ends by itself in time, with exit status 0.
ended() {
    local i rc=0 limit="${2:-8}"
    kill -s "$1" "$PID"
    for i in $(seq 1 "${limit}0"); do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.1
    done
    kill -0 "$PID" 2>/dev/null && fail "still running $limit s after SIG$1"
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "exit status $rc after SIG$1"
}

killed() {
    kill -9 "$PID"
    wait "$PID" 2>/dev/null || true
    PID=""
}

# status <python expression over d>
status() {
    "$YIPCTL" dns status --json --control "$SOCK" >"$WORK/status" 2>/dev/null || return 1
    python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if ($1) else 1)" \
        "$WORK/status"
}
wait_for() {
    local what="$1" i
    shift
    for i in $(seq 1 180); do
        "$@" && return 0
        sleep 0.25
    done
    fail "timed out: $what"
}

managed() { grep -q '^# managed by yipd' /etc/resolv.conf; }
no_state() {
    [ -z "$(find /var/lib/yip/dns -type f ! -name lock 2>/dev/null)" ]
}

# ── the backends ─────────────────────────────────────────────────────────────
HOST_CONF=$'# the host\'s own\nnameserver 192.0.2.8\nsearch lan.example\noptions edns0'

# resolved_setting <file name pattern>: of the links that exist.
resolved_setting() {
    local link
    for link in /sys/class/net/*/ifindex; do
        cat "$WORK/resolved/$(cat "$link")".$1 2>/dev/null || true
    done
}
host_dns() { # what programs on this host would use
    case "$1" in
        resolved) resolved_setting '*' ;;
        resolvconf) resolvconf -l 2>/dev/null || true; cat /etc/resolv.conf ;;
        raw) cat /etc/resolv.conf; stat -c '%a %U' /etc/resolv.conf ;;
    esac
}
reset_host() {
    rm -f /etc/resolv.conf "$WORK"/resolved/*
    if [ "$1" = resolvconf ]; then
        printf 'nameserver 192.0.2.8\nsearch lan.example\n' | resolvconf -a eth0
        resolvconf -u
    else
        echo "$HOST_CONF" >/etc/resolv.conf
    fi
}
is_applied() {
    status "d['os_backend'] == '$2'" || return 1
    case "$1" in
        resolved)
            [ "$(resolved_setting dns)" = 127.0.0.1 ] \
                && [ "$(resolved_setting default-route)" = false ] ;;
        resolvconf)
            # Alone: with another server beside it, mesh names would fail.
            [ "$(grep -c ^nameserver /etc/resolv.conf)" = 1 ] \
                && grep -q '^nameserver 127\.0\.0\.1$' /etc/resolv.conf \
                && status "d['fallback_upstreams'] == ['192.0.2.8:53']" ;;
        raw)
            managed && grep -q '^nameserver 127\.0\.0\.1$' /etc/resolv.conf \
                && grep -q '^search lan\.example yip\.internal' /etc/resolv.conf \
                && grep -q '^options edns0' /etc/resolv.conf \
                && [ "$(stat -c %a /etc/resolv.conf)" = 644 ] \
                && status "d['fallback_upstreams'] == ['192.0.2.8:53']" ;;
    esac
}

for backend in raw:resolv-conf resolvconf:resolvconf resolved:systemd-resolved; do
    kind="${backend%%:*}"
    mode="${backend#*:}"
    restored() {
        [ "$(host_dns "$kind")" = "$before" ] || fail "$mode: $1: not as before: $before"
        no_state || fail "$mode: $1: state left behind"
    }
    on() { config "${BASIC[@]}" "${STUB[@]}" "dns_mode=$mode"; }
    off() { config "${BASIC[@]}" dns=off; }
    echo "[check] $mode"
    reset_host "$kind"
    before="$(host_dns "$kind")"

    for sig in TERM INT; do
        on; start
        is_applied "$kind" "$mode" || fail "$mode: not applied"
        ended "$sig"
        restored "SIG$sig"
        # Reverted, and not only gone with the link.
        [ -z "$(ls "$WORK/resolved")" ] || fail "$mode: SIG$sig: not reverted"
    done

    on; start; killed
    off; start
    restored "kill -9, start with DNS off"
    ended TERM

    on; start; killed
    fake_run
    rm -f "$WORK"/resolved/*
    if [ "$kind" = resolvconf ]; then
        # The network comes up before yipd does.
        printf 'nameserver 192.0.2.8\nsearch lan.example\n' | resolvconf -a eth0
    fi
    off; start
    restored "kill -9, reboot, start with DNS off"
    ended TERM

    on; start; killed
    start
    is_applied "$kind" "$mode" || fail "$mode: not applied after kill -9"
    ended TERM
    restored "kill -9, start, SIGTERM"
    echo "[PASS] $mode: undone by SIGTERM and SIGINT, and after kill -9 or a reboot"
done

# ── openresolv ───────────────────────────────────────────────────────────────
reset_host resolvconf
before="$(host_dns resolvconf)"
config "${BASIC[@]}" "${STUB[@]}" dns_mode=resolvconf

# A program that openresolv runs before it writes resolv.conf hangs, once.
start
is_applied resolvconf resolvconf || fail "not applied"
cp -r /usr/lib/resolvconf "$WORK/libexec"
mount --bind "$WORK/libexec" /usr/lib/resolvconf
cat >"$WORK/libexec/aa_slow" <<EOF
#!/bin/sh
[ -e "$WORK/slow" ] || exit 0
rm "$WORK/slow"
exec sleep 20
EOF
chmod +x "$WORK/libexec/aa_slow"
: >"$WORK/slow"
ended TERM 30
[ ! -e "$WORK/slow" ] || fail "openresolv did not run the slow program"
[ "$(host_dns resolvconf)" = "$before" ] || fail "slow openresolv: not as before: $before"
no_state || fail "slow openresolv: state left behind"
umount /usr/lib/resolvconf
echo "[PASS] openresolv killed halfway: resolv.conf is still put back"

# As wg-quick does it.
vpn_up() { echo 'nameserver 10.0.0.1' | resolvconf -a wg0 -m 0 -x; }
vpns_alone() {
    status "d['os_backend'] == 'none' and d['fallback_upstreams'] == []" || return 1
    [ "$(grep ^nameserver /etc/resolv.conf)" = 'nameserver 10.0.0.1' ] || return 1
    ! grep -q yip0 <<<"$(resolvconf -l)" && no_state
}
vpn_up
start
vpns_alone || fail "a VPN was up first: its DNS is bypassed"
grep -q 'entry wg0 is exclusive' "$WORK/log" || fail "a VPN was up first: not explained"
resolvconf -d wg0
wait_for "the retry after the VPN" is_applied resolvconf resolvconf
vpn_up
wait_for "making way for the VPN" vpns_alone
ended TERM
[ "$(grep ^nameserver /etc/resolv.conf)" = 'nameserver 10.0.0.1' ] || fail "the VPN's DNS is gone"
resolvconf -d wg0
[ "$(host_dns resolvconf)" = "$before" ] || fail "after the VPN: not as before: $before"
echo "[PASS] a VPN's exclusive entry keeps its DNS, whichever came first"

echo 'nameserver 10.0.0.1' | resolvconf -a tun0 -p
start
is_applied resolvconf resolvconf || fail "a private entry's server became an upstream"
ended TERM
resolvconf -d tun0
echo "[PASS] a private entry's server is not an upstream"

echo 'name_servers=127.0.0.1' >>/etc/resolvconf.conf
resolvconf -u
before="$(host_dns resolvconf)"
start
status "d['os_backend'] == 'none'" || fail "applied beside a local resolver"
grep -q 'already uses a resolver on this host' "$WORK/log" || fail "a local resolver: not explained"
ended TERM
[ "$(host_dns resolvconf)" = "$before" ] || fail "a local resolver: not as before: $before"
no_state || fail "a local resolver: state left behind"
printf '%s\n' 'resolv_conf=/etc/resolv.conf' 'name_servers=192.0.2.9' >/etc/resolvconf.conf
resolvconf -u
before="$(host_dns resolvconf)"
start
status "d['os_backend'] == 'none'" || fail "applied behind other servers"
grep -q 'ahead of the DNS stub' "$WORK/log" || fail "servers ahead of the stub: not explained"
ended TERM
[ "$(host_dns resolvconf)" = "$before" ] || fail "servers ahead of the stub: not as before: $before"
echo 'resolv_conf=/etc/resolv.conf' >/etc/resolvconf.conf
resolvconf -d eth0
echo "[PASS] a local resolver, or name_servers=, in resolvconf.conf is refused"

# ── resolv.conf ──────────────────────────────────────────────────────────────
reset_host raw
config "${BASIC[@]}" "${STUB[@]}" dns_mode=resolv-conf
start
lease=$'# Generated by dhcpcd\nnameserver 198.51.100.9'
echo "$lease" >/etc/resolv.conf
adopted() { managed && status "d['fallback_upstreams'] == ['198.51.100.9:53']"; }
wait_for "the DHCP client's new server" adopted
ended TERM
[ "$(cat /etc/resolv.conf)" = "$lease" ] || fail "not the last lease"
echo "[PASS] a DHCP client's new server is adopted and left in place"

rm /etc/resolv.conf
(umask 077; echo "$HOST_CONF" >/etc/resolv.conf)
start
managed || fail "not applied"
ended TERM
[ "$(stat -c %a /etc/resolv.conf)" = 600 ] || fail "the mode of resolv.conf changed"
start
echo 'options rotate' >>/etc/resolv.conf
ended TERM
[ "$(cat /etc/resolv.conf)" = "$HOST_CONF" ] || fail "edited, with only the stub: not restored"
grep -q '^options rotate' /etc/resolv.conf.yipd-edited || fail "the edited file is lost"
[ "$(stat -c %a /etc/resolv.conf.yipd-edited)" = 600 ] || fail "the mode of the edited file changed"
rm /etc/resolv.conf.yipd-edited
no_state || fail "edited, with only the stub: state left behind"
start
echo 'nameserver 192.0.2.9' >>/etc/resolv.conf
ended TERM
managed && grep -q '^nameserver 192.0.2.9' /etc/resolv.conf || fail "an edited resolv.conf was overwritten"
repair="$(sed -n 's/.*run `sudo \(cp [^`]*\)`.*/\1/p' "$WORK/log")"
[ "$repair" = "cp /var/lib/yip/dns/resolv.conf.orig /etc/resolv.conf" ] || fail "no command to repair it"
$repair
[ "$(cat /etc/resolv.conf)" = "$HOST_CONF" ] || fail "the command does not repair it"
echo "[PASS] the mode is kept, and an edited managed file is not lost"

echo "$HOST_CONF" >"$WORK/bound"
mount --bind "$WORK/bound" /etc/resolv.conf
start
managed || fail "bind-mounted resolv.conf not written"
killed
start
ended TERM
[ "$(cat /etc/resolv.conf)" = "$HOST_CONF" ] || fail "bind-mounted resolv.conf not restored"
umount /etc/resolv.conf
echo "[PASS] a bind-mounted resolv.conf is written and restored"

printf 'nameserver %s\n' 127.0.0.1 127.0.0.53 127.0.0.54 192.0.2.8 >/etc/resolv.conf
start
status "d['fallback_upstreams'] == ['192.0.2.8:53']" || fail "loop addresses taken"
ended TERM
echo "[PASS] addresses that lead back to the stub are not upstreams"

# refused <what> <text in the log>
refused() {
    local was now
    was="$(ls -l /etc/resolv.conf; cat /etc/resolv.conf)"
    start
    status "d['os_backend'] == 'none'" || fail "$1: applied"
    grep -q "$2" "$WORK/log" || fail "$1: not explained"
    now="$(ls -l /etc/resolv.conf; cat /etc/resolv.conf)"
    [ "$was" = "$now" ] || fail "$1: resolv.conf changed"
    ended TERM
    no_state || fail "$1: state left behind"
    echo "[PASS] $1 is refused"
}
echo "$HOST_CONF" >"$WORK/generated"
ln -sf "$WORK/generated" /etc/resolv.conf
refused "a symlinked resolv.conf" symlink
rm -f /etc/resolv.conf
echo 'nameserver 127.0.0.53' >/etc/resolv.conf
refused "a resolv.conf without a usable nameserver" "names no nameserver"
echo "$HOST_CONF" >/etc/resolv.conf
config "${BASIC[@]}" dns_listen=127.0.0.1:15354 dns_mode=resolv-conf
refused "a stub on another port than 53" "port 53"

# ── every event loop ─────────────────────────────────────────────────────────
RAW=("${STUB[@]}" dns_mode=resolv-conf)
OBF="obf_psk=$(printf '11%.0s' $(seq 32))"
stops() {
    local name="$1"
    shift
    config "${RAW[@]}" "$@"
    start
    managed || fail "$name: not applied"
    if [ "$name" = uring ]; then
        ls -l "/proc/$PID/fd" | grep -q 'io_uring' || fail "uring: fell back to the poll loop"
    fi
    ended TERM
    [ "$(cat /etc/resolv.conf)" = "$HOST_CONF" ] || fail "$name: not restored"
    no_state || fail "$name: state left behind"
    echo "[PASS] $name stops on SIGTERM"
}
stops poll "${BASIC[@]}"
YIP_USE_URING=1 stops uring "${BASIC[@]}"
stops pipeline "${BASIC[@]}" pipeline=on
stops sharded "${BASIC[@]}" shards=2
stops quic "${BASIC[@]}" transport=quic
stops tls "${BASIC[@]}" transport=tls
stops relay "${BASIC[@]}" "rendezvous=tls://127.0.0.1:9" "$OBF"

# ── SIGHUP ───────────────────────────────────────────────────────────────────
for shards in 1 2; do
    config "${BASIC[@]}" "${STUB[@]}" dns_mode=resolv-conf "shards=$shards"
    start
    managed || fail "not applied"
    config "${BASIC[@]}" "${STUB[@]}" dns=on dns_mode=none "shards=$shards"
    kill -HUP "$PID"
    wait_for "SIGHUP's reload" status "d['os_backend'] == 'none'"
    [ "$(cat /etc/resolv.conf)" = "$HOST_CONF" ] || fail "SIGHUP to dns_mode=none: not restored"
    ended TERM
done
echo "[PASS] SIGHUP reloads the configuration"
echo "[PASS] run-netns-dns-os-adapters completed successfully"
INNER_EOF
