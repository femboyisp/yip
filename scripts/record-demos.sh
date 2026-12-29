#!/usr/bin/env bash
# Record the README's terminal GIFs from real runs of a release build:
#   assets/demo-loss.gif     scripts/demo-loss.sh
#   assets/yipctl-top.gif    yipctl on a node with three peers and live traffic
#   assets/demo-<scene>.gif  the scenes of scripts/demo-scenes.sh
#
# Usage: scripts/record-demos.sh [loss|top|<scene>|wan|xdp]...  (all but the last two by default)
# Needs asciinema 3, agg, iperf3, python3, curl, nft, tcpdump, tshark, tc with
# netem, and yipd, yip-ca, yip-ctrl and yip-rendezvous in target/release (or
# BIN=<dir>). No root: everything runs in user namespaces of its own.
# The keys are made for the recording and gone after it.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="$(readlink -f "${BIN:-target/release}")"; YIPD="$BIN/yipd"; export BIN
THEME="${THEME:-120d1d,f5e9f7,2a2038,ff6b81,7ee0a1,ffd479,8ab4ff,ff8ad8,7fdfff,f5e9f7,5b4b73,ff8fa0,a5f0bf,ffe3a3,b0ccff,ffb0e6,a8ecff,ffffff}"

FONT_SIZE="${FONT_SIZE:-15}"

# in_netns <command...>: as root of a new user, network and mount namespace. yipd
# takes the node's name from /etc/hostname, which is covered there: a recording
# must not show this machine's name.
in_netns() {
    unshare -Urnm bash -c 'mount -t tmpfs -o mode=755 none /run && mkdir -p /run/netns && echo laptop >/run/name && mount --bind /run/name /etc/hostname && exec "$@"' _ "$@"
}

record() { # name size speed command
    local cast; cast="$(mktemp --suffix=.cast)"
    trap 'rm -f "$cast"' RETURN
    asciinema rec --headless --overwrite --return --window-size "$2" --idle-time-limit 2 -c "$4" "$cast"
    if grep -qF "$(cat /etc/hostname 2>/dev/null || uname -n)" "$cast"; then
        echo "the recording shows this machine's name: not kept" >&2; return 1
    fi
    # FORBID: words, one a line, that must not show either (servers' addresses).
    if [ -n "${FORBID:-}" ] && grep -qF "$FORBID" "$cast"; then
        echo "the recording shows a word from FORBID: not kept" >&2; return 1
    fi
    agg --theme "$THEME" --font-family "JetBrains Mono,JetBrainsMono Nerd Font Mono" --font-size "$FONT_SIZE" --fps-cap 15 \
        --speed "$3" --last-frame-duration 4 "$cast" "assets/$1.gif"
    if command -v gifsicle >/dev/null; then gifsicle -O3 --colors 256 -b "assets/$1.gif"; fi
    ls -l "assets/$1.gif"
}

# Node a and its peers b, c, d on one bridge; each peer's link has a delay and loss of its own.
scene_top() {
    local yipd="$1" n i=1 key
    t="$(mktemp -d)"; ln -s "$yipd" "$t/yipctl"
    trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$t"' EXIT
    ip netns add sw; ip -n sw link add br0 type bridge; ip -n sw link set br0 up
    declare -A PRIV PUB SEED PQ OVER
    for n in a b c d; do
        ip netns add $n
        ip link add v$n netns $n type veth peer name p$n netns sw
        ip -n sw link set p$n master br0 up
        ip -n $n link set lo up; ip -n $n addr add 10.42.0.$i/24 dev v$n; ip -n $n link set v$n up
        key="$("$yipd" --genkey)"
        kv() { grep "^$1=" <<<"$key" | cut -d= -f2; }
        PRIV[$n]="$(kv private)" PUB[$n]="$(kv public)" SEED[$n]="$(kv local_pq_seed)" PQ[$n]="$(kv pq_public)"
        OVER[$n]="$("$yipd" --addr "${PUB[$n]}")"; i=$((i + 1))
    done
    ip netns exec b tc qdisc add dev vb root netem delay 9ms
    ip netns exec c tc qdisc add dev vc root netem delay 40ms loss 2%
    ip netns exec d tc qdisc add dev vd root netem delay 95ms loss 5%
    ip netns exec sw tc qdisc add dev pc root netem loss 2%
    ip netns exec sw tc qdisc add dev pd root netem loss 5%
    conf() { printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\nlisten=10.42.0.%s:51820\ndevice=yip0\ncontrol_socket=%s/%s.sock\n' "${PRIV[$1]}" "${PUB[$1]}" "${SEED[$1]}" "$2" "$t" "$1"; }
    peer() { printf '[peer]\npublic_key=%s\npq_public_key=%s\nendpoint=10.42.0.%s:51820\nalias=%s\n' "${PUB[$1]}" "${PQ[$1]}" "$2" "$3"; }
    { conf a 1; peer b 2 home; peer c 3 cafe-wifi; peer d 4 satellite; } >"$t/a.conf"
    i=2; for n in b c d; do { conf $n $i; peer a 1 laptop; } >"$t/$n.conf"; i=$((i + 1)); done
    for n in a b c d; do ip netns exec $n "$yipd" "$t/$n.conf" >"$t/$n.log" 2>&1 & done
    for n in a b c d; do
        for _ in $(seq 50); do ip -n $n link show yip0 >/dev/null 2>&1 && break; sleep 0.1; done
        ip -n $n -6 addr replace "${OVER[$n]}/128" dev yip0; ip -n $n link set yip0 up; ip -n $n -6 route replace fd00::/8 dev yip0
    done
    for n in b c d; do
        for _ in $(seq 40); do ip netns exec a ping -6 -c1 -W1 "${OVER[$n]}" >/dev/null 2>&1 && break; done
        ip netns exec $n iperf3 -s >/dev/null 2>&1 &
    done
    sleep 0.5
    ip netns exec a iperf3 -6 -c "${OVER[b]}" -t 60 -b 40M >/dev/null 2>&1 &
    ip netns exec a iperf3 -6 -c "${OVER[c]}" -t 60 -b 15M >/dev/null 2>&1 &
    ip netns exec a iperf3 -6 -c "${OVER[d]}" -t 60 -b 4M >/dev/null 2>&1 &
    export YIP_DEMO_CTL="$t/yipctl" YIP_DEMO_SOCK="$t/a.sock" YIP_DEMO_PEER="${OVER[c]}"
    sleep 3
    run() { printf '\033[1;35m$\033[0m '; local s="$*" k; for ((k = 0; k < ${#s}; k++)); do printf '%s' "${s:k:1}"; sleep 0.04; done; echo; sleep 0.3; }
    clear
    run yipctl status;   "$YIP_DEMO_CTL" status --control "$YIP_DEMO_SOCK"; sleep 4
    clear
    run yipctl top;      timeout -s INT 14 "$YIP_DEMO_CTL" top --control "$YIP_DEMO_SOCK" || true
}

if [ "${1:-}" = __top ]; then scene_top "$2"; exit; fi
if [ "${1:-}" = __netns ]; then shift; in_netns "$@"; exit; fi
self="$(readlink -f "$0")"
[ $# -gt 0 ] || set -- loss top join nat exit hide roam keys bert ca pad tools
for what in "$@"; do
    case "$what" in
        loss) record demo-loss 76x25 1 "YIPD_BIN=$YIPD $self __netns bash scripts/demo-loss.sh" ;;
        top) record yipctl-top 164x13 1 "$self __netns bash $self __top $YIPD" ;;
        join | nat | exit | hide | roam | keys | bert | ca | pad | tools)
            case "$what" in
                tools) size=186x46 ;; join | roam) size=186x38 ;; nat) size=186x30 ;; bert) size=112x40 ;;
                exit) size=132x24 ;; hide) size=84x18 ;; ca) size=132x23 ;; *) size=122x32 ;;
            esac
            record "demo-$what" "$size" 1 "$self __netns bash scripts/demo-scenes.sh $what $BIN" ;;
        wan) record demo-wan 104x38 1 "scripts/demo-wan.sh wan" ;; # two real servers: see demo-wan.sh
        xdp) record demo-xdp 118x42 1 "scripts/demo-wan.sh xdp" ;;
        *) echo "usage: $0 [loss|top|wan|xdp|<scene>]..." >&2; exit 2 ;;
    esac
done
