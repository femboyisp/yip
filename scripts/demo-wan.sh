#!/usr/bin/env bash
# The scenes of assets/demo-wan.gif and assets/demo-xdp.gif: yip between two real
# servers far apart.
#
# Usage: WAN_SSH="<ssh command for the first server>" scripts/demo-wan.sh [wan|xdp]
# Both servers run yipd, with each other as peer and bert_allow=true. On the first
# one (virginia) /etc/hosts has the second one (tokyo) twice: `tokyo` is its
# address in the tunnel, `tokyo-direct` its public one. For `xdp` the first server
# runs with driver=xdp.
set -euo pipefail
ME="${ME:-virginia}"; PEER="${PEER:-tokyo}"
: "${WAN_SSH:?}"
far() { $WAN_SSH "cd /etc/yip; $1" 2>&1 || true; }
say() { printf '\033[2;37m# %s\033[0m\n' "$*"; sleep 1.2; }
at() {
    local k; printf '\033[1;35m%s\033[0m $ ' "$ME"
    for ((k = 0; k < ${#1}; k++)); do printf '%s' "${1:k:1}"; sleep 0.025; done; echo
    far "$1"; echo; sleep "${2:-2}"
}
if [ "${1:-wan}" = xdp ]; then
    clear
    say "AF_XDP (experimental): packets go through rings that yipd shares with the kernel, not a socket"
    at "grep driver= yipd.conf; ethtool -i \$(ip -o route get 1.1.1.1 | sed 's/.* dev \([^ ]*\).*/\1/') | head -1" 1
    say "one TCP stream from $ME to $PEER, over the public internet"
    at "iperf3 -c $PEER -t 8 | grep receiver" 2
    at "yipctl xdp status" 5
    exit
fi
DEV="$(far "ip -o route get 1.1.1.1" | sed 's/.* dev \([^ ]*\).*/\1/')"
trap 'far "tc qdisc del dev $DEV root" >/dev/null' EXIT
clear
say "two real servers: virginia and tokyo, over the public internet"
at "ping -c 4 tokyo" 2
say "a bit error rate test across the Pacific, 100 Mbit/s for 5 s"
at "yipctl bert tokyo --rate 100000 --duration 5" 3
say "now virginia's link also drops 2% of what it sends (added with tc): plain TCP, then yip"
far "tc qdisc replace dev $DEV root netem loss 2% limit 100000" >/dev/null
at "iperf3 -c tokyo-direct -t 8 | grep receiver" 2
at "iperf3 -c tokyo -t 8 | grep receiver" 2
at "yipctl fec status | head -8" 4
