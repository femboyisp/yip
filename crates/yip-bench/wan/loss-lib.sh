# shellcheck shell=bash
# Loss injection for the WAN matrix, on the RECEIVER's ingress (#598 follow-up).
#
# Why not the sender's egress, as before: a UDP GSO skb (yipd, wireguard-go,
# Tailscale, QUIC stacks) or a TSO/GSO TCP skb (the no-tunnel baseline, any TCP
# outer transport) passes the sender's qdisc whole and is cut into packets only
# after it, so netem there drops whole batches of up to 32-64 packets and
# counts each as one drop. On the receiver every frame arrives on its own: the
# wire (or the sender's NIC) has segmented it. With GRO, LRO and their
# relatives off on the receiving NIC nothing joins them again before tc
# ingress, where a u32 filter on the peer's address redirects them into an
# ifb device whose root qdisc is netem. Every packet is then drawn on its own.
#
# Use: source after lib.sh (or with A/B/Aq/Bq defined). A direction is
# "<sender host fn> <receiver host fn> <sender IP as the receiver sees it>".
#   wl_setup <rx fn> <tx ip>            ifb + offloads off on <rx fn>'s NIC towards <tx ip>
#   wl_shape <rx fn> <netem loss spec>  e.g. "1%", "gemodel 0.8% 25%"; "0%" keeps the setup, no loss
#   wl_read <rx fn>                     one line of counters (see wl_read)
#   wl_check <before> <after> <stated %> <spec>   sets WL_* (see wl_check)
#   wl_teardown <rx fn>                 removes it all and restores the offloads
#
# Contenders that take frames in the driver (AF_XDP, DPDK) see nothing of tc
# ingress: wl_loss_capable refuses them, so they only run clean (#599 review).

WL_IFB="${WL_IFB:-yb-ifb}"
# netem adds no delay here, so it holds no queue: a frame leaves as it comes.
# The limit only has to cover a burst the ifb's one queue can't drain at once
# (at 25 Gbit/s, 1 ms of 1500-byte frames is about 2,100 packets).
WL_NETEM_LIMIT="${WL_NETEM_LIMIT:-100000}"
WL_TOL_PCT="${WL_TOL_PCT:-20}"
# Receive-side features that join frames before tc ingress.
WL_RX_FEATURES=(gro rx-gro-list rx-udp-gro-forwarding rx-gro-hw lro)
WL_RX_KNAMES=(generic-receive-offload rx-gro-list rx-udp-gro-forwarding rx-gro-hw large-receive-offload)
declare -A WL_NIC WL_SAVED

# wl_nic <host fn> <peer ip>: the interface <host> reaches <peer> through.
wl_nic() {
    "$1" "ip -o route get $2" | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }'
}

# wl_loss_capable <tunnel> [<its config lines>]: false for a contender whose
# data path takes frames in the driver, before tc ingress (and sends past the
# qdisc): AF_XDP (yip driver=xdp, the yip-xdp row) and DPDK. Netem can't reach
# its traffic on these hosts; it needs a router instance in between, or runs
# clean only.
wl_loss_capable() {
    case "$1" in *xdp*|*dpdk*) return 1 ;; esac
    ! grep -qE '^(driver=(xdp|dpdk)|xdp_ifname=)' <<<"${2:-}"
}

# wl_offloads <host fn> <dev>: "<feature>=<on|off|absent>" for WL_RX_KNAMES.
wl_offloads() {
    "$1" "ethtool -k $2" | awk -v want="${WL_RX_KNAMES[*]}" '
        BEGIN { n = split(want, w, " "); for (i = 1; i <= n; i++) s[w[i]] = "absent" }
        { k = $1; sub(/:$/, "", k); if (k in s) s[k] = $2 }
        END { for (i = 1; i <= n; i++) printf "%s%s=%s", (i > 1 ? " " : ""), w[i], s[w[i]] }'
}

# wl_setup <rx host fn> <tx ip>: on the receiver, every WL_RX_FEATURES off
# (the old values kept for wl_teardown, then read back: any still on fails),
# an ifb, and an ingress u32 filter sending everything from <tx ip> through
# it. netem goes on with wl_shape.
wl_setup() {
    local h="$1" src="$2" dev i args="" st
    dev="$(wl_nic "$h" "$src")"; [ -n "$dev" ] || { echo "wl_setup: no route to $src" >&2; return 1; }
    WL_NIC["$h"]="$dev"
    [ -n "${WL_SAVED[$h]:-}" ] || WL_SAVED["$h"]="$(wl_offloads "$h" "$dev")"
    for i in "${!WL_RX_FEATURES[@]}"; do args+=" ${WL_RX_FEATURES[$i]} off"; done
    "$h" "ethtool -K $dev$args >/dev/null 2>&1; true"
    st="$(wl_offloads "$h" "$dev")"
    if grep -qE '=on' <<<"$st"; then
        echo "wl_setup: receive offloads stay on ($st); netem would see joined frames" >&2
        return 1
    fi
    "$h" "modprobe ifb numifbs=0 2>/dev/null; ip link del $WL_IFB 2>/dev/null; \
          ip link add $WL_IFB type ifb && ip link set $WL_IFB up && \
          tc qdisc del dev $dev ingress 2>/dev/null; tc qdisc add dev $dev handle ffff: ingress && \
          tc filter add dev $dev parent ffff: protocol ip prio 1 u32 match ip src $src/32 \
             action mirred egress redirect dev $WL_IFB && \
          tc qdisc add dev $WL_IFB root handle 1: netem limit $WL_NETEM_LIMIT loss 0%"
}

# wl_shape <rx host fn> <netem loss spec>: the loss netem draws ("0%" for none).
wl_shape() {
    local spec="$2"; [[ "$spec" =~ ^[0-9.]+$ ]] && spec="${spec}%"
    "$1" "tc qdisc change dev $WL_IFB root handle 1: netem limit $WL_NETEM_LIMIT loss $spec"
}

# wl_teardown <rx host fn>: filter, ifb and netem gone, offloads as before.
wl_teardown() {
    local h="$1" dev="${WL_NIC[$1]:-}" kv k v args="" i
    [ -n "$dev" ] || return 0
    for kv in ${WL_SAVED[$h]:-}; do
        k="${kv%%=*}"; v="${kv#*=}"
        for i in "${!WL_RX_KNAMES[@]}"; do
            [ "${WL_RX_KNAMES[$i]}" = "$k" ] && [ "$v" = on ] && args+=" ${WL_RX_FEATURES[$i]} on"
        done
    done
    "${h}q" "tc qdisc del dev $dev ingress 2>/dev/null; ip link del $WL_IFB 2>/dev/null; \
             ${args:+ethtool -K $dev$args >/dev/null 2>&1;} true" >/dev/null 2>&1 || true
    unset "WL_NIC[$h]" "WL_SAVED[$h]"
}

# wl_read <rx host fn>: one line, every counter the check needs, read in one
# remote call:
#   sent drop backlog   netem on the ifb (packets; sent counts each frame)
#   in_pkts in_bytes    what the ingress filter redirected into the ifb (the
#                       mirred action's counters: before netem, one per skb,
#                       so a frame GRO joined counts once; the ifb's own
#                       counters are taken after netem)
#   rx_dropped rx_missed rx_fifo   the receiving NIC's drops
#   ena                 sum of the ENA *_allowance_exceeded counters on the
#                       receiving NIC (AWS shaping drops), NA if not ENA
#   offloads            the receive features, read back now
# A counter that can't be read is NA, which voids the step.
wl_read() {
    local h="$1" dev="${WL_NIC[$1]:-}" c o
    c="$("$h" "dev=$dev; ifb=$WL_IFB
      st() { v=\$(cat /sys/class/net/\$1/statistics/\$2 2>/dev/null) && echo \$v || echo NA; }
      q=\$(tc -s qdisc show dev \$ifb | awk '/^qdisc netem/ {r = 1} r && /Sent/ { s = \$4; match(\$0, /dropped [0-9]+/); d = substr(\$0, RSTART + 8, RLENGTH - 8) }
            r && /backlog/ { b = \$3; sub(/p/, \"\", b); print s, d, b; exit }')
      [ -n \"\$q\" ] || q='NA NA NA'
      if ethtool -i \$dev 2>/dev/null | grep -q '^driver: ena'; then
        e=\$(ethtool -S \$dev 2>/dev/null | awk '/allowance_exceeded:/ { s += \$2; n++ } END { print (n ? s : \"NA\") }')
      else e=NA-not-ena; fi
      m=\$(tc -s filter show dev \$dev parent ffff: | awk '/mirred/ {r = 1} r && /Sent/ { print \$4, \$2; exit }')
      [ -n \"\$m\" ] || m='NA NA'
      echo \$q \$m \$(st \$dev rx_dropped) \$(st \$dev rx_missed_errors) \$(st \$dev rx_fifo_errors) \$e")"
    o="$(wl_offloads "$h" "$dev")"
    printf '%s|%s\n' "$c" "${o// /|}"
}

# wl_min_packets / wl_sd_factor / wl_check_rate: the same rules as
# crates/yip-bench/tests/netem-lib.sh (netem_min_packets, netem_sd_factor,
# netem_check): 20% of the stated rate, never below four standard deviations
# (wider for Gilbert-Elliott bursts), and never fewer packets than it takes a
# measured 0% to fail.
wl_sd_factor() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "gemodel") { p = $(i + 1); r = $(i + 2) }
           if (p == "") { print 1; exit }
           sub(/%/, "", p); sub(/%/, "", r); l = 1 - p / 100 - r / 100
           printf "%.3f\n", (l > -1 && l < 1) ? sqrt((1 + l) / (1 - l)) : 1 }' <<<"$1"
}
wl_min_packets() {
    awk -v s="$1" -v f="${2:-1}" 'BEGIN { p = s / 100; if (p <= 0) { print 1; exit }
        printf "%d\n", int(16 * f * f * (1 - p) / p) + 1 }'
}
wl_check_rate() { # <stated %> <measured %> <packets> <factor>
    local min; min="$(wl_min_packets "$1" "$4")"
    awk -v s="$1" -v m="$2" -v n="$3" -v f="$4" -v rel="$WL_TOL_PCT" -v min="$min" 'BEGIN {
        if (m == "NA" || n + 0 < min + 0) { print "INVALID"; exit }
        p = s / 100; tol = s * rel / 100; sd4 = 400 * f * sqrt(p * (1 - p) / n); if (sd4 > tol) tol = sd4
        d = m - s; if (d < 0) d = -d; print (d <= tol ? "ok" : "INVALID") }'
}

# wl_check <before> <after> <stated loss %> <netem spec>: what netem did
# between two wl_read lines. Sets
#   WL_LOSS WL_PACKETS  netem's measured loss % and the packets it took in
#   WL_IN WL_SKB        packets that entered the ifb, mean bytes per packet
#   WL_DROPS            receiver NIC drops plus ENA allowance drops (outside netem)
#   WL_OFFLOADS         the receive features at the end
#   WL_WHY              what failed, space-separated, "-" if nothing
#   WL_VALID            true / false
# Batches: the mean must be at most one frame (MTU + 14; the ifb counts
# without the Ethernet header, so this is loose), and netem may not see more
# packets than entered the ifb (it counts a joined frame's segments).
wl_check() {
    local -a b a
    read -r -a b <<<"${1%%|*}"; read -r -a a <<<"${2%%|*}"
    local stated="$3" spec="$4" i bad="" mtu="${WL_MTU:-1500}"
    WL_OFFLOADS="${2#*|}"; WL_OFFLOADS="${WL_OFFLOADS//|/ }"
    WL_LOSS=NA WL_PACKETS=0 WL_IN=NA WL_SKB=NA WL_DROPS=NA
    for i in 0 1 3 4 5 6 7; do [[ "${a[$i]}" =~ ^[0-9]+$ && "${b[$i]}" =~ ^[0-9]+$ ]] || bad+=" counters"; done
    if [ -z "$bad" ]; then
        local sent=$((a[0] - b[0])) drop=$((a[1] - b[1]))
        WL_PACKETS=$((sent + drop)); WL_IN=$((a[3] - b[3]))
        [ "$WL_PACKETS" -gt 0 ] && WL_LOSS="$(awk -v d="$drop" -v o="$WL_PACKETS" 'BEGIN { printf "%.3f", 100 * d / o }')"
        [ "$WL_IN" -gt 0 ] && WL_SKB=$(((a[4] - b[4]) / WL_IN))
        WL_DROPS=$((a[5] - b[5] + a[6] - b[6] + a[7] - b[7]))
        if [[ "${a[8]}" =~ ^[0-9]+$ && "${b[8]}" =~ ^[0-9]+$ ]]; then
            WL_DROPS=$((WL_DROPS + a[8] - b[8]))
        elif [ "${a[8]}" != NA-not-ena ]; then
            bad+=" counters"
        fi
        [ "$WL_DROPS" = 0 ] || bad+=" drops-outside-netem"
        if [ "$WL_SKB" = NA ] || [ "$WL_SKB" -gt $((mtu + 14)) ] \
            || [ "$WL_PACKETS" -gt $((WL_IN + WL_IN / 200 + 64 + a[2])) ]; then
            bad+=" batches"
        fi
        [ "$(wl_check_rate "$stated" "$WL_LOSS" "$WL_PACKETS" "$(wl_sd_factor "$spec")")" = ok ] || bad+=" loss"
    fi
    grep -q '=on' <<<"$WL_OFFLOADS" && bad+=" offloads"
    WL_WHY="${bad# }"; [ -n "$WL_WHY" ] || WL_WHY=-
    if [ "$WL_WHY" = - ]; then WL_VALID=true; else WL_VALID=false; fi
}

# wl_probe <tx host fn> <rx host fn> <rx ip> <packets> <pps>: a sequenced UDP
# probe outside any tunnel, through whatever netem the receiver has on. Prints
# "lost_pct=<%> bursts=<n> mean_burst=<packets> received=<n>": a burst is a run
# of consecutive missing sequence numbers. With loss 0% it measures the path
# itself: anything lost there is lost outside netem.
WL_PROBE_PORT="${WL_PROBE_PORT:-5399}"
WL_PROBE_OUT="${WL_PROBE_OUT:-/tmp/yb-probe.out}"
wl_probe() {
    local tx="$1" rx="$2" ip="$3" n="$4" pps="$5" out
    "$rx" "rm -f $WL_PROBE_OUT; (timeout $((n / pps + 15)) python3 -c '
import socket, sys
n = int(sys.argv[2]); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((\"\", int(sys.argv[1]))); s.settimeout(3.0); got = bytearray(n)
try:
    while True:
        d = s.recv(64); i = int.from_bytes(d[:4], \"big\")
        if i < n: got[i] = 1
except socket.timeout: pass
lost = [i for i in range(n) if not got[i]]
bursts, prev = 0, -2
for i in lost:
    if i != prev + 1: bursts += 1
    prev = i
print(\"lost_pct=%.3f bursts=%d mean_burst=%s received=%d\" % (100.0 * len(lost) / n, bursts,
      (\"%.2f\" % (len(lost) / bursts)) if bursts else \"NA\", n - len(lost)))
' $WL_PROBE_PORT $n > $WL_PROBE_OUT 2>&1 &) ; sleep 0.5"
    "$tx" "python3 -c '
import socket, sys, time
ip, port, n, pps = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t0 = time.monotonic()
for i in range(n):
    s.sendto(i.to_bytes(4, \"big\") + b\"p\" * 60, (ip, port))
    if i % 50 == 0:
        ahead = t0 + i / pps - time.monotonic()
        if ahead > 0: time.sleep(ahead)
' $ip $WL_PROBE_PORT $n $pps"
    out="$("$rx" "for i in \$(seq 1 40); do grep -q lost_pct $WL_PROBE_OUT 2>/dev/null && break; sleep 0.25; done; cat $WL_PROBE_OUT")"
    echo "$out"
}
