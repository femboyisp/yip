# shellcheck shell=bash
# Loss injection for the WAN matrix, on the RECEIVER's ingress (#598 follow-up).
#
# Why not the sender's egress, as before: a UDP GSO skb (yipd, wireguard-go,
# Tailscale, QUIC stacks) or a TSO/GSO TCP skb (the no-tunnel baseline, any TCP
# outer transport) passes the sender's qdisc whole and is cut into packets only
# after it, so netem there drops a whole GSO send of up to 32-64 packets and
# counts it as one drop. On the receiver every frame arrives on its own: the
# wire (or the sender's NIC) has segmented it. With GRO, LRO and their
# relatives off on the receiving NIC nothing joins them again before tc
# ingress, where a u32 filter on the peer's address redirects them into an
# ifb device whose root qdisc is netem. Every packet is then drawn on its own.
#
# Use: source after lib.sh (or with A/B/Aq/Bq defined). A host fn runs a
# command there; "<fn>q" is its variant that never fails.
#   wl_setup <rx fn> <tx ip>            ifb + offloads off on <rx fn>'s NIC towards <tx ip>
#   wl_shape <rx fn> <netem loss spec>  e.g. "1%", "gemodel 0.8% 25%"; "0%" keeps the setup, no loss
#   wl_read <rx fn>                     the receiver's counters, one line (see wl_read)
#   wl_read_tx <tx fn> <rx ip>          the sender's drop counters, one line (see wl_read_tx)
#   wl_check <before> <after> <stated %> <spec> [<tx before> <tx after>]   sets WL_* (see wl_check)
#   wl_teardown <rx fn>                 removes it all, restores the offloads, and checks that it did
#   wl_fill_start / wl_fill_wait        probe traffic during a step (see there)
#   wl_probe ...                        sequenced probe: loss and mean burst length
#
# Contenders that take frames in the driver (AF_XDP, DPDK) see nothing of tc
# ingress: wl_loss_capable refuses them, so they only run clean (#599 review).

WL_IFB="${WL_IFB:-yb-ifb}"
# netem adds no delay here, so it holds no queue: a frame leaves as it comes.
# The limit only has to cover a burst the ifb's one queue can't drain at once
# (at 25 Gbit/s, 1 ms of 1500-byte frames is about 2,100 packets).
WL_NETEM_LIMIT="${WL_NETEM_LIMIT:-100000}"
WL_TOL_PCT="${WL_TOL_PCT:-20}"
# Drops outside netem (the receiving NIC and ENA allowance; the sender's
# qdisc, NIC and ENA allowance) are counted and published for every step, and
# void it only above this limit, fixed before any run: WL_DROP_SHARE_PCT % of
# the loss netem was told to draw (10 %), never below WL_DROP_FLOOR_PCT % of
# the packets (0.01 %, for the 0 % step). Why: extra drops up to a tenth of
# the stated loss move the loss a tunnel sees by at most a tenth of the stated
# rate, half of the 20 % that netem's own rate may miss by (WL_TOL_PCT); and
# such drops depend on the contender (how it bursts, how many packets it
# sends), so a single one must not void a step for one tunnel and not another.
# The limit holds for the receiver's and the sender's drops TOGETHER.
#
# The sender's root qdisc and NIC count one drop per skb, and a GSO skb holds
# up to 64 of a tunnel's packets (UDP_SEGMENT allows 64 segments), so for the
# limit each such drop counts as WL_GSO_MAX packets: otherwise a GSO sender
# (yip, wireguard-go) could lose far more than a single-packet one before
# its step is voided. Counting the sender's real packet loss instead would
# need a per-destination packet counter after GSO segmentation on the sender,
# which no hook gives (nftables and tc both see the GSO skb). The raw skb count
# is published as it is. ENA allowance counters count packets.
WL_GSO_MAX="${WL_GSO_MAX:-64}"
WL_DROP_SHARE_PCT="${WL_DROP_SHARE_PCT:-10}"
WL_DROP_FLOOR_PCT="${WL_DROP_FLOOR_PCT:-0.01}"
# A probe at a stated 0 % (the path's own loss, and the 0 % calibration) may
# lose up to this share of its packets: 0 of 20,000 is luck on a path that
# loses 1 in 20,000.
WL_PATH_LIMIT_PCT="${WL_PATH_LIMIT_PCT:-0.05}"
# Where a host keeps its NIC's receive features as they were before wl_setup
# (one file per device), so a later run or teardown.sh can restore them after
# an abort: "<feature>=<on|off> ...".
WL_STATE="${WL_STATE:-/run/yipbench-wl}"
# Receive-side features that join frames before tc ingress.
WL_RX_FEATURES=(gro rx-gro-list rx-udp-gro-forwarding rx-gro-hw lro)
WL_RX_KNAMES=(generic-receive-offload rx-gro-list rx-udp-gro-forwarding rx-gro-hw large-receive-offload)
declare -gA WL_NIC WL_SAVED WL_TXNIC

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

# wl_offloads <host fn> <dev>: "<feature>=<value>" for WL_RX_KNAMES, the value
# as ethtool -k prints it (on / off), or NA where it can't be read. Only an
# explicit "off" counts as off anywhere in this file.
wl_offloads() {
    { "$1" "ethtool -k $2" 2>/dev/null || true; } | awk -v want="${WL_RX_KNAMES[*]}" '
        BEGIN { n = split(want, w, " "); for (i = 1; i <= n; i++) s[w[i]] = "NA" }
        { k = $1; sub(/:$/, "", k); if ((k in s) && ($2 == "on" || $2 == "off")) s[k] = $2 }
        END { for (i = 1; i <= n; i++) printf "%s%s=%s", (i > 1 ? " " : ""), w[i], s[w[i]] }'
}

# wl_offloads_off <offloads line>: true only if every feature reads "off".
wl_offloads_off() {
    local kv n=0
    for kv in $1; do [ "${kv#*=}" = off ] || return 1; n=$((n + 1)); done
    [ "$n" = "${#WL_RX_KNAMES[@]}" ]
}

# wl_setup <rx host fn> <tx ip>: on the receiver, every WL_RX_FEATURES off
# (the old values kept for wl_teardown, here and in WL_STATE on the host, then
# read back: anything not explicitly off fails), an ifb, and an ingress u32
# filter sending everything from <tx ip> through it. netem goes on with
# wl_shape. A feature whose old value can't be read fails too: it could not
# be put back.
wl_setup() {
    local h="$1" src="$2" dev i args="" st saved
    dev="$(wl_nic "$h" "$src")"; [ -n "$dev" ] || { echo "wl_setup: no route to $src" >&2; return 1; }
    WL_NIC["$h"]="$dev"
    # An earlier run that was cut off left the true defaults on the host.
    saved="$("${h}q" "cat $WL_STATE.$dev 2>/dev/null")"
    [ -n "$saved" ] || saved="$(wl_offloads "$h" "$dev")"
    if grep -qE '=NA( |$)' <<<"$saved" || ! grep -qE '=(on|off)' <<<"$saved"; then
        echo "wl_setup: can't read the receive offloads of $dev ($saved); refusing" >&2
        unset "WL_NIC[$h]"; return 1
    fi
    WL_SAVED["$h"]="$saved"
    "$h" "[ -e $WL_STATE.$dev ] || printf '%s\n' '$saved' > $WL_STATE.$dev" || { echo "wl_setup: can't record the offloads on the host" >&2; return 1; }
    for i in "${!WL_RX_FEATURES[@]}"; do args+=" ${WL_RX_FEATURES[$i]} off"; done
    "${h}q" "ethtool -K $dev$args >/dev/null 2>&1; true"
    st="$(wl_offloads "$h" "$dev")"
    if ! wl_offloads_off "$st"; then
        echo "wl_setup: receive offloads not all off ($st); netem would see joined frames" >&2
        return 1
    fi
    "$h" "modprobe ifb numifbs=0 2>/dev/null; ip link del $WL_IFB 2>/dev/null; \
          ip link add $WL_IFB type ifb && ip link set $WL_IFB up && \
          { tc qdisc del dev $dev ingress 2>/dev/null; true; } && tc qdisc add dev $dev handle ffff: ingress && \
          tc filter add dev $dev parent ffff: protocol ip prio 1 u32 match ip src $src/32 \
             action mirred egress redirect dev $WL_IFB && \
          tc qdisc add dev $WL_IFB root handle 1: netem limit $WL_NETEM_LIMIT loss 0%"
}

# wl_preflight <host fn>: 0 if the host can do all of this (ifb, netem on it,
# an ingress qdisc, ethtool), else 1 with the reason. Run before anything is
# measured (provision.sh, run-wan-bench.sh): without it every loss step would
# be void, after hours of paid servers.
wl_preflight() {
    local out
    out="$("${1}q" "command -v ethtool >/dev/null || { echo 'no ethtool'; exit 1; }
        modprobe ifb numifbs=0 2>/dev/null; modprobe sch_netem 2>/dev/null
        ip link del yb-wlchk 2>/dev/null
        ip link add yb-wlchk type ifb 2>/dev/null || { echo 'no ifb'; exit 1; }
        r=ok; tc qdisc add dev yb-wlchk root netem limit 1000 loss 1% 2>/dev/null || r='no netem'
        [ \"\$r\" = ok ] && { tc qdisc add dev yb-wlchk handle ffff: ingress 2>/dev/null || r='no ingress qdisc'; }
        ip link del yb-wlchk 2>/dev/null; echo \"\$r\"")"
    if [ "$out" = ok ]; then return 0; fi
    echo "wl_preflight: host $1 can't run the loss sweep: ${out:-unreachable}" >&2
    return 1
}

# wl_shape <rx host fn> <netem loss spec>: the loss netem draws ("0%" for none).
wl_shape() {
    local spec="$2"; [[ "$spec" =~ ^[0-9.]+$ ]] && spec="${spec}%"
    "$1" "tc qdisc change dev $WL_IFB root handle 1: netem limit $WL_NETEM_LIMIT loss $spec"
}

# wl_teardown <rx host fn>: filter, ifb and netem gone, offloads as they were
# before wl_setup; then reads all of it back. Returns 1 (and says what is left)
# unless the host is confirmed clean: the next tunnel's clean numbers would be
# measured with the loss set-up in place. Without a wl_setup in this process
# (teardown.sh, after an abort) it takes the device and old values from
# WL_STATE on the host.
wl_teardown() {
    local h="$1" dev="${WL_NIC[$1]:-}" saved="${WL_SAVED[$1]:-}" kv k v i args="" st bad=""
    if [ -z "$dev" ]; then
        read -r dev saved <<<"$("${h}q" "for f in $WL_STATE.*; do [ -e \"\$f\" ] || continue; d=\${f##*.}; \
            [ -e /sys/class/net/\$d ] && { echo \$d \$(cat \"\$f\"); break; }; done")"
    fi
    for kv in $saved; do
        k="${kv%%=*}"; v="${kv#*=}"
        for i in "${!WL_RX_KNAMES[@]}"; do
            [ "${WL_RX_KNAMES[$i]}" = "$k" ] && [[ "$v" == on || "$v" == off ]] && args+=" ${WL_RX_FEATURES[$i]} $v"
        done
    done
    "${h}q" "ip link del $WL_IFB 2>/dev/null; ${dev:+tc qdisc del dev $dev ingress 2>/dev/null;} \
             ${args:+ethtool -K $dev$args >/dev/null 2>&1;} true" >/dev/null 2>&1
    st="$("${h}q" "if ip link show $WL_IFB >/dev/null 2>&1; then echo ifb=present; else echo ifb=absent; fi; \
         ${dev:+if tc qdisc show dev $dev | grep -q 'qdisc ingress ffff:'; then echo ingress=present; else echo ingress=absent; fi;} echo checked")"
    grep -q '^checked$' <<<"$st" || bad+=" unreachable"
    grep -q '^ifb=present' <<<"$st" && bad+=" ifb"
    grep -q '^ingress=present' <<<"$st" && bad+=" ingress"
    if [ -n "$dev" ] && [ -n "$saved" ] && [ "$(wl_offloads "$h" "$dev")" != "$saved" ]; then
        bad+=" offloads($(wl_offloads "$h" "$dev"), want $saved)"
    fi
    if [ -n "$bad" ]; then
        echo "wl_teardown: $h${dev:+ ($dev)} not clean:$bad" >&2
        return 1
    fi
    [ -z "$dev" ] || "${h}q" "rm -f $WL_STATE.$dev"
    unset "WL_NIC[$h]" "WL_SAVED[$h]"
}

# wl_read <rx host fn>: one line, every receiver counter the check needs, read
# in one remote call (indices as wl_check uses them):
#   0 sent 1 drop 2 backlog   netem on the ifb. sent and backlog count a
#                             joined frame's segments (gso_segs), drop counts
#                             the skb once
#   3 in_pkts 4 in_bytes      what the ingress filter redirected into the ifb
#                             (the mirred action's counters, segments too)
#   5 ifb_pkts 6 ifb_bytes    what left netem through the ifb (its tx
#                             counters): one per skb, so a joined frame counts
#                             once here and as its segments in netem's sent
#   7 rx_dropped 8 rx_missed 9 rx_fifo   the receiving NIC's drops
#   10 ena                    sum of the ENA *_allowance_exceeded counters on
#                             the receiving NIC (AWS shaping drops), NA-not-ena
#                             if the driver is another, NA if ethtool can't say
# then "|" and the receive features, read back now. A counter that can't be
# read is NA, which voids the step.
WL_READ_REMOTE='st() { v=$(cat /sys/class/net/$1/statistics/$2 2>/dev/null) && echo $v || echo NA; }
  ena() { drv=$(ethtool -i $1 2>/dev/null | sed -n "s/^driver: //p")
    if [ -z "$drv" ]; then echo NA
    elif [ "$drv" = ena ]; then ethtool -S $1 2>/dev/null | awk "/allowance_exceeded:/ { s += \$2; n++ } END { print (n ? s : \"NA\") }"
    else echo NA-not-ena; fi; }'
wl_read() {
    local h="$1" dev="${WL_NIC[$1]:-}" c o
    c="$("${h}q" "dev=$dev; ifb=$WL_IFB; $WL_READ_REMOTE
      q=\$(tc -s qdisc show dev \$ifb | awk '/^qdisc netem/ {r = 1} r && /Sent/ { s = \$4; match(\$0, /dropped [0-9]+/); d = substr(\$0, RSTART + 8, RLENGTH - 8) }
            r && /backlog/ { b = \$3; sub(/p/, \"\", b); print s, d, b; exit }')
      [ -n \"\$q\" ] || q='NA NA NA'
      m=\$(tc -s filter show dev \$dev parent ffff: | awk '/mirred/ {r = 1} r && /Sent/ { print \$4, \$2; exit }')
      [ -n \"\$m\" ] || m='NA NA'
      echo \$q \$m \$(st \$ifb tx_packets) \$(st \$ifb tx_bytes) \$(st \$dev rx_dropped) \$(st \$dev rx_missed_errors) \$(st \$dev rx_fifo_errors) \$(ena \$dev)")"
    [ -n "$c" ] || c="NA NA NA NA NA NA NA NA NA NA NA"
    o="$(wl_offloads "$h" "$dev")"
    printf '%s|%s\n' "$c" "${o// /|}"
}

# wl_read_tx <tx host fn> <rx ip>: the sender's own drops on the way out, one
# line: "<root qdisc drops> <NIC tx_dropped> <ENA allowance sum>" (NA for any
# it can't read, NA-not-ena as in wl_read). A sender that drops before the
# wire (a full qdisc, AWS shaping on its NIC) loses packets netem never saw.
wl_read_tx() {
    local h="$1" dev="${WL_TXNIC[$1]:-}" c
    if [ -z "$dev" ]; then dev="$(wl_nic "$h" "$2")"; WL_TXNIC["$h"]="$dev"; fi
    c="$("${h}q" "dev=$dev; $WL_READ_REMOTE
      q=\$(tc -s qdisc show dev \$dev | awk '/^qdisc/ { r = (\$0 ~ / root/) } r && /Sent/ { match(\$0, /dropped [0-9]+/); print substr(\$0, RSTART + 8, RLENGTH - 8); exit }')
      echo \${q:-NA} \$(st \$dev tx_dropped) \$(ena \$dev)")"
    echo "${c:-NA NA NA}"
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
# wl_drop_limit <stated %> <packets>: the most drops outside netem a step may
# have (see WL_DROP_SHARE_PCT).
wl_drop_limit() {
    awk -v s="$1" -v n="$2" -v sh="$WL_DROP_SHARE_PCT" -v fl="$WL_DROP_FLOOR_PCT" 'BEGIN {
        p = s * sh / 100; if (p < fl) p = fl; l = n * p / 100; i = int(l); if (i < l) i++; print i }'
}
wl_check_rate() { # <stated %> <measured %> <packets> <factor>
    local min; min="$(wl_min_packets "$1" "$4")"
    awk -v s="$1" -v m="$2" -v n="$3" -v f="$4" -v rel="$WL_TOL_PCT" -v min="$min" 'BEGIN {
        if (m == "NA" || n + 0 < min + 0) { print "INVALID"; exit }
        if (s + 0 == 0) { print (m + 0 == 0 ? "ok" : "INVALID"); exit }
        p = s / 100; tol = s * rel / 100; sd4 = 400 * f * sqrt(p * (1 - p) / n); if (sd4 > tol) tol = sd4
        d = m - s; if (d < 0) d = -d; print (d <= tol ? "ok" : "INVALID") }'
}

# wl_check <before> <after> <stated loss %> <netem spec> [<tx before> <tx after>]:
# what netem did between two wl_read lines (and, given the sender's wl_read_tx
# lines, what the sender dropped). Sets
#   WL_LOSS WL_PACKETS  netem's measured loss % and the packets it took in
#   WL_IN               packets the filter redirected into the ifb
#   WL_SKB              mean bytes per packet leaving netem
#   WL_DROPS            receiver NIC drops plus ENA allowance drops (outside netem)
#   WL_TXSKBS           the sender's qdisc and NIC drops as counted (skbs)
#   WL_TXDROPS          the sender's drops in packets for the limit: each skb
#                       as WL_GSO_MAX packets, plus the ENA allowance drops
#   WL_DROP_LIMIT       the most WL_DROPS + WL_TXDROPS may be (wl_drop_limit)
#   WL_OFFLOADS         the receive features at the end
#   WL_CHECKED          the checks that were made, comma-separated
#   WL_WHY              what failed, space-separated, "-" if nothing
#   WL_VALID            true / false
# Joined frames ("batches"): netem counts a joined frame's segments, the ifb
# one packet per skb, so netem may not send more than left the ifb (beyond a
# few in flight between the two), and the mean leaving it must be at most one
# frame (MTU + 14). Packets the filter redirected that netem did not take in
# ("not-seen-by-netem") were lost on the way to it.
wl_check() {
    local -a b a tb ta
    read -r -a b <<<"${1%%|*}"; read -r -a a <<<"${2%%|*}"
    local stated="$3" spec="$4" i bad="" mtu="${WL_MTU:-1500}" checked="loss,min-packets,batches,not-seen-by-netem,rx-drops,offloads"
    WL_OFFLOADS="${2#*|}"; WL_OFFLOADS="${WL_OFFLOADS//|/ }"
    WL_LOSS=NA WL_PACKETS=0 WL_IN=NA WL_SKB=NA WL_DROPS=NA WL_TXDROPS=NA WL_TXSKBS=NA WL_DROP_LIMIT=NA
    for i in 0 1 2 3 4 5 6 7 8 9; do [[ "${a[$i]:-}" =~ ^[0-9]+$ && "${b[$i]:-}" =~ ^[0-9]+$ ]] || { bad+=" counters"; break; }; done
    if [ -z "$bad" ]; then
        local sent=$((a[0] - b[0])) drop=$((a[1] - b[1])) ifb=$((a[5] - b[5])) backlog=$((a[2] - b[2]))
        WL_PACKETS=$((sent + drop)); WL_IN=$((a[3] - b[3]))
        [ "$WL_PACKETS" -gt 0 ] && WL_LOSS="$(awk -v d="$drop" -v o="$WL_PACKETS" 'BEGIN { printf "%.3f", 100 * d / o }')"
        [ "$ifb" -gt 0 ] && WL_SKB=$(((a[6] - b[6]) / ifb))
        WL_DROPS=$((a[7] - b[7] + a[8] - b[8] + a[9] - b[9]))
        if [[ "${a[10]:-}" =~ ^[0-9]+$ && "${b[10]:-}" =~ ^[0-9]+$ ]]; then
            WL_DROPS=$((WL_DROPS + a[10] - b[10])); checked+=",ena-rx"
        elif [ "${a[10]:-}" != NA-not-ena ] || [ "${b[10]:-}" != NA-not-ena ]; then
            bad+=" counters"
        fi
        WL_DROP_LIMIT="$(wl_drop_limit "$stated" "$WL_PACKETS")"
        if [ "$WL_SKB" = NA ] || [ "$WL_SKB" -gt $((mtu + 14)) ] || [ "$sent" -gt $((ifb + ifb / 1000 + 64)) ]; then
            bad+=" batches"
        fi
        [ "$WL_IN" -gt $((WL_PACKETS + backlog + WL_IN / 1000 + 64)) ] && bad+=" not-seen-by-netem"
        [ "$(wl_check_rate "$stated" "$WL_LOSS" "$WL_PACKETS" "$(wl_sd_factor "$spec")")" = ok ] || bad+=" loss"
    fi
    if [ $# -ge 6 ]; then
        checked+=",tx-drops"
        read -r -a tb <<<"$5"; read -r -a ta <<<"$6"
        if [[ "${ta[0]:-}" =~ ^[0-9]+$ && "${tb[0]:-}" =~ ^[0-9]+$ && "${ta[1]:-}" =~ ^[0-9]+$ && "${tb[1]:-}" =~ ^[0-9]+$ ]]; then
            WL_TXSKBS=$((ta[0] - tb[0] + ta[1] - tb[1]))
            WL_TXDROPS=$((WL_TXSKBS * WL_GSO_MAX))
            if [[ "${ta[2]:-}" =~ ^[0-9]+$ && "${tb[2]:-}" =~ ^[0-9]+$ ]]; then
                WL_TXDROPS=$((WL_TXDROPS + ta[2] - tb[2])); checked+=",ena-tx"
            elif [ "${ta[2]:-}" != NA-not-ena ] || [ "${tb[2]:-}" != NA-not-ena ]; then
                bad+=" counters"
            fi
        else
            bad+=" counters"
        fi
    fi
    # Receiver and sender drops against one limit, together.
    if [[ "$WL_DROPS" =~ ^[0-9]+$ && "$WL_DROP_LIMIT" =~ ^[0-9]+$ ]]; then
        local tx_counted=0; [[ "$WL_TXDROPS" =~ ^[0-9]+$ ]] && tx_counted="$WL_TXDROPS"
        if [ $((WL_DROPS + tx_counted)) -gt "$WL_DROP_LIMIT" ]; then
            [ "$WL_DROPS" -gt 0 ] && bad+=" drops-outside-netem"
            [ "$tx_counted" -gt 0 ] && bad+=" sender-drops"
        fi
    fi
    wl_offloads_off "$WL_OFFLOADS" || bad+=" offloads"
    WL_CHECKED="$checked"
    WL_WHY="$(tr ' ' '\n' <<<"$bad" | awk 'NF && !s[$0]++' | paste -sd' ')"; [ -n "$WL_WHY" ] || WL_WHY=-
    if [ "$WL_WHY" = - ]; then WL_VALID=true; else WL_VALID=false; fi
}

# wl_fill_start <tx host fn> <rx host fn> <rx ip> <packets> <seconds>: probe
# traffic for a step, outside any tunnel, so that netem draws enough packets
# for its rate to be judged even when a tunnel is slow (or carries nothing,
# when every TCP run of the step failed). The same for every contender.
# Returns at once; wl_fill_wait blocks until the sender is done.
WL_FILL_PORT="${WL_FILL_PORT:-5398}"
wl_fill_start() {
    local tx="$1" rx="$2" ip="$3" n="$4" secs="$5"
    "${rx}q" "(timeout $((secs + 10)) python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"\", $WL_FILL_PORT)); s.settimeout(3.0)
try:
    while True: s.recv(64)
except socket.timeout: pass
' >/dev/null 2>&1 &)"
    "${tx}q" "rm -f /tmp/yb-fill.done; (python3 -c '
import socket, time
n, secs = $n, $secs
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t0 = time.monotonic()
for i in range(n):
    s.sendto(i.to_bytes(4, \"big\") + b\"f\" * 60, (\"$ip\", $WL_FILL_PORT))
    if i % 20 == 0:
        ahead = t0 + i * secs / n - time.monotonic()
        if ahead > 0: time.sleep(ahead)
' >/dev/null 2>&1; touch /tmp/yb-fill.done) >/dev/null 2>&1 &"
}
wl_fill_wait() { # <tx host fn> <seconds at most>
    "${1}q" "for i in \$(seq 1 $((2 * $2))); do [ -e /tmp/yb-fill.done ] && exit 0; sleep 0.5; done; exit 1" >/dev/null
}
# wl_fill_packets <stated %> <spec>: how many: twice the minimum the step
# needs, and never under 2,000.
wl_fill_packets() {
    local m; m="$(wl_min_packets "$1" "$(wl_sd_factor "$2")")"
    echo $(( 2 * m > 2000 ? 2 * m : 2000 ))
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

# wl_probe_check <probe line> <stated %> <spec> <burst len or "-">: "ok" or
# "INVALID:<what>" for a calibration probe: the loss it saw against the stated
# rate (wl_check_rate; at a stated 0 %, at most WL_PATH_LIMIT_PCT), and for a burst spec
# the mean burst length within four standard deviations of the stated one
# (a run length is geometric: sd = sqrt(1 - r) / r with r = 1 / length, over
# the number of bursts seen).
wl_probe_check() {
    local p="$1" stated="$2" spec="$3" blen="$4" lost n bursts mb why=""
    lost="$(grep -oE 'lost_pct=[0-9.]+' <<<"$p" | cut -d= -f2)"
    n="$(grep -oE 'received=[0-9]+' <<<"$p" | cut -d= -f2)"
    bursts="$(grep -oE 'bursts=[0-9]+' <<<"$p" | cut -d= -f2)"
    mb="$(grep -oE 'mean_burst=[0-9.]+' <<<"$p" | cut -d= -f2)"
    if [ -z "$lost" ] || [ -z "$n" ]; then echo "INVALID:no-probe-result"; return; fi
    n="$(awk -v r="$n" -v l="$lost" 'BEGIN { printf "%d", (l < 100) ? r / (1 - l / 100) : 0 }')"
    if awk -v s="$stated" 'BEGIN { exit !(s + 0 == 0) }'; then
        awk -v l="$lost" -v m="$WL_PATH_LIMIT_PCT" 'BEGIN { exit !(l <= m) }' || why+="loss,"
    else
        [ "$(wl_check_rate "$stated" "$lost" "$n" "$(wl_sd_factor "$spec")")" = ok ] || why+="loss,"
    fi
    if [ "$blen" != - ]; then
        awk -v m="${mb:-NA}" -v b="${bursts:-0}" -v len="$blen" 'BEGIN {
            if (m == "NA" || b + 0 < 1) exit 1
            r = 1 / len; sd = sqrt(1 - r) / r / sqrt(b); d = m - len; if (d < 0) d = -d
            exit !(d <= 4 * sd) }' || why+="burst-length,"
    fi
    if [ -z "$why" ]; then echo ok; else echo "INVALID:${why%,}"; fi
}
