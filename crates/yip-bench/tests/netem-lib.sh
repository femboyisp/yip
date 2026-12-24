#!/usr/bin/env bash
# netem-lib.sh — netem where it shapes single packets, and what it really did
# against what a profile states.
#
# Two ways netem misleads a benchmark, both measured on Linux 6.18:
#   * A UDP GSO skb (yipd sends batches of up to 32 datagrams) goes through a
#     qdisc whole and is only split after dequeue (validate_xmit_skb). So netem
#     on the sender's own veth drops whole batches, and counts each as one drop
#     against all its packets: with yipd, `loss 1%` there showed as 0.04% in
#     the counters, while about 1% of datagrams went, in bursts of a batch.
#     Turning the veth's offloads off doesn't change it. netem_wire_link puts
#     netem in a namespace between the two ends instead (see there).
#   * netem's correlation arguments (`loss 1% 25%`, `reorder 25% 50%`) don't
#     keep the stated rate: the kernel averages each random draw with the
#     previous one, so few draws fall below a small threshold, and `loss 1% 25%`
#     drops almost nothing.
# So profiles state a rate, and every cell measures it:
#   loss    from netem's qdisc counters, plus drops elsewhere on the path
#   batches mean bytes per skb entering netem, at most one Ethernet frame
#   reorder from a sequenced probe through each direction (netem_probe.py)
# and a cell whose measurement is off is INVALID. With STRICT=1 a harness exits
# non-zero if any cell is (netem_strict_status).
#   NETEM_TOL_PCT=20   tolerance, % of the stated rate; never below four
#                      standard deviations for the packets counted (wider for
#                      bursty Gilbert-Elliott loss, see netem_sd_factor): a
#                      right measurement fails about once in 16,000 checks.
#                      The old correlated specs still fail at 5000 packets.
# A cell voided by a failed check may be rerun, but every harness prints how
# many cells it voided (netem_void_summary), so reruns can't hide a pattern.

# private_dir [<base>]: a new directory, mode 0700 and owned by us, for
# bookkeeping, keys and configs of a script that runs as root. A directory
# other users can write would let them plant a symlink there and make root
# write a file elsewhere. Fails unless mktemp gave exactly that.
private_dir() {
    local d
    d="$(mktemp -d "${1:-${TMPDIR:-/tmp}}/yip-bench.XXXXXX")" || return 1
    chmod 0700 "$d"
    if [ "$(stat -c '%a %u' "$d")" != "700 $(id -u)" ] || [ -L "$d" ]; then
        echo "private_dir: $d is not a 0700 directory of uid $(id -u)" >&2
        rm -rf -- "$d"
        return 1
    fi
    echo "$d"
}

# qdisc_counts <command...>: "<sent pkts> <dropped> <child dropped>" of the root
# qdisc from `tc -s qdisc show` output the command prints, e.g.
# `qdisc_counts ip netns exec ns tc -s qdisc show dev e0`. The child is the
# qdisc under it (a tbf), 0 if there is none: its drops are the rate limit's,
# not loss. A fourth field is the root's backlog in packets (queued, not yet
# sent or dropped).
qdisc_counts() {
    "$@" | awk '
        /^qdisc / { root = ($0 ~ / root /); inroot = 0 }
        /^ *Sent [0-9]+ bytes [0-9]+ pkt/ {
            match($0, /dropped [0-9]+/); d = substr($0, RSTART + 8, RLENGTH - 8) + 0
            if (root && !seen) { sent = $4; drop = d; seen = 1; inroot = 1 } else if (seen) child += d
        }
        /^ *backlog [0-9]+b [0-9]+p/ { if (inroot) { bl = $3; sub(/p/, "", bl); inroot = 0 } }
        END { if (!seen) exit 1; printf "%d %d %d %d\n", sent, drop, child, bl + 0 }'
}

# counted_loss <counts before> <counts after> [<drops elsewhere>]: "<loss %>
# <packets offered>" between two qdisc_counts readings ("N/A 0" without
# packets). Offered is everything netem took in: sent, lost, and what the tbf
# under it dropped. netem's own queue-limit drops count as loss too: keep the
# limit above the queue. <drops elsewhere> is added to both (netem_cell_end
# passes 0: it reports drops outside netem separately and voids the cell). A
# count that would make loss negative gives "N/A <packets>", which is INVALID
# wherever a rate is stated.
counted_loss() {
    awk -v b="$1" -v a="$2" -v extra="${3:-0}" 'BEGIN {
        split(b, x, " "); split(a, y, " ")
        sent = y[1] - x[1]; drop = y[2] - x[2]; lost = drop - (y[3] - x[3]) + extra
        offered = sent + drop + extra
        if (offered <= 0) { print "N/A 0"; exit }
        if (lost < 0 || sent < 0) { printf "N/A %d\n", offered; exit }
        printf "%.3f %d\n", 100 * lost / offered, offered
    }'
}

# netem_sd_factor <netem spec>: how much more a measured loss rate varies than
# independent drops would. Gilbert-Elliott loss (`loss gemodel p r 100% 0%`)
# comes in bursts: successive drops correlate with lambda = 1 - p - r, and the
# standard deviation grows by sqrt((1 + lambda) / (1 - lambda)), 1.28 for
# starlink's spec. 1 for anything else.
netem_sd_factor() {
    awk '{
        for (i = 1; i < NF; i++) if ($i == "gemodel") { p = $(i + 1); r = $(i + 2) }
        if (p == "") { print 1; exit }
        sub(/%/, "", p); sub(/%/, "", r); l = 1 - p / 100 - r / 100
        printf "%.3f\n", (l > -1 && l < 1) ? sqrt((1 + l) / (1 - l)) : 1
    }' <<<"$1"
}

# netem_min_packets <stated %> [<sd factor>]: the fewest packets at which a
# measured 0% would fail netem_check: the first count above 16 f^2 (1 - p) / p
# (at exactly that count four standard deviations equal the rate, and the
# check passes d <= tol), 3,185 at 0.5%. 1 for a stated 0%, 0 when nothing is stated. Below it the
# check could not tell netem doing nothing from netem doing its job.
netem_min_packets() {
    awk -v s="$1" -v f="${2:-1}" 'BEGIN {
        if (s == "" || s == "-") { print 0; exit }
        p = s / 100
        if (p <= 0) { print 1; exit }
        n = 16 * f * f * (1 - p) / p
        printf "%d\n", int(n) + 1
    }'
}

# netem_check <stated %> <measured %> <packets> [<sd factor>]: "ok",
# "INVALID" (off by more than the tolerance, a rate is stated and nothing was
# measured, or fewer packets than netem_min_packets), or "n/a" (nothing
# stated).
netem_check() {
    local min
    min="$(netem_min_packets "$1" "${4:-1}")"
    awk -v s="$1" -v m="$2" -v n="$3" -v f="${4:-1}" -v rel="${NETEM_TOL_PCT:-20}" -v min="$min" 'BEGIN {
        if (s == "" || s == "-") { print "n/a"; exit }
        if (m == "N/A" || m == "" || n + 0 <= 0 || n + 0 < min + 0) { print "INVALID"; exit }
        p = s / 100
        tol = s * rel / 100
        sd4 = 400 * f * sqrt(p * (1 - p) / n)
        if (sd4 > tol) tol = sd4
        d = m - s; if (d < 0) d = -d
        print (d <= tol ? "ok" : "INVALID")
    }'
}

# probe_field <netem_probe.py line> <key>
probe_field() { grep -oP "(^| )$2=\\K[^ ]+" <<<"$1" || echo N/A; }

# ── the wire ────────────────────────────────────────────────────────────────
# netem_wire_link <nsA> <vethA> <nsB> <vethB>: connect two namespaces through a
# third, the wire: vethA -- wa [bridge br0] wb -- vethB. Each end's veth has
# its offloads off, so it splits every GSO batch before the batch crosses,
# and the wire's ports have GRO off, so nothing joins them again: netem on a
# port's egress shapes single frames, as a real link would. netem for traffic
# leaving vethA goes on wb (netem_where), and the reverse on wa. The extra hop
# adds no qdisc of its own; ping across a clean wire took 0.02 ms longer.
# The wire namespace is "<nsA>w" (netem_wire_ns); deleting it deletes both
# links. Exits non-zero if any offload stays on (read back with ethtool -k).
declare -A NETEM_AT NETEM_INGRESS
netem_wire_ns() { echo "${1}w"; }
netem_wire_link() {
    local nsA="$1" vA="$2" nsB="$3" vB="$4" w d
    w="$(netem_wire_ns "$nsA")"
    ip netns del "$w" 2>/dev/null || true
    ip netns exec "$nsA" ip link del "$vA" 2>/dev/null || true
    ip netns exec "$nsB" ip link del "$vB" 2>/dev/null || true
    ip netns add "$w" || return 1
    ip link add "$vA" netns "$nsA" type veth peer name wa netns "$w" || return 1
    ip link add "$vB" netns "$nsB" type veth peer name wb netns "$w" || return 1
    ip netns exec "$w" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null || true
    ip netns exec "$w" ip link add br0 type bridge || return 1
    for d in wa wb; do
        ip netns exec "$w" ip link set "$d" master br0 || return 1
        netem_offloads_off "$w" "$d" || return 1
        ip netns exec "$w" ip link set dev "$d" txqueuelen 10000
        ip netns exec "$w" ip link set "$d" up
    done
    ip netns exec "$w" ip link set br0 up
    ip netns exec "$w" ip link set lo up
    netem_offloads_off "$nsA" "$vA" || return 1
    netem_offloads_off "$nsB" "$vB" || return 1
    NETEM_AT["$nsA/$vA"]="$w wb"; NETEM_AT["$nsB/$vB"]="$w wa"
    NETEM_INGRESS["$nsA/$vA"]="$w wa"; NETEM_INGRESS["$nsB/$vB"]="$w wb"
}

# netem_offloads_off <ns> <dev>: GSO, TSO, UDP segmentation and GRO off, read
# back; fails naming the first that stays on. A kernel without a feature has
# no line for it, which is fine: it cannot do it either.
netem_offloads_off() {
    ip netns exec "$1" ethtool -K "$2" gso off tso off tx-udp-segmentation off gro off >/dev/null 2>&1 || true
    netem_offloads_check "$1" "$2"
}
# netem_offloads_check <ns> <dev>: the read-back alone (netem_cell_end runs it
# on the sender's veth and both wire ports in every cell).
netem_offloads_check() {
    local k f line
    if ! k="$(ip netns exec "$1" ethtool -k "$2" 2>&1)"; then
        echo "[error] ethtool -k $2 in $1 failed: $k" >&2
        return 1
    fi
    for f in generic-segmentation-offload tcp-segmentation-offload tx-udp-segmentation generic-receive-offload; do
        line="$(grep "^$f:" <<<"$k" || true)"
        if [ -n "$line" ] && [[ "$line" != "$f: off"* ]]; then
            echo "[error] $1/$2: could not turn $f off ($line); netem would see GSO batches" >&2
            return 1
        fi
    done
}

# netem_where <ns> <veth>: "<ns> <dev>", where the netem for traffic leaving
# that veth goes: the wire's far port, or the veth itself without a wire.
netem_where() { echo "${NETEM_AT["$1/$2"]:-$1 $2}"; }

# netem_dev_stat <ns> <dev> <statistic>: /sys/class/net/<dev>/statistics/<statistic>,
# or N/A if it can't be read (which voids the cell).
netem_dev_stat() {
    local v
    v="$(ip netns exec "$1" cat "/sys/class/net/$2/statistics/$3" 2>/dev/null)" && [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo N/A
}

# netem_path_counts <ns> <veth>: "<skbs in> <bytes in> <drops>" for traffic
# leaving the veth through a wire: what entered the wire's near port (one per
# skb: what netem sees, as GRO is off), and the drops on the way outside netem
# in that direction only: the sender's veth (tx), the near port (rx), the far
# port (tx). A frame the receiver's backlog has no room for counts on the far
# port (veth_xmit), so the hop's own capacity drops are all here. The
# receiver's own rx_dropped is left out: it also counts frames netem's corrupt
# made undeliverable, which are the profile's.
# "N/A N/A N/A" without a wire; "<n> <n> N/A" (or N/A in place of any
# unreadable counter) if a counter can't be read.
netem_path_counts() {
    local in w a b rp rb d1 d2 d3
    in="${NETEM_INGRESS["$1/$2"]:-}"
    if [ -z "$in" ]; then echo "N/A N/A N/A"; return; fi
    read -r w a <<<"$in"; read -r _ b <<<"$(netem_where "$1" "$2")"
    rp="$(netem_dev_stat "$w" "$a" rx_packets)"; rb="$(netem_dev_stat "$w" "$a" rx_bytes)"
    d1="$(netem_dev_stat "$1" "$2" tx_dropped)"; d2="$(netem_dev_stat "$w" "$a" rx_dropped)"
    d3="$(netem_dev_stat "$w" "$b" tx_dropped)"
    if [ "$d1" = N/A ] || [ "$d2" = N/A ] || [ "$d3" = N/A ]; then
        echo "$rp $rb N/A"
    else
        echo "$rp $rb $((d1 + d2 + d3))"
    fi
}

# netem_cell_begin <key> <ns> <veth> / netem_cell_end <key> <ns> <veth>
# <stated loss %> [<netem spec>]: what netem did to traffic leaving the veth
# between the two calls. netem_cell_end sets
#   NETEM_CELL_LOSS     measured loss %: netem's own drops (a tbf child's left out)
#   NETEM_CELL_PACKETS  packets offered to netem
#   NETEM_CELL_IN       packets (skbs) that entered the wire's near port
#   NETEM_CELL_SKB      mean bytes per skb entering netem (N/A without a wire)
#   NETEM_CELL_DROPS    drops on the path outside netem (N/A if unreadable)
#   NETEM_CELL_QUEUE_DROPS  drops by the qdisc under netem (a tbf's full queue:
#                       congestion, not loss; reported, never voids a cell)
#   NETEM_CELL_LOSS_CHECK   ok / INVALID / n/a against the stated rate, with
#                       netem_min_packets as the floor
#   NETEM_CELL_SKB_CHECK    ok / INVALID: no GSO batches reached netem
#   NETEM_CELL_DROPS_CHECK  ok / INVALID: nothing dropped outside netem
#   NETEM_CELL_OFFLOAD_CHECK ok / INVALID: offloads still off on the sender's
#                       veth and both wire ports (read back now)
#   NETEM_CELL_WHY      the failed checks, space-separated ("-" if none)
#   NETEM_CELL_VALID    true, or false if any check is INVALID
# and NETEM_ANY_INVALID=1 when false; NETEM_CELLS_CHECKED and
# NETEM_CELLS_INVALID count the cells.
# Batches are caught two ways: the mean size of what entered the near port
# (one frame at most: the port's MTU plus 14), which misses batches of small
# packets, and the packet counts: netem counts a batch's segments as sent (one
# drop per batch), the near port one packet per skb, so netem may not see
# more packets than entered, beyond what `duplicate` adds (1.5 times its
# rate, plus 0.5%) and what was queued at the start (the root backlog then,
# plus 64). Without a wire every check is INVALID: netem can't be checked.
declare -A NETEM_CB_Q NETEM_CB_P
NETEM_ANY_INVALID=0
NETEM_CELLS_CHECKED=0
NETEM_CELLS_INVALID=0
netem_cell_begin() {
    local wns wdev
    read -r wns wdev <<<"$(netem_where "$2" "$3")"
    NETEM_CB_Q["$1"]="$(qdisc_counts ip netns exec "$wns" tc -s qdisc show dev "$wdev" || echo "N/A")"
    NETEM_CB_P["$1"]="$(netem_path_counts "$2" "$3")"
}
# netem_dup_pct <netem spec>: its `duplicate` rate in %, 0 if none.
netem_dup_pct() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "duplicate") { d = $(i + 1); sub(/%/, "", d); print d + 0; exit } print 0 }' <<<"$1"
}
netem_cell_end() {
    local key="$1" ns="$2" veth="$3" stated="$4" spec="${5:-}" wns wdev q0 q1 p1 mtu in_dev in_ns
    local -a p0a p1a q0a q1a
    read -r wns wdev <<<"$(netem_where "$ns" "$veth")"
    q0="${NETEM_CB_Q[$key]:-N/A}"
    q1="$(qdisc_counts ip netns exec "$wns" tc -s qdisc show dev "$wdev" || echo "N/A")"
    p1="$(netem_path_counts "$ns" "$veth")"
    read -r -a p0a <<<"${NETEM_CB_P[$key]:-N/A N/A N/A}"; read -r -a p1a <<<"$p1"
    NETEM_CELL_SKB="N/A"; NETEM_CELL_DROPS="N/A"; NETEM_CELL_IN="N/A"
    NETEM_CELL_SKB_CHECK=INVALID; NETEM_CELL_DROPS_CHECK=INVALID; NETEM_CELL_OFFLOAD_CHECK=INVALID
    local wired=false
    if [ -n "${NETEM_INGRESS["$ns/$veth"]:-}" ]; then
        wired=true; read -r in_ns in_dev <<<"${NETEM_INGRESS["$ns/$veth"]}"
    fi
    if [[ "${p0a[0]}${p1a[0]}${p0a[1]}${p1a[1]}" =~ ^[0-9]+$ ]]; then
        NETEM_CELL_IN=$((p1a[0] - p0a[0]))
        [ "$NETEM_CELL_IN" -gt 0 ] && NETEM_CELL_SKB=$(((p1a[1] - p0a[1]) / NETEM_CELL_IN))
    fi
    if [[ "${p0a[2]}" =~ ^[0-9]+$ ]] && [[ "${p1a[2]}" =~ ^[0-9]+$ ]]; then
        NETEM_CELL_DROPS=$((p1a[2] - p0a[2]))
        [ "$NETEM_CELL_DROPS" = 0 ] && NETEM_CELL_DROPS_CHECK=ok
    fi
    NETEM_CELL_QUEUE_DROPS=N/A
    if [ "$q0" = N/A ] || [ "$q1" = N/A ]; then
        NETEM_CELL_LOSS="N/A"; NETEM_CELL_PACKETS=0
    else
        read -r -a q0a <<<"$q0"; read -r -a q1a <<<"$q1"
        NETEM_CELL_QUEUE_DROPS=$((q1a[2] - q0a[2]))
        read -r NETEM_CELL_LOSS NETEM_CELL_PACKETS <<<"$(counted_loss "$q0" "$q1" 0)"
    fi
    NETEM_CELL_LOSS_CHECK="$(netem_check "$stated" "$NETEM_CELL_LOSS" "$NETEM_CELL_PACKETS" "$(netem_sd_factor "$spec")")"
    if [ "$wired" = true ] && [ "$NETEM_CELL_SKB" != N/A ] && [ "$q0" != N/A ] && [ "$q1" != N/A ]; then
        mtu="$(ip netns exec "$in_ns" cat "/sys/class/net/$in_dev/mtu" 2>/dev/null || echo 1500)"
        if [ "$NETEM_CELL_SKB" -le $((mtu + 14)) ] && awk -v o="$((q1a[0] - q0a[0] + q1a[1] - q0a[1]))" -v i="$NETEM_CELL_IN" \
            -v d="$(netem_dup_pct "$spec")" -v bl="${q0a[3]:-0}" 'BEGIN { exit !(o <= i * (1 + 1.5 * d / 100 + 0.005) + bl + 64) }'; then
            NETEM_CELL_SKB_CHECK=ok
        fi
    fi
    if [ "$wired" = true ]; then
        NETEM_CELL_OFFLOAD_CHECK=ok
        netem_offloads_check "$ns" "$veth" && netem_offloads_check "$wns" "$wdev" && netem_offloads_check "$in_ns" "$in_dev" \
            || NETEM_CELL_OFFLOAD_CHECK=INVALID
    fi
    NETEM_CELL_WHY=""
    [ "$NETEM_CELL_LOSS_CHECK" = INVALID ] && NETEM_CELL_WHY+=" loss"
    [ "$NETEM_CELL_SKB_CHECK" = INVALID ] && NETEM_CELL_WHY+=" batches"
    [ "$NETEM_CELL_DROPS_CHECK" = INVALID ] && NETEM_CELL_WHY+=" drops-outside-netem"
    [ "$NETEM_CELL_OFFLOAD_CHECK" = INVALID ] && NETEM_CELL_WHY+=" offloads"
    NETEM_CELL_WHY="${NETEM_CELL_WHY# }"; [ -n "$NETEM_CELL_WHY" ] || NETEM_CELL_WHY=-
    NETEM_CELL_VALID=true
    NETEM_CELLS_CHECKED=$((NETEM_CELLS_CHECKED + 1))
    if [ "$NETEM_CELL_WHY" != - ]; then
        NETEM_CELL_VALID=false; NETEM_ANY_INVALID=1
        NETEM_CELLS_INVALID=$((NETEM_CELLS_INVALID + 1))
    fi
}

# Voiding and rerunning. A driver that reruns a pair or round whose cells went
# INVALID brackets it with netem_round_begin, and after it calls
# netem_round_void <label> if it will rerun it. The voided round's INVALID
# cells stay counted and printed (netem_void_summary), but no longer fail
# STRICT=1; an INVALID cell in a round that is not voided still does.
#   netem_round_begin
#   ...cells...
#   if netem_round_invalid; then netem_round_void "yip/lte round 2"; ...rerun...; fi
NETEM_ROUND_MARK=0
NETEM_CELLS_VOIDED=0
NETEM_ROUNDS_VOIDED=()
netem_round_begin() { NETEM_ROUND_MARK=$NETEM_CELLS_INVALID; }
# netem_round_invalid: 0 if a cell went INVALID since netem_round_begin.
netem_round_invalid() { [ "$NETEM_CELLS_INVALID" -gt "$NETEM_ROUND_MARK" ]; }
netem_round_void() {
    NETEM_CELLS_VOIDED=$((NETEM_CELLS_VOIDED + NETEM_CELLS_INVALID - NETEM_ROUND_MARK))
    NETEM_ROUNDS_VOIDED+=("${1:-round}")
    NETEM_ROUND_MARK=$NETEM_CELLS_INVALID
    if [ "$NETEM_CELLS_INVALID" -gt "$NETEM_CELLS_VOIDED" ]; then NETEM_ANY_INVALID=1; else NETEM_ANY_INVALID=0; fi
}

# netem_void_summary: "netem: <invalid> of <checked> cells INVALID (voided)",
# always printed, so a voided-and-rerun pattern stays visible; with voided
# rounds, how many and which.
netem_void_summary() {
    local line="netem: $NETEM_CELLS_INVALID of $NETEM_CELLS_CHECKED cells INVALID (voided)"
    if [ "${#NETEM_ROUNDS_VOIDED[@]}" -gt 0 ]; then
        local IFS=,
        line+="; ${#NETEM_ROUNDS_VOIDED[@]} round(s) voided and rerun, holding $NETEM_CELLS_VOIDED of them: ${NETEM_ROUNDS_VOIDED[*]}"
    fi
    echo "$line"
}

# netem_strict_status: with STRICT=1, 1 (and a message) if a cell outside a
# voided round was INVALID; else 0.
netem_strict_status() {
    if [ "${STRICT:-0}" = 1 ] && [ "$NETEM_ANY_INVALID" = 1 ]; then
        echo "[fail] STRICT=1: netem was off its stated rates, saw GSO batches, dropped outside netem or lost an offload setting in $((NETEM_CELLS_INVALID - NETEM_CELLS_VOIDED)) of $NETEM_CELLS_CHECKED cells outside voided rounds (INVALID above)" >&2
        return 1
    fi
    return 0
}

# ── per profile, in run-chaos-compare.sh ─────────────────────────────────────
# These use the caller's NS_A NS_B VETH_A VETH_B VETH_A_IP VETH_B_IP,
# CONTENDER_CANONICAL, PROFILE, PROFILE_NETEM, PROFILE_LOSS / PROFILE_REORDER
# (stated %, "-" for nothing stated), PROBE_N, PROBE_PPS, TMPDIR_TEST,
# NETEM_RECORDS (a TSV file) and NETEM_INVALID (an associative array,
# "<contender>/<profile>").
NETEM_PROBE="${NETEM_PROBE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/netem_probe.py}"

# netem_begin: a cell for each direction (A-B is traffic leaving A's veth),
# and the reorder probe through each. netem_end: what each direction did since,
# checked against the profile's stated rates; one NETEM_RECORDS row per
# direction:
#   contender profile direction loss_stated loss packets loss_check
#   reorder_stated reorder probe_packets reorder_check skb_bytes skb_check
#   drops_outside_netem invalid_why
netem_begin() {
    netem_cell_begin A-B "$NS_A" "$VETH_A"
    netem_cell_begin B-A "$NS_B" "$VETH_B"
    NETEM_REO_AB="$(netem_probe_dir "$NS_A" "$NS_B" "$VETH_B_IP")"
    NETEM_REO_BA="$(netem_probe_dir "$NS_B" "$NS_A" "$VETH_A_IP")"
}
# netem_probe_dir <sender ns> <receiver ns> <receiver ip>: netem_probe.py's line
netem_probe_dir() {
    local out="$TMPDIR_TEST/probe.out" rx
    ip netns exec "$2" python3 "$NETEM_PROBE" recv "$3" 7799 "$PROBE_N" 1 >"$out" 2>&1 &
    rx=$!
    sleep 0.3
    ip netns exec "$1" python3 "$NETEM_PROBE" send "$3" 7799 "$PROBE_N" "$PROBE_PPS" || true
    wait "$rx" || true
    cat "$out"
}
netem_end() {
    local dir ns veth probe reo rn rc valid why s_loss="${PROFILE_LOSS[$PROFILE]}" s_reo="${PROFILE_REORDER[$PROFILE]}"
    local spec="${PROFILE_NETEM[$PROFILE]:-}"
    for dir in A-B B-A; do
        if [ "$dir" = A-B ]; then ns="$NS_A"; veth="$VETH_A"; probe="$NETEM_REO_AB"
        else ns="$NS_B"; veth="$VETH_B"; probe="$NETEM_REO_BA"; fi
        netem_cell_end "$dir" "$ns" "$veth" "$s_loss" "$spec"
        valid="$NETEM_CELL_VALID"; why="$NETEM_CELL_WHY"
        reo="$(probe_field "$probe" reordered_pct)"; rn="$(probe_field "$probe" received)"
        rc="$(netem_check "$s_reo" "$reo" "$rn")"
        if [ "$rc" = INVALID ]; then
            if [ "$valid" = true ]; then
                valid=false; NETEM_ANY_INVALID=1; NETEM_CELLS_INVALID=$((NETEM_CELLS_INVALID + 1)); why=reorder
            else
                why+=" reorder"
            fi
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CONTENDER_CANONICAL" "$PROFILE" "$dir" \
            "$s_loss" "$NETEM_CELL_LOSS" "$NETEM_CELL_PACKETS" "$NETEM_CELL_LOSS_CHECK" "$s_reo" "$reo" "$rn" "$rc" \
            "$NETEM_CELL_SKB" "$NETEM_CELL_SKB_CHECK" "$NETEM_CELL_DROPS" "$why" >> "$NETEM_RECORDS"
        echo "[$CONTENDER_CANONICAL] [$PROFILE] netem $dir: loss stated ${s_loss}% measured ${NETEM_CELL_LOSS}% of $NETEM_CELL_PACKETS ($NETEM_CELL_LOSS_CHECK);" \
            "reorder stated ${s_reo}% measured ${reo}% of $rn ($rc); ${NETEM_CELL_SKB} bytes/skb, $NETEM_CELL_IN skbs in (batches: $NETEM_CELL_SKB_CHECK); ${NETEM_CELL_DROPS} dropped outside netem ($NETEM_CELL_DROPS_CHECK); offloads $NETEM_CELL_OFFLOAD_CHECK$([ "$why" = - ] || echo "; INVALID because: $why")"
        if [ "$valid" = false ]; then
            NETEM_INVALID["$CONTENDER_CANONICAL/$PROFILE"]=1
        fi
    done
}

# netem_md: the NETEM_RECORDS table, for the Markdown summary.
netem_md() {
    echo "### What netem did"
    echo ""
    echo "Stated against measured, per direction (A-B: traffic leaving the server's veth), over the whole profile. Loss: netem's qdisc counters (a tbf child's drops left out). Bytes/skb: the mean size of what entered netem, at most one frame (MTU + 14); the batch check also needs netem to have seen no more packets than entered the wire (beyond duplicates and packets already queued), or netem dropped GSO batches whole. Any drop on the path outside netem, too few packets for the stated rate, or an offload found on again voids the cell; the last column names what failed. Reorder: a ${PROBE_N}-packet probe at ${PROBE_PPS} packets/s. A rate more than ${NETEM_TOL_PCT:-20}% of the stated one (and four standard deviations, wider for bursty loss) off is INVALID, and so is a stated rate nothing measured; - means nothing stated. An INVALID profile's results are left out of every table."
    echo ""
    echo "| contender | profile | direction | loss stated % | loss measured % | packets | check | reorder stated % | reorder measured % | packets | check | bytes/skb | check | dropped outside netem | INVALID because |"
    echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15 }' "$NETEM_RECORDS"
    echo ""
}

# netem_json: the "netem_checks" member and the start of "profiles", for the JSON summary.
netem_json() {
    awk -F'\t' '
    function num(v) { return (v == "N/A" || v == "-" || v == "") ? "null" : v }
    BEGIN { printf "  \"netem_checks\": [\n"; first = 1 }
    {
        if (!first) printf ",\n"; first = 0
        printf "    {\"contender\": \"%s\", \"profile\": \"%s\", \"direction\": \"%s\", \"loss_stated_pct\": %s, \"loss_measured_pct\": %s, \"loss_packets\": %s, \"loss_check\": \"%s\", \"reorder_stated_pct\": %s, \"reorder_measured_pct\": %s, \"reorder_packets\": %s, \"reorder_check\": \"%s\", \"skb_mean_bytes\": %s, \"skb_check\": \"%s\", \"drops_outside_netem\": %s, \"invalid_why\": \"%s\"}", $1, $2, $3, num($4), num($5), num($6), $7, num($8), num($9), num($10), $11, num($12), $13, num($14), $15
    }
    END { printf "\n  ],\n  \"profiles\": {\n" }' "$NETEM_RECORDS"
}
