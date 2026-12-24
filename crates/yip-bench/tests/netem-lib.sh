#!/usr/bin/env bash
# netem-lib.sh — what netem really did, against what a profile states.
#
# netem's correlation arguments (`loss 1% 25%`, `reorder 25% 50%`) do not keep
# the stated rate: the kernel averages each random draw with the previous one,
# so few draws fall below a small threshold, and `loss 1% 25%` drops almost
# nothing. Profiles therefore state a rate, and every run measures it:
#   loss    from the qdisc counters of each direction
#   reorder from a sequenced probe through each direction (netem_probe.py)
# and a measurement off by more than the tolerance marks the run invalid.
#   NETEM_TOL_PCT=20   tolerance, % of the stated rate; never below three
#                      binomial standard deviations for the packets counted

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
# not loss.
qdisc_counts() {
    "$@" | awk '
        /^qdisc / { root = ($0 ~ / root /) }
        /^ *Sent [0-9]+ bytes [0-9]+ pkt/ {
            match($0, /dropped [0-9]+/); d = substr($0, RSTART + 8, RLENGTH - 8) + 0
            if (root && !seen) { sent = $4; drop = d; seen = 1 } else if (seen) child += d
        }
        END { if (!seen) exit 1; printf "%d %d %d\n", sent, drop, child }'
}

# counted_loss <counts before> <counts after>: "<loss %> <packets offered>"
# between two qdisc_counts readings ("N/A 0" without packets). netem's own
# queue-limit drops count as loss too: keep the limit above the queue.
counted_loss() {
    awk -v b="$1" -v a="$2" 'BEGIN {
        split(b, x, " "); split(a, y, " ")
        sent = y[1] - x[1]; lost = (y[2] - x[2]) - (y[3] - x[3])
        if (sent + lost <= 0) { print "N/A 0"; exit }
        printf "%.3f %d\n", 100 * lost / (sent + lost), sent + lost
    }'
}

# netem_check <stated %> <measured %> <packets>: "ok", "INVALID" (off by more
# than the tolerance), or "n/a" (nothing stated or measured).
netem_check() {
    awk -v s="$1" -v m="$2" -v n="$3" -v rel="${NETEM_TOL_PCT:-20}" 'BEGIN {
        if (s == "" || s == "-" || m == "N/A" || n + 0 <= 0) { print "n/a"; exit }
        p = s / 100
        tol = s * rel / 100
        sd3 = 300 * sqrt(p * (1 - p) / n)
        if (sd3 > tol) tol = sd3
        d = m - s; if (d < 0) d = -d
        print (d <= tol ? "ok" : "INVALID")
    }'
}

# probe_field <netem_probe.py line> <key>
probe_field() { grep -oP "(^| )$2=\\K[^ ]+" <<<"$1" || echo N/A; }

# ── per profile, in run-chaos-compare.sh ─────────────────────────────────────
# These use the caller's NS_A NS_B VETH_A VETH_B VETH_A_IP VETH_B_IP,
# CONTENDER_CANONICAL, PROFILE, PROFILE_LOSS / PROFILE_REORDER (stated %, "-"
# for nothing stated), PROBE_N, PROBE_PPS, TMPDIR_TEST, NETEM_RECORDS (a TSV
# file) and NETEM_INVALID (an associative array, "<contender>/<profile>").
NETEM_PROBE="${NETEM_PROBE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/netem_probe.py}"

# netem_begin: qdisc counters of both directions, and the reorder probe through
# each (A->B is the egress of A's veth). netem_end: the loss each direction
# dropped since, checked with the probe's reorder against the profile's stated
# rates; one NETEM_RECORDS row per direction.
netem_begin() {
    NETEM_C0_A="$(qdisc_counts ip netns exec "$NS_A" tc -s qdisc show dev "$VETH_A")"
    NETEM_C0_B="$(qdisc_counts ip netns exec "$NS_B" tc -s qdisc show dev "$VETH_B")"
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
    local dir c0 c1 probe loss n reo rn lc rc s_loss="${PROFILE_LOSS[$PROFILE]}" s_reo="${PROFILE_REORDER[$PROFILE]}"
    for dir in A-B B-A; do
        if [ "$dir" = A-B ]; then
            c0="$NETEM_C0_A"; probe="$NETEM_REO_AB"
            c1="$(qdisc_counts ip netns exec "$NS_A" tc -s qdisc show dev "$VETH_A")"
        else
            c0="$NETEM_C0_B"; probe="$NETEM_REO_BA"
            c1="$(qdisc_counts ip netns exec "$NS_B" tc -s qdisc show dev "$VETH_B")"
        fi
        read -r loss n <<<"$(counted_loss "$c0" "$c1")"
        reo="$(probe_field "$probe" reordered_pct)"; rn="$(probe_field "$probe" received)"
        lc="$(netem_check "$s_loss" "$loss" "$n")"; rc="$(netem_check "$s_reo" "$reo" "$rn")"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CONTENDER_CANONICAL" "$PROFILE" "$dir" \
            "$s_loss" "$loss" "$n" "$lc" "$s_reo" "$reo" "$rn" "$rc" >> "$NETEM_RECORDS"
        echo "[$CONTENDER_CANONICAL] [$PROFILE] netem $dir: loss stated ${s_loss}% measured ${loss}% of $n ($lc);" \
            "reorder stated ${s_reo}% measured ${reo}% of $rn ($rc)"
        if [ "$lc" = INVALID ] || [ "$rc" = INVALID ]; then
            NETEM_INVALID["$CONTENDER_CANONICAL/$PROFILE"]=1
        fi
    done
}

# netem_md: the NETEM_RECORDS table, for the Markdown summary.
netem_md() {
    echo "### What netem did"
    echo ""
    echo "Stated against measured, per direction (A-B: egress of the server's veth). Loss from the qdisc counters over the whole profile (a tbf child's drops left out), reorder from a ${PROBE_N}-packet probe at ${PROBE_PPS} packets/s. A measurement more than ${NETEM_TOL_PCT:-20}% of the stated rate (and three standard deviations) off is INVALID; - means nothing stated."
    echo ""
    echo "| contender | profile | direction | loss stated % | loss measured % | packets | check | reorder stated % | reorder measured % | packets | check |"
    echo "|---|---|---|---|---|---|---|---|---|---|---|"
    awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11 }' "$NETEM_RECORDS"
    echo ""
}

# netem_json: the "netem_checks" member and the start of "profiles", for the JSON summary.
netem_json() {
    awk -F'\t' '
    function num(v) { return (v == "N/A" || v == "-" || v == "") ? "null" : v }
    BEGIN { printf "  \"netem_checks\": [\n"; first = 1 }
    {
        if (!first) printf ",\n"; first = 0
        printf "    {\"contender\": \"%s\", \"profile\": \"%s\", \"direction\": \"%s\", \"loss_stated_pct\": %s, \"loss_measured_pct\": %s, \"loss_packets\": %s, \"loss_check\": \"%s\", \"reorder_stated_pct\": %s, \"reorder_measured_pct\": %s, \"reorder_packets\": %s, \"reorder_check\": \"%s\"}", $1, $2, $3, num($4), num($5), num($6), $7, num($8), num($9), num($10), $11
    }
    END { printf "\n  ],\n  \"profiles\": {\n" }' "$NETEM_RECORDS"
}
