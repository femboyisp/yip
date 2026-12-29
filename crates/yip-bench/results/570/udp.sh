#!/usr/bin/env bash
# From the repository root in a temporary Linux network namespace.
# Arguments: yipd path, codec, offered packets per second, loss %, seed.
# YIP_RLC_METRICS=1 appends RLC-v1 sent and recovered counts (N/A on older peers).
set -euo pipefail
[[ $# == 5 && ($2 == rs || $2 == rlnc || $2 == hybrid) ]] || exit 2
YIPD=$1
YIP_EXTRA_CONFIG="fec_codec=$2"
YIP_CONTROL_SOCKETS=true
YIP_SHARDS=1
NETEM_WIRE=1
tests=crates/yip-bench/tests
source "$tests/netem-lib.sh"
TMPDIR_TEST="$(private_dir)"
source "$tests/contenders-lib.sh"
cleanup() {
    stop_yip
    rm -rf -- "$TMPDIR_TEST"
}
trap cleanup EXIT
start_yip >&2
read -r wire port <<<"$(netem_where "$NS_YB" "$VYB")"
shape=(delay 5ms loss "$4%" seed "$5" limit 50000)
ip netns exec "$wire" tc qdisc add dev "$port" root handle 1: netem "${shape[@]}"
netem_cell_begin ba "$NS_YB" "$VYB"
ip netns exec "$NS_YA" python3 "$tests/udp_rx.py" "$TUN_YA_IP" 5999 12000 1.5 >"$TMPDIR_TEST/udp.txt" &
receiver=$!
sleep 0.2
ip netns exec "$NS_YB" python3 "$tests/udp_tx.py" "$TUN_YA_IP" 5999 12000 "$3" 600 >&2
wait "$receiver"
netem_cell_end ba "$NS_YB" "$VYB" "$4" "${shape[*]}"
read_counters() {
    "$YIPD" metrics --control "$1" | awk -v suffix="$2" '
        $1 == "yip_rlnc_" suffix { sliding = $2 }
        $1 == "yip_rlc_" suffix { rlc = $2 }
        END { print (sliding == "" ? "N/A" : sliding), (rlc == "" ? "N/A" : rlc) }'
}
read -r sent rlc_sent <<<"$(read_counters "$YIP_CTL_B" repairs_sent_total)"
read -r recovered rlc_recovered <<<"$(read_counters "$YIP_CTL_A" recovered_total)"
read -r received _ <"$TMPDIR_TEST/udp.txt"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$2" "$3" "$4" "$5" "$NETEM_CELL_LOSS" "${received#received=}" "$sent" "$recovered" "$NETEM_CELL_WHY"
if [[ ${YIP_RLC_METRICS:-0} == 1 ]]; then
    printf '\t%s\t%s' "$rlc_sent" "$rlc_recovered"
fi
printf '\n'
[[ "$NETEM_CELL_VALID" == true && "$sent" =~ ^[0-9]+$ && "$recovered" =~ ^[0-9]+$ ]]
if [[ $rlc_sent == N/A && $rlc_recovered == N/A ]]; then
    rlc_sent=0
    rlc_recovered=0
fi
[[ "$rlc_sent" =~ ^[0-9]+$ && "$rlc_recovered" =~ ^[0-9]+$ ]]
case "$2" in
    hybrid) ((sent + rlc_sent > 0 && recovered + rlc_recovered > 0)) ;;
    rlnc) ((sent > 0 && recovered > 0 && rlc_sent == 0 && rlc_recovered == 0)) ;;
    rs) ((sent == 0 && recovered == 0 && rlc_sent == 0 && rlc_recovered == 0)) ;;
esac
