#!/usr/bin/env bash
# From the repository root in a temporary Linux network namespace.
# Arguments: yipd path, codec, offered packets per second, loss %, seed.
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
sent="$("$YIPD" metrics --control "$YIP_CTL_B" | awk '$1=="yip_rlnc_repairs_sent_total" {print $2}')"
recovered="$("$YIPD" metrics --control "$YIP_CTL_A" | awk '$1=="yip_rlnc_recovered_total" {print $2}')"
read -r received _ <"$TMPDIR_TEST/udp.txt"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$2" "$3" "$4" "$5" "$NETEM_CELL_LOSS" "${received#received=}" "$sent" "$recovered" "$NETEM_CELL_WHY"
[[ "$NETEM_CELL_VALID" == true && "$sent" =~ ^[0-9]+$ && "$recovered" =~ ^[0-9]+$ ]]
if [[ $2 != rs ]]; then
    ((sent > 0 && recovered > 0))
else
    ((sent == 0 && recovered == 0))
fi
