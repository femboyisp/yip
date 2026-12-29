#!/usr/bin/env bash
# Run from the repository root, in an isolated network namespace as root.
# One fresh IPv6 tunnel per trial. Print one JSON record on stdout.
# Usage: bash trial.sh path-to-yipd random|burst loss-percent trial-number
# SHORT=1 sends 128 KiB and checks the clean path's startup wire budget.
# Set SEED for paired netem runs. The same seed fixes the sequence of
# drop decisions, while the traffic offered to netem can still differ.
set -euo pipefail
source crates/yip-bench/tests/netem-lib.sh
umask 077
[[ $# == 4 && ($2 == random || $2 == burst) ]] || { echo "Usage: $0 path-to-yipd random|burst loss-percent trial-number" >&2; exit 2; }
yipd="$1"
tmp="$(mktemp -d /tmp/yip6-mtu.XXXXXX)"
ns=(unused "yip6a-$$" "yip6b-$$")
wire="$(netem_wire_ns "${ns[1]}")"
pids=()
cleanup() {
    if (( $? != 0 )); then tail -n 12 "$tmp"/*.log >&2 || true; fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for i in 1 2; do ip netns del "${ns[i]}" 2>/dev/null || true; done
    ip netns del "$wire" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
for i in 1 2; do
    ip netns add "${ns[i]}"
    "$yipd" --genkey >"$tmp/$i.keys"
done
netem_wire_link "${ns[1]}" va "${ns[2]}" vb
# Establish the base RTT before the first feedback report. Adding the
# delay after the handshake would look like a standing queue.
for port in wa wb; do
    ip netns exec "$wire" tc qdisc add dev "$port" root handle 1: netem delay 31ms limit 50000
done
for i in 1 2; do
    n="${ns[i]}"
    dev=va
    if [[ "$i" == 2 ]]; then dev=vb; fi
    ip -n "$n" link set lo up
    ip netns exec "$n" sysctl -qw net.ipv4.tcp_congestion_control=cubic
    ip -n "$n" link set "$dev" mtu 1492 up
    ip -n "$n" -6 addr add "fd00:522::$i/64" dev "$dev" nodad
    peer=$((3-i))
    cat > "$tmp/$i.conf" <<EOF
local_private=$(sed -n 's/^private=//p' "$tmp/$i.keys")
local_pq_seed=$(sed -n 's/^local_pq_seed=//p' "$tmp/$i.keys")
local_public=$(sed -n 's/^public=//p' "$tmp/$i.keys")
peer_public=$(sed -n 's/^public=//p' "$tmp/$peer.keys")
pq_public_key=$(sed -n 's/^pq_public=//p' "$tmp/$peer.keys")
listen=[fd00:522::$i]:7557
peer_endpoint=[fd00:522::$peer]:7557
device=yip0
control_socket=$tmp/$i.sock
mtu=1392
shards=1
EOF
    ip netns exec "$n" "$yipd" "$tmp/$i.conf" >"$tmp/$i.log" 2>&1 &
    pids+=("$!")
done
for i in 1 2; do
    n="${ns[i]}"
    for _ in {1..100}; do
        if ip -n "$n" link show yip0 >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    ip -n "$n" addr add "10.9.0.$i/24" dev yip0
    ip -n "$n" link set yip0 up
done
a="${ns[1]}"
b="${ns[2]}"
ip netns exec "$a" ping -q -c 2 -i 0.1 -W 1 10.9.0.2 >&2
ip netns exec "$b" iperf3 -s -1 >"$tmp/server.log" 2>&1 &
pids+=("$!")

# Apply loss only toward B. Exit a burst with probability 1/4 per packet.
shape=(delay 31ms limit 50000)
if [[ $2 == burst ]]; then
    p="$(awk -v x="$3" 'BEGIN {printf "%.7f", 25*x/(100-x)}')"
    shape+=(loss gemodel "$p%" 25% 100% 0%)
elif [[ $3 != 0 ]]; then
    shape+=(loss "$3%")
fi
if [[ -n ${SEED:-} ]]; then
    shape+=(seed "$SEED")
fi
ip netns exec "$wire" tc qdisc change dev wb root handle 1: netem "${shape[@]}"
# Count UDP traffic as it reaches the wire, before the loss rule.
ip netns exec "$wire" nft -f - <<EOF
table netdev yip {
    chain from_a {
        type filter hook ingress device "wa" priority 0;
        udp dport 7557 counter
    }
}
EOF
fec() { "$yipd" fec status --control "$tmp/1.sock" --json; }
wire_bytes() {
    ip netns exec "$wire" nft list table netdev yip | awk '/udp dport 7557/ {print $NF}'
}
sleep 0.3
fec >"$tmp/start.json"
start="$(wire_bytes)"
netem_cell_begin ab "$a" va
netem_cell_begin ba "$b" vb
length=(-t "${SECS:-10}")
if [[ ${SHORT:-0} == 1 ]]; then length=(-n 128K); fi
ip netns exec "$a" iperf3 -c 10.9.0.2 -P 1 -C cubic "${length[@]}" -J > "$tmp/iperf.json"
end="$(wire_bytes)"
fec > "$tmp/end.json"
netem_cell_end ab "$a" va "$3" "${shape[*]}"
fwd=("$NETEM_CELL_PACKETS" "$NETEM_CELL_LOSS" "$NETEM_CELL_WHY")
netem_cell_end ba "$b" vb 0
drops="$("$yipd" metrics --control "$tmp/1.sock" | awk '/^yip_udp_send_dropped_total.*too_big/{print $NF}')"
python3 - "$tmp" "$2" "$3" "$4" "$((end-start))" "$drops" "${fwd[@]}" "$NETEM_CELL_WHY" <<'PY'
import json
import os
import sys
from pathlib import Path

_, tmp, pattern, loss, trial, sent, drops, packets, measured, ab, ba = sys.argv
def read(name):
    return json.loads((Path(tmp) / (name + ".json")).read_text())
result = read("iperf")
iperf = result["end"]
samples = [interval["streams"][0] for interval in result["intervals"]]
a, b = (read(name)["adaptive"] for name in ("start", "end"))
delta = {key: b[key] - a[key] for key in (
    "source_symbols_tx", "repair_symbols_tx", "retransmit_symbols_tx")}
print(json.dumps(dict(pattern=pattern, percent=int(loss), trial=int(trial),
    seed=int(os.environ["SEED"]) if os.environ.get("SEED") else None,
    sender_mbps=[round(s["bits_per_second"] / 1e6, 2) for s in samples],
    cwnd_bytes=[s.get("snd_cwnd") for s in samples],
    tcp_retransmits=[s.get("retransmits") for s in samples],
    seconds=iperf["sum_received"]["seconds"], delivered=iperf["sum_received"]["bytes"],
    wire=int(sent), mbps=iperf["sum_received"]["bits_per_second"] / 1e6,
    too_big=int(drops), packets=int(packets), measured_pct=float(measured),
    ab_check=ab, ba_check=ba, raw_loss_pct=b["bulk_raw_loss_pct"],
    proactive=b["bulk_proactive"], **delta)))
if os.environ.get("SHORT") == "1" and int(loss) == 0:
    delivered = iperf["sum_received"]["bytes"]
    if delivered != 128 * 1024 or ab != "-" or ba != "-" or int(drops):
        sys.exit("invalid clean startup trial or oversized local send")
    # One copy plus headers and control traffic fits within 2.5x.
    if not delivered <= int(sent) <= 2.5 * delivered:
        sys.exit(f"startup wire budget failed: {sent} bytes for {delivered} delivered")
PY
