#!/usr/bin/env bash
# Seeded TCP slice of run-pipeline-compare.sh, with a per-packet control.
# Usage: bash reproduce-loss.sh /path/to/yipd on|off endpoint|wire SEED
set -euo pipefail
export LC_ALL=C
if [[ ${1:-} == --header ]]; then
    printf '%s\n' 'model pipeline seed seconds streams mbps retransmits forward reverse binary' | tr ' ' '\t'
    exit 0
fi
if [[ ${1:-} != --inner ]]; then
    [[ $# == 4 && -x $1 ]] || exit 2
    [[ $2 == on || $2 == off ]] || exit 2
    [[ $3 == endpoint || $3 == wire ]] || exit 2
    [[ $4 =~ ^[1-9][0-9]{0,7}$ ]] || exit 2
    # Read the script once. An edit during a long run must not repeat a trial.
    exec unshare --user --map-root-user --net --mount --propagation private \
        --pid --fork --mount-proc bash -c "$(<"$0")" "$0" --inner "$@"
fi
[[ $# == 5 && $$ == 1 && $EUID == 0 && $(ip link show | grep -c '^[0-9]') == 1 ]] || exit 2
shift
yipd=$1 mode=$2 model=$3 seed=$4
duration=${DURATION:-8}
streams=${STREAMS:-1 4}
[[ $duration =~ ^[1-9][0-9]?$ ]] || exit 2
[[ $streams == 1 || $streams == 4 || $streams == "1 4" ]] || exit 2
for bin in ip tc iperf3 ping jq awk timeout; do
    command -v "$bin" >/dev/null || { echo "Missing $bin" >&2; exit 1; }
done

# This process is PID 1. Leaving the namespace tears down the test daemons,
# iperf servers, private /run, temporary keys, mounts and links, even on error.
mount -t tmpfs tmpfs /run
mkdir /run/home
export TMPDIR=/run HOME=/run/home
unset YIP_UDP_GSO
tests=$(cd "$(dirname "$0")/../../../tests" && pwd)
source "$tests/warmup-lib.sh"
source "$tests/netem-lib.sh"
tmp=$(private_dir /run)
a=pipcmpA b=pipcmpB va=pipvA vb=pipvB
"$yipd" --genkey >"$tmp/a.key"
"$yipd" --genkey >"$tmp/b.key"
configure() {
    local own=$1 other=$2 listen=$3 peer=$4
    {
        sed -n 's/^private=/local_private=/p; s/^public=/local_public=/p; /^local_pq_seed=/p' "$tmp/$own.key"
        sed -n 's/^public=/peer_public=/p; s/^pq_public=/pq_public_key=/p' "$tmp/$other.key"
        printf 'listen=%s\npeer_endpoint=%s\ndevice=yip0\nshards=1\npipeline=%s\npipeline_workers=1\n' "$listen" "$peer" "$mode"
    } >"$tmp/$own.conf"
}
configure a b 10.22.0.1:51880 10.22.0.2:51881
configure b a 10.22.0.2:51881 10.22.0.1:51880

ip netns add "$a"
ip netns add "$b"
if [[ $model == wire ]]; then
    netem_wire_link "$a" "$va" "$b" "$vb"
else
    ip link add "$va" type veth peer name "$vb"
    ip link set "$va" netns "$a"
    ip link set "$vb" netns "$b"
fi
shape() {
    local ns=$1 link=$2 addr=$3 salt=$4 w d
    local -a opts=()
    ip -n "$ns" addr add "$addr/24" dev "$link"
    ip -n "$ns" link set "$link" up
    ip -n "$ns" link set lo up
    if [[ $model == wire ]]; then opts=(limit 50000); fi
    read -r w d <<<"$(netem_where "$ns" "$link")"
    ip netns exec "$w" tc qdisc replace dev "$d" root netem loss 5% delay 5ms seed "$((seed+salt))" "${opts[@]}"
}
shape "$a" "$va" 10.22.0.1 1
shape "$b" "$vb" 10.22.0.2 0
ip netns exec "$a" "$yipd" "$tmp/a.conf" >"$tmp/a.log" 2>&1 & pid_a=$!
ip netns exec "$b" "$yipd" "$tmp/b.conf" >"$tmp/b.log" 2>&1 & pid_b=$!
for ((n=0; n<=80; n++)); do
    if ip -n "$a" link show yip0 >/dev/null 2>&1 && ip -n "$b" link show yip0 >/dev/null 2>&1; then
        break
    fi
    if (( n == 80 )) || ! kill -0 "$pid_a" "$pid_b" 2>/dev/null; then
        cat "$tmp/a.log" "$tmp/b.log" >&2
        exit 1
    fi
    sleep 0.25
done
ip -n "$a" addr add 10.23.0.1/24 dev yip0
ip -n "$b" addr add 10.23.0.2/24 dev yip0
ip -n "$a" link set yip0 mtu 1184 up
ip -n "$b" link set yip0 mtu 1184 up
sleep 0.5
warm_tunnel "pipeline=$mode" "$b" 10.23.0.1 "$tmp/a.log" "$tmp/b.log"
for log in "$tmp/a.log" "$tmp/b.log"; do
    actual=off
    if grep -q 'pipeline: on (workers=' "$log"; then actual=on; fi
    [[ $actual == "$mode" ]] || { cat "$log" >&2; exit 1; }
done
ip netns exec "$b" ping -c 20 -i 0.05 -W 2 10.23.0.1 >&2

for p in $streams; do
    if [[ $model == wire ]]; then
        netem_cell_begin AB "$a" "$va"
        netem_cell_begin BA "$b" "$vb"
    fi
    timeout -k 2 "$((duration+35))" ip netns exec "$a" iperf3 -s -1 -B 10.23.0.1 >/dev/null &
    server=$!
    sleep 0.3
    timeout -k 2 "$((duration+30))" ip netns exec "$b" iperf3 -c 10.23.0.1 \
        -t "$duration" -O 1 -J -C cubic -P "$p" >"$tmp/result.json"
    wait "$server"
    jq -e '.end.sender_tcp_congestion == "cubic"' "$tmp/result.json" >/dev/null
    mbps=$(jq -er '.end.sum_received.bits_per_second | numbers | select(. > 0) / 1e6' "$tmp/result.json")
    retx=$(jq -er '.end.sum_sent.retransmits | numbers | select(. >= 0)' "$tmp/result.json")
    if [[ $model == wire ]]; then
        sleep 0.1
        netem_cell_end AB "$a" "$va" 5
        reverse="$NETEM_CELL_LOSS:$NETEM_CELL_PACKETS:$NETEM_CELL_WHY"
        netem_cell_end BA "$b" "$vb" 5
        forward="$NETEM_CELL_LOSS:$NETEM_CELL_PACKETS:$NETEM_CELL_WHY"
    else
        # Endpoint drops apply to GSO batches. Keep the qdisc diagnostics
        # separate from loss percentages verified on a per-packet wire.
        reverse=endpoint
        forward=endpoint
        ip netns exec "$a" tc -s qdisc show dev "$va" >&2
        ip netns exec "$b" tc -s qdisc show dev "$vb" >&2
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%.1f\t%s\t%s\t%s\t%s\n' \
        "$model" "$mode" "$seed" "$duration" "$p" "$mbps" "$retx" "$forward" "$reverse" "$yipd"
done
[[ $NETEM_ANY_INVALID == 0 ]] || exit 1
