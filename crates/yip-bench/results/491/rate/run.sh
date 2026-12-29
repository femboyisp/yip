#!/usr/bin/env bash
# One UDP measurement, in fresh namespaces. The two hosts share a clock.
# Run from the repo root with the contender name, yipd and probe paths.
set -euo pipefail
export LC_ALL=C
[[ $# -gt 0 ]] || exit 2
if [[ $1 == --header ]]; then
    printf '%s\n' 'tool loss target_mbps offered_mbps goodput_mbps wire_mbps sent missing duplicates corrupt residual_pct measured_pct problems rlc_rlnc_sent rx_bytes cpu_pct ping_rx ping_ms flows seed seconds delay_ms ping_tx reverse_pct reverse_packets reverse_problems receiver_udp_rx_err receiver_udp_tx_err receiver_link_drop sender_udp_rx_err sender_udp_tx_err sender_link_drop first_one_pct_missing last_one_pct_missing family outer wire_limit_mbps forward_queue_drops reverse_queue_drops opening_missing next_missing rest_missing wire_active_bytes wire_active_ns wire_setup_bytes wire_drain_bytes' | tr ' ' '\t'
    exit 0
fi
if [[ $1 != --inner ]]; then
    [[ $# == 3 && ( -x $3 || $3 == --tcp ) ]] || exit 2
    opts=(--net --mount --propagation private --pid --fork --mount-proc)
    # The privileged CI runner already has permission to create this
    # isolated pair. Other callers map their own uid in a user namespace.
    if [[ $EUID != 0 || ( $1 != plain && $1 != yip && $1 != wireguard ) ]]; then
        opts+=(--user --map-root-user)
    fi
    # Both setups use subordinate identities inside the namespace.
    if [[ $1 == n2n || $1 == netbird ]]; then opts+=(--map-auto); fi
    # Parse one snapshot. Re-reading a file being edited can repeat a
    # sender loop mid-trial and overwrite the original sequence counts.
    exec unshare "${opts[@]}" bash -c "$(<"$0")" "$0" --inner "$@"
fi
shift
[[ $$ == 1 && $EUID == 0 && $(ip link show | grep -c '^[0-9]') == 1 ]] || exit 2

# Keep test sockets, controller state and network namespace configuration
# private. The shared setup helpers may check for installed modules. They
# must leave host module state and AppArmor policy untouched.
mount -t tmpfs tmpfs /run
if [[ $1 == netbird ]]; then
    mount -t tmpfs tmpfs /var/lib
    mount -t tmpfs tmpfs /var/log
    mkdir /var/lib/netbird /var/log/netbird
fi
mkdir /run/host-etc /run/home
export HOME=/run/home TMPDIR=/run
mount --bind /etc /run/host-etc
mount -t tmpfs tmpfs /etc
for f in /run/host-etc/*; do
    case ${f##*/} in
        *-run|netns|netclient|hosts|resolv.conf) ;;
        *) ln -s "$f" "/etc/${f##*/}" ;;
    esac
done
mkdir /etc/netns
echo '127.0.0.1 localhost' > /etc/hosts
: > /etc/resolv.conf
modprobe() { test -d "/sys/module/$1"; }
apparmor_parser() { return 1; }

tool=$1
YIPD=$2
probe=$3
family=${FAMILY:-4}
cap=${WIRE_MBIT:-0}
outer=${YIP_OUTER_FAMILY:-4}
[[ $family == 4 || $family == 6 ]] || exit 2
[[ $outer == 4 || ( $tool == yip && $outer == 6 ) ]] || exit 2
[[ $cap =~ ^(0|[1-9][0-9]{0,4})$ ]] || exit 2
YIP_CONTROL_SOCKETS=true
NETEM_WIRE=1
unset NETBIRD_MGMT_URL NETBIRD_SETUP_KEY
source crates/yip-bench/tests/netem-lib.sh
source crates/yip-bench/tests/warmup-lib.sh
TMPDIR_TEST=$(private_dir /run)
source crates/yip-bench/tests/contenders-lib.sh
cleanup() {
    set +e
    if [[ $tool != plain ]]; then stop_contender "$tool" >&2; fi
}
trap cleanup EXIT
if [[ $tool == plain ]]; then
    get_contender_info yip
    make_pair "$NS_A" "$NS_B" "$VETH_A" "$VETH_B" "$VETH_A_IP" "$VETH_B_IP"
    TUN_A_IP=$VETH_A_IP
    TUN_B_IP=$VETH_B_IP
    if [[ $family == 6 ]]; then
        ip -n "$NS_A" -6 addr add "$TUN_A_IP6/64" dev "$VETH_A" nodad
        ip -n "$NS_B" -6 addr add "$TUN_B_IP6/64" dev "$VETH_B" nodad
    fi
else
    if ! start_contender "$tool" >&2; then
        # A built daemon that fails to start is a failed TCP trial.
        if [[ $probe == --tcp && $tool == yip && -x $YIPD ]]; then exit 66; fi
        exit 77
    fi
    # Some controllers assign both addresses when the peers join.
    get_contender_info "$tool"
fi
if [[ $tool == netmaker ]]; then
    # Enrollment order can swap A and B. The shared setup discovers A
    # for ping. Bind the sender and filter the receiver by B's actual IP.
    TUN_B_IP=$(ip -n "$NS_B" "-$family" -o address show dev netmaker scope global |
        awk 'NR == 1 {split($4, a, "/"); print a[1]}')
    if [[ $family == 6 ]]; then TUN_B_IP6=$TUN_B_IP; fi
fi
if [[ $family == 6 ]]; then
    TUN_A_IP=${TUN_A_IP6:-}
    TUN_B_IP=${TUN_B_IP6:-}
    [[ $TUN_A_IP == *:* && $TUN_B_IP == *:* && $tool != openziti ]] || exit 77
fi
[[ -n $TUN_B_IP && $TUN_B_IP != "$TUN_A_IP" ]] || exit 77
if ! warm_tunnel "$tool" "$NS_B" "$TUN_A_IP"; then
    if [[ $probe == --tcp ]]; then exit 66; fi
    exit 77
fi
if [[ $tool == openziti ]]; then
    # This contender uses an application proxy. There is no overlay
    # source address to bind on B or to filter by at the destination.
    TUN_B_IP=0.0.0.0
fi
# Let both ends complete path discovery before the first trial.
sleep 1
mapfile -t pids < <(ip netns pids "$NS_A"; ip netns pids "$NS_B")
hz=$(getconf CLK_TCK)
ticks() {
    local pid total=0
    for pid in "${pids[@]}"; do
        if [[ -r /proc/$pid/stat ]]; then
            total=$((total + $(awk '{print $14+$15}' "/proc/$pid/stat")))
        fi
    done
    echo "$total"
}
delay=${DELAY_MS:-5}
seed=${SEED:-58201}
duration=${SECONDS_PER_TRIAL:-3}
flows=${FLOWS:-1}
[[ $seed == random || $seed =~ ^(0|[1-9][0-9]{0,8})$ ]] || exit 2
for value in "$delay" "$duration" "$flows"; do
    [[ $value =~ ^(0|[1-9][0-9]{0,8})$ ]] || exit 2
done
((flows>=1 && flows<=16 && duration>=1 && duration<=300)) || exit 2
shape() {
    local ns=$1 veth=$2 salt=$3 wire port
    local -a seed_args=()
    # Older tc versions lack deterministic netem seeds. Only use a
    # non-reproducible stream when explicitly selected in the report.
    if [[ $seed != random ]]; then seed_args=(seed "$((seed+salt))"); fi
    read -r wire port <<<"$(netem_where "$ns" "$veth")"
    ip netns exec "$wire" tc qdisc replace dev "$port" root handle 1: netem delay "${delay}ms" "${drop[@]}" "${seed_args[@]}" limit 50000
    if ((cap)); then
        # One millisecond of burst with a floor for low rates. This
        # shapes surviving wire traffic after netem applies its loss.
        local burst=$((cap*125))
        if ((burst < 4096)); then burst=4096; fi
        ip netns exec "$wire" tc qdisc add dev "$port" parent 1:1 handle 10: \
            tbf rate "${cap}mbit" burst "$burst" latency 50ms
    fi
}
scenario=${SCENARIO:-10}
rate=${RATE:-200}
[[ $scenario =~ ^(0|[1-9][0-9]?)b?$ && $rate =~ ^[1-9][0-9]{0,5}$ ]] || exit 2
loss=${scenario%b}
# Use a small stream of pings as a latency probe. Allow enough reverse
# traffic to measure the loss on both directions, including burst tests.
interval=0.01
if [[ "$loss" != "$scenario" ]]; then
    ((loss<=80)) || exit 2
    interval=0.002
    p=$(awk -v x="$loss" 'BEGIN {printf "%.7f", 25*x/(100-x)}')
    drop=(loss gemodel "$p%" 25% 100% 0%)
else
    drop=(loss "$loss%")
fi
shape "$NS_A" "$VETH_A" 1
shape "$NS_B" "$VETH_B" 0
if [[ $probe == --tcp ]]; then
    source crates/yip-bench/results/491/rate/tcp.sh
    exit 0
fi
host_a=$TUN_A_IP
host_b=$TUN_B_IP
if [[ $family == 6 ]]; then
    host_a="[$TUN_A_IP]"
    host_b="[$TUN_B_IP]"
fi
((rate%flows == 0)) || exit 2
per_flow=$((rate/flows))
count=$((per_flow * 1000000 * duration / 9600))
((count>0 && count<=10000000 && per_flow<=100000)) || exit 2
receivers=()
senders=()
# Endpoint counters include the local tunnel processes. They help
# distinguish socket and interface overload from the seeded loss.
endpoint() {
    local -a files=(/proc/net/snmp /proc/net/dev)
    if [[ -e /proc/net/snmp6 ]]; then files+=(/proc/net/snmp6); fi
    ip netns exec "$1" awk -v details="${YIP_UDP_GAPS:-0}" -v point="$2" '
        /^Udp:/ && !u++ { for(i=2;i<=NF;i++) f[$i]=i; next }
        /^Udp:/ { rx=$(f["RcvbufErrors"]); tx=$(f["SndbufErrors"]) }
        /^Udp6RcvbufErrors/ { rx+=$2 }
        /^Udp6SndbufErrors/ { tx+=$2 }
        FILENAME=="/proc/net/dev" && /:/ && !/^[[:space:]]*lo:/ {
            dev=$1
            sub(/^[^:]+:/,"")
            dropped+=$4+$12
            if (details == 1) {
                sub(/:.*/, "", dev)
                printf "udp-link %s dev=%s rx_drop=%s tx_drop=%s\n",point,dev,$4,$12 > "/dev/stderr"
            }
        }
        END { print rx+0,tx+0,dropped+0 }
    ' "${files[@]}"
}
read -r rx_a tx_a dropped_a <<<"$(endpoint "$NS_A" receiver-before)"
read -r rx_b tx_b dropped_b <<<"$(endpoint "$NS_B" sender-before)"
netem_cell_begin ab "$NS_A" "$VETH_A"
netem_cell_begin ba "$NS_B" "$VETH_B"
# Time the same near-port byte counter used by netem_path_counts. Keep
# the loss checks over the entire cell, including delayed repairs.
read -r wire_ns wire_dev <<<"${NETEM_INGRESS["$NS_B/$VETH_B"]}"
coproc WIRE {
    exec ip netns exec "$wire_ns" python3 -IS crates/yip-bench/results/491/rate/udp_wire.py "$wire_dev"
}
wire_pid=$WIRE_PID
wire_mark() {
    local reply
    # Open both descriptors before sending the marker. The sampler exits
    # immediately after the last reply, which clears Bash's coproc array.
    {
        echo "$1"
        read -r -t 5 reply wire_mbps wire_bytes wire_ns_elapsed setup_bytes drain_bytes
        [[ $reply == "$1" ]]
    } <&"${WIRE[0]}" >&"${WIRE[1]}"
}
wire_mark setup
if [[ "$tool" == yip ]]; then
    "$YIPD" metrics --control "$YIP_CTL_B" >"$TMPDIR_TEST/metrics"
fi
for ((i=0;i<flows;i++)); do
    timeout "$((duration*5+10))" ip netns exec "$NS_A" "$probe" recv \
        "$host_a:$((5291+i))" "$host_b:$((5391+i))" "$count" "$per_flow" \
        >"$TMPDIR_TEST/received-$i" 2>"$TMPDIR_TEST/listen-$i" &
    receivers+=("$!")
done
for ((i=0;i<flows;i++)); do
    for _ in {1..200}; do
        grep -q '^listening' "$TMPDIR_TEST/listen-$i" && break
        sleep 0.02
    done
    if ! grep -q '^listening' "$TMPDIR_TEST/listen-$i"; then
        cat "$TMPDIR_TEST/listen-$i" >&2
        exit 3
    fi
done
before=$(ticks)
ip netns exec "$NS_B" ping -n -W 1 -w "$((duration*5+8))" -i "$interval" "$TUN_A_IP" >"$TMPDIR_TEST/pings" &
ping_pid=$!
wire_mark start
for ((i=0;i<flows;i++)); do
    ip netns exec "$NS_B" "$probe" send \
        "$host_b:$((5391+i))" "$host_a:$((5291+i))" "$count" "$per_flow" \
        >"$TMPDIR_TEST/sent-$i" &
    senders+=("$!")
done
for pid in "${senders[@]}"; do wait "$pid"; done
wire_mark stop
after=$(ticks)
kill -INT "$ping_pid" 2>/dev/null || true
wait "$ping_pid" || true
for pid in "${receivers[@]}"; do wait "$pid"; done
wire_mark finish
wait "$wire_pid"
if [[ ${YIP_UDP_GAPS:-0} == 1 ]]; then
    for ((i=0;i<flows;i++)); do
        sed -n "s/^udp-gaps /udp-gaps flow=$i /p" "$TMPDIR_TEST/listen-$i" >&2
    done
fi
read -r total start finish < <(awk '{n+=$1; if(!s || $2<s)s=$2; if($3>e)e=$3}END{printf "%d %.0f %.0f\n",n,s,e}' "$TMPDIR_TEST"/sent-*)
read -r good dup bad last recvbuf first final opening next rest < <(awk '
    NF != 10 { exit 1 }
    { g+=$1; d+=$2; b+=$3; if ($4>t) t=$4; f+=$6; z+=$7; i+=$8; j+=$9; k+=$10 }
    END { if (NF==10) printf "%d %d %d %.0f %d %d %d %d %d %d\n",g,d,b,t,$5,f,z,i,j,k }
' "$TMPDIR_TEST"/received-*)
((total == count*flows && finish>start))
read -r ra ta da <<<"$(endpoint "$NS_A" receiver-after)"
read -r rb tb db <<<"$(endpoint "$NS_B" sender-after)"
netem_cell_end ab "$NS_A" "$VETH_A" "$loss" "${drop[*]}"
rev_loss=$NETEM_CELL_LOSS
rev_packets=$NETEM_CELL_PACKETS
rev_why=$NETEM_CELL_WHY
rev_queue=$NETEM_CELL_QUEUE_DROPS
netem_cell_end ba "$NS_B" "$VETH_B" "$loss" "${drop[*]}"
ping_avg=$(awk -F/ '/^(rtt|round-trip)/{print $5}' "$TMPDIR_TEST/pings")
ping_sent=$(awk '/packets transmitted/{print $1}' "$TMPDIR_TEST/pings")
ping_recv=$(awk '/packets transmitted/{print $4}' "$TMPDIR_TEST/pings")
repairs=-
if [[ "$tool" == yip ]]; then
    "$YIPD" metrics --control "$YIP_CTL_B" >"$TMPDIR_TEST/after"
    repairs=$(awk '/^yip_rl(n)?c_repairs_sent_total / {x[$1] = $2 - x[$1]} END{print x["yip_rlc_repairs_sent_total"]+0","x["yip_rlnc_repairs_sent_total"]+0}' "$TMPDIR_TEST/metrics" "$TMPDIR_TEST/after")
    if [[ ${YIP_UDP_GAPS:-0} == 1 ]]; then
        # Older comparison binaries lack these counters. Never turn a
        # missing snapshot or a reset into a zero retry count.
        awk '
            /^yip_default_retry_total\{decision="[a-z_]+"\} / {
                split($1, parts, /"/)
                key = parts[2]
                if (NF != 2 || $2 !~ /^[0-9]+$/) invalid = 1
                if (FILENAME == ARGV[1]) {
                    if (key in before) invalid = 1
                    before[key] = $2
                } else {
                    if (key in after) invalid = 1
                    after[key] = $2
                }
            }
            END {
                n = split("no_history path window budget credit scheduled", keys)
                for (i = 1; i <= n; ++i) {
                    key = keys[i]
                    if (!(key in before) || !(key in after) || after[key] < before[key]) invalid = 1
                    row = row sprintf(" %s=%.0f", key, after[key] - before[key])
                }
                print "udp-retries sender" (invalid ? " unavailable" : row)
            }
        ' "$TMPDIR_TEST/metrics" "$TMPDIR_TEST/after" >&2
    fi
fi
row=$(awk -v tool="$tool" -v scenario="$scenario" -v rate="$rate" -v n="$total" -v g="$good" -v dup="$dup" -v bad="$bad" -v start="$start" -v end="$finish" -v last="$last" -v rx="$recvbuf" -v wire="$wire_mbps" -v per="$NETEM_CELL_LOSS" -v why="$NETEM_CELL_WHY" -v repairs="$repairs" 'BEGIN {
    span=((last>end?last:end)-start)/1e9
    printf "%s\t%s\t%s\t%.2f\t%.2f\t%.2f\t%d\t%d\t%d\t%d\t%.5f\t%s\t%s\t%s\t%d\n",tool,scenario,rate,n*0.0096/((end-start)/1e9),g*0.0096/span,wire,n,n-g,dup,bad,100*(n-g)/n,per,why,repairs,rx
}' | awk -v hz="$hz" -v ticks="$((after-before))" -v gap="$((finish-start))" -v ping="${ping_avg:--}" -v responses="$ping_recv" -v npids="${#pids[@]}" -v flows="$flows" '{printf "%s\t%s\t%d\t%s\t%d\n",$0,npids ? sprintf("%.2f",100*ticks*1e9/(hz*gap)) : "-",responses,ping,flows}')
underlay=$outer
if [[ $tool == plain ]]; then underlay=$family
elif [[ $tool != yip ]]; then underlay=-
fi
fields=(
    "$row" "$seed" "$duration" "$delay" "$ping_sent" "$rev_loss" "$rev_packets" "$rev_why"
    "$((ra-rx_a))" "$((ta-tx_a))" "$((da-dropped_a))" "$((rb-rx_b))" "$((tb-tx_b))" "$((db-dropped_b))" "$first" "$final"
    "$family" "$underlay" "$cap" "$NETEM_CELL_QUEUE_DROPS" "$rev_queue"
    "$opening" "$next" "$rest" "$wire_bytes" "$wire_ns_elapsed" "$setup_bytes" "$drain_bytes"
)
(IFS=$'\t'; printf '%s\n' "${fields[*]}")
[[ $NETEM_CELL_VALID == true && $rev_why == - ]] || exit 65
# An ICMP proxy can answer even when no UDP service is reachable.
# Keep the diagnostic row, but exclude it from throughput comparisons.
((good>0)) || exit 66
# Retain the row for diagnosis, but never accept a duplicated or
# corrupted application stream as a successful tunnel comparison.
((dup == 0 && bad == 0)) || exit 67
