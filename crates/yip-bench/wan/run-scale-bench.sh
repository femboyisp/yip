#!/usr/bin/env bash
# Multi-core scaling: one yip tunnel between two hosts in the same placement
# group, swept over worker shards (1..MAX) and I/O drivers, with many parallel
# TCP streams so the sharded data plane has flows to spread. Kernel WireGuard
# and the bare path are measured once each as all-core references.
#
# Appends to crates/yip-bench/results/scale.csv:
#   ts,host_pair,instance_type,commit,io,shards,streams,metric,value
# where io is recvmmsg|io_uring|af_xdp (yip), or wireguard|baseline (shards=0).
#
# Env: SHARD_STEPS ("1 2 4 8"), STREAMS (32), DUR (15), DRIVERS ("recvmmsg io_uring af_xdp"),
#      PIPELINE_STEPS ("1 2 4 8" pipeline workers), MICROBENCH (1)
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# Inside the placement group, over private IPs: the public-IP path goes through
# the internet gateway and is capped well below the NIC.
: "${HOST_A_PRIV:?single-region pair from aws-up.sh needed (HOST_A_PRIV in wan.env)}" "${HOST_B_PRIV:?}"
export EP_A="$HOST_A_PRIV" EP_B="$HOST_B_PRIV"
# shellcheck source=contenders.sh
. "$SUITE_DIR/contenders.sh"

read -r -a SHARD_STEPS <<<"${SHARD_STEPS:-1 2 4 8}"
read -r -a DRIVERS <<<"${DRIVERS:-recvmmsg io_uring af_xdp}"
read -r -a PIPELINE_STEPS <<<"${PIPELINE_STEPS:-1 2 4 8}"
STREAMS="${STREAMS:-32}"
DUR="${DUR:-15}"
OUT="$REPO_ROOT/crates/yip-bench/results/scale.csv"
INSTANCE="$(A "curl -fsS -m 2 -H \"X-aws-ec2-metadata-token: \$(curl -fsS -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')\" http://169.254.169.254/latest/meta-data/instance-type" 2>/dev/null || echo unknown)"
COMMIT="$(cd "$REPO_ROOT" && git rev-parse --short "${YIP_COMMIT:-HEAD}")"
PAIR="${HOST_A_LABEL:-host A}->${HOST_B_LABEL:-host B}"
mkdir -p "$(dirname "$OUT")"
[[ -s "$OUT" ]] || echo "ts,host_pair,instance_type,commit,io,shards,streams,metric,value" > "$OUT"
FACTS_FILE="$REPO_ROOT/crates/yip-bench/results/scale-facts.txt"; : > "$FACTS_FILE"

row() { # io shards metric value
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PAIR" "$INSTANCE" "$COMMIT" "$1" "$2" "$STREAMS" "$3" "$4" >> "$OUT"
}

EG_A="$(A "ip route get $EP_B | grep -oE 'dev [a-z0-9]+' | awk '{print \$2}'")"
EG_B="$(B "ip route get $EP_A | grep -oE 'dev [a-z0-9]+' | awk '{print \$2}'")"
trap 'down_yip; down_wireguard; Bq "systemctl stop yipbench-iperf"' EXIT

# A server of its own for every run: one whose client died waits for that client
# and turns the next ones away.
iperf_server() {
    B "systemctl stop yipbench-iperf 2>/dev/null; systemctl reset-failed yipbench-iperf 2>/dev/null; systemd-run --unit=yipbench-iperf --collect iperf3 -s -p 5201 >/dev/null 2>&1"
    sleep 1
}

gbps() { # dst -> Gbit/s received, best of 2; 1 and no output if neither run gave a result
    local best="" j v
    for _ in 1 2; do
        iperf_server
        # --kill-after: with a stalled tunnel iperf3 can wait for its server for minutes.
        j="$(A "timeout --kill-after=5 $((DUR + 45)) iperf3 -c $1 -p 5201 -t $DUR -P $STREAMS -J 2>&1")" || true
        if v="$(python3 -c 'import sys,json; print("%.2f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e9))' <<<"$j" 2>/dev/null)"; then
            log "    run: $v Gbit/s"
            if [[ -z "$best" ]] || awk -v a="$v" -v b="$best" 'BEGIN{exit !(a>b)}'; then best="$v"; fi
        else
            warn "    iperf3 gave no result: $(scrub_addrs "$(tr -d '\n\t' <<<"$j" | tail -c 300)")"
        fi
    done
    [[ -n "$best" ]] && echo "$best"
}

driver_conf() { # driver -> extra config lines for host A/B (egress iface differs)
    case "$1" in
        recvmmsg) echo "driver=epoll" ;;
        io_uring) echo "driver=uring" ;;
        af_xdp)   echo "driver=xdp" ;;
    esac
}

fact path "mtu_a=$(A "cat /sys/class/net/$EG_A/mtu") mtu_b=$(B "cat /sys/class/net/$EG_B/mtu")"
log "references: bare path and kernel WireGuard, $STREAMS streams"
if v="$(gbps "$EP_B")"; then row baseline 0 gbit_s "$v"; fi
if up_wireguard && v="$(gbps "$WG_B")"; then row wireguard 0 gbit_s "$v"; fi
down_wireguard

one_step() { # <io-label> <x> <extra config lines>
    local io="$1" n="$2" extra="$3" ka kb v
    ka="$(A "/usr/local/bin/yipd --genkey")"; kb="$(B "/usr/local/bin/yipd --genkey")"
    _yip_conf "$(_k private "$ka")" "$(_k public "$ka")" "$(_k public "$kb")" "$EP_B" "$(_k pq_public "$kb")" "${extra//__EG__/$EG_A}
" "$(_k local_pq_seed "$ka")" | A "mkdir -p $ETC/yip && umask 077 && cat > $ETC/yip/yipd.conf"
    _yip_conf "$(_k private "$kb")" "$(_k public "$kb")" "$(_k public "$ka")" "$EP_A" "$(_k pq_public "$ka")" "${extra//__EG__/$EG_B}
" "$(_k local_pq_seed "$kb")" | B "mkdir -p $ETC/yip && umask 077 && cat > $ETC/yip/yipd.conf"
    run_unit A yb-yip-a /usr/local/bin/yipd "$ETC/yip/yipd.conf"
    run_unit B yb-yip-b /usr/local/bin/yipd "$ETC/yip/yipd.conf"
    A "for i in \$(seq 1 50); do ip link show yb-yip >/dev/null 2>&1 && break; sleep 0.2; done; ip addr add $YIP_A/24 dev yb-yip; ip link set yb-yip up" || true
    B "for i in \$(seq 1 50); do ip link show yb-yip >/dev/null 2>&1 && break; sleep 0.2; done; ip addr add $YIP_B/24 dev yb-yip; ip link set yb-yip up" || true
    if reach "$YIP_B"; then
        if v="$(gbps "$YIP_B")"; then
            row "$io" "$n" gbit_s "$v"
            log "  $io x=$n: $v Gbit/s"
        else
            # No row: a run without a result is not 0 Gbit/s.
            warn "  $io x=$n: no iperf3 result"
            fact "$io" "x=$n status=no-result"
        fi
    else
        warn "  $io x=$n: tunnel did not come up"
        # Journal lines carry host IPs: keep them in a local, gitignored file.
        Aq "journalctl -u yb-yip-a -n 12 --no-pager -o cat" \
            | sed "s/^/[$io x=$n] /" >> "$SUITE_DIR/results/.contenders-fail-scale.log"
        fact "$io" "x=$n status=failed-to-start"
    fi
    down_yip
    sleep 1
}

for drv in "${DRIVERS[@]}"; do
    for n in "${SHARD_STEPS[@]}"; do
        # yipd runs io_uring on one shard only; with more it takes the epoll engine.
        [[ "$drv" == io_uring && "$n" != 1 ]] && continue
        # pipeline=off: with one peer and shards=1 yipd would otherwise pick the
        # threaded pipeline, so 1 -> 2 shards would also change the data plane.
        extra="shards=$n
pipeline=off
$(driver_conf "$drv")"
        [[ "$drv" == af_xdp ]] && extra="$extra
xdp_ifname=__EG__"
        one_step "$drv" "$n" "$extra"
    done
done

# The threaded pipeline (yipd's default for one peer): one shard, x = pipeline workers.
for w in "${PIPELINE_STEPS[@]}"; do
    one_step pipeline "$w" "shards=1
pipeline=on
pipeline_workers=$w"
done

[[ "${MICROBENCH:-1}" == 1 ]] && bash "$SUITE_DIR/run-microbench.sh"
fact run "instance=$INSTANCE streams=$STREAMS dur_s=$DUR best_of=2 commit=$COMMIT"
log "scale results -> $OUT"
