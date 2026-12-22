#!/usr/bin/env bash
# Reproduces the EC2 AF_XDP table of PR #545 (#540, #541, #542): yipd's
# AF_XDP data path (zero-copy, copy, generic) against the same sharded loop on
# the kernel socket and against driver=epoll, between two EC2 hosts in
# different regions, with Amazon's out-of-tree ENA driver (the mainline driver
# has no AF_XDP zero-copy).
#
# Rebuilt from the #545 session's command log; the table there was measured on
# 2026-12-21 with c7i.4xlarge, Ubuntu 26.04 (kernel 7.0.0-1021-aws), ENA 2.19.0.
#
# One command, from a checkout with AWS credentials in the environment:
#
#   YIPD=path/to/yipd YIPD_MAIN=path/to/yipd-base ./af-xdp-ec2.sh all
#
# Phases (run one at a time, or `all` = up prep driver bins bench table down):
#   up       two hosts via aws-up.sh (A: AWS_REGION_A, the sender; B: AWS_REGION_B)
#   prep     packages, TCP buffers, perf
#   driver   amzn-drivers ENA via DKMS, then reboot
#   bins     copy the yipd binaries to both hosts
#   bench    REPEATS interleaved rounds over MODES; results in $OUT
#   profile  perf of each mode in MODES under TCP x4
#   table    medians and ranges from $OUT/bench.csv
#   down     aws-down.sh, then count instances left in both regions
#
# Binaries (release builds; md5 printed on both hosts by `bins`):
#   YIPD       the build under test (modes k g nc zc j e9 k9)
#   YIPD_MAIN  the base to compare with (modes mg mz mj); optional
#   YIPD_NONW  YIPD patched to bind without XDP_USE_NEED_WAKEUP (mode zn;
#              yipd has no setting for it); optional
#
# Nothing host-specific is kept here: hosts, the SSH key and the session come
# from aws-up.sh's output in $WORK, AWS credentials from the environment.
#
# `all` checks the tools, the binaries and every mode in MODES before it
# starts an instance, and refuses a mode whose binary is not given (drop it
# from MODES instead). A failed step on either host stops the run: the ENA
# build is checked after the reboot, and a zero-copy row whose startup line
# does not say zero-copy stops it too, so no row is recorded under the wrong
# mode.
#
# Every instance costs money while it runs: `all` and `up` tear down on exit
# or interrupt; after any other phase run `down` and check that it reports 0
# in both regions.
set -euo pipefail

WAN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK:-$WAN/results/.af-xdp-ec2}"
mkdir -p "$WORK"
export SESSION_FILE="$WORK/session.json" ENV_FILE="$WORK/wan.env" KEY_FILE="$WORK/key"
export AWS_REGION_A="${AWS_REGION_A:-us-east-1}" AWS_REGION_B="${AWS_REGION_B:-us-west-2}"
TYPE="${TYPE:-c7i.4xlarge}"
# The #545 run's images (Ubuntu 26.04 server, 2026-12-18); AMI ids are per
# region and age out, so pass current Ubuntu 26.04 ones for a new run.
AMI_A="${AMI_A:-ami-0864a011ed449f3f0}"
AMI_B="${AMI_B:-ami-0c01ecb5085b41ce9}"
ENA_VER="${ENA_VER:-2.19.0}"
PORT="${PORT:-51833}"
SECS="${SECS:-15}"
REPEATS="${REPEATS:-3}"
MODES="${MODES:-k e9 k9 mg mz g nc zc zn j mj}"
# Queues for the "host defaults" rows (c7i.4xlarge has 8).
DEFQ="${DEFQ:-8}"
OUT_GIVEN="${OUT:+1}"
OUT="${OUT:-$WORK/$(date -u +%Y%m%dT%H%M%SZ)}"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() {
    log "error: $*"
    exit 1
}

# Settings that end up in remote commands, and where the SSH key goes.
check_config() {
    [[ "$ENA_VER" =~ ^[0-9.]+$ ]] || die "ENA_VER must look like 2.19.0, not '$ENA_VER'"
    local v
    for v in DEFQ SECS PORT REPEATS; do
        [[ "${!v}" =~ ^[0-9]+$ ]] || die "$v must be an integer, not '${!v}'"
    done
    # aws-up.sh opens UDP 51833-51835 between the hosts, nothing else for yipd.
    ((PORT >= 51833 && PORT <= 51835)) || die "PORT must be 51833-51835 (the security group's yipd ports)"
    # The SSH private key lives in WORK: never somewhere git would pick it up.
    if git -C "$WORK" rev-parse --is-inside-work-tree >/dev/null 2>&1 &&
        ! git -C "$WORK" check-ignore -q "$WORK/key"; then
        die "WORK=$WORK is inside a git checkout and not ignored; the SSH key would be committable"
    fi
}

# bin_for <binary name>: the local file for it, from YIPD / YIPD_MAIN / YIPD_NONW.
bin_for() {
    case "$1" in
        yipd) echo "${YIPD:-}" ;;
        yipd-main) echo "${YIPD_MAIN:-}" ;;
        yipd-nonw) echo "${YIPD_NONW:-}" ;;
        *) return 1 ;;
    esac
}

bin_var() {
    case "$1" in
        yipd) echo YIPD ;;
        yipd-main) echo YIPD_MAIN ;;
        yipd-nonw) echo YIPD_NONW ;;
    esac
}

# Every mode in MODES is known and has its binary.
check_modes() {
    local mode spec bin src
    [ -n "${YIPD:-}" ] && [ -f "$YIPD" ] || die "set YIPD to the yipd binary under test"
    for mode in $MODES; do
        spec="$(mode_spec "$mode")" || die "unknown mode '$mode' in MODES"
        bin="${spec%% *}"
        src="$(bin_for "$bin")"
        [ -n "$src" ] && [ -f "$src" ] || die "mode $mode needs $bin: set $(bin_var "$bin") to it, or drop $mode from MODES"
    done
}

preflight() {
    local t
    for t in aws ssh scp python3 git; do
        command -v "$t" >/dev/null || die "$t not found"
    done
    check_modes
}

# wait_all <pid...>: wait for each; any failure stops the run.
wait_all() {
    local pid rc=0
    for pid in "$@"; do
        wait "$pid" || rc=1
    done
    ((rc == 0)) || die "a step failed on one of the hosts (see above)"
}

load_env() {
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    SSH=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$WORK/known_hosts" -o ServerAliveInterval=15 -i "$KEY_FILE")
}
A() { ssh "${SSH[@]}" "root@$HOST_A" "$@"; }
B() { ssh "${SSH[@]}" "root@$HOST_B" "$@"; }
on() {
    local h="$1"
    shift
    ssh "${SSH[@]}" "root@$h" "$@"
}

# Remote shell snippet: the NIC that carries the default route.
NIC='$(ip -o route show default | awk "{print \$5; exit}")'

up() {
    # Torn down if interrupted or if aws-up.sh fails partway.
    trap 'down; exit 130' INT TERM HUP
    bash "$WAN/aws-up.sh" --instance-type "$TYPE" --ssh-user root \
        --ami-a "$AMI_A" --ami-b "$AMI_B" --key-file "$KEY_FILE" \
        --session-file "$SESSION_FILE" --env-file "$ENV_FILE" || {
        down
        die "aws-up.sh failed"
    }
    # Under `all`, its own traps stay.
    [ -n "${IN_ALL:-}" ] || trap - INT TERM HUP
}

DOWN_DONE=""
down() {
    [ -z "$DOWN_DONE" ] || return 0
    DOWN_DONE=1
    if [ -f "$SESSION_FILE" ]; then bash "$WAN/aws-down.sh" --session-file "$SESSION_FILE" || true; fi
    for r in "$AWS_REGION_A" "$AWS_REGION_B"; do
        echo "$r: $(aws ec2 describe-instances --region "$r" \
            --filters Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down \
            Name=tag:Project,Values=yip-wan-bench \
            --query 'length(Reservations[].Instances[])' --output text) yip-wan-bench instances left"
    done
}

prep() {
    load_env
    local pids=()
    for h in "$HOST_A" "$HOST_B"; do
        on "$h" "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null;
            apt-get -qq install -y iperf3 dkms build-essential git ethtool python3 \"linux-headers-\$(uname -r)\" \
                \"linux-tools-\$(uname -r)\" linux-tools-common >/dev/null 2>&1;
            # Ubuntu's 4 MiB tcp_wmem caps one TCP stream at about 530 Mbit/s
            # at 55 ms RTT, which would hide every difference.
            sysctl -qw net.ipv4.tcp_wmem='4096 65536 67108864' net.ipv4.tcp_rmem='4096 131072 67108864' \
                net.core.rmem_max=67108864 net.core.wmem_max=67108864 net.core.netdev_max_backlog=5000;
            echo \"\$(hostname): \$(uname -r) \$(ethtool -i $NIC | sed -n 's/^\(driver\|version\): //p' | tr '\n' ' ')\"" &
        pids+=($!)
    done
    wait_all "${pids[@]}"
}

bins() {
    load_env
    check_modes
    local b src
    for h in "$HOST_A" "$HOST_B"; do
        on "$h" "pkill -x yipd; pkill -x yipd-main; pkill -x yipd-nonw; sleep 0.5;
            rm -f /usr/local/bin/yipd /usr/local/bin/yipd-main /usr/local/bin/yipd-nonw; true"
        for b in yipd yipd-main yipd-nonw; do
            src="$(bin_for "$b")"
            [ -n "$src" ] || continue
            scp -q "${SSH[@]}" "$src" "root@$h:/usr/local/bin/$b"
        done
        on "$h" 'chmod +x /usr/local/bin/yipd*; ln -sf /usr/local/bin/yipd /usr/local/bin/yipctl;
            md5sum /usr/local/bin/yipd* | cut -c1-12 | tr "\n" " "; echo'
    done
}

# Build and install amzn-drivers ENA via DKMS, then reboot.
driver() {
    load_env
    local pids=()
    for h in "$HOST_A" "$HOST_B"; do
        on "$h" "set -e; set -o pipefail; cd /usr/src; rm -rf ena-$ENA_VER;
            git -c advice.detachedHead=false clone -q --depth 1 --branch ena_linux_$ENA_VER https://github.com/amzn/amzn-drivers.git ena-$ENA_VER;
            cat > ena-$ENA_VER/dkms.conf <<EOF
PACKAGE_NAME=\"ena\"
PACKAGE_VERSION=\"$ENA_VER\"
CLEAN=\"make -C kernel/linux/ena clean\"
MAKE=\"make -C kernel/linux/ena/ BUILD_KERNEL=\\\${kernelver}\"
BUILT_MODULE_NAME[0]=\"ena\"
BUILT_MODULE_LOCATION=\"kernel/linux/ena\"
DEST_MODULE_LOCATION[0]=\"/updates\"
DEST_MODULE_NAME[0]=\"ena\"
AUTOINSTALL=\"yes\"
EOF
            dkms add -m ena -v $ENA_VER >/dev/null 2>&1 || true
            dkms build -m ena -v $ENA_VER 2>&1 | tail -3
            dkms install -m ena -v $ENA_VER --force 2>&1 | tail -2
            update-initramfs -u >/dev/null 2>&1 || true
            modinfo ena | grep -E '^(filename|version):'" &
        pids+=($!)
    done
    wait_all "${pids[@]}"
    for h in "$HOST_A" "$HOST_B"; do on "$h" 'systemctl reboot' || true; done
    sleep 60
    for h in "$HOST_A" "$HOST_B"; do
        for _ in $(seq 1 40); do on "$h" true 2>/dev/null && break; sleep 5; done
        # The sysctls do not survive the reboot.
        on "$h" "sysctl -qw net.ipv4.tcp_wmem='4096 65536 67108864' net.ipv4.tcp_rmem='4096 131072 67108864' \
                net.core.rmem_max=67108864 net.core.wmem_max=67108864 net.core.netdev_max_backlog=5000;
            echo \"\$(hostname): \$(uname -r); \$(ethtool -i $NIC | sed -n 's/^\(driver\|version\): //p' | tr '\n' ' ')\";
            ethtool -l $NIC | sed -n '/Current/,\$p' | grep -i combined"
        # The loaded module must be the one just built: the mainline driver
        # has no zero-copy, and every zero-copy row would measure copy mode.
        v="$(on "$h" 'cat /sys/module/ena/version 2>/dev/null')" || v=""
        [[ "$v" == "$ENA_VER"* ]] || die "$h runs ENA '${v:-none}' after the reboot, not $ENA_VER"
    done
}

# Mode table: name -> "binary driver ifname xdp_mode shards mtu queues env"
# (ifname "none": a missing interface, so the xdp driver runs the same
# sharded loop on the kernel socket; "-": not set).
mode_spec() {
    case "$1" in
        k) echo "yipd xdp none generic 1 1500 1 -" ;;         # kernel socket, same loop, 1 queue
        g) echo "yipd xdp nic generic 1 1500 1 -" ;;          # generic attach, copy
        nc) echo "yipd xdp nic native 1 1500 1 YIP_XDP_BIND=copy" ;; # native attach, copy
        zc) echo "yipd xdp nic native 1 1500 1 -" ;;          # native attach, zero-copy
        zn) echo "yipd-nonw xdp nic native 1 1500 1 -" ;;     # zero-copy, need-wakeup off
        mg) echo "yipd-main xdp nic generic 1 1500 1 -" ;;    # base: generic, copy
        mz) echo "yipd-main xdp nic native 1 1500 1 -" ;;     # base: native, zero-copy
        j) echo "yipd xdp nic native 1 9001 1 -" ;;           # native at MTU 9001
        mj) echo "yipd-main xdp nic native 1 9001 1 -" ;;     # base: native at MTU 9001
        e9) echo "yipd epoll - - - 9001 $DEFQ -" ;;           # driver=epoll, host defaults
        k9) echo "yipd xdp none generic 1 9001 $DEFQ -" ;;    # kernel socket, host defaults
        *)
            echo "unknown mode $1" >&2
            return 1
            ;;
    esac
}

# conf <mode> <peer pub> <peer ep> <peer pq> <priv> <pub>; xdp_ifname=@NIC@
# is filled in on the host.
conf() {
    local bin driver ifn xmode shards mtu q env
    read -r bin driver ifn xmode shards mtu q env <<<"$(mode_spec "$1")"
    [ "$ifn" = nic ] && ifn=@NIC@
    [ "$ifn" = none ] && ifn=yipnone0
    printf '%s\n' "local_private=$5" "local_public=$6" "listen=0.0.0.0:$PORT" \
        "device=yb-yip" "device_kind=tun" "mtu=1380" "driver=$driver" \
        "control_socket=/run/yb.sock"
    [ "$ifn" = - ] || echo "xdp_ifname=$ifn"
    [ "$xmode" = - ] || echo "xdp_mode=$xmode"
    [ "$shards" = - ] || echo "shards=$shards"
    printf '%s\n' "[peer]" "public_key=$2" "endpoint=$3:$PORT" "pq_public_key=$4"
}

k() { sed -n "s/^$1=//p" <<<"$2"; }

start_mode() {
    local mode="$1" ka kb bin driver ifn xmode shards mtu q env
    read -r bin driver ifn xmode shards mtu q env <<<"$(mode_spec "$mode")"
    [ "$env" = - ] && env=""
    A "test -x /usr/local/bin/$bin" || die "mode $mode needs /usr/local/bin/$bin on A (see bins)"
    B "test -x /usr/local/bin/$bin" || die "mode $mode needs /usr/local/bin/$bin on B (see bins)"
    for side in A B; do
        $side "pkill -x yipd; pkill -x yipd-main; pkill -x yipd-nonw; pkill -x iperf3; sleep 0.5;
            nic=$NIC;
            cur=\$(ethtool -l \$nic | sed -n '/Current/,\$p' | awk '/Combined/{print \$2}');
            [ \"\$cur\" = $q ] || { ethtool -L \$nic combined $q; sleep 3; };
            [ \"\$(cat /sys/class/net/\$nic/mtu)\" = $mtu ] || { ip link set \$nic mtu $mtu; sleep 2; }"
    done
    ka="$(A yipd --genkey)"
    kb="$(B yipd --genkey)"
    conf "$mode" "$(k public "$kb")" "$HOST_B" "$(k pq_public "$kb")" "$(k private "$ka")" "$(k public "$ka")" |
        A "sed \"s/@NIC@/$NIC/\" > /etc/yb.conf"
    conf "$mode" "$(k public "$ka")" "$HOST_A" "$(k pq_public "$ka")" "$(k private "$kb")" "$(k public "$kb")" |
        B "sed \"s/@NIC@/$NIC/\" > /etc/yb.conf"
    for side in A B; do
        local addr=10.77.0.1
        [ $side = B ] && addr=10.77.0.2
        $side "rm -f /run/yb.sock;
            (env $env YIP_XDP_DEBUG=1 setsid /usr/local/bin/$bin /etc/yb.conf >/var/log/yb.log 2>&1 </dev/null &);
            for i in \$(seq 1 50); do ip link show yb-yip >/dev/null 2>&1 && break; sleep 0.2; done;
            ip addr add $addr/24 dev yb-yip; ip link set yb-yip up"
    done
    for _ in $(seq 1 20); do A "ping -c1 -W1 10.77.0.2" >/dev/null 2>&1 && break; done
    # Warm up the next hop (the first datagrams go on the kernel socket).
    A "ping -c 5 -i 0.2 -W1 10.77.0.2" >/dev/null 2>&1 || true
}

stop_mode() {
    for side in A B; do $side "pkill -x yipd; pkill -x yipd-main; pkill -x yipd-nonw; pkill -x iperf3; true"; done
    sleep 1
}

# iperf <args...>: "Mbit/s-received yipd-cpu%" (yipd's CPU time on A over the
# run, as a % of one core).
iperf() {
    B "pkill -x iperf3; (setsid iperf3 -s -1 -B 10.77.0.2 >/dev/null 2>&1 </dev/null &)"
    sleep 0.7
    A "p=\$(pgrep -x yipd || pgrep -x yipd-main || pgrep -x yipd-nonw); y0=\$(awk '{print \$14+\$15}' /proc/\$p/stat);
       iperf3 -c 10.77.0.2 -O 2 -t $SECS $* -J > /tmp/ip.json 2>/dev/null; y1=\$(awk '{print \$14+\$15}' /proc/\$p/stat);
       python3 -c '
import json,sys
hz=100.0; secs=float(sys.argv[2])+2
try:
    e=json.load(open(\"/tmp/ip.json\"))[\"end\"]
    r=e.get(\"sum_received\") or e.get(\"sum\") or {}
    print(\"%.0f %.1f\" % (r.get(\"bits_per_second\",0)/1e6, 100.0*int(sys.argv[1])/hz/secs))
except Exception: print(\"nan nan\")
' \$((y1 - y0)) $SECS"
}

throttled() { B "ethtool -S $NIC | awk '/bw_in_allowance_exceeded/{print \$2}'"; }

bench() {
    load_env
    check_modes
    mkdir -p "$OUT"
    local csv="$OUT/bench.csv" rep mode x1 x4 u t0 t1
    [ -f "$csv" ] || echo "rep,mode,test,mbps,yipd_cpu" >"$csv"
    for rep in $(seq 1 "$REPEATS"); do
        for mode in $MODES; do
            start_mode "$mode"
            A "grep -m1 'yipd: .*driver=' /var/log/yb.log" >"$OUT/startup-$mode-a.txt" || true
            B "grep -m1 'yipd: .*driver=' /var/log/yb.log" >"$OUT/startup-$mode-b.txt" || true
            case "$mode" in
                zc | zn | mz)
                    grep -q 'sockets bound in zero-copy mode' "$OUT/startup-$mode-a.txt" &&
                        grep -q 'sockets bound in zero-copy mode' "$OUT/startup-$mode-b.txt" ||
                        die "rep $rep $mode: a startup line does not say zero-copy (see $OUT/startup-$mode-*.txt); not recording it"
                    ;;
            esac
            echo "$rep $mode A: $(A 'cut -d" " -f1-3 /proc/loadavg') B: $(B 'cut -d" " -f1-3 /proc/loadavg')" >>"$OUT/load.txt"
            t0="$(throttled)"
            x1="$(iperf -P 1)"
            x4="$(iperf -P 4)"
            u="$(iperf -u -b 0 -l 1300)"
            A "yipctl xdp status -c /run/yb.sock --json" >"$OUT/xdp-$mode-$rep-a.json" 2>/dev/null || true
            B "yipctl xdp status -c /run/yb.sock --json" >"$OUT/xdp-$mode-$rep-b.json" 2>/dev/null || true
            t1="$(throttled)"
            # Non-zero: B ran out of network burst credits; the round is void.
            echo "$rep $mode B bw_in_allowance_exceeded +$((t1 - t0))" >>"$OUT/throttle.txt"
            log "rep $rep $mode: tcp1 $x1 tcp4 $x4 udp $u Mbit/s (B throttled +$((t1 - t0)))"
            printf '%s\n' "$rep,$mode,tcp1,${x1// /,}" "$rep,$mode,tcp4,${x4// /,}" "$rep,$mode,udp,${u// /,}" >>"$csv"
            stop_mode
        done
    done
}

# Profile each mode under TCP x4: A's shard thread, and A and B system-wide.
profile() {
    load_env
    check_modes
    mkdir -p "$OUT/perf"
    for mode in $MODES; do
        start_mode "$mode"
        B "pkill -x iperf3; (setsid iperf3 -s -1 -B 10.77.0.2 >/dev/null 2>&1 </dev/null &)"
        sleep 0.7
        A "(setsid iperf3 -c 10.77.0.2 -t 30 -P 4 >/tmp/ipp.txt 2>&1 </dev/null &)"
        sleep 6
        A "pid=\$(pgrep -x yipd || pgrep -x yipd-main || pgrep -x yipd-nonw); tid=\$(ps -T -p \$pid -o spid=,comm= | awk '/shard-0|yipd-shard/{print \$1; exit}'); [ -n \"\$tid\" ] || tid=\$pid;
           echo shard tid \$tid; cat /proc/loadavg;
           perf record -q -F 999 -g -t \$tid -o /root/perf-$mode-shard.data -- sleep 12 >/dev/null 2>&1 &
           perf record -q -F 999 -g -a -o /root/perf-$mode-all.data -- sleep 12 >/dev/null 2>&1; wait" >"$OUT/perf/$mode-info.txt" 2>&1
        B "cat /proc/loadavg; perf record -q -F 999 -g -a -o /root/perf-$mode-b.data -- sleep 10 >/dev/null 2>&1" >>"$OUT/perf/$mode-info.txt" 2>&1
        sleep 14
        A "tail -4 /tmp/ipp.txt" >>"$OUT/perf/$mode-info.txt"
        for f in shard all; do
            A "perf report -i /root/perf-$mode-$f.data --no-children --stdio --sort sym --percent-limit 0.5 2>/dev/null | grep -v '^#' | grep -v '^$' | grep '%' | head -45" >"$OUT/perf/$mode-$f.txt"
        done
        B "perf report -i /root/perf-$mode-b.data --no-children --stdio --sort sym --percent-limit 0.5 2>/dev/null | grep -v '^#' | grep -v '^$' | grep '%' | head -45" >"$OUT/perf/$mode-b.txt"
        stop_mode
    done
}

# Median (range) per mode and test, in the PR's layout.
table() {
    local dir="$OUT"
    # Without OUT, the newest results directory.
    if [ -z "$OUT_GIVEN" ]; then
        dir="$(find "$WORK" -mindepth 2 -maxdepth 2 -name bench.csv -printf '%h\n' | sort | tail -1)"
        [ -n "$dir" ] || die "no bench.csv under $WORK"
    fi
    python3 - "$dir/bench.csv" <<'EOF'
import csv, statistics, sys
rows = {}
for r in csv.DictReader(open(sys.argv[1])):
    rows.setdefault((r["mode"], r["test"]), []).append(r)
modes = list(dict.fromkeys(m for m, _ in rows))
def cell(m, t, key="mbps"):
    v = sorted(float(r[key]) for r in rows.get((m, t), []) if r[key] != "nan")
    return f"{statistics.median(v):.0f} ({v[0]:.0f}-{v[-1]:.0f})" if v else "-"
print("| mode | TCP x1 | TCP x4 | UDP | yipd CPU on the sender, TCP x4 |")
print("|---|---|---|---|---|")
for m in modes:
    v = [float(r["yipd_cpu"]) for r in rows.get((m, "tcp4"), []) if r["yipd_cpu"] != "nan"]
    cpu = f"{statistics.median(v):.1f}%" if v else "-"
    print(f"| {m} | {cell(m, 'tcp1')} | {cell(m, 'tcp4')} | {cell(m, 'udp')} | {cpu} |")
EOF
}

all() {
    IN_ALL=1
    preflight
    trap down EXIT
    trap 'down; exit 130' INT TERM HUP
    up
    prep
    driver
    bins
    bench
    table | tee "$OUT/table.md"
}

check_config
case "${1:-}" in
    up | prep | driver | bins | bench | profile | table | down | all) "$1" ;;
    *)
        echo "usage: $0 up|prep|driver|bins|bench|profile|table|down|all" >&2
        exit 2
        ;;
esac
