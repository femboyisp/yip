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
# Phases (run one at a time, or `all` = up prep driver bins bench profile
# table down):
#   up       two hosts via aws-up.sh (A: AWS_REGION_A, the sender; B: AWS_REGION_B)
#   prep     packages, TCP buffers, perf
#   driver   amzn-drivers ENA via DKMS, then reboot
#   bins     copy the yipd binaries to both hosts
#   bench    REPEATS interleaved rounds over MODES; results in $OUT
#   profile  perf of each mode in MODES under TCP x4, into $OUT/perf
#   table    medians and ranges from $OUT/bench.csv (default: the newest),
#            leaving out void rounds (B throttled: bw_in_allowance_exceeded
#            grew during the round) and saying how many there were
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
# Where the results go:
#   $OUT (default $RESULTS/<UTC time>, under results/af-xdp-ec2/, meant to be
#   committed): bench.csv, and per round every iperf3 JSON
#   (iperf-<mode>-<rep>-<test>.json), both yipd logs
#   (yipd-<mode>-<rep>-<a|b>.log), both startup lines
#   (startup-<mode>-<rep>-<a|b>.txt) and `yipctl xdp status` (xdp-...json).
#   These copies pass through `sanitize`: IP and MAC addresses, keys, EC2 host
#   names and ids, and anything that looks like journal or kernel log text
#   are taken out.
#   $WORK (default results/.af-xdp-ec2/, ignored by git): the SSH key, the
#   session, known_hosts, and the unsanitized originals under raw/.
#
# `all` checks the tools, the binaries and every mode in MODES before it
# starts an instance, and refuses a mode whose binary is not given (drop it
# from MODES instead). A failed step on either host stops the run, and so
# does anything that would record a row under the wrong setup: the ENA build
# is checked after the reboot; each round reads back the NIC's queue count
# and MTU, and checks both startup lines for the text its mode must print
# (expect_startup); a test with no throughput in its JSON (iperf3 failed, or
# `nan`) stops the run before its row is written.
#
# Every instance costs money while it runs: `all` and `up` tear down on exit
# or interrupt; after any other phase run `down` and check that it reports 0
# in both regions.
set -euo pipefail

WAN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK:-$WAN/results/.af-xdp-ec2}"
mkdir -p "$WORK"
export SESSION_FILE="$WORK/session.json" ENV_FILE="$WORK/wan.env" KEY_FILE="$WORK/key"
# The instances power off, and so terminate, this many minutes after `up`
# (aws-up.sh's --max-lifetime-min); `driver` sets it again after its reboot.
LIFETIME_MIN="${WAN_MAX_LIFETIME_MIN:-400}"
DEADLINE_FILE="$WORK/poweroff-deadline"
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
RESULTS="${RESULTS:-$WAN/results/af-xdp-ec2}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_GIVEN="${OUT:+1}"
OUT="${OUT:-$RESULTS/$STAMP}"
# The unsanitized originals of what goes into OUT.
RAW="${RAW:-$WORK/raw/$(basename "$OUT")}"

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

# sanitize: stdin to stdout without what must not be committed: IPv4/IPv6
# and MAC addresses, base64 keys and long hex strings, EC2 host names and
# resource ids, iperf3's cookie, and lines that look like journal, syslog or
# kernel log output (dropped whole).
sanitize() {
    python3 -c '
import ipaddress, re, sys
JOURNAL = re.compile(
    r"^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d |\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S* )\S+ \S+?(?:\[\d+\])?: "
    r"|^\[\s*\d+\.\d+\] |^-- (?:Logs|Journal|No entries)")
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
# An address may end a sentence ("from 192.0.2.1.") or carry a prefix
# length or port; only a further digit or word character rules it out.
V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?:[0-9A-Fa-f]|::)(?![\w]|:[0-9A-Fa-f])")
def addr(m):
    t = m.group(0)
    try:
        ipaddress.ip_address(t)
    except ValueError:
        # "2001:db8::" before a "/32" is still an address.
        try:
            ipaddress.ip_address(t + "0" if t.endswith("::") else t)
        except ValueError:
            return t
    return "<ip>"
SUBS = [
    (re.compile(r"\bip-\d+-\d+-\d+-\d+(?:\.[\w.-]+)?"), "<host>"),
    (re.compile(r"\b[\w.-]+\.(?:compute|ec2)(?:-\d)?\.(?:amazonaws\.com|internal)\b"), "<host>"),
    (re.compile(r"\b(?:i|sg|ami|vpc|subnet|eni|vol|key)-[0-9a-f]{8,17}\b"), "<aws-id>"),
    (re.compile(r"\"cookie\":\s*\"[^\"]*\""), "\"cookie\": \"<cookie>\""),
    (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), "<key>"),
    (re.compile(r"\b[0-9A-Fa-f]{32,}\b"), "<hex>"),
]
for line in sys.stdin:
    if JOURNAL.search(line):
        continue
    line = MAC.sub("<mac>", line)
    line = V4.sub(addr, line)
    line = V6.sub(addr, line)
    for pat, rep in SUBS:
        line = pat.sub(rep, line)
    sys.stdout.write(line)
'
}

# keep <name>: stdin into $RAW/<name> as is and into $OUT/<name> sanitized.
keep() {
    mkdir -p "$RAW" "$OUT"
    cat >"$RAW/$1"
    sanitize <"$RAW/$1" >"$OUT/$1"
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

# no_live_pair: stop if a session file says a pair is up. aws-up.sh refuses
# then, and `up` would take that for its own failure and tear the live pair
# down; so this runs before anything that can call `down`.
no_live_pair() {
    [ ! -f "$SESSION_FILE" ] || die "$SESSION_FILE exists: a pair is up; run '$0 down' first, or use the phases one by one"
}

up() {
    no_live_pair
    # Torn down if interrupted or if aws-up.sh fails partway.
    trap 'down; exit 130' INT TERM HUP
    echo $(($(date +%s) + LIFETIME_MIN * 60)) >"$DEADLINE_FILE"
    bash "$WAN/aws-up.sh" --instance-type "$TYPE" --ssh-user root \
        --ami-a "$AMI_A" --ami-b "$AMI_B" --key-file "$KEY_FILE" \
        --max-lifetime-min "$LIFETIME_MIN" \
        --session-file "$SESSION_FILE" --env-file "$ENV_FILE" || {
        down
        die "aws-up.sh failed"
    }
    # Under `all`, its own traps stay.
    [ -n "${IN_ALL:-}" ] || trap - INT TERM HUP
}

# down: aws-down.sh, then count what is left in both regions. Returns
# non-zero if aws-down.sh failed (it then keeps the session file) or any
# yip-wan-bench instance is left, or the count could not be read.
DOWN_DONE=""
down() {
    [ -z "$DOWN_DONE" ] || return "${DOWN_RC:-0}"
    DOWN_DONE=1
    DOWN_RC=0
    if [ -f "$SESSION_FILE" ]; then
        bash "$WAN/aws-down.sh" --session-file "$SESSION_FILE" || {
            log "aws-down.sh failed; $SESSION_FILE kept"
            DOWN_RC=1
        }
    fi
    local r n
    for r in "$AWS_REGION_A" "$AWS_REGION_B"; do
        n="$(aws ec2 describe-instances --region "$r" \
            --filters Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down \
            Name=tag:Project,Values=yip-wan-bench \
            --query 'length(Reservations[].Instances[])' --output text)" || n="?"
        echo "$r: $n yip-wan-bench instances left"
        [ "$n" = 0 ] || DOWN_RC=1
    done
    return "$DOWN_RC"
}

# The remote half of `prep`: packages, TCP buffers, and a line naming the
# kernel and the NIC's driver. Any failed step fails the whole command.
prep_cmd() {
    echo "set -e; export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null;
            apt-get -qq install -y iperf3 dkms build-essential git ethtool python3 \"linux-headers-\$(uname -r)\" \
                \"linux-tools-\$(uname -r)\" linux-tools-common >/dev/null 2>&1;
            # Ubuntu's 4 MiB tcp_wmem caps one TCP stream below the tunnel's
            # rate at 55 ms RTT, which would hide the differences.
            sysctl -qw net.ipv4.tcp_wmem='4096 65536 67108864' net.ipv4.tcp_rmem='4096 131072 67108864' \
                net.core.rmem_max=67108864 net.core.wmem_max=67108864 net.core.netdev_max_backlog=5000;
            echo \"\$(hostname): \$(uname -r) \$(ethtool -i $NIC | sed -n 's/^\(driver\|version\): //p' | tr '\n' ' ')\""
}

prep() {
    load_env
    local pids=() cmd
    cmd="$(prep_cmd)"
    for h in "$HOST_A" "$HOST_B"; do
        on "$h" "$cmd" &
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
        rearm_poweroff "$h"
    done
}

# rearm_poweroff <host>: the timed power-off aws-up.sh set at first boot is
# gone after a reboot; set it again for what is left of the lifetime counted
# from `up`, and read it back.
rearm_poweroff() {
    local h="$1" deadline left
    deadline="$(cat "$DEADLINE_FILE" 2>/dev/null)" || deadline=""
    if [[ ! "$deadline" =~ ^[0-9]+$ ]]; then
        log "no power-off deadline in $DEADLINE_FILE: $h gets the full ${LIFETIME_MIN} min"
        deadline=$(($(date +%s) + LIFETIME_MIN * 60))
    fi
    left=$(((deadline - $(date +%s) + 59) / 60))
    ((left >= 1)) || left=1
    on "$h" "systemctl stop yb-max-lifetime.timer 2>/dev/null; systemctl reset-failed yb-max-lifetime.timer yb-max-lifetime.service 2>/dev/null;
        systemd-run --unit=yb-max-lifetime --on-active=${left}min systemctl poweroff >/dev/null" ||
        die "$h: could not set the power-off timer again after the reboot"
    [ "$(on "$h" 'systemctl is-active yb-max-lifetime.timer' 2>/dev/null)" = active ] ||
        die "$h: the power-off timer is not active after the reboot"
    log "$h: powers off in ${left} min"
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

# conf <mode> <peer pub> <peer ep> <peer pq> <priv> <pub> <pq seed>;
# xdp_ifname=@NIC@
# is filled in on the host.
conf() {
    local bin driver ifn xmode shards mtu q env
    read -r bin driver ifn xmode shards mtu q env <<<"$(mode_spec "$1")"
    [ "$ifn" = nic ] && ifn=@NIC@
    [ "$ifn" = none ] && ifn=yipnone0
    printf '%s\n' "local_private=$5" "local_public=$6" "listen=0.0.0.0:$PORT" \
        "device=yb-yip" "device_kind=tun" "mtu=1380" "driver=$driver" \
        "control_socket=/run/yb.sock"
    [ -z "$7" ] || echo "local_pq_seed=$7"
    [ "$ifn" = - ] || echo "xdp_ifname=$ifn"
    [ "$xmode" = - ] || echo "xdp_mode=$xmode"
    [ "$shards" = - ] || echo "shards=$shards"
    printf '%s\n' "[peer]" "public_key=$2" "endpoint=$3:$PORT" "pq_public_key=$4"
}

k() { sed -n "s/^$1=//p" <<<"$2"; }

# expect_startup <mode>: what both hosts' startup lines must contain for a
# round to count, one fixed string per line; "-" for driver=epoll, which
# prints no driver=xdp line (and must not). The base (yipd-main) prints a
# shorter line without the bind features; these strings match both.
expect_startup() {
    case "$1" in
        k | k9) printf '%s\n' "AF_XDP setup on yipnone0 failed" "tunnel traffic uses the kernel UDP socket" ;;
        g | mg) printf '%s\n' "sockets bound in copy mode" "XDP program attached in generic mode" ;;
        nc) printf '%s\n' "sockets bound in copy mode" "XDP program attached in native mode" ;;
        zc | zn | mz) printf '%s\n' "sockets bound in zero-copy mode" "XDP program attached in native mode" ;;
        # ENA has no zero-copy at MTU 9001: native copy, frags-aware program.
        j) printf '%s\n' "sockets bound in copy mode" "XDP program attached in native mode (frags-aware" ;;
        # The base could not attach natively at MTU 9001 and ran the same
        # loop on the kernel socket (#545).
        mj) printf '%s\n' "failed" "tunnel traffic uses the kernel UDP socket" ;;
        e9) echo - ;;
        *) return 1 ;;
    esac
}

# check_startup <mode> <file...>: each file (a host's startup line) has
# everything expect_startup asks for, or the run stops.
check_startup() {
    local mode="$1" pats f p
    shift
    pats="$(expect_startup "$mode")" || die "unknown mode '$mode'"
    for f in "$@"; do
        if [ "$pats" = - ]; then
            ! grep -q 'driver=xdp' "$f" || die "$mode: $f has a driver=xdp line, expected none; not recording it"
            continue
        fi
        [ -s "$f" ] || die "$mode: no startup line in $f; not recording it"
        while IFS= read -r p; do
            grep -qF -- "$p" "$f" || die "$mode: the startup line in $f lacks '$p'; not recording it"
        done <<<"$pats"
    done
}

# link_ok <A|B> <queues> <mtu>: read back the NIC's combined queue count and
# MTU on that host, or stop the run.
link_ok() {
    local got
    got="$($1 "nic=$NIC; echo \"\$(ethtool -l \$nic | sed -n '/Current/,\$p' | awk '/Combined/{print \$2}') \$(cat /sys/class/net/\$nic/mtu)\"")" || got="?"
    [ "$got" = "$2 $3" ] || die "host $1: the NIC has queues and MTU '$got', not '$2 $3'; not recording it"
}

# start_mode <mode> <tag>: set the NIC up for the mode, start yipd on both
# hosts, check the startup lines (kept as startup-<tag>-<a|b>.txt) and that
# the tunnel carries a ping.
start_mode() {
    local mode="$1" tag="$2" ka kb bin driver ifn xmode shards mtu q env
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
        link_ok "$side" "$q" "$mtu"
    done
    ka="$(A yipd --genkey)"
    kb="$(B yipd --genkey)"
    conf "$mode" "$(k public "$kb")" "$HOST_B" "$(k pq_public "$kb")" "$(k private "$ka")" "$(k public "$ka")" "$(k local_pq_seed "$ka")" |
        A "sed \"s/@NIC@/$NIC/\" > /etc/yb.conf"
    conf "$mode" "$(k public "$ka")" "$HOST_A" "$(k pq_public "$ka")" "$(k private "$kb")" "$(k public "$kb")" "$(k local_pq_seed "$kb")" |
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
    A "ping -c 1 -W 2 10.77.0.2" >/dev/null 2>&1 || die "$tag: the tunnel carries no ping"
    A "grep -m1 'driver=xdp (xdp_mode=' /var/log/yb.log || true" | keep "startup-$tag-a.txt"
    B "grep -m1 'driver=xdp (xdp_mode=' /var/log/yb.log || true" | keep "startup-$tag-b.txt"
    check_startup "$mode" "$RAW/startup-$tag-a.txt" "$RAW/startup-$tag-b.txt"
}

stop_mode() {
    for side in A B; do $side "pkill -x yipd; pkill -x yipd-main; pkill -x yipd-nonw; pkill -x iperf3; true"; done
    sleep 1
}

# iperf_result <json> <yipd CPU ticks>: "Mbit/s-received yipd-cpu%" (yipd's
# CPU time on A over the run, as a % of one core), or a message and non-zero
# for a test with no usable result (iperf3's error, no JSON, a throughput of
# 0 or nan, or ticks that are not a number).
iperf_result() {
    python3 - "$1" "$2" "$SECS" <<'EOF'
import json, math, sys
path, ticks, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
try:
    ticks = int(ticks)
    doc = json.load(open(path))
except (ValueError, OSError) as e:
    sys.exit(f"no result: {e}")
if doc.get("error"):
    sys.exit(f"iperf3: {doc['error']}")
end = doc.get("end") or {}
r = end.get("sum_received") or end.get("sum") or {}
bps = r.get("bits_per_second")
if not isinstance(bps, (int, float)) or not math.isfinite(bps) or bps <= 0:
    sys.exit(f"no throughput in the JSON: {bps!r}")
# -O 2: the omitted first 2 s count towards yipd's CPU time too.
print(f"{bps / 1e6:.0f} {100.0 * ticks / 100.0 / (secs + 2):.1f}")
EOF
}

# iperf <mode> <rep> <test> <args...>: one iperf3 run from A to B; its JSON
# is kept as iperf-<mode>-<rep>-<test>.json. Prints iperf_result's line, or
# stops the run.
iperf() {
    local mode="$1" rep="$2" test="$3" name ticks res
    shift 3
    name="iperf-$mode-$rep-$test.json"
    B "pkill -x iperf3; (setsid iperf3 -s -1 -B 10.77.0.2 >/dev/null 2>&1 </dev/null &)"
    sleep 0.7
    ticks="$(A "set -e; p=\$(pgrep -x yipd || pgrep -x yipd-main || pgrep -x yipd-nonw); y0=\$(awk '{print \$14+\$15}' /proc/\$p/stat);
       iperf3 -c 10.77.0.2 -O 2 -t $SECS $* -J > /tmp/ip.json 2>/dev/null || true; y1=\$(awk '{print \$14+\$15}' /proc/\$p/stat);
       echo \$((y1 - y0))")" || die "rep $rep $mode $test: yipd is not running on A"
    A "cat /tmp/ip.json" | keep "$name"
    res="$(iperf_result "$RAW/$name" "$ticks")" || die "rep $rep $mode $test: see $OUT/$name; not recording it"
    echo "$res"
}

throttled() { B "ethtool -S $NIC | awk '/bw_in_allowance_exceeded/{print \$2}'"; }

# 1 when B's bw_in_allowance_exceeded grew from $1 to $2 (the round is void),
# else 0. An unreadable counter (empty) counts as void: it cannot be ruled out.
void_round() {
    [[ "$1" =~ ^[0-9]+$ && "$2" =~ ^[0-9]+$ ]] || {
        echo 1
        return
    }
    if (($2 > $1)); then echo 1; else echo 0; fi
}

bench() {
    load_env
    check_modes
    mkdir -p "$OUT"
    local csv="$OUT/bench.csv" rep mode x1 x4 u t0 t1 void
    [ -f "$csv" ] || echo "rep,mode,test,mbps,yipd_cpu,void" >"$csv"
    for rep in $(seq 1 "$REPEATS"); do
        for mode in $MODES; do
            start_mode "$mode" "$mode-$rep"
            echo "$rep $mode A: $(A 'cut -d" " -f1-3 /proc/loadavg') B: $(B 'cut -d" " -f1-3 /proc/loadavg')" >>"$OUT/load.txt"
            t0="$(throttled)"
            x1="$(iperf "$mode" "$rep" tcp1 -P 1)"
            x4="$(iperf "$mode" "$rep" tcp4 -P 4)"
            u="$(iperf "$mode" "$rep" udp -u -b 0 -l 1300)"
            { A "yipctl xdp status -c /run/yb.sock --json" 2>/dev/null || true; } | keep "xdp-$mode-$rep-a.json"
            { B "yipctl xdp status -c /run/yb.sock --json" 2>/dev/null || true; } | keep "xdp-$mode-$rep-b.json"
            A "cat /var/log/yb.log" | keep "yipd-$mode-$rep-a.log"
            B "cat /var/log/yb.log" | keep "yipd-$mode-$rep-b.log"
            t1="$(throttled)"
            # Non-zero: B ran out of network burst credits; the round is void.
            echo "$rep $mode B bw_in_allowance_exceeded +$((t1 - t0))" >>"$OUT/throttle.txt"
            log "rep $rep $mode: tcp1 $x1 tcp4 $x4 udp $u Mbit/s (B throttled +$((t1 - t0)))"
            void="$(void_round "$t0" "$t1")"
            printf '%s\n' "$rep,$mode,tcp1,${x1// /,},$void" "$rep,$mode,tcp4,${x4// /,},$void" \
                "$rep,$mode,udp,${u// /,},$void" >>"$csv"
            stop_mode
        done
    done
}

# Profile each mode under TCP x4: A's shard thread, and A and B system-wide.
profile() {
    load_env
    check_modes
    mkdir -p "$OUT/perf" "$RAW/perf"
    for mode in $MODES; do
        start_mode "$mode" "$mode-profile"
        B "pkill -x iperf3; (setsid iperf3 -s -1 -B 10.77.0.2 >/dev/null 2>&1 </dev/null &)"
        sleep 0.7
        A "(setsid iperf3 -c 10.77.0.2 -t 30 -P 4 >/tmp/ipp.txt 2>&1 </dev/null &)"
        sleep 6
        A "pid=\$(pgrep -x yipd || pgrep -x yipd-main || pgrep -x yipd-nonw); tid=\$(ps -T -p \$pid -o spid=,comm= | awk '/shard-0|yipd-shard/{print \$1; exit}'); [ -n \"\$tid\" ] || tid=\$pid;
           echo shard tid \$tid; cat /proc/loadavg;
           perf record -q -F 999 -g -t \$tid -o /root/perf-$mode-shard.data -- sleep 12 >/dev/null 2>&1 &
           perf record -q -F 999 -g -a -o /root/perf-$mode-all.data -- sleep 12 >/dev/null 2>&1; wait" >"$RAW/perf/$mode-info.txt" 2>&1
        B "cat /proc/loadavg; perf record -q -F 999 -g -a -o /root/perf-$mode-b.data -- sleep 10 >/dev/null 2>&1" >>"$RAW/perf/$mode-info.txt" 2>&1
        sleep 14
        A "tail -4 /tmp/ipp.txt" >>"$RAW/perf/$mode-info.txt"
        for f in shard all; do
            A "perf report -i /root/perf-$mode-$f.data --no-children --stdio --sort sym --percent-limit 0.5 2>/dev/null | grep -v '^#' | grep -v '^$' | grep '%' | head -45" >"$RAW/perf/$mode-$f.txt"
        done
        B "perf report -i /root/perf-$mode-b.data --no-children --stdio --sort sym --percent-limit 0.5 2>/dev/null | grep -v '^#' | grep -v '^$' | grep '%' | head -45" >"$RAW/perf/$mode-b.txt"
        for f in info shard all b; do sanitize <"$RAW/perf/$mode-$f.txt" >"$OUT/perf/$mode-$f.txt"; done
        stop_mode
    done
}

# Median (range) per mode and test, in the PR's layout.
table() {
    local dir="$OUT"
    # Without OUT, the newest results directory.
    if [ -z "$OUT_GIVEN" ]; then
        dir="$(find "$RESULTS" -mindepth 2 -maxdepth 2 -name bench.csv -printf '%h\n' 2>/dev/null | sort | tail -1)"
        [ -n "$dir" ] || die "no bench.csv under $RESULTS"
    fi
    python3 - "$dir/bench.csv" <<'EOF'
import csv, statistics, sys
rows = {}
void = {}
for r in csv.DictReader(open(sys.argv[1])):
    # Void rounds (B throttled) stay out of the medians; older files have no
    # void column.
    if r.get("void") == "1":
        void.setdefault(r["mode"], set()).add(r["rep"])
        rows.setdefault((r["mode"], r["test"]), [])
        continue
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
if void:
    print()
    print("Void rounds left out (B throttled): " + ", ".join(
        f"{m} {len(v)}" for m, v in void.items()))
EOF
}

all() {
    IN_ALL=1
    no_live_pair
    preflight
    trap 'down || exit 1' EXIT
    trap 'down; exit 130' INT TERM HUP
    up
    prep
    driver
    bins
    bench
    profile
    table | tee "$OUT/table.md"
}

# Sourced (by tests/test-af-xdp-ec2.sh): define the functions only.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    check_config
    case "${1:-}" in
        up | prep | driver | bins | bench | profile | table | down | all) "$1" ;;
        *)
            echo "usage: $0 up|prep|driver|bins|bench|profile|table|down|all" >&2
            exit 2
            ;;
    esac
fi
