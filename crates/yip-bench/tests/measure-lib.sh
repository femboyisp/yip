#!/usr/bin/env bash
# measure-lib.sh — Shared measurement helpers for the netns benchmark scripts
# (iperf comparison, driver matrix, SCP and chaos sweeps).
#
# Source after contenders-lib.sh. Ping uses PING_COUNT and PING_INTERVAL.
# SCP callers set TMPDIR_TEST and SSH_PORT. iperf callers set SCRIPT_DIR
# to the parser directory and IPERF_STREAMS when omitting [streams].
# TCP_CC, IPERF_DURATION, IPERF_TIMEOUT and IPERF_CONNECT_MS are optional.
# UDP callers supply UDP_RATE, UDP_LEN, sample_cpu_start, sample_cpu_end
# and calc_cpu_efficiency.
#
#   measure_ping  <ns> <dst>                          -> "<loss%> <avg_rtt_ms>"
#   measure_iperf <ns_srv> <srv_ip> <ns_cli> [streams] -> "<mbps> <retx_loss%>"
#   measure_iperf_udp <ns_srv> <srv_ip> <ns_cli>       -> "<mbps> <loss%> <cpu%> <efficiency>"
#   measure_iperf_protocol <ns_srv> <srv_ip> <ns_cli> <tcp|udp> <streams>
#       returns the same fields on success and exits nonzero on failure.
#   gen_ssh_keys                                       (host + client keys in $TMPDIR_TEST)
#   start_sshd    <ns> <pidfile> <logfile>             (listens on $SSH_PORT)
#   stop_sshd     <pidfile>
#   scp_copy      <ns_cli> <srv_ip> <src> <dest> <timeout_s>  -> exit status of scp

# ── helper: ping a tunnel IP from a netns; echo "<loss%> <avg_rtt_ms>" ─────────
PING_COUNT="${PING_COUNT:-50}"
if [ -n "${PING_INTERVAL:-}" ]; then
    PING_INTERVAL="$PING_INTERVAL"
elif [ "$PING_COUNT" -ge 1000 ] 2>/dev/null; then
    PING_INTERVAL="0.005"
else
    PING_INTERVAL="0.1"
fi

measure_ping() {
    local ns="$1" dst="$2" ping_cmd out loss rttline rtt
    if [ -z "$dst" ]; then
        echo "N/A N/A"
        return
    fi
    if [[ "$dst" == *:* ]]; then
        ping_cmd="ping -6"
    else
        ping_cmd="ping"
    fi
    out="$(ip netns exec "$ns" $ping_cmd -c "$PING_COUNT" -i "$PING_INTERVAL" -W 1 "$dst" 2>&1 || true)"
    loss="$(echo "$out" | sed -nE 's/.* ([0-9.]+)% packet loss.*/\1/p' | head -1 || true)"
    [ -z "$loss" ] && loss="100"
    rttline="$(echo "$out" | grep -oP '(rtt|round-trip) min/avg/max/(mdev|stddev) = [0-9./]+ ms' || true)"
    if [ -n "$rttline" ]; then
        rtt="$(echo "$rttline" | cut -d= -f2 | tr '/' ' ' | awk '{print $2}' || true)"
    else
        rtt="N/A"
    fi
    echo "$loss $rtt"
}
measure_ping_v6() { measure_ping "$@"; }

# Give each attempt its own listener. A network namespace does not isolate
# process IDs. Check the actual listener owner and reap only our child, even
# on failed readiness checks, timeouts and interrupts.
iperf_attempt() (
    local ns_srv="$1" srv_ip="$2" ns_cli="$3" protocol="$4" streams="$5"
    local family=-4 srv_pid attempt report parsed cpu_pct mbps loss ready=false
    local -a options
    [[ "$srv_ip" == *:* ]] && family=-6
    if [[ "$protocol" == tcp ]]; then
        options=(-C "${TCP_CC:-cubic}" -P "$streams")
    else
        options=(-u -b "$UDP_RATE" -l "$UDP_LEN")
    fi

    ip netns exec "$ns_srv" iperf3 -s -1 -B "$srv_ip" "$family" >/dev/null 2>&1 &
    srv_pid=$!
    trap '
        # A successful one-shot server may already have exited.
        if jobs -pr | grep -Fxq "$srv_pid"; then
            kill -KILL "$srv_pid" 2>/dev/null || true
        fi
        wait "$srv_pid" 2>/dev/null || true
    ' EXIT
    trap 'exit 1' HUP INT TERM
    for attempt in {1..40}; do
        jobs -pr | grep -Fxq "$srv_pid" || break
        if ip netns exec "$ns_srv" ss -Hltnp 'sport = :5201' 2>/dev/null | grep -Fq "pid=$srv_pid,"; then
            ready=true
            break
        fi
        sleep 0.05
    done
    if [[ "$ready" != true ]]; then
        echo "[error] no owned iperf3 listener in $ns_srv" >&2
        return 1
    fi

    if [[ "$protocol" == udp ]]; then sample_cpu_start; fi
    report="$(timeout -k 2 "${IPERF_TIMEOUT:-45}" ip netns exec "$ns_cli" \
        iperf3 -c "$srv_ip" "$family" "${options[@]}" --connect-timeout "${IPERF_CONNECT_MS:-20000}" \
        -t "${IPERF_DURATION:-8}" -J)" || return 1
    if [[ "$protocol" == tcp ]]; then
        python3 "$SCRIPT_DIR/iperf_tcp.py" "${TCP_CC:-cubic}" <<< "$report"
    else
        read -r cpu_pct _ <<< "$(sample_cpu_end)"
        parsed="$(python3 "$SCRIPT_DIR/iperf_udp.py" <<< "$report")" || return 1
        read -r mbps loss <<< "$parsed"
        echo "$mbps $loss $cpu_pct $(calc_cpu_efficiency "$cpu_pct" "$mbps")"
    fi
)

measure_iperf_protocol() {
    local attempt
    [[ -n "$2" ]] || return 1
    for attempt in 1 2 3; do
        if (( attempt > 1 )); then sleep 0.5; fi
        if iperf_attempt "$@"; then return 0; fi
    done
    return 1
}

measure_iperf() {
    measure_iperf_protocol "$1" "$2" "$3" tcp "${4:-$IPERF_STREAMS}" || echo "N/A N/A"
}

measure_iperf_udp() {
    measure_iperf_protocol "$1" "$2" "$3" udp 1 || echo "N/A N/A N/A N/A"
}

# ── Helper: sshd lifecycle ────────────────────────────────────────────────────
gen_ssh_keys() {
    echo "[ssh] generating host and client keys"
    ssh-keygen -t ed25519 -f "$TMPDIR_TEST/host" -N '' -q
    ssh-keygen -t ed25519 -f "$TMPDIR_TEST/client" -N '' -q
    cat "$TMPDIR_TEST/client.pub" > "$TMPDIR_TEST/authkeys"
    chmod 600 "$TMPDIR_TEST/authkeys" "$TMPDIR_TEST/host"
}

start_sshd() {
    local ns="$1"
    local pidfile="$2"
    local logfile="$3"
    rm -f "$pidfile"
    mkdir -p /run/sshd && chmod 0755 /run/sshd
    local rc=0
    ip netns exec "$ns" /usr/sbin/sshd -p "$SSH_PORT" -h "$TMPDIR_TEST/host" \
        -o "PidFile=$pidfile" \
        -o "AuthorizedKeysFile=$TMPDIR_TEST/authkeys" \
        -o "UsePAM=no" \
        -o "PasswordAuthentication=no" \
        -o "StrictModes=no" \
        -o "PermitRootLogin=yes" \
        -E "$logfile" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "[error] sshd failed to start in netns $ns (exit $rc)" >&2
        [ -s "$logfile" ] && cat "$logfile" >&2
        return "$rc"
    fi
    local wait=0
    while [ ! -f "$pidfile" ] && [ "$wait" -lt 50 ]; do
        sleep 0.1
        wait=$((wait + 1))
    done
    if [ ! -f "$pidfile" ]; then
        echo "[error] sshd failed to create pidfile within 5s" >&2
        return 1
    fi
}

stop_sshd() {
    local pidfile="$1"
    if [ -f "$pidfile" ]; then
        local pid
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [ -n "$pid" ]; then
            pkill -P "$pid" 2>/dev/null || true
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 10); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.05
            done
            kill -9 "$pid" 2>/dev/null || true
            pkill -9 -P "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    fi
}

# Copy <src> from netns <ns_cli> to root@<srv_ip>:<dest> over the tunnel, using
# the keys gen_ssh_keys made and the sshd start_sshd runs.
scp_copy() {
    local ns_cli="$1" srv_ip="$2" src="$3" dest="$4" timeout_s="$5"
    ip netns exec "$ns_cli" timeout "$timeout_s" scp -q -P "$SSH_PORT" \
        -i "$TMPDIR_TEST/client" \
        -o BatchMode=yes \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 \
        "$src" "root@${srv_ip}:${dest}"
}
