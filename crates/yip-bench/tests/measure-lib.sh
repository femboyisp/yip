#!/usr/bin/env bash
# measure-lib.sh — Shared measurement helpers for the netns benchmark scripts
# (run-iperf-compare.sh, run-scp-compare.sh, run-chaos-compare.sh).
#
# Source it AFTER contenders-lib.sh. It defines functions only, plus the
# PING_COUNT / PING_INTERVAL defaults measure_ping reads; callers own
# TMPDIR_TEST, SSH_PORT, TCP_CC, IPERF_STREAMS and IPERF_DURATION.
#
#   measure_ping  <ns> <dst>                          -> "<loss%> <avg_rtt_ms>"
#   measure_iperf <ns_srv> <srv_ip> <ns_cli> [streams] -> "<mbps> <retx_loss%>"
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

# ── helper: iperf3 TCP Mbit/s; server in <ns_srv> bound to <srv_ip>, client in
#    <ns_cli> -> <srv_ip>.  echo "<mbps> <loss>" ───────────────────────────────
measure_iperf() {
    local ns_srv="$1" srv_ip="$2" ns_cli="$3" streams="${4:-$IPERF_STREAMS}" v6_flag="" srv_pid out mbps loss retransmits bytes
    local TCP_CC="${TCP_CC:-cubic}"
    if [ -z "$srv_ip" ]; then
        echo "N/A N/A"
        return
    fi
    if [[ "$srv_ip" == *:* ]]; then
        v6_flag="-6"
    fi

    for attempt in 1 2 3; do
        ip netns exec "$ns_srv" killall -9 iperf3 2>/dev/null || true
        ip netns exec "$ns_cli" killall -9 iperf3 2>/dev/null || true
        for _ in $(seq 1 20); do
            if ! ip netns exec "$ns_srv" ss -tlpn 2>/dev/null | grep -q ":5201 "; then
                break
            fi
            sleep 0.05
        done
        ip netns exec "$ns_srv" iperf3 -s -B "$srv_ip" $v6_flag >/dev/null 2>&1 &
        srv_pid=$!
        for _ in $(seq 1 40); do
            if ip netns exec "$ns_srv" ss -tlpn 2>/dev/null | grep -q ":5201 " && kill -0 "$srv_pid" 2>/dev/null; then
                break
            fi
            sleep 0.05
        done
        out="$(timeout 45 ip netns exec "$ns_cli" iperf3 -c "$srv_ip" $v6_flag -C "$TCP_CC" -P "$streams" --connect-timeout 20000 -t "${IPERF_DURATION:-8}" -J 2>/dev/null || true)"
        kill -9 "$srv_pid" 2>/dev/null || true
        wait "$srv_pid" 2>/dev/null || true
        ip netns exec "$ns_srv" killall -9 iperf3 2>/dev/null || true
        ip netns exec "$ns_cli" killall -9 iperf3 2>/dev/null || true

        if [ -n "$out" ]; then
            if command -v jq >/dev/null 2>&1; then
                mbps="$(echo "$out" | jq -r '.end.sum_received.bits_per_second // .end.sum_sent.bits_per_second // empty' 2>/dev/null || true)"
                retransmits="$(echo "$out" | jq -r '.end.sum_sent.retransmits // 0' 2>/dev/null || true)"
                bytes="$(echo "$out" | jq -r '.end.sum_sent.bytes // 0' 2>/dev/null || true)"
            else
                mbps="$(echo "$out" | grep -oP '"bits_per_second":\s*[0-9.]+' | tail -1 | grep -oP '[0-9.]+' || true)"
                retransmits="$(echo "$out" | grep -oP '"retransmits":\s*[0-9]+' | head -1 | grep -oP '[0-9]+' || true)"
                bytes="$(echo "$out" | grep -oP '"bytes":\s*[0-9]+' | head -1 | grep -oP '[0-9]+' || true)"
            fi
            if [ -n "$mbps" ] && [ "$mbps" != "null" ] && [ "$(awk "BEGIN {print ($mbps > 0)}")" = "1" ]; then
                mbps="$(awk "BEGIN {printf \"%.1f\", $mbps / 1000000}")"
                if [ -n "$retransmits" ] && [ "$retransmits" != "null" ] && [ -n "$bytes" ] && [ "$bytes" != "null" ]; then
                    loss="$(awk -v r="${retransmits:-0}" -v b="${bytes:-0}" 'BEGIN { segs = b / 1400.0; if (segs + r > 0) printf "%.1f", (r / (segs + r)) * 100.0; else printf "0.0" }')"
                else
                    loss="0.0"
                fi
                echo "$mbps $loss"
                return
            fi
        fi
        sleep 0.5
    done

    echo "0.0 100.0"
}
measure_iperf_v6() { measure_iperf "$@"; }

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
