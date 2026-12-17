#!/usr/bin/env bash
# warmup-lib.sh — Shared tunnel warm-up for the netns benchmark scripts.
#
# Functions only: sourcing it sets no options and no variables, so any script
# can source it at any point.
#
#   warm_tunnel <label> <netns> <dst> [log...]
#
# Pings <dst> from <netns> one packet at a time until one is answered. Under
# netem loss a handshake packet or a ping can be lost, so a fixed few pings
# sometimes all fail through a working tunnel. Returns 0 at the first answer.
# After the last try it prints what failed and every named log that exists,
# then returns 1; the caller decides whether that ends the run.
#
# Everything goes to stderr: some callers run inside $(...).
#
# Optional, per call or from the environment:
#   WARMUP_TRIES=20      pings before giving up
#   WARMUP_WAIT=1        seconds to wait for each answer (raise for long paths)
#   WARMUP_INTERVAL=1    seconds between tries

warm_tunnel() {
    local label="$1" ns="$2" dst="$3"
    shift 3
    local tries="${WARMUP_TRIES:-20}" wait_s="${WARMUP_WAIT:-1}" interval="${WARMUP_INTERVAL:-1}"
    local try log
    local -a cmd=(ping)
    [[ "$dst" != *:* ]] || cmd+=(-6)

    for ((try = 1; try <= tries; try++)); do
        if ip netns exec "$ns" "${cmd[@]}" -c 1 -W "$wait_s" "$dst" >/dev/null 2>&1; then
            return 0
        fi
        [ "$try" -eq "$tries" ] || sleep "$interval"
    done

    echo "[error] $label: tunnel did not answer a ping within $tries tries ($ns -> $dst)" >&2
    for log in "$@"; do
        [ -f "$log" ] || continue
        echo "=== $log ===" >&2
        cat "$log" >&2 || true
    done
    return 1
}
