#!/usr/bin/env bash
# Stop every tunnel contenders.sh can start and the iperf3 server, and remove
# the loss set-up (loss-lib.sh: ingress filter, ifb, netem; receive offloads
# put back as they were, from the record each host keeps) and any root qdisc
# left on the egress, on both hosts. Leaves installed packages in place.
# Exits 1 unless both hosts are confirmed clean (no ifb, no ingress qdisc,
# offloads as recorded, no netem anywhere).
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# shellcheck source=contenders.sh
. "$SUITE_DIR/contenders.sh"
# shellcheck source=loss-lib.sh
. "$SUITE_DIR/loss-lib.sh"
set +e

rc=0
log "stopping all tunnels on both hosts"
for t in "${TUNNELS[@]}"; do down_tunnel "$t"; done
for h in A B; do
    "${h}q" "systemctl stop yipbench-iperf 2>/dev/null
          eg=\$(ip route get 1.1.1.1 | grep -oE 'dev [a-z0-9]+' | awk '{print \$2}' | head -1)
          tc qdisc del dev \$eg root 2>/dev/null; true" >/dev/null 2>&1
    wl_teardown "$h" || rc=1
    left="$("${h}q" "tc qdisc show | grep -c netem; echo checked")"
    if ! grep -q '^checked$' <<<"$left"; then
        warn "host $h: could not check for netem"; rc=1
    elif [ "$(head -1 <<<"$left")" != 0 ]; then
        warn "host $h: a netem qdisc is still there"; rc=1
    fi
done
log "bare path: $(Aq "ping -c 5 -i 0.2 -W 2 $HOST_B | tail -1" | sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<addr>/g')"
if [ "$rc" = 0 ]; then log "teardown complete, both hosts confirmed clean"; else warn "teardown NOT confirmed (see above)"; fi
exit "$rc"
