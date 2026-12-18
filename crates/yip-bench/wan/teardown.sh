#!/usr/bin/env bash
# Stop every tunnel contenders.sh can start, the iperf3 server and any netem
# qdisc, on both hosts. Leaves installed packages in place. Best effort.
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# shellcheck source=contenders.sh
. "$SUITE_DIR/contenders.sh"
set +e

log "stopping all tunnels on both hosts"
for t in "${TUNNELS[@]}"; do down_tunnel "$t"; done
for h in Aq Bq; do
    "$h" "systemctl stop yipbench-iperf 2>/dev/null
          eg=\$(ip route get 1.1.1.1 | grep -oE 'dev [a-z0-9]+' | awk '{print \$2}' | head -1)
          tc qdisc del dev \$eg root 2>/dev/null; true" >/dev/null 2>&1
done
log "bare path: $(Aq "ping -c 5 -i 0.2 -W 2 $HOST_B | tail -1")"
log "teardown complete"
