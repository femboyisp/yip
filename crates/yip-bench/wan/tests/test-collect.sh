#!/usr/bin/env bash
# collect.sh must print only what the run's CSV holds: no rows for tunnels the
# run did not measure, no hand-entered numbers, no host IPs.
set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

RUN="$TMP/results/20990101T000000Z"
mkdir -p "$RUN"
cat > "$RUN/wan.csv" <<'EOF'
ts,host_pair,commit,tunnel,profile,param,metric,value,conditions
2099-01-01T00:00:01Z,192.0.2.1->198.51.100.2,abc1234,yip,tcp_throughput,streams=1,mbit_s,111.1,clean
2099-01-01T00:00:02Z,192.0.2.1->198.51.100.2,abc1234,yip,loss_goodput,injected=5pct,mbit_s,22.2,netem_5pct
2099-01-01T00:00:02Z,192.0.2.1->198.51.100.2,abc1234,yip,loss_effective,injected=5pct,pct,0,netem_5pct
2099-01-01T00:00:03Z,192.0.2.1->198.51.100.2,abc1234,wireguard,tcp_throughput,streams=1,mbit_s,333.3,clean
2099-01-01T00:00:04Z,192.0.2.1->198.51.100.2,abc1234,wireguard,loss_goodput,injected=5pct,mbit_s,0.9,netem_5pct
2099-01-01T00:00:04Z,192.0.2.1->198.51.100.2,abc1234,wireguard,loss_effective,injected=5pct,pct,5,netem_5pct
EOF
printf '# R\n<!-- WAN-BENCHMARK-START -->\nold\n<!-- WAN-BENCHMARK-END -->\n' > "$TMP/RESULTS.md"
printf '# X\n<!-- BENCHMARK-TABLE-START -->\nold\n<!-- BENCHMARK-TABLE-END -->\n' > "$TMP/README.md"

# Two tunnels without a 0% step: not a complete run, so ALLOW_PARTIAL=1 (the
# completeness check has its own tests in test-wan-harness.sh).
ALLOW_PARTIAL=1 SKIP_REMOTE=1 SKIP_GRAPHS=1 HOST_A_LABEL="Test A" HOST_B_LABEL="Test B" \
OUT="$TMP/RESULTS.md" README="$TMP/README.md" SNIPPET="$TMP/snippet.md" \
HISTORY="$TMP/history.csv" SUMMARY="$TMP/summary.csv" \
    bash "$SUITE_DIR/collect.sh" "$RUN/wan.csv" >/dev/null 2>&1

fail() { echo "FAIL: $*"; exit 1; }
for f in "$TMP/RESULTS.md" "$TMP/README.md" "$TMP/history.csv" "$TMP/summary.csv" "$RUN/wan.csv"; do
    for absent in AmneziaWG amneziawg Tailscale tailscale NetBird netbird Nebula nebula \
                  ZeroTier zerotier n2n OpenZiti openziti WireGuard-Go wireguard-go OpenVPN openvpn \
                  192.0.2.1 198.51.100.2 t3.small 6.12.63 312.9 410.3; do
        grep -q -- "$absent" "$f" && fail "$f contains '$absent'"
    done
done
grep -q '111.1' "$TMP/README.md" || fail "README snippet missing the measured yip value"
grep -q '333.3' "$TMP/RESULTS.md" || fail "RESULTS.md missing the measured WireGuard value"
grep -q 'not recorded' "$TMP/RESULTS.md" || fail "unset setup facts should print 'not recorded'"
grep -q 'Test A->Test B' "$TMP/history.csv" || fail "history.csv should carry the host labels"
grep -q 'old' "$TMP/README.md" && fail "README markers not replaced"
echo "collect.sh: only measured data published"
