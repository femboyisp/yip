#!/usr/bin/env bash
# Tests for check_measured.py: unmeasured tunnels (by ID or label) fail,
# empty tables fail instead of passing vacuously, measured tables pass.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$HERE/../check_measured.py"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
fail=0

setup() {
    rm -rf "$T/r"; mkdir -p "$T/r/crates/yip-bench/wan/results/20990101T000000Z"
    printf 'ts,host_pair,commit,tunnel,profile,param,metric,value,conditions\n' \
        > "$T/r/crates/yip-bench/wan/results/20990101T000000Z/wan.csv"
    printf '2099-01-01T00:00:00Z,Host A->Host B,abc1234,%s,tcp_throughput,streams=1,mbit_s,1,\n' yip wireguard \
        >> "$T/r/crates/yip-bench/wan/results/20990101T000000Z/wan.csv"
    printf '| tunnel | x |\n| :--- | --: |\n| `yip` | 1 |\n| `wireguard` | 1 |\n' \
        > "$T/r/crates/yip-bench/wan/results/readme-snippet.md"
    cp "$T/r/crates/yip-bench/wan/results/readme-snippet.md" "$T/r/README.md"
    printf '# results\n| yip Daemon (`yip0`) | 1 |\n' > "$T/r/crates/yip-bench/RESULTS.md"
}

expect() { # expect <pass|fail> <name>
    if python3 "$CHECK" --root "$T/r" >"$T/out" 2>&1; then got=pass; else got=fail; fi
    if [ "$got" = "$1" ]; then echo "ok: $2"; else echo "FAIL: $2 (expected $1, got $got)"; cat "$T/out"; fail=1; fi
}

setup; expect pass "measured tunnels only"
setup; printf '| Tailscale | 9 |\n' >> "$T/r/README.md"; expect fail "label of an unmeasured tunnel outside the markers"
setup; printf '| `wireguard-go` | 9 |\n' >> "$T/r/crates/yip-bench/wan/results/readme-snippet.md"; expect fail "CSV ID of an unmeasured tunnel"
setup; printf '| **WireGuard-Go** | 9 |\n' >> "$T/r/crates/yip-bench/RESULTS.md"; expect fail "unmeasured tunnel row in RESULTS.md"
setup; printf '| tunnel | x |\n| :--- | --: |\n| Tunnel One | 1 |\n' > "$T/r/crates/yip-bench/wan/results/readme-snippet.md"; expect fail "no recognised tunnel row (vacuous pass)"
setup; rm "$T/r/crates/yip-bench/wan/results/20990101T000000Z/wan.csv"; expect fail "no committed run"

[ "$fail" = 0 ] && echo "check_measured: all tests passed"
exit "$fail"
