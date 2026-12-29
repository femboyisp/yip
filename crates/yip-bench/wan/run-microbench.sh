#!/usr/bin/env bash
# Criterion microbenchmarks (crates/yip-bench/benches) on host A, so their
# tables name a real machine. Writes crates/yip-bench/results/microbench/<host
# instance type>/<bench>.txt (criterion's time/thrpt lines) and host.txt.
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
set +e
INSTANCE="$(A "curl -fsS -m 2 -H \"X-aws-ec2-metadata-token: \$(curl -fsS -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')\" http://169.254.169.254/latest/meta-data/instance-type" 2>/dev/null || echo unknown)"
COMMIT="$(cd "$REPO_ROOT" && git rev-parse --short "${YIP_COMMIT:-HEAD}")"
MB_DIR="$REPO_ROOT/crates/yip-bench/results/microbench/$INSTANCE"
mkdir -p "$MB_DIR"
printf 'instance=%s\ncpu=%s\ncommit=%s\ndate=%s\n' "$INSTANCE" "$(A "lscpu | sed -n 's/^Model name: *//p'")" "$COMMIT" "$(date -u +%Y-%m-%d)" > "$MB_DIR/host.txt"
for bench in ${BENCHES:-hotpath rs_simd_bench fec_reassemble rlnc_bench pq_kem}; do
    log "cargo bench --bench $bench on host A ($INSTANCE)"
    A "export HOME=/root; . /root/.cargo/env; cd /root/yipbench-src && cargo bench -p yip-bench --bench $bench -- --noplot 2>&1" \
        | grep -E '^\S.*|time:|thrpt:' | grep -vE '^(Compiling|Finished|Running|Benchmarking|Gnuplot|Warning)' > "$MB_DIR/$bench.txt" \
        || warn "bench $bench produced no output"
done
log "microbenchmarks -> $MB_DIR"
