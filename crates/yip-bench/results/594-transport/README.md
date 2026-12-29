# PR #594 capped raw-UDP check

These two release runs compare [main at 8893d83](main.json) with the
[per-peer transport branch](pr594.json) for issue #449. They measure the
default raw-UDP data path. No peer selected QUIC or TLS.

Each profile used a fresh traffic shaper on both directions of the wire,
then a 12-packet ping and 10-second TCP CUBIC tests with one and four streams.
All ten netem checks passed in each run. The programs ran sequentially,
main first, on the same machine in private network namespaces. The host
also ran low-priority builds. Each run used its own netem seeds.
One pass per binary cannot establish a speedup or rule out regressions.

## TCP goodput in Mbit/s

| Profile | Streams | Main | PR #594 | Change |
|---|---:|---:|---:|---:|
| rate-50mbit | 1 | 33.2 | 39.1 | +17.8% |
| rate-50mbit | 4 | 38.1 | 37.4 | -1.8% |
| lte | 1 | 21.5 | 21.0 | -2.3% |
| lte | 4 | 25.3 | 26.7 | +5.5% |
| starlink | 1 | 47.1 | 45.9 | -2.5% |
| starlink | 4 | 70.5 | 73.8 | +4.7% |
| wifi-lossy | 1 | 13.1 | 12.2 | -6.9% |
| wifi-lossy | 4 | 13.3 | 13.2 | -0.8% |
| metro-congested | 1 | 5.9 | 5.8 | -1.7% |
| metro-congested | 4 | 5.2 | 5.1 | -1.9% |

## Reproduction

Build each revision with `cargo build --locked --release -p yipd --bin yipd`.
In a disposable environment with network namespaces and traffic control,
run the same command for each binary and give each output a distinct name.

```sh
CONTENDERS=yip PROFILES="rate-50mbit lte starlink wifi-lossy metro-congested" \
STREAMS="1 4" IPERF_DURATION=10 WARMUP_SECONDS=2 PING_COUNT=12 \
UL_ROUNDS=0 SCP_SIZE_MB=0 BERT_CHECK=0 TCP_CC=cubic OUTPUT_JSON="$name.json" \
bash crates/yip-bench/tests/run-chaos-compare.sh "$yipd_binary"
```

The PR build includes the merged data path. Later changes to the
direct-only relay guard and CLI help do not affect this fixture.

| Release binary | SHA-256 |
|---|---|
| Main | `a4d9e07604e24951fad96048dcf57fe1dbe9c65bce4434c6a512c7b92a49e5a8` |
| PR #594 | `f6c7f6ce653a17267218224bb63c53bd59456acabfd653380963f7c00ff76296` |
