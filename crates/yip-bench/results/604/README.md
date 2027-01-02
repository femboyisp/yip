# Idle hub peers after their first packet (#604)

The original two-second sample on `c4a4542` showed 399 KiB of additional RSS
per peer. Of 4,017 idle datagrams, 4,002 were `HandshakeInit` (type 0).
See [the diagnostic run](diagnostic-2000-plain.txt) with `MESH_SIZES=1`.
The harness drops all but 16 spokes after setup, so most rekeys get no reply.
The hub used to keep retrying them. A longer sample also captures periodic
MTU probes and NAT keepalives.

## Mesh comparison

The [before](before-2000-plain.txt) and [after](after-2000-plain.txt) runs use
the same updated `mesh_scale` example. Before uses the daemon and transport
at `c4a4542`. After includes both #604 and #522. The example samples RSS
after each phase settles, including allocator overhead and the live spokes.
Growth is the difference of those readings per established peer. Tick time
and outbound datagrams cover the next 50 simulated seconds after traffic
stops and the hub settles. All 16 live spokes delivered their first packet
when traffic resumed in every run.

| Build and peers | RSS growth (KiB/peer) | Tick (ns/peer) | Datagrams/s/peer |
|---|---:|---:|---:|
| [Before, 2,000 plain](before-2000-plain.txt) | 414.4 | 650.3 | 1.220 |
| [After, 2,000 plain](after-2000-plain.txt) | 13.8 | 10.6 | 0.040 |
| [Before, 2,000 obfuscated](before-2000-obf.txt) | 411.1 | 1224.1 | 1.230 |
| [After, 2,000 obfuscated](after-2000-obf.txt) | 16.6 | 13.3 | 0.045 |
| [After, 5,000 plain](after-5000-plain.txt) | 13.3 | 24.2 | 0.040 |
| [After, 5,000 obfuscated](after-5000-obf.txt) | 13.1 | 30.7 | 0.045 |

Each row is one run on a shared Linux host. Tick times depend on host load.
The check covers the hub receiving one packet per previously idle spoke.
Concurrent incomplete FEC objects can still grow the reassembly table.

Run from the repository root. For the baseline, copy the new example into
a checkout of `c4a4542`. Its budget failures are expected. Add `--obf` for
obfuscated mode and use `--peers 5000` for the larger mesh.

```sh
cargo build --locked --release -p yipd --bin yipd --example mesh_scale
YIP_REKEY_INTERVAL_MS=30000 taskset -c 2 target/release/examples/mesh_scale \
  --peers 2000 --live 16 --packets 10000 --max-ratio 1.5 \
  --max-kib-per-peer 256 --max-idle-growth-kib-per-peer 48 \
  --max-tick-ns-per-peer 50 --min-handshake-ratio 0.5 \
  --max-idle-egress-per-peer 0.05 --gate
```

## Returning after a rekey timeout

The [outage check](outage.txt) used two daemons on a 1,492-byte IPv6 veth
pair with a 1,392-byte tunnel MTU, one shard and `YIP_REKEY_INTERVAL_MS=15000`.
Three seconds after the initial pings, both endpoints dropped all outgoing
traffic with `tc netem loss 100%` for 135 seconds. Each pair of nftables
output counters shows handshake Inits (first UDP payload byte zero) and
all tunnel datagrams before netem.

The endpoints sent 28 and 40 Inits during the first 65 seconds. Neither
sent another in the next 70 seconds, including after the 90-second
handshake timeout. Each sent just two other datagrams in that period. Once the
link returned, the first full-size ping and all 30 reverse pings arrived.
Both Init counters advanced again.

## Resuming traffic under the #449 caps

The [chaos harness](../../tests/run-chaos-compare.sh) paused for four
seconds before each measured transfer, longer than the two-second feedback
window. Each cell reports the median of three 10-second CUBIC transfers
with four streams. The CPU samples include pauses. Run in a disposable
Linux network namespace with permission to create network namespaces.

```sh
CONTENDERS=yip PROFILES="rate-50mbit lte starlink wifi-lossy metro-congested" \
  STREAMS=4 REPEATS=3 IPERF_IDLE_SECONDS=4 IPERF_DURATION=10 \
  SCP_SIZE_MB=0 PING_COUNT=20 UL_ROUNDS=0 STRICT=1 OUTPUT_JSON=capped.json \
  bash crates/yip-bench/tests/run-chaos-compare.sh target/release/yipd
```

The [baseline](capped-before.json) used the same pause before the harness
recorded it in the JSON. The [intermediate run](capped-idle-only.json) had
the idle changes alone, before the adjustment for infrequent ticks during
MTU recovery. The [final run](capped-after.json) includes both fixes.
All profiles passed the harness checks. These samples show no consistent
slowdown. Three transfers per cell cannot rule out a small regression.

| Profile | Before (Mbit/s) | Intermediate (Mbit/s) | Final (Mbit/s) | Final vs before |
|---|---:|---:|---:|---:|
| rate-50mbit | 38.4 | 37.8 | 38.2 | -0.5% |
| lte | 25.9 | 25.9 | 26.8 | +3.5% |
| starlink | 65.3 | 64.9 | 66.3 | +1.5% |
| wifi-lossy | 13.2 | 13.8 | 13.4 | +1.5% |
| metro-congested | 5.6 | 5.7 | 5.5 | -1.8% |
