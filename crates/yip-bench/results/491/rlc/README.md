# RLC on consecutive Default windows

The [hybrid mode](../../../../../docs/02-configuration.md#using-rs-rlc-and-rlnc-in-one-tunnel)
shares the existing repair budget across three codecs. The mixed-session
test sends 12 originals and exactly 12 repairs of the same length as
those originals. Four RLC repairs, three RLNC repairs and five RS copies
recover all four dropped originals. The test checks which codec actually
delivers each lost packet.

The [RLC implementation](../../../../yip-transport/src/rlc.rs) uses the
dense GF(256) algorithm of [RFC 8681](https://www.rfc-editor.org/rfc/rfc8681.html#section-3.6).
The [wire description](../../../../../docs/03-architecture.md#sliding-repairs-with-rlc-and-rlnc)
covers yip-specific framing, compatibility and shared decoding.

## Delivery under packet loss

The [UDP trials](udp.tsv) use separate Linux namespaces, 5 ms of delay
on the sending wire and 12,000 packets of 600 bytes per cell. The rates
are 9.6 and 19.2 Mbit/s of application data. The table counts missing packets.
All 12 wire checks passed. These trials do not measure multi-gigabit capacity.

| Packets/s | Configured random loss | Seed | RS | Prior hybrid | Hybrid with RLC |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2,000 | 5% | 57001 | 35 | 0 | 0 |
| 2,000 | 10% | 57002 | 123 | 6 | 5 |
| 4,000 | 5% | 57002 | 32 | 0 | 0 |
| 4,000 | 10% | 57001 | 122 | 0 | 0 |
| **Missing out of 48,000** | | | **312** | **6** | **5** |

The RLC-enabled pair sent 43,352 RLC repairs and 4,602 RLNC repairs,
recovering 3,184 and 410 packets respectively. The prior hybrid sent
47,948 RLNC repairs and recovered 3,571 packets. The single-packet
difference in final delivery is too small to rank the hybrids. Both
spent close to one extra packet per original on this workload.

## Capped TCP

Each median is from three 10-second CUBIC transfers with four streams
and netem seeds 57011 and 57012. All 30 directional checks passed.
Throughput is in Mbit/s. The final columns count sliding repairs in
the new hybrid. These counters cover all traffic in each cell, including
packets accompanying the bulk TCP transfer.

| Profile | [RS](final-rs.json) | [Prior hybrid](final-previous.json) | [Hybrid with RLC](final-hybrid.json) | vs RS | vs prior | RLC sent | RLNC sent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rate-50mbit | 37.8 | 38.0 | 37.9 | +0.3% | -0.3% | 58 | 789 |
| lte | 28.0 | 24.5 | 27.4 | -2.1% | +11.8% | 165 | 1116 |
| starlink | 68.2 | 67.6 | 66.0 | -3.2% | -2.4% | 186 | 1262 |
| wifi-lossy | 12.9 | 13.3 | 13.4 | +3.9% | +0.8% | 61 | 187 |
| metro-congested | 5.6 | 5.8 | 5.4 | -3.6% | -6.9% | 95 | 245 |

Hybrid did not meet #570’s no-regression criterion. Its medians were
lower than RS on LTE, Starlink and congested metro. Retry and TCP timing
can vary between processes even with fixed netem seeds. These runs used
CPUs 3–5 on a shared Ryzen 5 7640U. Builds and other tests ran concurrently.
TCP ran in order of new hybrid, previous hybrid, then RS. UDP order rotated.

## Compatibility and reproduction

The release build passed tunnel and rekey checks with both epoll and
io_uring. For each driver the peer combinations were new/new, both
orientations with the prior hybrid, new with an RLNC-only build and new
with the main RS baseline. Across ten rekey tests all 1,000 pings arrived
and 120 completed rotations were observed on the wire. The previous
hybrid ignores the new announcement and can count it as malformed.

The new hybrid and RS binaries were built at `a3c61e7` before syncing the
branch with main. The previous hybrid was built at `1fb8e0d`.

The [runner](../run.sh) takes the new binary and an optional copy of the
[previous build](https://github.com/femboyisp/yip/commit/1fb8e0d05acc4b726d56a30c43d959570340f32b).
With one argument it compares the current hybrid, RLNC and RS modes.
The second argument replaces the RLNC trial with the prior hybrid.
Run from the repository root on Linux, using CPUs available on your host.

```bash
cargo build --release --locked -p yipd --bin yipd
export OUT_DIR="$(mktemp -d)"
suite=crates/yip-bench/results/491
taskset -c 3-5 bash "$suite/run.sh" target/release/yipd /path/to/prior/yipd
python3 "$suite/../570/check.py" "$OUT_DIR" --series final --mode hybrid
```

To verify the committed results, replace `"$OUT_DIR"` with `"$suite/rlc"`.
The check exits with status 1 for the three lower medians.

| Measured release binary | SHA-256 |
| --- | --- |
| Prior hybrid | `7b49c3a6c19d730c087e5b89b123754482c8e903519081e23d4ae83fbfe0343e` |
| RS and hybrid with RLC | `9964ddd08edb43f3ecda5b4206b38c6d8f8adc61506fdc0e975a273d3b8a0483` |
