# TUN planning and feedback

The threaded pipeline now plans at most four batches of up to 64 packets
before it checks worker results, feedback and timers. The available TUN
slots and retransmission rules are unchanged. This sets a bound on the
number of packets ahead of the next check. A busy machine can still take
arbitrarily long to process a batch.

## Repeated empty drains

The ordered stage asks for packets held past a reorder deadline on every
pass. Those packets become available in the peer manager only during its
timer pass. After one drain following a timer pass, subsequent checks can
return without visiting every peer again.

[Raw results](empty-drain.tsv) show elapsed nanoseconds per repeated
empty call after the first drain. The baseline has the same four-batch
limit and the old peer scan. The medians cover five timed loops on one
Linux host. The loop includes black-box barriers and excludes handshakes,
timer processing and the first drain after each timer pass.

| Established peers | Calls per loop | Full scan (ns) | Check flag (ns) |
|---:|---:|---:|---:|
| 8 | 250,000 | 50 | 5 |
| 512 | 3,906 | 7,081 | 7 |
| 2,000 | 1,000 | 40,836 | 7 |
| 5,000 | 400 | 91,055 | 7 |

To reproduce the full scan, start with the four-batch change and use
`bin/yipd/src/peer_manager/mod.rs` from 8893d83. Use the complete change
for the flag measurement. In both cases, take the setup code from
`bin/yipd/examples/mesh_scale.rs` at 8893d83 through `build_mesh`.
Replace everything below that function with the code below in a temporary
copy called `bin/yipd/examples/mesh_drain.rs`, then run
`cargo run --release -p yipd --example mesh_drain` on each revision.
The measurements here used `rustc -O` directly against the release
libraries built by Cargo, with the same setup code and loop.

```rust
fn main() {
    use std::hint::black_box;
    let mut out = Vec::new();
    println!("peers\titerations\tround\tns_per_call");
    for peers in [8, 512, 2000, 5000] {
        let mut mesh = build_mesh(peers, 1, false);
        assert_eq!(mesh.established, peers);
        let iterations = 2_000_000 / peers;
        for round in 0..6 {
            mesh.hub.tick(1_000 + round * 10);
            mesh.hub.drain_tun(&mut out);
            assert!(out.is_empty());
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(&mut mesh.hub).drain_tun(black_box(&mut out));
            }
            let elapsed = start.elapsed().as_nanos();
            assert!(out.is_empty());
            if round > 0 {
                let mean_ns = elapsed / u128::try_from(iterations).unwrap();
                println!("{peers}\t{iterations}\t{round}\t{mean_ns}");
            }
        }
    }
}
```

## UDP at a target of 2 Gbit/s

Each row combines three runs with 2,499,996 datagrams in total. The rates
(Mbit/s), ping and CPU values are medians. Missing datagrams and TUN drops
are totals. The baseline is main at `8893d83`. The bounded build includes
both the four-batch limit and the peer scan change.

| IP | Loss | Build | Offered | Delivered | Wire | Ping ms | CPU % | Missing | Sender TUN drops |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 4 | 0% | main | 1,977.66 | 1,788.81 | 2,008.82 | 58.46 | 359.93 | 151,054 | 149,431 |
| 4 | 0% | bounded | 1,968.54 | 1,863.55 | 2,053.24 | 61.53 | 353.35 | 212,216 | 206,316 |
| 4 | 10% | main | 1,973.52 | 1,535.59 | 2,038.51 | 57.59 | 370.37 | 491,345 | 279,790 |
| 4 | 10% | bounded | 1,935.87 | 1,538.39 | 1,945.37 | 50.58 | 360.56 | 563,413 | 356,230 |
| 6 | 0% | main | 1,992.32 | 1,935.26 | 2,196.82 | 62.69 | 358.68 | 77,743 | 77,773 |
| 6 | 0% | bounded | 1,993.35 | 1,930.42 | 2,225.96 | 39.25 | 364.54 | 45,025 | 45,038 |
| 6 | 10% | main | 1,990.14 | 1,670.74 | 2,172.20 | 49.69 | 384.35 | 331,501 | 98,002 |
| 6 | 10% | bounded | 1,983.56 | 1,750.98 | 2,262.33 | 38.49 | 380.60 | 302,311 | 65,218 |

The bounded build delivered more throughput in seven of twelve pairs.
The results vary too much to establish a throughput improvement. While
IPv6 lost fewer datagrams overall, IPv4 lost more in both scenarios.
At 10% loss on IPv4 with seed 57013, the measured offered rate fell from
1,973.52 to 1,815.77 Mbit/s and delivery fell from 1,710.48 to 1,126.03 Mbit/s.
Sender TUN drops increased from 27,646 to 255,723. Both builds still
need work to handle sustained sender pressure.

All 24 runs passed the forward and reverse netem checks. Neither build
delivered corrupt or duplicate datagrams. Every endpoint interface drop
observed in these trials was a transmit drop at the sender's `yip0`.
A packet dropped there never reaches the tunnel's repair logic. On IPv4,
the receiver also reported 1,686 UDP receive errors on clean main,
43 on main at 10% loss (both seed 57012) and 5,993 on the clean bounded
build (seed 57013). These counters include tunnel traffic and cannot be
subtracted directly from missing application datagrams.

## UDP trial setup

Each trial ran on a single Linux host with two endpoint namespaces and a
netem wire. Both daemons used one shard, the threaded pipeline with one
worker, and the default RS codec. Both IP layers used the same family.
Each direction had 5 ms of delay, no capacity limit and the indicated
random loss. Two UDP flows each targeted 1 Gbit/s of 1,200-byte datagrams
over four seconds. The receiver counted intact unique datagrams including
late arrivals. `wire_mbps` counts forward traffic before simulated loss,
including tunnel overhead and repairs. `cpu_pct` sums CPU time of both
daemon processes during the send interval, where 100% equals one core.
An ICMP probe targets 100 Hz through the tunnel. The measured send count
appears in `ping_tx` and can fall short of that rate under load.

The [raw rows](udp.tsv) add the build identifier, exit code and
`yip0` drop counts from the runner's `udp-link` diagnostics. The counts
include the concurrent ICMP traffic. `sender_link_drop` also counts the
other non-loopback devices in the sender namespace. Both builds predate
RLC and RLNC counters. The runner emits `0,0` in `rlc_rlnc_sent` when
the fields are absent. Those values provide no evidence of codec activity.

Use the [probe and namespace scripts](https://github.com/femboyisp/yip/tree/a48627df7c8dbd9478d11e6e590c507fcaa16989/crates/yip-bench/results/491/rate)
from a48627d in a separate checkout for both daemons.
Build each daemon using `cargo build --release --locked -p yipd --bin yipd`.
From the harness checkout, set `MAIN` and `BOUNDED` to their absolute
paths. The local probe was built with `socket2` 0.5.10 using the same
source as the workspace example.

```bash
cargo build --release --locked -p yip-bench --example udp_goodput
export RATE=2000 FLOWS=2 SECONDS_PER_TRIAL=4 DELAY_MS=5 WIRE_MBIT=0
export YIP_SHARDS=1 YIP_EXTRA_CONFIG='pipeline=on\npipeline_workers=1'
export YIP_UDP_GAPS=1
runner=crates/yip-bench/results/491/rate/run.sh
bash "$runner" --header
for seed in 57011 57012 57013; do
    for ip in 4 6; do
        for loss in 0 10; do
            pair=("$MAIN" "$BOUNDED")
            if (((seed - 57011 + (ip == 6) + (loss == 10)) % 2)); then
                pair=("$BOUNDED" "$MAIN")
            fi
            for daemon in "${pair[@]}"; do
                FAMILY=$ip YIP_OUTER_FAMILY=$ip SEED=$seed SCENARIO=$loss \
                    bash "$runner" yip "$daemon" target/release/examples/udp_goodput
            done
        done
    done
done
```

The host used an AMD Ryzen 5 7640U, Linux 6.18.66_1 and rustc 1.100.1.
The measured release binaries had the following SHA-256 digests.

```text
a4d9e07604e24951fad96048dcf57fe1dbe9c65bce4434c6a512c7b92a49e5a8  main
cb1c26ab6662029f835adfa3c54825756e567d59d96bbad005b7f3a2d58108d5  bounded
8b89e507fd1d6fc843ea8c46f14b7b6aceee50267deaf4011e2848983218d55f  udp-goodput
```
