# TUN planning and feedback

The threaded pipeline now plans at most four batches of up to 64 packets
before it checks worker results, feedback and timers. The available TUN
slots and retransmission rules are unchanged. This sets a bound on the
number of packets ahead of the next check. A busy machine can still take
arbitrarily long to process a batch.

## Waking a TUN reader that ran out of slots

The ordered stage returns completed slots after reserving two for feedback.
It now calls `unpark` once if it returned any slots in that pass. The reader
still spins briefly before parking for up to 500 µs. A notification that
arrives just before it parks also lets it resume.

This [local scheduling probe](slot-return.tsv) used a real pipeline TUN
reader on a nonblocking Unix datagram pair, with one slot and VNET headers
off. Each iteration queued one 1,200-byte datagram, slept for 50 µs and then
timed the interval from pushing the free slot until the driver observed
the output batch. It checked every sequence number and payload. Both arms
used the same executable and the same `park_timeout` fallback. Only the
notification differed. The production ring is much larger, and the probe
does not exercise encryption, UDP or a physical link. These times cannot
tell us how often a real tunnel exhausts the ring or how many drops it avoids.

Each process ran 600 iterations, alternating in groups of four (off, on,
on, off). Discarding the first 40 left 280 samples per arm per trial.
The table reports microseconds using the zero-based sorted sample index
`floor((n - 1) * percentile / 100)`. All 3,000 packets arrived intact and
in order. Times include scheduling delays on a shared host running builds.

| Trial | No wake p50 | Wake p50 | No wake p95 | Wake p95 |
|---:|---:|---:|---:|---:|
| 1 | 469.79 | 23.84 | 788.07 | 29.26 |
| 2 | 469.75 | 20.00 | 518.61 | 30.04 |
| 3 | 468.69 | 24.78 | 624.37 | 98.09 |
| 4 | 468.49 | 24.77 | 578.85 | 57.54 |
| 5 | 469.27 | 24.74 | 576.07 | 33.53 |

Measured on Linux 6.18.66_1, AMD Ryzen 5 7640U (12 logical CPUs), Rust
1.100.1, x86_64, no CPU pinning, on 2307627 plus this wakeup change.
The timing loop ran as a standalone Cargo release binary linking this
checkout's `yip-io`. Its SHA-256 was
`0ac619c8215dccb7e89ef2e48e9ce70b699983135c369b2c7b5ed3e3c1f5084b`.
It resolved libc 0.2.192, rustc-hash 2.1.5, crossbeam-utils 0.8.23,
socket2 0.5.10, io-uring 0.7.17, bitflags 2.13.2 and cfg-if 1.0.5.
The same loop is now a manual test. Run it from this checkout using the
workspace lockfile, which pins libc 0.2.191 and rustc-hash 2.1.3.
The TSV adds a trial number before each sample's three output columns.

```sh
for trial in 1 2 3 4 5; do
    cargo test --locked --release -p yip-io --lib tun_slot_return_latency \
        -- --ignored --nocapture > "slot-return-$trial.log" || exit 1
done
```

## Paired UDP trials with and without slot notifications

The [24 fresh trials](wake.tsv) isolate the notification in the final
pipeline implementation. Both arms use the four-batch limit. The
`park` control relies on the timeout and `wake` runs revision `734db3c`.
Both use the default RS codec and two UDP flows targeting 2 Gbit/s in
total over an uncapped link with 5 ms delay each way. Each row shows
median Mbit/s and total counters over three matched seeds, with 2,499,996
application packets sent per row.

| IP | Loss | Build | Offered | Delivered | Missing | Sender TUN drops | Receiver UDP errors |
|---|---:|---|---:|---:|---:|---:|---:|
| 4 | 0% | park | 1,988.33 | 1,983.11 | 7,727 | 7,728 | 0 |
| 4 | 0% | wake | 1,988.82 | 1,982.54 | 32,192 | 32,203 | 0 |
| 4 | 10% | park | 1,989.09 | 1,791.59 | 244,141 | 0 | 0 |
| 4 | 10% | wake | 1,992.97 | 1,793.70 | 244,190 | 0 | 0 |
| 6 | 0% | park | 1,979.31 | 1,830.40 | 177,338 | 177,396 | 0 |
| 6 | 0% | wake | 1,989.51 | 1,866.17 | 111,853 | 110,521 | 1,375 |
| 6 | 10% | park | 1,990.41 | 1,727.59 | 343,545 | 111,202 | 0 |
| 6 | 10% | wake | 1,992.23 | 1,753.06 | 274,406 | 34,185 | 0 |

The reader notification improved goodput in 7 of 12 pairs. All trials
passed the loss checks in both directions. Neither build produced a
duplicate or corrupt datagram. The link queues recorded no extra drops.

On IPv4, clean delivery varied sharply with seed 57013. The control
delivered 1,987.66 Mbit/s without loss. The wake build delivered
1,853.40 Mbit/s with 32,192 missing datagrams and 32,203 sender TUN
drops. At 10% simulated loss neither arm recorded a TUN drop on IPv4,
including on that seed, yet both still missed about 9.8% of packets.
The large IPv4 sender drop count at 10% in the earlier experiment did
not recur. That experiment used different builds and host load.

On IPv6 the wake build lost fewer packets in aggregate at both settings.
The receiver recorded 1,375 UDP receive buffer errors on its clean run
with seed 57012. All other endpoint socket error counters were zero.
All endpoint interface drops were sender TUN transmit drops. Those
counts include ping traffic and cannot be subtracted directly from
the application loss totals.

The host was an AMD Ryzen 5 7640U running Linux 6.18.66_1 and Rust
1.100.1. One-minute load averaged 2.02 at the start and 7.69 at the
end. The sample is small, and the sender still saturates in some trials.
These results do not establish a sustained throughput advantage.

The SHA-256 digests identify the measured release binaries.

```text
2313d9225cd7952eb82c983dc953ffa78ae4360451e1ec640f604ff37fa1410d park
78ec673c0750a1e46d265d96c8f1f08c3e229fe1d8400e57a048a1fe1603d11f wake
7e8f5d64eea5a280dc2ef8f740396b5f38525aab22ea4a8be475a92b0efa9593 udp-goodput
```

### Reproducing the paired wakeup run

Both release builds used the same snapshot of `734db3c`, including the
four-batch bound, the peer scan change, the 500 µs parking timeout and
the separate shutdown notification. Only the notification in
`Ordered::take_written` changed. Run these commands from this checkout
with the two Git revisions available. The harness uses private Linux
network namespaces and requires access to `/dev/net/tun`.

```bash
set -euo pipefail
work=$(mktemp -d)
runner=$PWD/crates/yip-bench/results/491/pipeline/compare-wakeup.sh
mkdir "$work"/{src,harness,probe} "$work/probe/src"
git archive 734db3c | tar -x -C "$work/src"
git archive a48627d crates/yip-bench/tests crates/yip-bench/results/491/rate \
    crates/yip-bench/examples/udp_goodput.rs | tar -x -C "$work/harness"

cd "$work/src"
export CARGO_TARGET_DIR="$work/target"
cargo build --release --locked -p yipd --bin yipd
cp "$CARGO_TARGET_DIR/release/yipd" "$work/wake"
sed -i 's/^            self.tun_reader.unpark();$/            let _ = \&self.tun_reader;/' \
    crates/yip-io/src/pipeline/run.rs
cargo build --release --locked -p yipd --bin yipd
cp "$CARGO_TARGET_DIR/release/yipd" "$work/park"

cd "$work/probe"
cp "$work/harness/crates/yip-bench/examples/udp_goodput.rs" src/main.rs
cat >Cargo.toml <<'TOML'
[package]
name = "udp-goodput"
version = "0.1.0"
edition = "2021"

[dependencies]
socket2 = "=0.5.10"
libc = "=0.2.191"
TOML
cargo build --release
cp "$CARGO_TARGET_DIR/release/udp-goodput" "$work/udp-goodput"
cd "$work/harness"
bash "$runner" "$work/park" "$work/wake" "$work/udp-goodput" > "$work/wake.tsv"
```

The [comparison script](compare-wakeup.sh) uses the same trial settings
as the original UDP runs below, including alternating arm order across
seeds, IP families and loss settings. Each row includes the sender's
TUN transmit drops and receiver's TUN receive drops. A nonzero runner
exit or missing TUN counter stops the comparison. The archived runner
samples wire bytes across a longer interval than the goodput calculation.
Use the receiver goodput and packet counts to compare these trials.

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

## Earlier UDP comparison before the notification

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

### Earlier UDP trial setup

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
