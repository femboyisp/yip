# Cold handshake latency under datagram loss

[Issue #620](https://github.com/femboyisp/yip/issues/620) adds an ephemeral
ML-KEM exchange to the handshake. This benchmark compares two v2 peers with
two v3 peers. It uses raw IPv4 UDP, the default ML-KEM-768 parameters,
one shard, static peers and no certificates.

## Results

All [192 trials](latency.tsv) completed within eight seconds. The baseline
was main at `e31f7fc`. The candidate was the v3 development build with
stable fragment IDs for identical retries. Both used the same x86-64
Linux 6.18.66 host, with other builds and tests running. The one-minute
system load average started at 11.06 and ended at 11.57 on 12 logical
CPUs. Scheduling delay contributes to these timings.

| Loss | Build | No retry | Handshake drops | First data median, ms | First data p95, ms | Delivery median, ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0% | baseline | 32/32 | 0/64 | 12.60 | 17.00 | 17.86 |
| 0% | candidate | 32/32 | 0/96 | 13.18 | 22.62 | 18.45 |
| 5% | baseline | 26/32 | 8/78 | 12.57 | 1021.57 | 17.81 |
| 5% | candidate | 25/32 | 10/120 | 13.25 | 1017.68 | 18.52 |
| 10% | baseline | 22/32 | 16/89 | 13.23 | 2025.67 | 18.68 |
| 10% | candidate | 21/32 | 21/141 | 14.24 | 2024.06 | 19.53 |

At the 10% setting, the baseline needed 48 Init attempts across 32
handshakes. The candidate needed 50. The slowest delivery took about
4.04 seconds in both builds. The observed fraction of lost handshake
datagrams exceeded the nominal probability in both loss scenarios.
Each trial sends few packets and only 32 seeds were sampled. The
95th percentile is the second slowest trial and the small differences
between builds do not establish a tail latency improvement.

Seed 62006 shows how identical retransmissions can recover from
complementary fragment losses. At both 5% and 10%, the candidate
received fragment one from the first Init and fragment zero from its
retry. Neither attempt arrived intact, yet the responder replied and
the application received its payload after about one second. Conversely,
at seed 62028 the first fragment arrived and the second was lost. The
candidate waited for a retry while the baseline's single Init arrived.

Executable SHA-256 digests for this run follow.

| Build | Digest |
| --- | --- |
| baseline | `372f0b03728b1ea073f2e42bf6414589bde1baa24369648b6ba84af5a8c48a32` |
| candidate | `31a9fde85749224f7aaabd7d1d7cf5c605c740adab5b84d0a8338697c5cd17a9` |

## Reproduction

Build each revision in a separate checkout with
`cargo build --locked --release -p yipd --bin yipd`. Use Linux with
unprivileged user namespaces, a TUN device, Python 3.12 or later with
`os.setns`, iproute2, `unshare`, `mount` and `sysctl`. Set `BASE` and
`CANDIDATE` to the absolute paths of the v2 and v3 binaries and run from the
repository root.

```bash
set -e
runner=crates/yip-bench/results/620
python3 -B "$runner/latency.py" "$BASE" "$CANDIDATE" --pairs 32 --seed 62001 > latency.tsv
python3 -B "$runner/summarize.py" < latency.tsv
```

The runner prints both executable SHA-256 hashes on stderr. It creates a
private PID and mount namespace, a private `/run` and a network namespace
for each daemon. Only private loopback and TUN devices carry packets.
The runner starts both daemons with fresh keys for each trial. Setup and
the idle check finish before the clock starts. The order of the two builds
alternates by seed.

## What the clocks measure

The clock starts just before the first application UDP send to the remote
tunnel address. The two daemons communicate over private loopback sockets
through a UDP forwarder. Each direction delays packets by at least 5 ms.
The forwarder observes whole datagrams, including individual handshake
fragments. It applies a separate seeded stream of random drop decisions
per direction. Control and data packets draw from separate streams so
control traffic after a lost reply cannot shift later handshake draws.
The same seed is used across loss thresholds and builds. A v3 Init uses
two draws for each attempt, so retry patterns can differ.

- `first_init_ms` records the first observed Init or its first fragment.
- `first_data_ms` records the first outbound encrypted Data datagram from
  the initiator, before simulated loss. This includes the daemon's ephemeral key
  generation, handshake, retries, timer scheduling and first packet
  processing. It approximates when the initiator can use the tunnel.
- `delivered_ms` records the first verified application payload at the
  receiver. If data is lost, a probe repeats every 50 ms beginning only
  after the first encrypted Data datagram leaves the initiator.
- `attempts` counts whole Inits or fragment zero. The byte totals count
  UDP payloads, including fragment headers, dropped packets and retries.
  In `init_trace`, a dot marks a forwarded datagram, `x` marks a drop
  and `/` separates attempts. For example, `x./.x` loses one fragment
  of each attempt but delivers both parts across attempts.
  `datagrams` and `dropped` also cover control and data packets up to
  delivery. Timing out after eight seconds records `NA` and fails the run.

The summary checks for matching seeds, complete deliveries and the expected
wire sizes. Each v2 attempt sends a 1,214-byte Init and each v3 attempt
uses 2,421 bytes across two fragments. The corresponding responses are
49 and 1,137 bytes. The 95th percentile uses the nearest rank.
