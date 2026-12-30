# Clean and impaired paths on both IP families

These are measurements on one Linux host with separate network namespaces.
Traffic crosses a simulated wire with 5 ms of delay in each direction.
The [probe and wire checks](../rate/README.md#what-the-probe-measures)
count unique, intact payloads including late arrivals. A clean trial has
zero **injected** loss. It can still drop packets at either endpoint.

**Historical wire rates.** The archived UDP runs include setup and
drain bytes over a shorter active interval. This can overstate forward
wire rates. See the [measurement details](../rate/README.md#what-the-probe-measures)
for the updated sampler and separate byte counts.

## Clean UDP at 2 Gbit/s offered

I used two flows of 1,200-byte datagrams, four seconds per trial,
one YIP shard, hybrid enabled at both ends, and no wire cap. YIP used
IPv4 inside IPv4 or IPv6 inside IPv6. [The first comparison](cleanline.tsv)
alternates build order across the three repetitions, seeds 57011–57013.
The rates below are medians. Each row covers 2,499,996 datagrams.

| Build | IP | Offered Mbit/s | Delivered Mbit/s | Forward wire Mbit/s | Missing | Runs with none missing |
|---|---|---:|---:|---:|---:|---:|
| Reviewed | 4 | 1,962.40 | 1,905.58 | 2,107.27 | 48,242 | 1/3 |
| Clean path | 4 | 1,983.11 | 1,961.36 | 2,161.03 | 42,138 | 2/3 |
| Reviewed | 6 | 1,975.32 | 1,896.62 | 2,152.95 | 64,460 | 0/3 |
| Clean path | 6 | 1,983.96 | 1,920.44 | 2,220.32 | 57,187 | 1/3 |

`reviewed` is d741ca1. `clean-fast` (a2f9a16) reuses flow classification work,
avoids repeated expiration checks within the same millisecond and skips
idle copy scheduling. The modest differences fall within the spread
of these short runs. Endpoint drops varied widely. Claims about a
physical NIC or repeatable zero loss would require dedicated hosts.

### Clean IPv4 controls

[One pass per control](cleancontrol.tsv) used the same target, flow count,
duration, delay and first seed. The uncapped wire allowed more than
2 Gbit/s of encapsulated data. The direct connection gives a reference
for this host. Among the tunnels that delivered UDP, NetBird and WireGuard
were the fastest controls. The OpenZiti proxy answered ICMP but delivered
no test datagrams. Its diagnostic row has exit code 66 and is excluded.

| Path | Offered Mbit/s | Delivered Mbit/s |
|---|---:|---:|
| Direct | 1,984.49 | 1,982.03 |
| NetBird | 1,990.93 | 1,253.97 |
| WireGuard | 1,981.87 | 1,232.28 |
| Netmaker | 1,997.83 | 1,099.14 |
| ZeroTier | 1,994.04 | 687.28 |
| Nebula | 1,997.50 | 620.03 |
| Tailscale | 1,983.48 | 532.21 |
| AmneziaWG | 1,987.96 | 525.77 |
| OpenVPN | 1,995.25 | 507.28 |
| wireguard-go | 1,924.92 | 403.25 |
| n2n | 1,990.51 | 378.94 |

## Worker reuse and startup recovery

`final-fast` was an intermediate experiment with worker buffer reuse
and tentative history
for tokens refilled during the first 10 ms. A slow stream cannot
earn retry credit from these packets. The sender still checks queue
state, negotiated features, the packet deadline and both retry budgets.

At 200 Mbit/s the [recovery trials](recovery.tsv) used three seconds
per run. Each group of three uses seeds 57011, 57012 and 57013. The
single trials use 57011. All used hybrid, two flows and no wire cap.
Rates for repeated trials are medians.

| IP | Configured loss each way | Delivered Mbit/s | Forward wire Mbit/s | Missing / sent |
|---|---|---:|---:|---:|
| 4 | 10% random | 199.59 | 272.37 | 1 / 187,500 |
| 6 | 10% random | 199.38 | 277.97 | 63 / 187,500 |
| 4 | 15% random | 199.00 | 289.60 | 50 / 62,500 |
| 6 | 15% random | 199.10 | 298.69 | 22 / 62,500 |
| 4 | 10% burst | 198.63 | 297.88 | 64 / 62,500 |
| 6 | 10% burst | 198.19 | 306.21 | 16 / 62,500 |

On IPv4 the earlier [reviewed build](../rate/README.md) missed 98
of 187,500 under 10% random loss. A seed controls netem's decisions,
but scheduling and control packets change which datagrams get dropped.
These runs still lost data. No corrupted or duplicate payloads were
counted as goodput. The two burst trials measured about 9.88% forward
loss. The much smaller reverse samples measured 6.210% and 6.171%,
within the harness tolerance for burst loss.

The [2 Gbit/s follow-up](multigig.tsv) used the same conditions as
the initial clean trials, with a single additional trial per family
at 10% random loss. The later clean medians were lower. These runs
took place at different times, so this comparison cannot isolate the
effect of the allocator change.

| IP | Configured loss | Delivered Mbit/s | Forward wire Mbit/s | Missing / sent |
|---|---|---:|---:|---:|
| 4 | 0% | 1,851.24 | 2,046.01 | 199,073 / 2,499,996 |
| 6 | 0% | 1,727.89 | 1,961.44 | 386,265 / 2,499,996 |
| 4 | 10% | 1,519.44 | 1,971.44 | 178,589 / 833,332 |
| 6 | 10% | 1,413.28 | 1,837.43 | 208,990 / 833,332 |

All six clean runs missed packets. The two 10% trials recorded 124,086
and 143,575 sender interface drops. The host saturated even before
accounting for simulated loss. Keeping retry history cannot recover
datagrams that never entered the tunnel.

### Capped repeat and decision

The [interleaved IPv4 repeat](capped.tsv) put the same 2,500 Mbit/s
cap in each direction for both builds and the two leading tunnel
controls. Each ran three times at a 2,000 Mbit/s target, seeds
57011–57013. No bandwidth shaper drops occurred.

| Build or tunnel | Median delivered Mbit/s | Missing / 2,499,996 |
|---|---:|---:|
| Clean path | 1,711.81 | 280,152 |
| Worker buffer experiment | 1,471.74 | 465,994 |
| WireGuard | 1,426.08 | 857,980 |
| NetBird | 1,282.03 | 932,099 |

The experiment lost two of three paired runs to the earlier build.
I removed worker buffer reuse. The results justify neither changing
defaults nor claiming a repeatable speed advantage on other hosts.

### Startup when a queue is draining

The `adaptive` build retains the refill fix. If a queue is detected,
the sender discards unused credit immediately. During startup it keeps
uncovered sources in spare slots. Only fresh, fast sends after the
queue clears can fund retries of packets still within their deadline.
The [repeat](adaptive.tsv) used the same settings as recovery.tsv.

| IP | Configured loss each way | Delivered Mbit/s | Forward wire Mbit/s | Missing / sent |
|---|---|---:|---:|---:|
| 4 | 10% random | 199.44 | 275.54 | 3 / 187,500 |
| 6 | 10% random | 199.38 | 290.24 | 2 / 187,500 |
| 4 | 15% random | 199.06 | 289.31 | 26 / 62,500 |
| 6 | 15% random | 199.20 | 298.27 | 0 / 62,500 |
| 4 | 10% burst | 198.77 | 297.90 | 21 / 62,500 |
| 6 | 10% burst | 199.12 | 307.44 | 29 / 62,500 |

The [worker sweep](workers.tsv) held shards at one, set
`pipeline_workers` explicitly, and offered 2,000 Mbit/s over IPv4
for four seconds with no cap. With one, two and four workers per
endpoint, delivery reached 1,779, 1,704 and 1,287 Mbit/s on clean
paths and 1,463, 1,431 and 1,189 Mbit/s at 10% random loss. The
four-worker cases also offered less traffic. All six runs dropped
packets at the sender. This is one pass on a shared 12-thread host.

### TCP with a 2,500 Mbit/s cap

[CUBIC results](cubic2500.tsv) used the adaptive binary, four streams,
one shard, five seconds, seed 57011, an IPv4 tunnel underlay and the
same cap per direction. Each entry is a single trial of receiver
goodput in Mbit/s. This kernel offered Reno and CUBIC. No BBR result
was inferred from the CUBIC runs.

| Inner IP | Configured loss each way | Hybrid | RS | WireGuard | Direct |
|---|---|---:|---:|---:|---:|
| 4 | 0% | 1,519.34 | 1,510.86 | 1,272.42 | 2,361.00 |
| 6 | 0% | 1,927.96 | 1,788.44 | 1,148.67 | Invalid |
| 4 | 10% | 1,034.36 | 1,094.10 | 5.02 | Unmeasured |
| 6 | 10% | 1,217.73 | 993.46 | 4.81 | Unmeasured |

The direct IPv6 reference recorded drops outside netem and is excluded.
The run returned a failure for that cell and retained all 14 rows.
Hybrid trailed RS on lossy IPv4. Neither the clean rates nor the
lossy IPv6 result supersede the five-profile TCP gate.

## Startup, queue and tail changes at a48627d

The [14 UDP trials](a48627d.tsv) used a frozen copy of the runner,
one shard, two flows, hybrid at both ends, matching inner and outer IP
families and no wire cap. [Interface counts and sequence gaps](a48627d-diagnostics.txt)
come from `YIP_UDP_GAPS=1`. All wire checks passed. There were no duplicate
or corrupt application payloads. An earlier run overlapped builds and
edits to the runner, including a duplicate sender on the IPv6 burst
trial. This entire table uses a fresh run after that interference.

Rates are in Mbit/s. At 200 Mbit/s each trial ran for three seconds.
The 10% random rows give medians across seeds 57011–57013 and total
misses across the three trials. The other rows use one trial with
seed 57011. The 2,000 Mbit/s trials ran for four seconds each.

| Target | IP | Loss | Offered | Delivered | Forward wire | Missing / sent | Sender TUN drops |
|---|---|---|---:|---:|---:|---:|---:|
| 200 | 4 | 10% random | 199.91 | 199.52 | 274.95 | 11 / 187,500 | 0 |
| 200 | 6 | 10% random | 199.96 | 199.62 | 286.06 | 1 / 187,500 | 0 |
| 200 | 4 | 15% random | 199.96 | 199.44 | 289.76 | 19 / 62,500 | 0 |
| 200 | 6 | 15% random | 199.77 | 199.35 | 298.81 | 0 / 62,500 | 0 |
| 200 | 4 | 10% burst | 199.96 | 199.53 | 302.34 | 1 / 62,500 | 0 |
| 200 | 6 | 10% burst | 199.75 | 198.71 | 307.47 | 29 / 62,500 | 0 |
| 2,000 | 4 | clean | 1,950.14 | 1,701.85 | 1,924.04 | 91,466 / 833,332 | 81,952 |
| 2,000 | 6 | clean | 1,972.95 | 1,903.88 | 2,200.96 | 14,938 / 833,332 | 8,299 |
| 2,000 | 4 | 10% random | 1,981.30 | 1,674.17 | 2,103.48 | 121,700 / 833,332 | 47,148 |
| 2,000 | 6 | 10% random | 1,995.02 | 1,811.65 | 2,392.90 | 71,282 / 833,332 | 2,394 |

All 12 misses at 200 Mbit/s with 10% random loss occurred in the
first 1% of the corresponding flow. At 2 Gbit/s, all interface drops
were on the sender's `yip0` transmit side. On the clean links the
receiver also reported 9,706 and 6,874 UDP receive buffer errors.
These counters include tunnel traffic and cannot be subtracted from
application losses one for one. On the two lossy high-rate runs, mean
concurrent ping RTT rose to 75.2 and 38.9 ms. Deadline and congestion
limits still apply. Neither family achieved lossless line rate.

The [TCP counter check](cubic100.tsv) used the intermediate startup
build before the tail and path reset changes. It exercised CUBIC,
four streams, four seconds per trial, one shard, IPv4 underlay, 100
Mbit/s per direction and 10% random loss, seed 57011. Concurrent builds
limit the comparison. Hybrid sent sliding repairs in both directions,
mostly on the return path. RS recorded none. Hybrid delivered 67.26
versus 71.63 Mbit/s on IPv4 and 65.98 versus 67.87 on IPv6. Each cell
has one observation. These checks do not establish a stable ranking.

## Retrying startup gaps after a shorter RTT sample

[Twenty UDP trials in ten pairs](retry-timing.tsv) compare `base` (97ffc4e)
and `updated` (e9ee569) on the same Linux host. The latter advances
outstanding NACKs after a shorter RTT estimate and batches pipeline
counters. The binary predates the base-branch refresh. These trials
exclude the separate TUN changes in #641, #643 and #644.

Both ends used hybrid, one shard and two flows, 1,200-byte datagrams,
5 ms delay each way and no wire cap. Inner and outer IP versions match.
Rows at 200 Mbit/s give medians and total missing counts over three
3-second trials per build (seeds 57011–57013). The 2,000 Mbit/s rows
are single 4-second trials per build (57011). The run order alternates
across IP families and seeds. Before each trial a two-second sample
measured fewer than two busy CPU cores. This is still a shared host.

| Target Mbit/s | IP | Injected loss | Base delivered Mbit/s | Updated delivered Mbit/s | Base missing | Updated missing | Sent per build |
|---|---|---|---:|---:|---:|---:|---:|
| 200 | 4 | 10% | 199.30 | 199.49 | 16 | 2 | 187,500 |
| 200 | 6 | 10% | 199.48 | 199.49 | 19 | 2 | 187,500 |
| 2,000 | 4 | 0% | 1,986.10 | 1,985.49 | 0 | 0 | 833,332 |
| 2,000 | 6 | 0% | 1,986.65 | 1,984.85 | 0 | 0 | 833,332 |
| 2,000 | 4 | 10% | 1,979.26 | 1,975.26 | 338 | 471 | 833,332 |
| 2,000 | 6 | 10% | 1,987.52 | 1,981.06 | 2,069 | 2,036 | 833,332 |

All wire checks passed. The [interface and gap diagnostics](retry-timing-diagnostics.txt)
show no endpoint interface drops. No UDP buffer errors, duplicates or
corruption were recorded. The earlier a48627d sweep above had substantial
sender drops, so cross-sweep differences cannot be credited to this change.
All four updated misses at 200 Mbit/s were in the first 1% of a flow.
At 2,000 Mbit/s the updated build missed more IPv4 packets and slightly
fewer IPv6 packets. Neither trial established zero residual loss or
delivery at the rate of a capped 2 Gbit/s link.

Use the UDP commands below with `YIP_UDP_GAPS=1` and the seeds, rate,
family, scenario and duration in each TSV row. The two binaries had
SHA-256 digests `e947da2284c3c0ed2561c4a0972184348a385af941280b8b66f2df694a764591`
and `0335c433eebd6bd1eef621fee5b4a05988231ad6605d1fd653ca31c0272eaf7a`
in base and updated order.

## Keeping Default history during a standing queue

[Twelve UDP pairs](queue-history.tsv) compare `base` (e200d8a plus
the retry counters) with `new`, an experiment that kept spare retry
history during a queue while the previous loss estimate remained
positive. Both builds kept the 100 ms deadline, blocked retries while
queued and required fresh credit after the queue cleared.

Each 10% row covers four trials across IPv4 and IPv6 with seeds 57011
and 57012. The builds alternated order by family and seed. Rates are
medians in Mbit/s. The last two columns count [sender decisions](../rate/README.md)
including repeated requests for the same gap.

| Target | Build | Offered | Delivered | Missing / sent | No history | Path blocked |
|---|---|---:|---:|---:|---:|---:|
| 200 | base | 191.56 | 190.73 | 368 / 250,000 | 2,586 | 29 |
| 200 | new | 188.55 | 188.19 | 17 / 250,000 | 76 | 15 |
| 500 | base | 354.43 | 341.50 | 20,741 / 625,000 | 147,634 | 2,148 |
| 500 | new | 384.98 | 365.52 | 30,241 / 625,000 | 161,172 | 49,103 |

The experiment missed fewer packets in two of four pairs at 200 Mbit/s
and one of four at 500 Mbit/s. All eight clean controls delivered every
payload. All wire checks passed. No endpoint drops, UDP buffer errors,
corruption or duplicates were recorded. Load varied on this shared host.
`busy_cores_before` measures CPU use over the two seconds before each
run, from 3.95 to 11.52 of 12 cores. The offered rates differed and
the higher target exposed much greater loss. The sender keeps its
existing queue policy.

Use the UDP setup below with `YIP_UDP_GAPS=1`, two flows, one shard,
hybrid on both ends, no wire cap, 5 ms delay each way and the family,
seed, rate and loss in the TSV. Each trial sent three seconds' worth
of 1,200-byte payloads. The local release executable SHA-256 digests
were `c345048828366178b18ffbf1acfb35f71e45ab29fca8ea2a0f3fa6d38cd2a122`
and `d3740c4eab8511b1f9581d680483a52a66079713ea83d7e4b840a1f19a6c5743`
in base and experimental order.

## Measured binaries

| Trial name | SHA-256 of local release executable |
|---|---|
| reviewed | `64ad703b13cfa987a7300a16fd14f6b908c561e30313411f1839888d3bfcc332` |
| clean-fast | `a9e19512d5c7bba95624695c1962d525240ae62565c867b258729b1b23ba2dbd` |
| final-fast (experimental) | `779023779bd4ad0a465c79acc8af8b3aa172728bae792c71a11d177e60f13309` |
| adaptive | `45ee6dfbb602edbde66806811c5c92a3ec3941115f7d6a221052be73b8572a04` |
| startup (intermediate TCP check) | `6c63f032fcc0e75821fe4e693c4f49cee30c2be29881669ed03e680542e0634b` |
| latest (a48627d) | `ef6f4654ef737b5474e0f117ae8d04723e5911e0f486cca519c262123ffe52ad` |

The adaptive measurements precede a cleanup of equivalent class-loss
conditions and further regression tests. The intermediate buffer
experiment is recorded for comparison only.

## Native TCP results at 97ffc4e

The [Linux CI job](https://github.com/femboyisp/yip/actions/runs/52513093139/job/162547415618)
produced [28 valid measurements](tcp-97ffc4e.tsv). Each cell is one
10-second trial with four streams, a 5 ms delay in each direction, IPv4
underlay and a 100 Mbit/s cap on traffic surviving netem. The runner
used random loss without a fixed seed. Entries give receiver Mbit/s
for IPv4 and IPv6 inner traffic, in that order.

| TCP | Injected loss | Hybrid | RS | WireGuard |
|---|---:|---:|---:|---:|
| CUBIC | 0% | 84.13 / 81.78 | 82.81 / 81.59 | 91.20 / 89.76 |
| CUBIC | 10% | 75.36 / 75.29 | 74.60 / 75.13 | 3.67 / 4.71 |
| BBR | 0% | 88.47 / 87.62 | 88.47 / 87.53 | 91.29 / 89.83 |
| BBR | 10% | 79.97 / 79.84 | 80.59 / 79.89 | 90.76 / 89.61 |

WireGuard led on both clean links and under BBR with loss. In the latter
case the TCP sender reported 9,259 / 9,329 retransmits through WireGuard
and 3 / 0 through hybrid. YIP also spends bandwidth on tunnel repairs.
The shaper dropped 7,405 / 9,377 forward packets during the zero-injected-loss
hybrid CUBIC runs. The hybrid sender emitted only 2–12 forward sliding
repairs per run. This sample does not isolate a gain from sliding repairs,
establish a new default, or measure UDP delivery.

## Reproduction

Run from the repository root on a Linux benchmark host with network
namespaces, the project benchmark dependencies and the target contender
installed. Build each daemon from its revision and use the current
probe and scripts for every build. Verify both netem directions before
comparing results. Keep nonzero exits with the raw data.

```bash
cargo build --release --locked -p yipd --bin yipd
cargo build --release --locked -p yip-bench --example udp_goodput
run=crates/yip-bench/tests/rate
bin=target/release/yipd
probe=target/release/examples/udp_goodput
export YIP_SHARDS=1 YIP_EXTRA_CONFIG=fec_codec=hybrid
export SEED=57011 FLOWS=2 SECONDS_PER_TRIAL=4 DELAY_MS=5
export RATE=2000 SCENARIO=0
bash "$run/run.sh" --header
FAMILY=4 YIP_OUTER_FAMILY=4 bash "$run/run.sh" yip "$bin" "$probe"
FAMILY=6 YIP_OUTER_FAMILY=6 bash "$run/run.sh" yip "$bin" "$probe"
bash "$run/run.sh" wireguard "$bin" "$probe"
```

The original UDP sweep adds a trial name and exit status to each row.
The retry timing comparison adds only the build name.
The final three columns in these archives count missing datagrams in
disjoint ranges 1–50, 51–256 and 257–1,024 within each flow, summed
across flows.
The first and last 1% columns overlap those ranges for short transfers.
Endpoint UDP socket error counters include both address families.
Interface drop counts cover all non-loopback devices in that namespace.
The UDP field `rx_bytes` records socket receive buffer capacity. In TCP
results it means bytes received. The current UDP runner appends four
columns for active bytes, active nanoseconds, setup bytes and drain
bytes. Its `wire_mbps` uses only the two active measurements.

### TCP matrix

The [TCP runner](../../../tests/rate/tcp.sh) binds each end of the connection
and checks the sender's congestion control in iperf3 output. It reports
receiver bytes over receiver time, TCP retransmissions and sender RTT.
The congestion control belongs to the inner TCP flows. Comparing TCP
goodput does not establish lossless UDP delivery.

For YIP, the matrix now records RLC and RLNC repairs sent and packets
recovered at each end. Each count is the change since warmup. The `ba`
columns cover B to A, the data direction. The `ab` columns cover the
return path. The counters include all tunnel traffic during the trial.
Any sliding activity in either direction invalidates the RS control.
An `inactive` hybrid trial sent no sliding repairs from B. This can be
expected on clean paths. The trial still measures goodput but cannot
show a gain from forward sliding repairs. The earlier CUBIC results
above predate these counters in the TCP report.

```bash
FLOWS=4 SECONDS_PER_TRIAL=10 WIRE_MBIT=100 \
  python3 -B "$run/tcp_matrix.py" "$bin" > tcp.tsv
python3 -B "$run/tcp_matrix.py" --summary < tcp.tsv
FLOWS=4 SECONDS_PER_TRIAL=5 WIRE_MBIT=2500 \
  python3 -B "$run/tcp_matrix.py" "$bin" --cc cubic > cubic2500.tsv
```

The default sweep uses IPv4 and IPv6 inner traffic, CUBIC and BBR, and
0% and 10% loss in each direction. Both YIP modes use the same binary.
The tunnel underlay defaults to IPv4. Set `YIP_OUTER_FAMILY=6` for YIP
over IPv6. `WIRE_MBIT` caps the surviving traffic in each direction
after simulated loss. Capacity drops appear separately in the TSV.
Set it to zero to remove the cap. The example inherits one shard and
seed 57011 from the UDP example. CI uses the runner's default shard
selection and seed 58201, or records `random` if tc lacks seed support.
The script fails when any requested cell fails or is unavailable.
Use `--cc cubic` to restrict the sweep to CUBIC on a host without BBR.
