# Clean and impaired paths on both IP families

These are measurements on one Linux host with separate network namespaces.
Traffic crosses a simulated wire with 5 ms of delay in each direction.
The [probe and wire checks](../rate/README.md#what-the-probe-measures)
count unique, intact payloads including late arrivals. A clean trial has
zero **injected** loss. It can still drop packets at either endpoint.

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

## Measured binaries

| Trial name | SHA-256 of local release executable |
|---|---|
| reviewed | `64ad703b13cfa987a7300a16fd14f6b908c561e30313411f1839888d3bfcc332` |
| clean-fast | `a9e19512d5c7bba95624695c1962d525240ae62565c867b258729b1b23ba2dbd` |
| final-fast (experimental) | `779023779bd4ad0a465c79acc8af8b3aa172728bae792c71a11d177e60f13309` |
| adaptive | `45ee6dfbb602edbde66806811c5c92a3ec3941115f7d6a221052be73b8572a04` |

The adaptive measurements precede a cleanup of equivalent class-loss
conditions and further regression tests. The intermediate buffer
experiment is recorded for comparison only.

## Reproduction

Run from the repository root on a Linux benchmark host with network
namespaces, the project benchmark dependencies and the target contender
installed. Build each daemon from its revision and use the current
probe and scripts for every build. Verify both netem directions before
comparing results. Keep nonzero exits with the raw data.

```bash
cargo build --release --locked -p yipd --bin yipd
cargo build --release --locked -p yip-bench --example udp_goodput
run=crates/yip-bench/results/491/rate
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

The UDP rows add a trial name and exit status to the runner's output.
The last three columns count missing datagrams in disjoint ranges
1–50, 51–256 and 257–1,024 within each flow, summed across flows.
The first and last 1% columns overlap those ranges for short transfers.
Endpoint UDP socket error counters include both address families.
Interface drop counts cover all non-loopback devices in that namespace.
The UDP field `rx_bytes` records socket receive buffer capacity. In TCP
results it means bytes received. UDP `wire_mbps` counts pre-loss forward
bytes, including trailing control and repair traffic in the two-second
drain, divided by the active transfer duration.

### TCP matrix

The [TCP runner](../rate/tcp.sh) binds each end of the connection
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
