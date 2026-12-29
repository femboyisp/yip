# Packet delivery during rekeys

A worker can open data under the current session while a rekey reply
waits ahead of that data in the same batch. The reply promotes the new
session before the dispatcher sees the worker result. The regression
tests in [the peer manager](../../../../bin/yipd/src/peer_manager/tests.rs)
exercise that ordering directly. The measurements here check delivery
in a running tunnel. They also show where loss remains.

## Mobile engine with a Linux daemon

The [54 session counts](mobile.tsv) come from instrumented builds of the
[mobile interoperability test](https://github.com/femboyisp/yip-client/blob/1a9a5a96a83c724ad492cd1a4b00c8d7775ace32/crates/yip-core/tests/yipd_interop_tests.rs).
The test used private TUN devices and loopback UDP with no injected loss.
Each session sent 4,000 numbered 600-byte payloads in each direction
with 2 ms pacing. Each version and build ran the pipeline in auto, on
and off modes. Each mode ran twice with a 2,000 ms rekey interval and
once with a 500 ms interval. Actual rotation counts varied.

| Protocol | Build | Missing uplink | Missing downlink | Rekeys |
|---|---|---:|---:|---:|
| v2 | base | 4 | 0 | 109 |
| v3 | base | 13 | 0 | 128 |
| v2 | initial | 0 | 0 | 117 |
| v3 | initial | 0 | 0 | 122 |
| v2 | final | 0 | 0 | 94 |
| v3 | final | 0 | 0 | 95 |

The v2 baseline was `e31f7fc`. The v3 baseline was a development build
including the rekey work in #650 and handshake changes in #652.
`initial` adds the worker fix in `837c5e2`. `final` includes the follow-up
in `a76185d` enforcing the same deadline on ordinary and fallback paths.
The file records the daemon digest for every session. All baseline misses
were in auto or on mode. The exercise used software clients on one host.

The [additional cold handshakes](latency.tsv) used the two initial builds.
These are separate from the mobile counts. The [#620 runner and summary
script](https://github.com/femboyisp/yip/tree/76043aa3e471aca6871b0487e6fd7778af8d4243/crates/yip-bench/results/620)
used 32 pairs per loss setting, starting at seed 62001. All 192 completed.
At 10% loss, median time to first encrypted data was 12.98 ms for v2
and 13.91 ms for v3. The 95th percentile was about two seconds for both.

## Daemon to daemon

The [UDP trials](udp.tsv) and [TCP trials](tcp.tsv) used the
[rate runner at eb6d9ce](https://github.com/femboyisp/yip/tree/eb6d9cefa2b4f391dd8a2f5e748402c2dc68a2ad/crates/yip-bench/results/491/rate).
Each row is one trial with two flows, one shard, `pipeline=on`,
`YIP_REKEY_INTERVAL_MS=1000`, 5 ms delay each way, matching inner and
outer IP families and no rate cap. The configured interval accelerates
rekeys for testing. It does not count completed rounds. Seed 60501
controls the simulated network. Build order alternated by family.
The shared Linux host also ran other jobs. Comparisons across single
trials cannot establish a reliable speedup.

| Build | Source and codec | Daemon SHA-256 |
|---|---|---|
| main | e31f7fc, defaults | `372f0b03728b1ea073f2e42bf6414589bde1baa24369648b6ba84af5a8c48a32` |
| patched | a76185d, defaults | `6247478271f7413e813a48112db13d774de3bcc20dc5fcafb82a182193836ce3` |
| hybrid | #640 development build with retry counters, hybrid | `c345048828366178b18ffbf1acfb35f71e45ab29fca8ea2a0f3fa6d38cd2a122` |
| combined | eb6d9ce with the a76185d changes applied locally, hybrid | `46bdc84a47cd10bf41cdeae8119bc6550e65dfbd36d51e4cbc0d4bc48f6c468d` |

### Missing UDP packets at the 200 Mbit/s target

Each trial sent 62,500 payloads of 1,200 bytes over about three seconds.
The endpoint and extra queue drop counters were clear at this target.
No duplicate or corrupt payloads were reported.

| IP | Injected loss | main | patched | hybrid | combined |
|---|---:|---:|---:|---:|---:|
| v4 | 0% | 42 | 0 | 0 | 0 |
| v6 | 0% | 0 | 0 | 0 | 0 |
| v4 | 10% | 4,876 | 4,833 | 54 | 1,128 |
| v6 | 10% | 4,907 | 4,918 | 171 | 146 |
| v4 | 12% | 5,977 | 5,835 | 548 | 542 |
| v6 | 12% | 5,907 | 5,858 | 2,844 | 730 |

Hybrid reduced residual loss in these samples. The combined build had
more misses than hybrid alone on IPv4 at 10% and fewer on IPv6 at 12%.
The hybrid codec is a separate change and remains opt-in.

At the 2,000 Mbit/s target the sender's TUN device dropped packets
even on every clean control. These rows diagnose endpoint saturation.
They cannot establish performance at line rate or isolate the effect
of network loss.

### TCP receiver rates

The CUBIC tests used iperf3 with two streams for three seconds. The
runner checked the sender's congestion control and used receiver bytes
and elapsed time. The combined build delivered 1,747 and 1,854 Mbit/s
on the clean IPv4 and IPv6 links, respectively. At 10% loss those
figures fell to 373 and 559 Mbit/s. The host offered Reno and CUBIC.
BBR was unavailable.
