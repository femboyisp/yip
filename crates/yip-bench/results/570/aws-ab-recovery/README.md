# #640 against #582 on a quiet host

Paired runs of #640 and its base #582 (`8a311dd`) on c7i.4xlarge hosts (Linux 7.0, 16 vCPU), 1 and 2 January 2027. Both tunnel ends are network namespaces of one host, which ran nothing else. Variants took turns in each of eight rounds, with the same netem seed within a round. The method, sets and scripts are those of [the #582 comparison](../aws-ab/README.md).

- `oldrs`/`newrs`: #582 and #640 with the default codec, one shard.
- `oldhyb`/`newhyb`: the same with `fec_codec=hybrid`, in `f640` and `l640`. These ran #640 at `d905115`.
- `h640`: hybrid with four shards on the capped set, #640 at `715c11e`. That commit dates loss shared between shards by its arrival. One shard sends no such hints. `oldhyb2` is the same #582 binary again.

Rule, set before the runs: a cell is worse when its median paired change is beyond the noise of two identical binaries and at least 80% of the pairs agree. The noise for one shard comes from the #582 comparison, which ran on another host of the same type.

**Result**

- **Hybrid, 10% link loss:** UDP loss inside the tunnel fell from 7.6% to 0% at 200 Mbit/s and from 9.8% to 0.2–0.3% at 2 Gbit/s. At 2 Gbit/s that costs about 17% more traffic on the wire, the one measure that is worse by the rule.
- **Hybrid, no link loss at 200 Mbit/s:** 12% (IPv4) and 17% (IPv6) less traffic on the wire.
- **Default codec:** no cell is worse by the rule.
- **Capped links, hybrid, one and four shards:** no throughput cell is worse by the rule. With one shard, the single-stream medians of `rate-50mbit` and `starlink` were 10% and 12% lower, in 5 and 6 of 8 pairs. With four shards `rate-50mbit` was 11% higher, and `starlink` was 8% lower where two identical binaries differed by 15%. A small single-stream change can't be ruled out.

In the `long` and `far` sets the link delay was added after the tunnel had connected, so the daemon first measured a link without delay. Both builds ran that way. The capped sets had their delay from the start.

What this does not show: UDP was not run with four shards, and the `far` set (300 ms) is too noisy for small changes.

`raw.tar.xz` holds every run. With `judge.py` from `../aws-ab`:

```
tar -xJf raw.tar.xz && python3 ../aws-ab/judge.py f640 oldhyb newhyb
```

## Hybrid, one shard (`oldhyb` to `newhyb`)

| set | test | measure | pairs | before | after | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 36.95 | 33.8 | -9.7% | -22.0% to +18.0% | 3/8 |
| capped | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 38.65 | 38.15 | -1.9% | -4.6% to +4.8% | 3/8 |
| capped | lte | iperf-P1 (Mbit/s) | 8 | 20.85 | 21.25 | +0.7% | -5.7% to +26.0% | 4/8 |
| capped | lte | iperf-P4 (Mbit/s) | 8 | 26.25 | 26.55 | +0.6% | -6.7% to +4.2% | 4/8 |
| capped | starlink | iperf-P1 (Mbit/s) | 8 | 56.1 | 48.75 | -12.0% | -31.9% to +10.1% | 2/8 |
| capped | starlink | iperf-P4 (Mbit/s) | 8 | 67.4 | 66.55 | -2.5% | -10.7% to +3.7% | 4/8 |
| capped | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 13.55 | 12.6 | -4.5% | -15.6% to +10.6% | 3/8 |
| capped | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.2 | 13.3 | +1.1% | -2.2% to +5.6% | 6/8 |
| capped | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.8 | 5.55 | -2.8% | -12.5% to +14.6% | 4/8 |
| capped | metro-congested | iperf-P4 (Mbit/s) | 8 | 5.55 | 5.5 | +0.9% | -12.1% to +7.8% | 4/8 |
| udp | 200M v4 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | +0.0% | -0.0% to +0.0% | 3/8 |
| udp | 200M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 0% | on wire (Mbit/s) | 8 | 254.9 | 223.56 | -12.3% | -12.4% to -11.8% | 0/8 |
| udp | 200M v4 0% | cpu (% of a core) | 8 | 150.12 | 111.12 | -19.3% | -39.4% to +62.5% | 1/8 |
| udp | 200M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 10% | delivered (Mbit/s) | 8 | 184.53 | 199.74 | +8.2% | +5.9% to +8.5% | 8/8 |
| udp | 200M v4 10% | missing (%) | 8 | 7.6141 | 0 | -7.614 | -7.732 to -5.587 | 0/8 |
| udp | 200M v4 10% | on wire (Mbit/s) | 8 | 273.32 | 274.9 | +0.6% | -19.3% to +4.2% | 5/8 |
| udp | 200M v4 10% | cpu (% of a core) | 8 | 132.12 | 166.38 | +19.3% | -16.7% to +57.8% | 7/8 |
| udp | 200M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | on wire (Mbit/s) | 8 | 276.33 | 230.28 | -16.6% | -16.7% to -16.2% | 0/8 |
| udp | 200M v6 0% | cpu (% of a core) | 8 | 172.62 | 141.25 | -14.6% | -41.3% to +65.6% | 2/8 |
| udp | 200M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 10% | delivered (Mbit/s) | 8 | 184.37 | 199.55 | +8.2% | +6.3% to +8.3% | 8/8 |
| udp | 200M v6 10% | missing (%) | 8 | 7.6663 | 0 | -7.666 | -7.774 to -5.786 | 0/8 |
| udp | 200M v6 10% | on wire (Mbit/s) | 8 | 281.67 | 284.76 | +1.1% | -0.5% to +38.8% | 7/8 |
| udp | 200M v6 10% | cpu (% of a core) | 8 | 157.87 | 126.38 | +4.3% | -39.9% to +86.2% | 5/8 |
| udp | 200M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | delivered (Mbit/s) | 8 | 1997.2 | 1997.1 | -0.0% | -0.0% to +0.0% | 3/8 |
| udp | 2000M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | on wire (Mbit/s) | 8 | 2229.6 | 2206.7 | -1.0% | -1.5% to +0.4% | 3/8 |
| udp | 2000M v4 0% | cpu (% of a core) | 8 | 405.34 | 401.46 | -0.3% | -7.4% to +9.0% | 3/8 |
| udp | 2000M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 10% | delivered (Mbit/s) | 8 | 1802.1 | 1988.8 | +10.4% | +10.2% to +10.6% | 8/8 |
| udp | 2000M v4 10% | missing (%) | 8 | 9.7565 | 0.23268 | -9.541 | -9.646 to -9.313 | 0/8 |
| udp | 2000M v4 10% | on wire (Mbit/s) | 8 | 2255 | 2636.3 | +16.8% | +15.9% to +19.4% | 8/8 |
| udp | 2000M v4 10% | cpu (% of a core) | 8 | 413.09 | 372.83 | -8.5% | -14.9% to +3.7% | 1/8 |
| udp | 2000M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | delivered (Mbit/s) | 8 | 1997 | 1997 | -0.0% | -0.0% to +0.0% | 3/8 |
| udp | 2000M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | on wire (Mbit/s) | 8 | 2268.8 | 2268.8 | -0.0% | -1.0% to +0.4% | 4/8 |
| udp | 2000M v6 0% | cpu (% of a core) | 8 | 394.34 | 397.81 | +0.8% | -6.5% to +6.7% | 5/8 |
| udp | 2000M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 10% | delivered (Mbit/s) | 8 | 1802 | 1987.8 | +10.3% | +10.0% to +10.5% | 8/8 |
| udp | 2000M v6 10% | missing (%) | 8 | 9.7594 | 0.3108 | -9.432 | -9.604 to -9.127 | 0/8 |
| udp | 2000M v6 10% | on wire (Mbit/s) | 8 | 2324.3 | 2709.2 | +16.6% | +15.4% to +17.5% | 8/8 |
| udp | 2000M v6 10% | cpu (% of a core) | 8 | 395.34 | 366.6 | -7.8% | -14.4% to -0.2% | 0/8 |
| udp | 2000M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| far | r1 | 1 stream (Mbit/s) | 8 | 5.35 | 6.9 | +29.9% | -41.1% to +69.2% | 7/8 |
| far | r1 | wire/good (ratio) | 8 | 1.635 | 1.746 | +2.4% | -41.4% to +50.6% | 4/8 |
| far | b3 | 1 stream (Mbit/s) | 8 | 10.05 | 10.15 | -6.9% | -40.7% to +2700.0% | 3/8 |
| far | b3 | wire/good (ratio) | 8 | 1.5875 | 1.472 | -7.1% | -30.5% to +15.3% | 3/8 |
| long | c | 1 stream (Mbit/s) | 8 | 35.75 | 36.35 | +0.8% | -4.0% to +43.0% | 4/8 |
| long | c | wire/good (ratio) | 8 | 1.3385 | 1.324 | -0.2% | -19.0% to +3.2% | 4/8 |
| long | r1 | 1 stream (Mbit/s) | 8 | 26.85 | 26.9 | +1.5% | -5.0% to +24.4% | 5/8 |
| long | r1 | wire/good (ratio) | 8 | 1.754 | 1.7665 | +2.2% | -13.6% to +41.1% | 5/8 |
| long | r5 | 1 stream (Mbit/s) | 8 | 23.55 | 22.45 | -2.7% | -12.1% to +8.2% | 4/8 |
| long | r5 | wire/good (ratio) | 8 | 1.649 | 1.5955 | -3.1% | -20.3% to +18.5% | 4/8 |
| long | b3 | 1 stream (Mbit/s) | 8 | 25.55 | 26.75 | +9.8% | -11.2% to +16.0% | 5/8 |
| long | b3 | wire/good (ratio) | 8 | 1.4315 | 1.609 | +7.9% | -6.7% to +23.5% | 5/8 |

## Default codec, one shard (`oldrs` to `newrs`)

| set | test | measure | pairs | before | after | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 33.8 | 34.5 | +3.2% | -21.4% to +17.9% | 5/8 |
| capped | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 38.5 | 38.1 | -1.4% | -5.1% to +5.0% | 3/8 |
| capped | lte | iperf-P1 (Mbit/s) | 8 | 20.6 | 22.45 | +10.9% | -12.1% to +20.6% | 6/8 |
| capped | lte | iperf-P4 (Mbit/s) | 8 | 25.8 | 26.85 | +0.8% | -4.3% to +13.7% | 5/8 |
| capped | starlink | iperf-P1 (Mbit/s) | 8 | 54.75 | 53.25 | -1.7% | -16.8% to +13.9% | 3/8 |
| capped | starlink | iperf-P4 (Mbit/s) | 8 | 67.5 | 66.25 | -2.9% | -10.6% to +15.5% | 3/8 |
| capped | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 13.3 | 13.85 | +5.3% | -11.1% to +21.7% | 5/8 |
| capped | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13 | 13.15 | +0.8% | -4.4% to +5.5% | 4/8 |
| capped | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.3 | 5.75 | +10.5% | -6.9% to +36.7% | 5/8 |
| capped | metro-congested | iperf-P4 (Mbit/s) | 8 | 5.5 | 5.3 | -1.8% | -16.4% to +11.1% | 2/8 |
| udp | 200M v4 0% | delivered (Mbit/s) | 8 | 199.74 | 199.75 | +0.0% | +0.0% to +0.0% | 4/8 |
| udp | 200M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 0% | on wire (Mbit/s) | 8 | 254.91 | 254.83 | -0.0% | -0.1% to +0.1% | 1/8 |
| udp | 200M v4 0% | cpu (% of a core) | 8 | 152.38 | 151.38 | -2.7% | -29.5% to +67.7% | 2/8 |
| udp | 200M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 10% | delivered (Mbit/s) | 8 | 183.95 | 184.05 | +0.0% | -0.2% to +1.9% | 4/8 |
| udp | 200M v4 10% | missing (%) | 8 | 7.8559 | 7.8457 | +0.017 | -1.711 to +0.107 | 5/8 |
| udp | 200M v4 10% | on wire (Mbit/s) | 8 | 273.33 | 273.32 | -0.0% | -0.0% to +19.5% | 3/8 |
| udp | 200M v4 10% | cpu (% of a core) | 8 | 132 | 152.5 | +13.0% | -37.7% to +52.4% | 5/8 |
| udp | 200M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | +0.0% | -0.0% to +0.0% | 4/8 |
| udp | 200M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | on wire (Mbit/s) | 8 | 276.32 | 276.34 | +0.0% | -0.0% to +0.1% | 6/8 |
| udp | 200M v6 0% | cpu (% of a core) | 8 | 110.12 | 169.25 | +55.1% | -27.2% to +65.9% | 6/8 |
| udp | 200M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 10% | delivered (Mbit/s) | 8 | 184.06 | 184 | -0.0% | -0.1% to +0.1% | 3/8 |
| udp | 200M v6 10% | missing (%) | 8 | 7.7977 | 7.8811 | +0.066 | -0.048 to +0.127 | 6/8 |
| udp | 200M v6 10% | on wire (Mbit/s) | 8 | 281.68 | 281.64 | -0.0% | -0.6% to +0.0% | 3/8 |
| udp | 200M v6 10% | cpu (% of a core) | 8 | 114.88 | 126.88 | +5.9% | -41.0% to +60.9% | 5/8 |
| udp | 200M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | delivered (Mbit/s) | 8 | 1997 | 1997.1 | +0.0% | -0.0% to +0.0% | 4/8 |
| udp | 2000M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | on wire (Mbit/s) | 8 | 2202.1 | 2202.1 | -0.0% | -0.4% to +0.4% | 3/8 |
| udp | 2000M v4 0% | cpu (% of a core) | 8 | 401.22 | 385.48 | -3.2% | -13.0% to +1.9% | 3/8 |
| udp | 2000M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 10% | delivered (Mbit/s) | 8 | 1801.5 | 1801.5 | +0.0% | -0.0% to +0.0% | 5/8 |
| udp | 2000M v4 10% | missing (%) | 8 | 9.7915 | 9.7882 | -0.003 | -0.027 to +0.021 | 3/8 |
| udp | 2000M v4 10% | on wire (Mbit/s) | 8 | 2255 | 2256.6 | +0.1% | -0.3% to +0.3% | 5/8 |
| udp | 2000M v4 10% | cpu (% of a core) | 8 | 394.57 | 393.79 | +1.5% | -8.5% to +4.6% | 5/8 |
| udp | 2000M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | delivered (Mbit/s) | 8 | 1997 | 1997 | +0.0% | -0.0% to +0.0% | 5/8 |
| udp | 2000M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | on wire (Mbit/s) | 8 | 2268.7 | 2268.7 | +0.0% | -0.9% to +1.0% | 4/8 |
| udp | 2000M v6 0% | cpu (% of a core) | 8 | 398.35 | 401.08 | -0.1% | -4.4% to +10.7% | 4/8 |
| udp | 2000M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 10% | delivered (Mbit/s) | 8 | 1801 | 1801.5 | +0.0% | -0.0% to +0.1% | 5/8 |
| udp | 2000M v6 10% | missing (%) | 8 | 9.7841 | 9.7939 | +0.006 | -0.019 to +0.022 | 5/8 |
| udp | 2000M v6 10% | on wire (Mbit/s) | 8 | 2324.3 | 2323.4 | +0.0% | -0.2% to +0.1% | 4/8 |
| udp | 2000M v6 10% | cpu (% of a core) | 8 | 397.33 | 401.22 | +1.1% | -8.4% to +7.5% | 5/8 |
| udp | 2000M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| far | r1 | 1 stream (Mbit/s) | 8 | 7 | 5.9 | -28.7% | -60.5% to +62.5% | 2/8 |
| far | r1 | wire/good (ratio) | 8 | 1.807 | 1.725 | -6.4% | -43.9% to +47.6% | 3/8 |
| far | b3 | 1 stream (Mbit/s) | 8 | 10.8 | 10.25 | +12.4% | -34.9% to +50.8% | 5/8 |
| far | b3 | wire/good (ratio) | 8 | 1.434 | 1.4865 | +3.3% | -20.4% to +25.5% | 5/8 |
| long | c | 1 stream (Mbit/s) | 8 | 36.1 | 35.5 | -0.9% | -20.4% to +37.4% | 4/8 |
| long | c | wire/good (ratio) | 8 | 1.341 | 1.354 | +2.8% | -5.5% to +6.1% | 5/8 |
| long | r1 | 1 stream (Mbit/s) | 8 | 26.4 | 27.55 | -0.8% | -12.2% to +17.9% | 4/8 |
| long | r1 | wire/good (ratio) | 8 | 1.793 | 1.7265 | -1.4% | -7.5% to +18.0% | 3/8 |
| long | r5 | 1 stream (Mbit/s) | 8 | 23.4 | 23.35 | -3.4% | -12.1% to +18.5% | 4/8 |
| long | r5 | wire/good (ratio) | 8 | 1.6215 | 1.596 | +0.5% | -14.0% to +5.9% | 4/8 |
| long | b3 | 1 stream (Mbit/s) | 8 | 24.7 | 27.25 | +13.3% | -4.0% to +18.2% | 6/8 |
| long | b3 | wire/good (ratio) | 8 | 1.527 | 1.5105 | +0.7% | -12.9% to +15.1% | 4/8 |

## Hybrid, four shards (`oldhyb` to `newhyb`)

| set | test | measure | pairs | before | after | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped4 | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 33.3 | 38.15 | +11.0% | -14.1% to +22.3% | 5/8 |
| capped4 | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 40.6 | 40.2 | +0.4% | -3.4% to +2.3% | 5/8 |
| capped4 | lte | iperf-P1 (Mbit/s) | 8 | 20.65 | 21.15 | +2.5% | -29.5% to +123.5% | 4/8 |
| capped4 | lte | iperf-P4 (Mbit/s) | 8 | 25.9 | 26.65 | +4.7% | -3.8% to +12.9% | 7/8 |
| capped4 | starlink | iperf-P1 (Mbit/s) | 8 | 54.6 | 48.9 | -8.3% | -23.2% to +22.6% | 4/8 |
| capped4 | starlink | iperf-P4 (Mbit/s) | 8 | 68.2 | 65.15 | -3.3% | -9.4% to +8.9% | 2/8 |
| capped4 | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 12.15 | 12.35 | +1.2% | -15.6% to +15.0% | 4/8 |
| capped4 | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.65 | 13.55 | -1.1% | -6.0% to +4.6% | 2/8 |
| capped4 | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.15 | 5.3 | -4.3% | -32.1% to +28.0% | 3/8 |
| capped4 | metro-congested | iperf-P4 (Mbit/s) | 8 | 6.3 | 6.2 | -1.6% | -12.5% to +5.0% | 2/8 |

## Noise, four shards (`oldhyb` to `oldhyb2`)

| set | test | measure | pairs | before | after | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped4 | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 33.3 | 33.85 | -1.1% | -17.0% to +25.4% | 3/8 |
| capped4 | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 40.6 | 40.2 | -0.4% | -4.6% to +2.3% | 2/8 |
| capped4 | lte | iperf-P1 (Mbit/s) | 8 | 20.65 | 19.95 | -1.7% | -25.8% to +114.7% | 4/8 |
| capped4 | lte | iperf-P4 (Mbit/s) | 8 | 25.9 | 26.6 | +4.8% | -12.1% to +15.4% | 5/8 |
| capped4 | starlink | iperf-P1 (Mbit/s) | 8 | 54.6 | 45.8 | -14.5% | -29.6% to +17.0% | 2/8 |
| capped4 | starlink | iperf-P4 (Mbit/s) | 8 | 68.2 | 67.1 | -1.6% | -8.7% to +11.9% | 3/8 |
| capped4 | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 12.15 | 13.35 | +5.5% | -2.5% to +12.3% | 5/8 |
| capped4 | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.65 | 13.95 | +2.2% | -3.6% to +6.9% | 6/8 |
| capped4 | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.15 | 5.4 | +2.9% | -19.0% to +22.9% | 4/8 |
| capped4 | metro-congested | iperf-P4 (Mbit/s) | 8 | 6.3 | 6.1 | -1.6% | -10.4% to +21.2% | 3/8 |
