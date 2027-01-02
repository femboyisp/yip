# #582 against main on a quiet host

Paired runs of yipd `8a311dd` (#582 with main merged in) and main `aecc75f` on one c7i.4xlarge (Linux 7.0, 16 vCPU), 1 January 2027. Both tunnel ends are network namespaces of that host, which ran nothing else. Four variants took turns in each of eight rounds, with the same netem seed within a round:

- `main` and `main2`: the same main binary twice. Their difference is the noise.
- `rs`: #582 with its default codec.
- `hybrid`: #582 with `fec_codec=hybrid` on both ends.

Rule, set before the runs: a cell is worse when its median paired change is beyond the largest `main2` median in its set and at least 80% of the pairs agree.

**Result: no throughput, loss or wire cell of `rs` or `hybrid` got worse.** With 10% loss at 200 Mbit/s, `hybrid` left about 0.2 percentage points less UDP loss. That is the only change beyond the noise.

What this does not show:

- In the `long` and `far` sets the link delay was added after the tunnel had connected, so the daemon first measured a link without delay. All builds ran that way. The `capped` sets had their delay from the start.
- The `far` set (300 ms) varies by up to 18% between identical binaries. Smaller changes there are not visible.
- All runs use one shard.
- CPU at 200 Mbit/s swings by 20% and more between runs, so small CPU changes are not visible either.
- `hybrid` sent repairs in every capped run and every UDP run with loss. `rs` sent none. The `long` and `far` runs did not record that counter.

Sets: `capped` is the #449 setup with a tbf limit, one and four CUBIC streams. `udp` sends two flows of 1,200-byte datagrams. `long` and `far` are one CUBIC stream through a 50 Mbit/s limit at 62 and 300 ms, where `c` is clean, `r1` and `r5` are 1% and 5% random loss and `b3` is 3% bursty loss.

`raw.tar.xz` holds every run. To get the tables below:

```
tar -xJf raw.tar.xz && python3 judge.py f582 main rs main2 hybrid && python3 judge.py l582 main rs main2 hybrid
```

`run-ab.sh` and `sweep.sh` are the runners.

## rs against main

| set | test | measure | pairs | main | rs | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 34.35 | 37.25 | -1.4% | -18.3% to +19.1% | 3/8 |
| capped | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 37.9 | 37.95 | -0.7% | -4.2% to +3.7% | 3/8 |
| capped | lte | iperf-P1 (Mbit/s) | 8 | 21.4 | 21.7 | +4.4% | -14.1% to +22.0% | 5/8 |
| capped | lte | iperf-P4 (Mbit/s) | 8 | 24.9 | 25.65 | +3.5% | -11.5% to +19.8% | 5/8 |
| capped | starlink | iperf-P1 (Mbit/s) | 8 | 50.05 | 52.6 | +2.3% | -12.6% to +23.1% | 4/8 |
| capped | starlink | iperf-P4 (Mbit/s) | 8 | 65.45 | 68.25 | +3.1% | -8.4% to +11.2% | 5/8 |
| capped | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 13.1 | 13 | -1.5% | -5.9% to +12.8% | 4/8 |
| capped | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.4 | 13.1 | -1.1% | -8.1% to +4.7% | 2/8 |
| capped | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.55 | 5.5 | +2.8% | -16.4% to +12.5% | 5/8 |
| capped | metro-congested | iperf-P4 (Mbit/s) | 8 | 5.4 | 5.35 | +0.0% | -11.7% to +6.0% | 4/8 |
| udp | 200M v4 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | +0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 0% | on wire (Mbit/s) | 8 | 254.86 | 254.88 | -0.0% | -0.1% to +0.0% | 3/8 |
| udp | 200M v4 0% | cpu (% of a core) | 8 | 105.12 | 131.62 | +21.4% | -7.2% to +53.8% | 6/8 |
| udp | 200M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 10% | delivered (Mbit/s) | 8 | 184.02 | 184.06 | +0.0% | -1.8% to +0.1% | 4/8 |
| udp | 200M v4 10% | missing (%) | 8 | 7.8103 | 7.8523 | +0.025 | -0.056 to +1.742 | 5/8 |
| udp | 200M v4 10% | on wire (Mbit/s) | 8 | 273.32 | 273.33 | +0.0% | -17.0% to +0.0% | 5/8 |
| udp | 200M v4 10% | cpu (% of a core) | 8 | 132.87 | 137 | -2.6% | -33.6% to +45.2% | 4/8 |
| udp | 200M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | -0.0% | -0.0% to +0.0% | 3/8 |
| udp | 200M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | on wire (Mbit/s) | 8 | 276.33 | 276.26 | -0.0% | -0.0% to +0.0% | 1/8 |
| udp | 200M v6 0% | cpu (% of a core) | 8 | 136.88 | 156.37 | +18.7% | -30.6% to +60.2% | 5/8 |
| udp | 200M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 10% | delivered (Mbit/s) | 8 | 184.15 | 184.11 | -0.0% | -0.0% to +0.1% | 4/8 |
| udp | 200M v6 10% | missing (%) | 8 | 7.8049 | 7.8139 | +0.009 | -0.059 to +0.028 | 5/8 |
| udp | 200M v6 10% | on wire (Mbit/s) | 8 | 281.65 | 281.65 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v6 10% | cpu (% of a core) | 8 | 163.87 | 137 | -18.1% | -37.4% to +60.4% | 3/8 |
| udp | 200M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | delivered (Mbit/s) | 8 | 1997.1 | 1997.1 | +0.0% | -0.0% to +0.0% | 5/8 |
| udp | 2000M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | on wire (Mbit/s) | 8 | 2202.1 | 2202.2 | +0.0% | -0.3% to +1.0% | 6/8 |
| udp | 2000M v4 0% | cpu (% of a core) | 8 | 386.1 | 396.49 | +0.8% | -5.5% to +14.2% | 4/8 |
| udp | 2000M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 10% | delivered (Mbit/s) | 8 | 1801.5 | 1801.3 | -0.0% | -21.1% to +0.0% | 3/8 |
| udp | 2000M v4 10% | missing (%) | 8 | 9.7873 | 9.8134 | +0.007 | -0.010 to +19.030 | 4/8 |
| udp | 2000M v4 10% | on wire (Mbit/s) | 8 | 2256.6 | 2255.1 | -0.0% | -0.2% to +2.0% | 2/8 |
| udp | 2000M v4 10% | cpu (% of a core) | 8 | 369.59 | 408.83 | +10.3% | -5.3% to +16.4% | 7/8 |
| udp | 2000M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +193162.000 | 1/8 |
| udp | 2000M v6 0% | delivered (Mbit/s) | 8 | 1997.2 | 1997 | -0.0% | -0.0% to +0.0% | 1/8 |
| udp | 2000M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | on wire (Mbit/s) | 8 | 2268.8 | 2268.8 | +0.0% | -1.5% to +0.0% | 4/8 |
| udp | 2000M v6 0% | cpu (% of a core) | 8 | 389.71 | 387.97 | +0.0% | -6.9% to +6.9% | 4/8 |
| udp | 2000M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 10% | delivered (Mbit/s) | 8 | 1801.6 | 1801.6 | +0.0% | -0.0% to +0.0% | 6/8 |
| udp | 2000M v6 10% | missing (%) | 8 | 9.7869 | 9.792 | -0.001 | -0.033 to +0.017 | 4/8 |
| udp | 2000M v6 10% | on wire (Mbit/s) | 8 | 2323.3 | 2323.4 | +0.0% | -0.1% to +0.4% | 5/8 |
| udp | 2000M v6 10% | cpu (% of a core) | 8 | 367.81 | 400.31 | +8.4% | +6.0% to +12.0% | 8/8 |
| udp | 2000M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| far | r1 | 1 stream (Mbit/s) | 8 | 6.9 | 6.95 | +14.6% | -46.7% to +35.2% | 5/8 |
| far | r1 | wire/good (ratio) | 8 | 1.8305 | 1.769 | +0.1% | -14.1% to +50.4% | 4/8 |
| far | b3 | 1 stream (Mbit/s) | 8 | 8.4 | 8.75 | +5.9% | -78.3% to +154.2% | 4/8 |
| far | b3 | wire/good (ratio) | 8 | 1.3865 | 1.512 | +2.5% | -15.3% to +28.2% | 5/8 |
| long | c | 1 stream (Mbit/s) | 8 | 30.65 | 34.95 | +15.9% | -29.7% to +28.4% | 6/8 |
| long | c | wire/good (ratio) | 8 | 1.38 | 1.3455 | -2.0% | -9.2% to +12.0% | 3/8 |
| long | r1 | 1 stream (Mbit/s) | 8 | 26.6 | 27.35 | +1.6% | -16.6% to +12.0% | 5/8 |
| long | r1 | wire/good (ratio) | 8 | 1.6255 | 1.713 | +7.4% | -18.0% to +32.5% | 5/8 |
| long | r5 | 1 stream (Mbit/s) | 8 | 23.75 | 21.8 | -6.8% | -23.8% to +7.0% | 2/8 |
| long | r5 | wire/good (ratio) | 8 | 1.575 | 1.552 | -3.1% | -11.9% to +12.0% | 2/8 |
| long | b3 | 1 stream (Mbit/s) | 8 | 25.9 | 26.4 | -0.7% | -8.6% to +37.7% | 3/8 |
| long | b3 | wire/good (ratio) | 8 | 1.6365 | 1.57 | -2.1% | -17.7% to +5.0% | 2/8 |

## hybrid against main

| set | test | measure | pairs | main | hybrid | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 34.35 | 34.05 | -0.7% | -17.1% to +8.8% | 3/8 |
| capped | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 37.9 | 38.2 | +0.5% | -2.6% to +3.8% | 4/8 |
| capped | lte | iperf-P1 (Mbit/s) | 8 | 21.4 | 20.9 | -10.4% | -13.7% to +34.0% | 2/8 |
| capped | lte | iperf-P4 (Mbit/s) | 8 | 24.9 | 26.55 | +5.7% | +1.2% to +20.1% | 8/8 |
| capped | starlink | iperf-P1 (Mbit/s) | 8 | 50.05 | 51.55 | -1.3% | -67.7% to +15.0% | 3/8 |
| capped | starlink | iperf-P4 (Mbit/s) | 8 | 65.45 | 66.2 | +0.4% | -11.0% to +11.8% | 5/8 |
| capped | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 13.1 | 13.65 | +4.2% | -5.9% to +19.7% | 6/8 |
| capped | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.4 | 13.35 | -1.1% | -8.8% to +4.7% | 4/8 |
| capped | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.55 | 5.4 | -7.3% | -22.4% to +27.1% | 3/8 |
| capped | metro-congested | iperf-P4 (Mbit/s) | 8 | 5.4 | 5.55 | +4.7% | -5.0% to +12.0% | 5/8 |
| udp | 200M v4 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 0% | on wire (Mbit/s) | 8 | 254.86 | 254.89 | +0.0% | -0.1% to +0.1% | 5/8 |
| udp | 200M v4 0% | cpu (% of a core) | 8 | 105.12 | 174.62 | +69.6% | -19.0% to +83.1% | 6/8 |
| udp | 200M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 10% | delivered (Mbit/s) | 8 | 184.02 | 184.43 | +0.2% | -1.7% to +0.4% | 7/8 |
| udp | 200M v4 10% | missing (%) | 8 | 7.8103 | 7.6069 | -0.184 | -0.352 to +1.537 | 1/8 |
| udp | 200M v4 10% | on wire (Mbit/s) | 8 | 273.32 | 273.33 | +0.0% | -17.0% to +0.0% | 4/8 |
| udp | 200M v4 10% | cpu (% of a core) | 8 | 132.87 | 124.88 | -9.3% | -35.9% to +55.4% | 3/8 |
| udp | 200M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | delivered (Mbit/s) | 8 | 199.74 | 199.75 | +0.0% | -0.0% to +0.0% | 3/8 |
| udp | 200M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | on wire (Mbit/s) | 8 | 276.33 | 276.39 | +0.0% | -0.5% to +0.1% | 5/8 |
| udp | 200M v6 0% | cpu (% of a core) | 8 | 136.88 | 160.38 | +23.3% | -17.2% to +53.0% | 6/8 |
| udp | 200M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 10% | delivered (Mbit/s) | 8 | 184.15 | 184.36 | +0.2% | -0.0% to +0.3% | 7/8 |
| udp | 200M v6 10% | missing (%) | 8 | 7.8049 | 7.6603 | -0.161 | -0.198 to +0.019 | 1/8 |
| udp | 200M v6 10% | on wire (Mbit/s) | 8 | 281.65 | 281.64 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v6 10% | cpu (% of a core) | 8 | 163.87 | 155.5 | -5.8% | -30.3% to +57.9% | 3/8 |
| udp | 200M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | delivered (Mbit/s) | 8 | 1997.1 | 1997 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 2000M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | on wire (Mbit/s) | 8 | 2202.1 | 2205.9 | +0.2% | -0.4% to +1.0% | 4/8 |
| udp | 2000M v4 0% | cpu (% of a core) | 8 | 386.1 | 396.1 | +1.7% | -6.1% to +15.8% | 4/8 |
| udp | 2000M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 10% | delivered (Mbit/s) | 8 | 1801.5 | 1800.7 | -0.0% | -17.1% to +0.1% | 2/8 |
| udp | 2000M v4 10% | missing (%) | 8 | 9.7873 | 9.7801 | -0.010 | -0.058 to +15.380 | 2/8 |
| udp | 2000M v4 10% | on wire (Mbit/s) | 8 | 2256.6 | 2256.8 | +0.0% | -0.3% to +3.4% | 4/8 |
| udp | 2000M v4 10% | cpu (% of a core) | 8 | 369.59 | 407.74 | +11.1% | -3.1% to +16.9% | 7/8 |
| udp | 2000M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +157803.000 | 1/8 |
| udp | 2000M v6 0% | delivered (Mbit/s) | 8 | 1997.2 | 1997.2 | +0.0% | -0.0% to +0.0% | 5/8 |
| udp | 2000M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | on wire (Mbit/s) | 8 | 2268.8 | 2268.8 | +0.0% | -1.5% to +2.0% | 5/8 |
| udp | 2000M v6 0% | cpu (% of a core) | 8 | 389.71 | 407.22 | +5.7% | -9.1% to +11.5% | 6/8 |
| udp | 2000M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 10% | delivered (Mbit/s) | 8 | 1801.6 | 1801.9 | +0.0% | -0.0% to +0.1% | 7/8 |
| udp | 2000M v6 10% | missing (%) | 8 | 9.7869 | 9.7776 | -0.021 | -0.033 to +0.008 | 1/8 |
| udp | 2000M v6 10% | on wire (Mbit/s) | 8 | 2323.3 | 2324.6 | +0.0% | -0.0% to +0.1% | 5/8 |
| udp | 2000M v6 10% | cpu (% of a core) | 8 | 367.81 | 397.67 | +8.6% | -3.5% to +15.8% | 7/8 |
| udp | 2000M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| far | r1 | 1 stream (Mbit/s) | 8 | 6.9 | 8.45 | +15.9% | -13.6% to +92.6% | 5/8 |
| far | r1 | wire/good (ratio) | 8 | 1.8305 | 1.5415 | -11.5% | -21.5% to -1.6% | 0/8 |
| far | b3 | 1 stream (Mbit/s) | 8 | 8.4 | 9.65 | +5.2% | -45.9% to +172.9% | 5/8 |
| far | b3 | wire/good (ratio) | 8 | 1.3865 | 1.3005 | -4.0% | -9.3% to +31.0% | 1/8 |
| long | c | 1 stream (Mbit/s) | 8 | 30.65 | 34.8 | +4.9% | -3.4% to +28.8% | 7/8 |
| long | c | wire/good (ratio) | 8 | 1.38 | 1.366 | -0.8% | -8.1% to +7.9% | 4/8 |
| long | r1 | 1 stream (Mbit/s) | 8 | 26.6 | 26.2 | -1.1% | -13.2% to +13.7% | 1/8 |
| long | r1 | wire/good (ratio) | 8 | 1.6255 | 1.736 | +1.6% | -14.1% to +18.3% | 4/8 |
| long | r5 | 1 stream (Mbit/s) | 8 | 23.75 | 22.9 | +2.0% | -12.3% to +10.9% | 5/8 |
| long | r5 | wire/good (ratio) | 8 | 1.575 | 1.585 | +0.9% | -11.9% to +12.2% | 4/8 |
| long | b3 | 1 stream (Mbit/s) | 8 | 25.9 | 26.05 | +1.2% | -26.6% to +31.9% | 4/8 |
| long | b3 | wire/good (ratio) | 8 | 1.6365 | 1.613 | -2.8% | -16.3% to +13.2% | 3/8 |

## main2 against main

| set | test | measure | pairs | main | main2 | median of paired change | range | higher in |
|---|---|---|---:|---:|---:|---:|---:|---:|
| capped | rate-50mbit | iperf-P1 (Mbit/s) | 8 | 34.35 | 34.35 | +1.5% | -18.6% to +18.1% | 4/8 |
| capped | rate-50mbit | iperf-P4 (Mbit/s) | 8 | 37.9 | 37.75 | -0.8% | -6.1% to +1.9% | 3/8 |
| capped | lte | iperf-P1 (Mbit/s) | 8 | 21.4 | 20.75 | -3.9% | -27.7% to +12.0% | 3/8 |
| capped | lte | iperf-P4 (Mbit/s) | 8 | 24.9 | 25.6 | +5.1% | -12.7% to +20.7% | 5/8 |
| capped | starlink | iperf-P1 (Mbit/s) | 8 | 50.05 | 54.6 | +9.8% | -8.9% to +27.8% | 5/8 |
| capped | starlink | iperf-P4 (Mbit/s) | 8 | 65.45 | 68.4 | +3.3% | -11.9% to +14.5% | 5/8 |
| capped | wifi-lossy | iperf-P1 (Mbit/s) | 8 | 13.1 | 13.45 | +3.0% | -9.8% to +17.1% | 5/8 |
| capped | wifi-lossy | iperf-P4 (Mbit/s) | 8 | 13.4 | 13.2 | -1.5% | -5.1% to +3.9% | 2/8 |
| capped | metro-congested | iperf-P1 (Mbit/s) | 8 | 5.55 | 5.9 | +0.6% | -19.0% to +26.0% | 4/8 |
| capped | metro-congested | iperf-P4 (Mbit/s) | 8 | 5.4 | 5.5 | +4.8% | -13.3% to +13.7% | 5/8 |
| udp | 200M v4 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | +0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 0% | on wire (Mbit/s) | 8 | 254.86 | 254.93 | +0.0% | -0.0% to +0.1% | 5/8 |
| udp | 200M v4 0% | cpu (% of a core) | 8 | 105.12 | 173.62 | +43.9% | -8.6% to +83.6% | 7/8 |
| udp | 200M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v4 10% | delivered (Mbit/s) | 8 | 184.02 | 184 | -0.0% | -1.8% to +0.1% | 3/8 |
| udp | 200M v4 10% | missing (%) | 8 | 7.8103 | 7.8577 | +0.025 | -0.084 to +1.724 | 4/8 |
| udp | 200M v4 10% | on wire (Mbit/s) | 8 | 273.32 | 273.32 | -0.0% | -17.0% to +0.0% | 2/8 |
| udp | 200M v4 10% | cpu (% of a core) | 8 | 132.87 | 109.75 | -11.6% | -40.8% to +3.9% | 2/8 |
| udp | 200M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | delivered (Mbit/s) | 8 | 199.74 | 199.74 | +0.0% | -0.0% to +0.0% | 2/8 |
| udp | 200M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 0% | on wire (Mbit/s) | 8 | 276.33 | 276.34 | +0.0% | -0.1% to +0.1% | 4/8 |
| udp | 200M v6 0% | cpu (% of a core) | 8 | 136.88 | 149.62 | -3.2% | -32.0% to +75.6% | 3/8 |
| udp | 200M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 200M v6 10% | delivered (Mbit/s) | 8 | 184.15 | 184.05 | -0.0% | -0.2% to +0.1% | 3/8 |
| udp | 200M v6 10% | missing (%) | 8 | 7.8049 | 7.8373 | +0.021 | -0.013 to +0.245 | 6/8 |
| udp | 200M v6 10% | on wire (Mbit/s) | 8 | 281.65 | 281.65 | -0.0% | -0.0% to +0.0% | 3/8 |
| udp | 200M v6 10% | cpu (% of a core) | 8 | 163.87 | 149.38 | -3.9% | -43.1% to +16.4% | 3/8 |
| udp | 200M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | delivered (Mbit/s) | 8 | 1997.1 | 1997 | -0.0% | -0.0% to +0.0% | 2/8 |
| udp | 2000M v4 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 0% | on wire (Mbit/s) | 8 | 2202.1 | 2202 | -0.0% | -0.4% to +0.0% | 4/8 |
| udp | 2000M v4 0% | cpu (% of a core) | 8 | 386.1 | 395.34 | +3.2% | -14.0% to +6.6% | 6/8 |
| udp | 2000M v4 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v4 10% | delivered (Mbit/s) | 8 | 1801.5 | 1801.4 | -0.0% | -0.1% to +0.0% | 2/8 |
| udp | 2000M v4 10% | missing (%) | 8 | 9.7873 | 9.7829 | +0.007 | -0.026 to +0.036 | 4/8 |
| udp | 2000M v4 10% | on wire (Mbit/s) | 8 | 2256.6 | 2255.1 | -0.1% | -0.3% to +0.2% | 4/8 |
| udp | 2000M v4 10% | cpu (% of a core) | 8 | 369.59 | 371.32 | +1.3% | -8.2% to +5.6% | 5/8 |
| udp | 2000M v4 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | delivered (Mbit/s) | 8 | 1997.2 | 1997.1 | -0.0% | -0.0% to +0.0% | 3/8 |
| udp | 2000M v6 0% | missing (%) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 0% | on wire (Mbit/s) | 8 | 2268.8 | 2268.8 | -0.0% | -1.5% to +0.9% | 3/8 |
| udp | 2000M v6 0% | cpu (% of a core) | 8 | 389.71 | 395.6 | +0.7% | -3.5% to +11.0% | 5/8 |
| udp | 2000M v6 0% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| udp | 2000M v6 10% | delivered (Mbit/s) | 8 | 1801.6 | 1801.3 | +0.0% | -0.1% to +0.0% | 6/8 |
| udp | 2000M v6 10% | missing (%) | 8 | 9.7869 | 9.7903 | -0.004 | -0.025 to +0.012 | 3/8 |
| udp | 2000M v6 10% | on wire (Mbit/s) | 8 | 2323.3 | 2323.2 | +0.0% | -0.1% to +0.1% | 4/8 |
| udp | 2000M v6 10% | cpu (% of a core) | 8 | 367.81 | 374.72 | +1.8% | -3.0% to +4.7% | 6/8 |
| udp | 2000M v6 10% | link drops (packets) | 8 | 0 | 0 | +0.000 | +0.000 to +0.000 | 0/8 |
| far | r1 | 1 stream (Mbit/s) | 8 | 6.9 | 7.1 | -2.4% | -29.5% to +89.8% | 4/8 |
| far | r1 | wire/good (ratio) | 8 | 1.8305 | 1.702 | -4.3% | -31.6% to +28.1% | 3/8 |
| far | b3 | 1 stream (Mbit/s) | 8 | 8.4 | 9.8 | +18.3% | -30.8% to +79.2% | 5/8 |
| far | b3 | wire/good (ratio) | 8 | 1.3865 | 1.525 | +13.3% | -15.3% to +34.8% | 6/8 |
| long | c | 1 stream (Mbit/s) | 8 | 30.65 | 34.4 | +1.5% | -21.3% to +27.3% | 4/8 |
| long | c | wire/good (ratio) | 8 | 1.38 | 1.374 | +1.9% | -2.2% to +4.2% | 6/8 |
| long | r1 | 1 stream (Mbit/s) | 8 | 26.6 | 26.7 | +0.2% | -16.4% to +6.4% | 4/8 |
| long | r1 | wire/good (ratio) | 8 | 1.6255 | 1.6905 | +0.7% | -9.7% to +6.6% | 4/8 |
| long | r5 | 1 stream (Mbit/s) | 8 | 23.75 | 23.55 | -1.8% | -41.8% to +15.2% | 3/8 |
| long | r5 | wire/good (ratio) | 8 | 1.575 | 1.622 | +2.9% | -12.3% to +14.0% | 5/8 |
| long | b3 | 1 stream (Mbit/s) | 8 | 25.9 | 27.8 | +6.9% | -5.0% to +35.3% | 7/8 |
| long | b3 | wire/good (ratio) | 8 | 1.6365 | 1.5065 | -5.0% | -15.1% to +3.5% | 3/8 |
