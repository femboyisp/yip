# Local WireGuard comparison, 2026-12-28

Five runs of [`run-netns-wireguard-comp.sh`](../../../../bin/yipd/tests/run-netns-wireguard-comp.sh) at `130a951`,
all kept: `run1.txt` to `run5.txt`. Both tunnels ran between two network namespaces on one laptop
(AMD Ryzen 5 7640U, Linux 6.18.66), with 4 TCP streams for 3 s, 50 pings, an MTU of 1420 and no added delay.
Median (min-max):

| Packet loss | Tunnel | TCP, 4 streams (Gbit/s) | Ping loss (%) | Ping p50 (ms) | Ping p99 (ms) |
|:--|:--|--:|--:|--:|--:|
| 0% | WireGuard | 2.45 (2.38-2.53) | 0 (0-0) | 0.16 (0.16-0.18) | 1.71 (0.55-3.00) |
| 0% | yip | 3.66 (2.26-4.65) | 0 (0-0) | 0.61 (0.57-0.63) | 3.02 (1.42-4.33) |
| 1% | WireGuard | 2.67 (2.62-2.81) | 2 (0-4) | 0.20 (0.19-0.24) | 3.07 (2.00-3.44) |
| 1% | yip | 3.33 (2.13-4.09) | 0 (0-0) | 0.63 (0.57-0.67) | 3.59 (0.91-4.03) |
| 5% | WireGuard | 0.17 (0.16-0.19) | 8 (2-12) | 0.19 (0.18-0.26) | 2.04 (1.21-4.10) |
| 5% | yip | 2.47 (1.80-2.54) | 0 (0-0) | 0.64 (0.60-0.70) | 2.00 (1.15-4.31) |

The loss rows favour yip: netem sits on the sending veth, where yip's UDP segmentation offload hands it
batches of packets, so one drop takes a whole batch and yip sees fewer, larger losses than WireGuard. For
loss, use the WAN runs, which drop single packets.

The runs are short, WireGuard always ran first, and the laptop was in light use (load 2 to 5), so yip's
figures vary a lot between runs. Only the program's path in the output was changed.
