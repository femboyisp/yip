## Queue drops on a clean path (60 yip cells, 0 plain TCP)

Retransmit remainder against the counter, all cells of builds that count: 135722 vs 135722 (within 1%: remainder used as derived).

| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deep | 200 | base | 30 | 59.4 (53.5-60.2) | 3.403 | 3.347 | 0.0005 | 0.061 | 0.052 derived | 5759 | 97.7/195.9 | 644 | 2414173 | 304.8 | 4.995 |  |  |
| deep | 200 | pr | 30 | 58.8 (49.0-64.7) | 3.002 | 2.952 | 0.0006 | 0.050 | 0.025 | 0 | 2.9/64.4 | 252 | 1773021 | 230.6 | 4.992 | -0.9 [-10.9, +6.0], p=0.487 | inconclusive |

Wire bytes per byte of goodput, every kept round (so a two-mode spread shows):

- deep 200 ms base: 2.292 2.345 2.414 2.497 2.819 2.876 2.982 3.052 3.078 3.183 3.240 3.332 3.341 3.373 3.387 3.420 3.433 3.443 3.449 3.453 3.455 3.462 3.496 3.509 3.540 3.580 3.657 3.720 3.788 3.825
- deep 200 ms pr: 2.654 2.668 2.691 2.714 2.721 2.732 2.774 2.834 2.844 2.844 2.849 2.861 2.972 2.987 2.993 3.010 3.014 3.035 3.036 3.038 3.066 3.101 3.137 3.144 3.158 3.175 3.218 3.241 3.307 3.317

Voided runs per build (each voids its whole round):
