| profile | netem spec | tbf | loss stated % | measured % | packets | check | bytes/skb | check | dropped outside netem | reorder stated % | measured % | packets | check | INVALID because |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | `delay 5ms` | - | 0 | 0.000 | 299929 | ok | 58 | ok | 0 | 0 | 0.000 | 20000 | ok | - |
| jitter-normal | `delay 10ms 3ms distribution normal` | - | 0 | 0.000 | 300000 | ok | 58 | ok | 0 | - | 85.395 | 20000 | n/a | - |
| jitter-pareto | `delay 10ms 5ms distribution pareto` | - | 0 | 0.000 | 300000 | ok | 58 | ok | 0 | - | 94.925 | 20000 | n/a | - |
| reorder | `delay 10ms reorder 25% gap 5` | - | 0 | 0.000 | 300001 | ok | 57 | ok | 0 | 12.5 | 12.525 | 20000 | ok | - |
| duplicate | `delay 5ms duplicate 2%` | - | 0 | 0.000 | 305962 | ok | 58 | ok | 0 | - | 0.000 | 20000 | n/a | - |
| corrupt | `delay 5ms corrupt 0.3%` | - | 0 | 0.000 | 300000 | ok | 58 | ok | 0 | 0 | 0.000 | 19962 | ok | - |
| rate-50mbit | `delay 5ms` | rate 50mbit burst 32kbit latency 50ms | 0 | 0.000 | 300001 | ok | 57 | ok | 0 | 0 | 0.000 | 20000 | ok | - |
| lte | `delay 30ms 10ms distribution normal loss 0.5%` | rate 40mbit burst 64kbit latency 60ms | 0.5 | 0.494 | 300000 | ok | 58 | ok | 0 | - | 94.507 | 19880 | n/a | - |
| starlink | `delay 20ms 6ms distribution normal loss gemodel 0.7576% 75% 100% 0%` | rate 100mbit burst 128kbit latency 50ms | 1 | 1.013 | 300001 | ok | 58 | ok | 0 | - | 91.447 | 19770 | n/a | - |
| wifi-lossy | `delay 4ms 3ms distribution normal loss gemodel 2.3196% 75% 100% 0% duplicate 0.5% corrupt 0.1%` | rate 20mbit burst 32kbit latency 40ms | 3 | 2.954 | 301489 | ok | 58 | ok | 0 | - | 84.964 | 19374 | n/a | - |
| metro-congested | `delay 15ms 8ms distribution pareto loss 0.5% reorder 2%` | rate 10mbit burst 16kbit latency 150ms | 0.5 | 0.505 | 300000 | ok | 58 | ok | 0 | - | 96.779 | 19902 | n/a | - |
