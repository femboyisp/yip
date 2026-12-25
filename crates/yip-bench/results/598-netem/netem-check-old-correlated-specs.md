| profile | netem spec | tbf | loss stated % | measured % | packets | check | bytes/skb | check | dropped outside netem | reorder stated % | measured % | packets | check | INVALID because |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| - | `delay 5ms loss 1% 25%` | - | 1 | 0.000 | 299929 | INVALID | 58 | ok | 0 | - | 0.000 | 20000 | n/a | loss |
| - | `delay 5ms loss 3% 25%` | - | 3 | 0.034 | 300001 | INVALID | 57 | ok | 0 | - | 0.000 | 19994 | n/a | loss |
| - | `delay 10ms reorder 25% 50% gap 5` | - | - | N/A | 0 | n/a | N/A | n/a | N/A | 12.5 | 5.730 | 20000 | INVALID | reorder |
| - | `delay 15ms reorder 2% 25%` | - | - | N/A | 0 | n/a | N/A | n/a | N/A | 2 | 0.020 | 20000 | INVALID | reorder |
