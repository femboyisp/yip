| sender offloads | GSO segment bytes | bytes/skb at netem | skbs in | packets netem saw | batch check | offloads read back |
|---|---|---|---|---|---|---|
| on | 1200 | 12025 | 5007 | 49585 | INVALID | INVALID |
| on | 60 | 641 | 5001 | 49632 | INVALID | INVALID |
| off | 1200 | 1242 | 50000 | 50000 | ok | ok |
