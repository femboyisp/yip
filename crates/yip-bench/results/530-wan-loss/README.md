# WAN loss injection, tested on two namespaces (#530)

`test-wan-loss.log` is the full output of
`crates/yip-bench/wan/tests/test-wan-loss.sh` (unprivileged, in `unshare -Urnm`),
run on Linux 6.18.66 with the loss-lib.sh, run-wan-bench.sh and test of the commit that adds
this file. The hosts are two network namespaces joined by a veth pair; the sender's veth has
its segmentation offloads off, so like a NIC it cuts a GSO send into frames after its qdisc.
Senders use UDP GSO, 10 segments of 1,200 bytes per send. Step 9 runs yipd 0.2.1.

Every figure about this test in CHANGELOG.md comes from this log:

- netem on the sender's egress, `loss 1%`: it counted 0.098% lost while 0.967% of 300,000
  datagrams did not arrive (whole GSO sends dropped and counted once).
- netem on the receiver's ifb, `loss 1%`: 0.986% of 300,001 packets, 1,242 bytes per packet
  leaving netem, nothing dropped outside netem or by the sender.
- `gemodel 0.2525% 25% 100% 0%` (1% in bursts of 4): the probe measured 1.080% lost in a mean
  burst of 4.24; netem's own counters 1.036% of 300,000.
- GRO on at the receiver, one TCP stream: netem counted 2,373,547 packets sent, the ifb passed
  102,950 skbs, and the step is void ("batches"). The ingress filter's mirred counter also says
  2,373,547: it counts segments too, so comparing netem with it never sees joined frames.
- yipd 0.2.1 through the ifb, `loss 1%`: 0.995% of 781,282 packets.

No addresses: the namespaces use throwaway 10.66.0.0/24 addresses, and the log prints none.
