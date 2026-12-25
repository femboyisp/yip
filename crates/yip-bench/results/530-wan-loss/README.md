# WAN loss injection, tested on two namespaces (#530)

`test-wan-loss.log` is the full output of
`crates/yip-bench/wan/tests/test-wan-loss.sh` (unprivileged, in `unshare -Urnm`), run on
Linux 6.18.66. Its first line names the kernel, the tree it ran in (2a89311 plus the changes of
the commit that adds this log) and the first 16 hex digits of the SHA-256 of `loss-lib.sh` and
of the test, which match the files in that commit. The hosts are two network namespaces joined
by a veth pair; the sender's veth has its segmentation offloads off, so like a NIC it cuts a GSO
send into frames after its qdisc. Senders use UDP GSO, 10 segments of 1,200 bytes per send.
Step 9 runs yipd 0.2.1.

Every figure about this test in CHANGELOG.md comes from this log:

- netem on the sender's egress, `loss 1%`: it counted 0.107% lost while 1.060% of 300,000
  datagrams did not arrive (whole GSO sends dropped and counted once).
- netem on the receiver's ifb, `loss 1%`: 0.971% of 300,001 packets, 1,242 bytes per packet
  leaving netem, nothing dropped outside netem or by the sender.
- `gemodel 0.2525% 25% 100% 0%` (1% in bursts of 4): the probe measured 0.932% lost in a mean
  burst of 3.97; netem's own counters 1.065% of 300,000.
- GRO on at the receiver, one TCP stream: netem counted 1,823,769 packets sent, the ifb passed
  76,230 skbs, and the step is void ("batches"). The ingress filter's mirred counter also says
  1,823,769: it counts segments too, so comparing netem with it never sees joined frames.
- yipd 0.2.1 through the ifb, `loss 1%`: 1.003% of 713,640 packets.

No addresses: the namespaces use throwaway 10.66.0.0/24 addresses, and the log prints none.
