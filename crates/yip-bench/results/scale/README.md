# EC2 scaling run, 2026-12-27

Two `c6in.16xlarge` servers (64 vCPUs each) in one cluster placement group, main at `fc0fee1`,
`iperf3` with 32 TCP streams for 15 s. Each row is the better of two runs. Two sessions, on
two pairs of servers. Made with [`run-scale-bench.sh`](../../wan/run-scale-bench.sh).

`shards` is the number of worker shards, or of pipeline workers in the `pipeline` rows.
Kernel WireGuard (7.0.0-1021-aws) ran with an MTU of 1380.

Rows left out of `scale.csv`:

- **`io_uring` with 2 or more shards:** yipd uses its sharded epoll engine there, so they did not measure `io_uring`.
- **16 shards:** downloads stalled. yipd now runs at most 8 shards.
- **`pipeline` in the first session:** `iperf3` gave no result (its server was stuck). The second session has these rows.
- **The link without a tunnel:** the run did not record the packet size, so it was not checked against the network card's counters.

`microbench-c6in.16xlarge/` holds the Criterion and codec benchmarks from one of the servers.
