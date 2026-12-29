# Receiving policy measurements for #374

The [lookup benchmark](../../../yip-verify/examples/ingress_filter.rs)
processes 2,000,000 IPv4 UDP packets per run across 256 source keys with
eight rules each. It alternates matches on the last service with misses.
It checks the exact hit count, zero allocation, reallocation and deallocation
events, and a mean below 100 ns. The synthetic keys have distinct first
bytes. The benchmark measures the common lookup path. It does not bound
the worst case for colliding keys or long rule lists. Unit tests cover the
full-key comparison and fallback search.

The [Linux namespace test](../../../../bin/yipd/tests/run-netns-policy.py)
runs two connected peers and a controller on a private bridge. Probes send
UDP on two ports in both directions at roughly 5 ms intervals. The first
policy disables one port. Each of the next three revisions enables the
other port and blocks the old one. The clock starts immediately before
the HTTP PUT on an established connection. For each transition, both peers
must receive the newly allowed flow within 250 ms. At every revision the
receivers must count drops and continue receiving allowed traffic. Any
delivery on a blocked flow sent at least 250 ms after the request fails
the test.

## Measurements

| Profile | Trials | Observations |
| --- | ---: | --- |
| [Release lookup](lookup-release.txt) | 3 | 51.42, 51.01 and 35.97 ns per lookup, zero heap events |
| [Release daemon and controller](netns-release.txt) | 3 | 6.43–31.64 ms across 18 first deliveries |
| [Release daemon and debug controller](netns-ci.txt) | 1 | 24.24–60.67 ms across 6 first deliveries |
| [Release, `YIP_USE_URING=1`](netns-uring.txt) | 1 | 7.80–29.02 ms across 6 first deliveries |

The host ran concurrent Rust builds and tests. These numbers describe
this host and these workloads. The second network profile uses the CI builds.
The final trial requested io_uring. The daemon can fall back to poll if
the driver is unavailable. This test does not identify which ran.

## Development runs

[Earlier lookup measurements](lookup-development.txt) include the hash
map and initial prefix directory that exceeded the budget. A direct
first-key comparison and inline service and prefix checks removed work
on the common path. The final build uses binary search for the remaining
keys in a bucket.

[Earlier all-debug network trials](netns-development.txt) include three
failures under contention. The first two trials timed from before curl
startup. The remaining three timed the actual request. One of the latter
accepted a blocked packet sent 255.149 ms after the request and another
took 257.218 ms to deliver a newly enabled flow. The test retains the
same 250 ms deadline.

## Reproduce

```sh
cargo build --locked --release -p yipd -p yip-ctrl -p yip-verify \
  --bin yipd --bin yip-ctrl --example ingress_filter
cargo build --locked -p yip-ctrl --bin yip-ctrl
for trial in 1 2 3
do
  taskset -c 10 target/release/examples/ingress_filter
done
for profile in release release release debug
do
  sudo taskset -c 6-11 python3 bin/yipd/tests/run-netns-policy.py \
    target/release/yipd "target/$profile/yip-ctrl"
done
sudo env YIP_USE_URING=1 taskset -c 6-11 python3 bin/yipd/tests/run-netns-policy.py \
  target/release/yipd target/release/yip-ctrl
```

Adjust CPU affinity for the machine. The original runs used unprivileged
user, network, mount and PID namespaces with a temporary `/run` in place
of sudo. Each run used fresh local test identities and a fresh database.
