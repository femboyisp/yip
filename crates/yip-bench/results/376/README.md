# Local HTTPS ingress measurements

The [isolated test](../../../../bin/yip-edge/tests/run-netns-edge.sh)
started a fresh controller, three enrolled nodes and an edge process
for each row. Both origins were behind a NAT. There was no tunnel warm-up.
The first request used a new certificate from a local test authority.
The second used a certificate already on disk. Curl checked the issuer
and DNS name against the private CA in both cases.

| Challenge | Idle RSS (KiB) | Fresh certificate (ms) | Static certificate (ms) |
|---|---:|---:|---:|
| [HTTP-01](http-01.txt) | 6,924 | 1,783 | 1,214 |
| [TLS-ALPN-01](tls-alpn-01.txt) | 6,852 | 1,489 | 330 |
| [DNS-01](dns-01.txt) | 6,848 | 1,511 | 323 |

RSS is `VmRSS` from `/proc/<pid>/status` for `yip-edge` one second
after launch with no active routes. Time runs from the start of
`yip expose` through two successful HTTPS responses, including the
CLI request, controller poll, tunnel startup and any certificate order.
Each row is one local observation under concurrent host load. No public
DNS propagation, internet RTT, public CA latency or OIDC login is
included. The DNS hook writes its TXT value to a private temporary file.

The host ran Linux 6.18.66, rustc 1.100.1, Python 3.14.8, cryptography
48.0.0 and OpenSSL 3.5.10. [Setup and dependencies](../../../../bin/yip-edge/README.md#isolated-integration-test)
are in the edge guide. From the repository root, run the following,
adjusting the CPU set for the host.

```sh
cargo build --locked --release -p yip-edge -p yipd -p yip-ctrl
for solver in http-01 tls-alpn-01 dns-01; do
    ACME_CHALLENGE=$solver taskset -c 2-4 bash bin/yip-edge/tests/run-netns-edge.sh target/release
done
```
