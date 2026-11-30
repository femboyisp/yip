# Per-Peer Mesh IPv4 Routing, `yip-ca`/`yipctl` Helpers, and CI Validation

## Problem Statement

`yipd` currently routes multi-peer mesh traffic exclusively by each peer's self-certifying Mesh IPv6 (`fd...`) address (`by_addr: HashMap<Ipv6Addr, usize>`). IPv4 packets only work in single-peer point-to-point mode via the `peers.len() == 1` fallback in `PeerManager::route_tun_index`. In multi-peer mesh mode, manually assigning IPv4 addresses to `yip0` fails because `PeerManager` has no IPv4/CIDR-to-peer routing table.

## Goals

1. Support per-peer IPv4 addressing and subnet routing in multi-peer mesh mode via both signed membership certificate/gossip advertisement and static `[[peer]] allowed_ips` overrides.
2. Enforce deterministic conflict precedence and ingress reverse-path filtering (RPF) against IPv4 source spoofing.
3. Add `yip-ca` pool allocation (`--ipv4-pool`) and `yipctl` IPv4 status/peer visibility.
4. Add unit tests, privileged Linux `netns` 3-node mesh IPv4 integration tests in CI, and full coverage/mutation-test enforcement.

## Design

### 1. Configuration (`bin/yipd/src/config.rs`)

- `[node]`:
  - `ipv4: Option<(Ipv4Addr, u8)>` (e.g. `ipv4 = "10.99.0.1/24"`): assigned to `yip0` on startup via `ip addr replace`.
  - `advertise_routes: Vec<(Ipv4Addr, u8)>` (e.g. `advertise_routes = ["192.168.50.0/24"]`): optional LAN subnets advertised by this node in its signed certificate.
- `[[peer]]`:
  - `allowed_ips: Vec<(Ipv4Addr, u8)>` (e.g. `allowed_ips = ["10.99.0.2/32", "192.168.50.0/24"]`): static IPv4/CIDR prefixes routed to this peer.

### 2. Signed Membership Certificate Extensions (`crates/yip-membership/src/cert.rs`)

- Add two extension tags to `Cert` (signed by the FROST threshold CA and propagated via existing gossip):
  - `TAG_NODE_IPV4 = 2`: 5 bytes (`[ipv4_octets(4), prefix_len(1)]`).
  - `TAG_ADVERTISED_ROUTES_V4 = 3`: `[count(1), (ipv4_octets(4), prefix_len(1)) * count]`.
- Invalid prefix lengths (`> 32`) or malformed extension lengths are rejected during `Cert` decoding/verification.

### 3. Dual-Stack Routing, Conflict Precedence & Ingress RPF (`bin/yipd/src/peer_manager/routing.rs`)

- **Outbound Lookup (`RouteTableV4`)**:
  - Longest-prefix match over active IPv4 CIDRs (`(Ipv4Addr, u8) -> usize` peer index).
  - `route_tun_index(inner)` checks `ipv6_dst(inner)` against `by_addr` first; if the packet is IPv4 (`ipv4_dst(inner)`), it queries `RouteTableV4`.
  - If `self.membership.is_none() && self.peers.len() == 1` and no CIDR matches, the existing single-peer fallback continues to forward the frame to peer `0` for backward compatibility.
- **Conflict Precedence**:
  - Static `[[peer]] allowed_ips` entries always take precedence over cert/gossip-advertised prefixes.
  - When two dynamic peers advertise identical or overlapping prefixes, the deterministic tie-breaker selects the peer with the lexicographically smallest `public_key` and logs a warning without flapping routes.
- **Ingress Source Check (RPF)**:
  - For inbound IPv4 packets from peer `idx` in multi-peer mesh mode (`peers.len() > 1` or `membership.is_some()`), verify `ipv4_src(inner)` matches one of peer `idx`'s static `allowed_ips` or verified cert-advertised IPv4 prefixes. Packets failing RPF are dropped and counted in metrics.
- **OS TUN Configuration (`bin/yipd/src/tunnel.rs`)**:
  - Assign `[node] ipv4` on `yip0` (`ip addr replace <addr>/<prefix> dev <device>`) and install kernel routes (`ip route replace <cidr> dev <device>`) for configured and discovered peer IPv4 prefixes.

### 4. `yip-ca` & `yipctl` Helpers (`bin/yip-ca`, `bin/yipd/src/ctl.rs`)

- `yip-ca`: Add optional `--ipv4-pool <cidr>` (e.g. `10.99.0.0/16`) sequential/deterministic host allocator when issuing node certificates and `yipd.conf` templates.
- `yipctl status`: Display `Mesh IPv4` when configured alongside `Mesh IPv6`.
- `yipctl peers`: Display each peer's static `allowed_ips` and cert-advertised IPv4 prefixes.

### 5. Testing, CI & Coverage

- **Unit Tests**:
  - `crates/yip-membership`: `TAG_NODE_IPV4` and `TAG_ADVERTISED_ROUTES_V4` encode/decode, FROST signature verification, and malformed extension rejection.
  - `bin/yipd::config`: `[node] ipv4`, `advertise_routes`, and `[[peer]] allowed_ips` parsing and validation.
  - `bin/yipd::peer_manager::routing`: longest-prefix match, static-over-cert precedence, lowest-pubkey conflict tie-break, and ingress RPF spoof rejection.
- **Privileged `netns` Integration Tests (`.github/workflows/integration.yml`)**:
  - 3-node Linux `netns` mesh (`node-a`, `node-b`, `node-c`) testing both Mesh IPv6 and per-peer IPv4 (`10.99.0.1` <-> `10.99.0.2` <-> `10.99.0.3`), subnet routing, and RPF drop of spoofed source IPs.
- **Coverage & Mutants**:
  - Covered by `coverage.yml` (`cargo llvm-cov`) and `mutants.yml`.
