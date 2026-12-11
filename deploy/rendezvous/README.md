# Public Rendezvous Deployment Guide

This guide documents the production deployment of the public `yip-rendezvous` daemon on `rendezvous.yipmesh.tech:443` (addressing Issue #264).

## 1. Network & DNS Requirements

1. **DNS Records:**
   - `A` record: `rendezvous.yipmesh.tech` pointing to the public IPv4 address of the rendezvous host.
   - `AAAA` record: `rendezvous.yipmesh.tech` pointing to the public IPv6 address of the rendezvous host.
2. **Firewall Ingress Rules:**
   - **UDP port 443**: Primary rendezvous discovery, NAT traversal (STUN-like reflexive address discovery), hole-punching coordination, and blind relay path.

## 2. Automated Service Installation

Run the setup script with administrative privileges. Pick how the server checks registrations:

- **One mesh:** `--roots <path> --network-id <hex32>`. Every registration must be signed by a member of that network.
- **Many networks on one server:** `--roots-dir <dir>`. The directory holds one file per network, named `<network-id-hex32>.roots`, in the same format as `--roots`.
  - Each signed registration is checked against the roots of the network in its certificate.
  - Lookups and relays never cross networks, and a source with no live registration cannot look up a mesh member.
  - The server rescans the directory every 10 s. A new or changed file adds or updates a network; deleting a file removes the network and evicts its members. A file that fails to parse keeps that network's previous roots.
  - Write each file under a temporary name and rename it into place. Dotfiles and names that are not exactly `<hex32>.roots` are ignored.
- **Unsigned:** `--allow-unsigned` accepts registrations that nothing proves: anyone can then claim any node id, and receive its lookups until the owner registers. Peers still authenticate each other end to end. With `--roots-dir`, unsigned registrations can be accepted alongside the configured networks during a migration; the two never see each other.

### Limits and sizing

Each limit only ever refuses something new, a node id or a network. Live registrations are never evicted, and refreshes of existing ones always pass.

| Flag | Default | Refuses |
|---|---|---|
| `--max-registrations <n>` | 65,536 | new node ids once the relay holds this many |
| `--max-peers-per-network <n>` | 8,192 | new node ids in a network at this many, so one network's CA holder cannot fill the relay |
| `--max-unsigned <n>` | 65,536 | new unsigned registrations at this many |
| `--max-networks <n>` | 100,000 | new `.roots` files once this many networks are loaded; the rest load when room frees up |

Measured with `cargo run --release -p yip-bench --example rendezvous_scale`, on one core:

| | Cost |
|---|---|
| A network in `--roots-dir` | about 0.5 KB of memory; about 60 µs of CPU to read and verify once |
| Rescan of an unchanged directory | one `stat`, a few µs |
| Rescan after files changed | only the changed files are read: 1,000 of 100,000 took about 0.3 s |
| A registration | about 0.75 KB of memory |
| First registration of a node | about 10,000 per second per core (two signature checks) |
| Refresh with the same certificate | about 24,000 per second per core (one signature check) |
| Lookup | over 1,000,000 per second per core |

yipd refreshes every 20 s, so one core keeps about 480,000 nodes registered in steady state, and about 200,000 when they all register at once, for example after a restart. A 1 vCPU, 512 MiB relay therefore holds 100,000 networks and a few hundred thousand nodes; set `--max-registrations` to match the memory, at about 0.75 KB per node. Beyond one relay, see #386.

```bash
sudo YIP_RENDEZVOUS_ARGS="--roots-dir /etc/yip-rendezvous/networks" bash deploy/rendezvous/setup-rendezvous.sh
# or, while clients that cannot sign yet are still in use:
sudo YIP_RENDEZVOUS_ARGS="--roots-dir /etc/yip-rendezvous/networks --allow-unsigned" bash deploy/rendezvous/setup-rendezvous.sh
```

The setting is kept in `/etc/default/yip-rendezvous`. An installation from 0.2.0 or earlier needs it before it is upgraded.

The script:
1. Provisions the unprivileged system user and group `yip-rendezvous`.
2. Compiles `bin/yip-rendezvous` with release optimizations (`--release`).
3. Installs the executable into `/usr/local/bin/yip-rendezvous`.
4. Grants `CAP_NET_BIND_SERVICE` so the service binds low-numbered port `443` without root permissions.
5. Installs and starts the hardened systemd unit file at `/etc/systemd/system/yip-rendezvous.service`.
6. Configures `ufw` firewall rules allowing port `443/udp`.

## 3. Systemd Service Management

Check service status:
```bash
sudo systemctl status yip-rendezvous
```

View live service logs:
```bash
sudo journalctl -u yip-rendezvous -f
```

Restart service:
```bash
sudo systemctl restart yip-rendezvous
```

## 4. Health Verification

Run the verification probe against the local host or remote domain:

```bash
bash deploy/rendezvous/verify-rendezvous.sh 127.0.0.1 443
bash deploy/rendezvous/verify-rendezvous.sh rendezvous.yipmesh.tech 443
```
