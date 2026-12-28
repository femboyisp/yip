# yip-mesh

[![Crates.io](https://img.shields.io/crates/v/yip-mesh.svg)](https://crates.io/crates/yip-mesh)
[![Documentation](https://docs.rs/yip-mesh/badge.svg)](https://docs.rs/yip-mesh)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue.svg)](https://www.gnu.org/licenses/agpl-3.0.html)

The unified Rust library and SDK for the **yip** high-performance overlay network protocol.

## Features

The `yip-mesh` crate provides modular facade access to all underlying protocol components:

- **`crypto`** (default): AEAD ciphers (ChaCha20-Poly1305), post-quantum hybrid Noise handshakes, BLAKE3 ratchets, and key derivations.
- **`wire`** (default): Zero-allocation framing, wire codec parsing, header obfuscation, and control frame encoding.
- **`transport`** (default): Slotted Reed-Solomon Forward Error Correction (FEC), sliding window packet reassembly, and selective ARQ.
- **`membership`** (default): Cryptographic node identity, self-certifying IPv6 mesh addresses, certificate verification, root sets, and anti-entropy gossip.
- **`device`**: TUN/TAP virtual network device abstractions across Linux.
- **`io`**: High-throughput I/O engines supporting Linux `epoll` and `io_uring` with ring buffer pools.
- **`rendezvous`**: Rendezvous and relay control protocol (node-id derivation, wire codec, server state machine, NAT classification probes and signed NAT observations). No STUN client.
- **`obf`**: Obfuscation envelope, padding, and timing jitter.
- **`utls`**: TLS 1.3 browser mimicry and REALITY camouflage transport.
- **`ca`**: RFC 9591 FROST threshold certificate authority signer and coordinator protocols.
- **`full`**: Enables all modules above.

## Quickstart

Add `yip-mesh` to your `Cargo.toml`:

```toml
[dependencies]
yip-mesh = { version = "0.3", features = ["full"] }
```

### Self-Certifying Mesh Address Generation

```rust
use yip_mesh::membership::{node_addr, node_id};

// A node's X25519 public key (`public=` from `yipd --genkey`).
let public_key = [7u8; 32];

// Its overlay address is `fd` and the first 15 bytes of a BLAKE3 hash of the
// key, so no authority has to assign it, and anyone can check it.
let addr = node_addr(&public_key);
assert_eq!(addr.octets()[0], 0xfd);
assert_eq!(addr, node_addr(&public_key));

// The id it registers under with a rendezvous server.
assert_eq!(node_id(&public_key).len(), 16);
```
