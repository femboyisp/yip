#![forbid(unsafe_code)]

//! Wire witness for the rekey netns tests. Counts distinct handshake
//! flights in each direction, including fragmented v3 handshakes.
//!
//! # Two dead ends, kept here as the record of why this is the design
//!
//! 1. **Diffing the raw masked header bytes is vacuous.** `crates/yip-wire`'s
//!    `Codec::frame` XORs the entire 15-byte logical header — including the
//!    8 `conn_tag` bytes — under a keystream reseeded by that *specific
//!    frame's own* auth tag (see also `bin/yipd/src/peer_manager.rs`'s "UDP
//!    demux: why routing is by source address, not raw conn_tag bytes" doc
//!    comment, which independently notes the same fact). The visible bytes
//!    at `dg[1..9]` therefore differ on *every* Data datagram, even two
//!    datagrams of the exact same epoch — a "capture dg[1..9], assert more
//!    than one distinct value" check would read >1 in a single-epoch,
//!    zero-rekey run too. `run-netns-rekey.sh` still reports this count
//!    (`RAW_DISTINCT_HEADER_PREFIXES`), labeled non-gating/informational.
//!
//! 2. **Passively re-deriving the real session keys is cryptographically
//!    impossible, by design — an earlier version of this tool tried, and
//!    failed 100% of the time, which is how this doc comment came to be
//!    written.** The idea was: replay each captured `[HandshakeInit]`
//!    through a fresh responder-role `yip_crypto::Handshake` (this test
//!    generates both peers' static keys, so it has both `local_private`s),
//!    then re-derive `(auth_key, hp_key, conn_tag)` from the resulting
//!    `channel_binding` the same way `wire_glue::derive_wire_keys` /
//!    `dataplane::conn_tag_from_keys` do. This is unsound: Noise_IK's
//!    responder generates a FRESH RANDOM EPHEMERAL KEY of its own while
//!    producing message 2 (pattern `<- e, ee, se`), and that ephemeral
//!    feeds the `ee`/`se` Diffie-Hellman terms mixed into the transcript
//!    hash. A locally-replayed responder draws its OWN random ephemeral,
//!    not the real peer's — so it derives a syntactically valid but
//!    cryptographically DIFFERENT session every time. Recovering the real
//!    session from a passive capture would require the real ephemeral
//!    PRIVATE key, which is never transmitted and never stored anywhere
//!    this test can reach — that is Noise's forward-secrecy property doing
//!    exactly its job. Trying to work around it (e.g. by MITM-ing the
//!    daemons, or by having yipd leak its ephemeral) is out of scope for a
//!    test-only task and is not attempted here.
//!
//! # What the capture shows
//!
//! Both handshake flights start with the sender's cleartext X25519
//! ephemeral public key. After reassembly it occupies bytes `[1..33]`,
//! immediately after the packet type. The responder's ML-KEM ciphertext
//! follows its X25519 key. Retries, including timestamp and cookie rebuilds,
//! preserve the initiator's X25519 key even when ML-KEM material changes.
//! Count each distinct X25519 key once to avoid counting retransmissions.
//!
//! Distinct ephemeral keys indicate fresh handshake attempts. A capture
//! alone cannot confirm that both peers installed matching keys or that
//! their connection tags changed. Pair this count with the traffic checks
//! in the netns tests.
//!
//! # Relay-envelope unwrap (opt-in, `run-netns-rekey-relay.sh`)
//!
//! On the relay-forced path (milestone 9a/#91 Task 4), the peer<->relay
//! veth never carries a bare `[HandshakeInit]`/`[HandshakeResp]` datagram —
//! `PeerManager::relay_wrap` wraps every relay-routed rekey emission in a
//! `yip_rendezvous::Message::RelaySend` (client -> server) or
//! `RelayDeliver` (server -> client) envelope (`crates/yip-rendezvous/src/
//! proto.rs`). Both envelope kinds prefix the inner yipd datagram with a
//! fixed-width header: `RelaySend` = `[tag=5][src:16][dst:16][payload..]`
//! (inner datagram starts at offset 33), `RelayDeliver` =
//! `[tag=6][src:16][payload..]` (inner datagram starts at offset 17) — see
//! `proto.rs`'s `encode`/`decode` for `Tag::RelaySend`/`Tag::RelayDeliver`.
//!
//! Set `YIP_WITNESS_UNWRAP_RELAY=1` to strip the relay envelope before
//! reassembling handshake flights. Direct fragments share the RelaySend
//! tag, so the parser checks for a valid Init or Resp fragment first.
//!
//! Usage:
//!   rekey_epoch_witness <pcap>
//!   YIP_WITNESS_UNWRAP_RELAY=1 rekey_epoch_witness <pcap>
//!
//! Output (stdout), consumed by `run-netns-rekey.sh` /
//! `run-netns-rekey-relay.sh`:
//!   HANDSHAKE_INIT_PKTS=<n>          reassembled Init flights
//!   HANDSHAKE_RESP_PKTS=<n>          reassembled Resp flights
//!   DISTINCT_INIT_EPHEMERALS=<n>     distinct cleartext initiator ephemerals
//!   DISTINCT_RESP_EPHEMERALS=<n>     distinct cleartext responder ephemerals
//!   COMPLETED_ROUNDS=<n>             min(the two distinct counts above)
//!   RAW_DISTINCT_HEADER_PREFIXES=<n> informational only, see dead end #1
//!
//! Run: `cargo run --release -p yipd --example rekey_epoch_witness -- <pcap>`

use std::env;
use std::fs;

// ── minimal classic-pcap + Ethernet/IPv4/UDP parsing (no new dependency) ───────

struct UdpPkt {
    payload: Vec<u8>,
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    let a: [u8; 4] = b.try_into().expect("4 bytes");
    if le {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    }
}

/// Parse a classic (non-pcapng) pcap file, as written by `tcpdump -w`.
/// Supports both byte orders and both micro/nanosecond-timestamp magic
/// variants (only the byte order matters here -- timestamps are unused).
fn parse_pcap(data: &[u8]) -> Vec<UdpPkt> {
    if data.len() < 24 {
        eprintln!("rekey_epoch_witness: pcap file too short for a global header");
        std::process::exit(1);
    }
    let le = match &data[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        magic => {
            eprintln!("rekey_epoch_witness: unrecognized pcap magic: {magic:02x?}");
            std::process::exit(1);
        }
    };
    let mut out = Vec::new();
    let mut off = 24usize;
    while off + 16 <= data.len() {
        let incl_len = read_u32(&data[off + 8..off + 12], le) as usize;
        off += 16;
        if off + incl_len > data.len() {
            break;
        }
        let pkt = &data[off..off + incl_len];
        off += incl_len;
        if let Some(u) = parse_eth_ipv4_udp(pkt) {
            out.push(u);
        }
    }
    out
}

/// Strip a 14-byte Ethernet header, an IPv4 header (variable IHL), and an
/// 8-byte UDP header, returning the destination port and UDP payload bytes.
/// Returns `None` for anything that is not an Ethernet/IPv4/UDP frame.
fn parse_eth_ipv4_udp(pkt: &[u8]) -> Option<UdpPkt> {
    if pkt.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype != 0x0800 {
        return None; // not IPv4
    }
    let ip = &pkt[14..];
    if ip.len() < 20 {
        return None;
    }
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    let proto = ip[9];
    if proto != 17 {
        return None; // not UDP
    }
    let udp = &ip[ihl..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp.len() < 8 {
        return None;
    }
    let payload_end = udp_len.min(udp.len());
    if payload_end < 8 {
        return None;
    }
    Some(UdpPkt {
        payload: udp[8..payload_end].to_vec(),
    })
}

const TYPE_HANDSHAKE_INIT: u8 = 0;
const TYPE_HANDSHAKE_RESP: u8 = 1;
const TYPE_DATA: u8 = 2;

/// `yip_rendezvous::proto::Tag::RelaySend` / `Tag::RelayDeliver` (see
/// `crates/yip-rendezvous/src/proto.rs`). Only meaningful when the
/// `YIP_WITNESS_UNWRAP_RELAY` opt-in is set — see the module doc.
const RELAY_SEND_TAG: u8 = 5;
const RELAY_DELIVER_TAG: u8 = 6;
/// `RelaySend` = `[tag:1][src:16][dst:16][payload..]` — inner datagram at 33.
const RELAY_SEND_INNER_OFFSET: usize = 33;
/// `RelayDeliver` = `[tag:1][src:16][payload..]` — inner datagram at 17.
const RELAY_DELIVER_INNER_OFFSET: usize = 17;

/// Strip a `RelaySend`/`RelayDeliver` rendezvous envelope from `payload`,
/// returning the inner yipd datagram. Only called when the
/// `YIP_WITNESS_UNWRAP_RELAY` opt-in is enabled. Anything that isn't
/// recognizably one of those two envelope tags (including a too-short
/// buffer) passes through unchanged — panic-safe via `.get(..)`, never
/// indexes past the end.
fn unwrap_relay_envelope(payload: &[u8]) -> &[u8] {
    match payload.first() {
        Some(&RELAY_SEND_TAG) => {
            // `PACKET_TYPE_HANDSHAKE_FRAG` is also 5: a direct (non-relayed)
            // fragmented HandshakeInit/Resp on a capture with
            // `YIP_WITNESS_UNWRAP_RELAY=1` must not have 33 bytes stripped as a
            // `RelaySend` envelope.
            if let Ok(f) = yip_wire::fragment::HandshakeFragment::decode(payload) {
                if (f.target_packet_type == TYPE_HANDSHAKE_INIT
                    || f.target_packet_type == TYPE_HANDSHAKE_RESP)
                    && f.total_len >= 33
                {
                    return payload;
                }
            }
            payload.get(RELAY_SEND_INNER_OFFSET..).unwrap_or(&[])
        }
        Some(&RELAY_DELIVER_TAG) => payload.get(RELAY_DELIVER_INNER_OFFSET..).unwrap_or(&[]),
        _ => payload,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: rekey_epoch_witness <pcap>");
        std::process::exit(2);
    }
    let pcap_path = &args[1];
    // Opt-in only (see module doc): the 9a direct-path run-netns-rekey.sh
    // never sets this, so its behavior is byte-for-byte unchanged.
    let unwrap_relay = env::var("YIP_WITNESS_UNWRAP_RELAY")
        .map(|v| v == "1")
        .unwrap_or(false);

    let data = fs::read(pcap_path).unwrap_or_else(|e| {
        eprintln!("rekey_epoch_witness: read {pcap_path}: {e}");
        std::process::exit(1);
    });
    let pkts = parse_pcap(&data);

    let mut init_ephemerals: Vec<[u8; 32]> = Vec::new();
    let mut resp_ephemerals: Vec<[u8; 32]> = Vec::new();
    let mut init_pkt_count = 0u32;
    let mut resp_pkt_count = 0u32;
    // All v3 Inits exceed 1400 bytes. A response may fragment too.
    let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();

    for p in &pkts {
        let inner: &[u8] = if unwrap_relay {
            unwrap_relay_envelope(&p.payload)
        } else {
            &p.payload
        };
        if inner.is_empty() {
            continue;
        }
        let Ok(Some(datagram)) = reassembler.process_datagram(inner) else {
            continue;
        };
        match datagram[0] {
            TYPE_HANDSHAKE_INIT => {
                let Some(ephemeral) = yipd::handshake::init_ephemeral(&datagram) else {
                    continue;
                };
                init_pkt_count += 1;
                if !init_ephemerals.contains(&ephemeral) {
                    init_ephemerals.push(ephemeral);
                }
            }
            TYPE_HANDSHAKE_RESP => {
                let Some(ephemeral) = yipd::handshake::resp_ephemeral(&datagram) else {
                    continue;
                };
                resp_pkt_count += 1;
                if !resp_ephemerals.contains(&ephemeral) {
                    resp_ephemerals.push(ephemeral);
                }
            }
            _ => continue,
        }
    }

    let completed_rounds = init_ephemerals.len().min(resp_ephemerals.len());

    println!("HANDSHAKE_INIT_PKTS={init_pkt_count}");
    println!("HANDSHAKE_RESP_PKTS={resp_pkt_count}");
    println!("DISTINCT_INIT_EPHEMERALS={}", init_ephemerals.len());
    println!("DISTINCT_RESP_EPHEMERALS={}", resp_ephemerals.len());
    println!("COMPLETED_ROUNDS={completed_rounds}");

    // Informational only, NOT itself a rotation proof (see dead end #1
    // above): the raw masked dg[1..9] bytes on Data frames, deduplicated.
    // Expect this to be large (close to the Data-datagram count) even in a
    // hypothetical single-epoch run, since the header mask is reseeded by
    // each frame's own auth tag -- it is not a stable per-epoch identifier.
    let mut raw_prefixes: Vec<[u8; 8]> = Vec::new();
    for p in &pkts {
        if p.payload.len() < 9 || p.payload[0] != TYPE_DATA {
            continue;
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&p.payload[1..9]);
        if !raw_prefixes.contains(&prefix) {
            raw_prefixes.push(prefix);
        }
    }
    println!(
        "RAW_DISTINCT_HEADER_PREFIXES={} (informational only -- NOT proof of rotation; see module doc)",
        raw_prefixes.len()
    );
}
