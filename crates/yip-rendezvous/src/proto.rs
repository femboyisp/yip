//! Node-id derivation and the rendezvous wire `Message` codec.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use subtle::ConstantTimeEq;
use yip_membership::{Cert, Record};

pub const RENDEZVOUS_NODE_ID_CONTEXT_V2: &str = "yip-v2-rendezvous-node-id";
pub const RENDEZVOUS_REG_AUTH_KEY_CONTEXT_V2: &str = "yip-v2-reg-auth-key";

/// Transport discriminator for `RegChallenge` / `RegisterSignedV2` over UDP.
pub const REG_TRANSPORT_UDP: u8 = 1;
/// Transport discriminator for `RegChallenge` / `RegisterSignedV2` over TLS.
pub const REG_TRANSPORT_TLS: u8 = 2;
/// Domain separation prefix for `RegisterSignedV2` Ed25519 proofs.
pub const REG_V2_SIGNING_CONTEXT: &[u8] = b"YIP-RDV-REG-V2\0";

/// A rendezvous identity: `BLAKE3-KDF(RENDEZVOUS_NODE_ID_CONTEXT_V2, pubkey)[..16]`.
/// Distinct domain from `yipd`'s `node_addr` so the two derivations never coincide.
pub type NodeId = [u8; 16];

/// Derive a node's rendezvous id from its X25519 public key using BLAKE3.
pub fn derive_node_id(public_key: &[u8; 32]) -> NodeId {
    let digest = blake3::derive_key(RENDEZVOUS_NODE_ID_CONTEXT_V2, public_key);
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&digest[0..16]);
    node_id
}

/// Derive a node's rendezvous id from its X25519 public key (alias for `derive_node_id`).
pub fn node_id(pubkey: &[u8; 32]) -> NodeId {
    derive_node_id(pubkey)
}

/// Compute a 128-bit BLAKE3 registration MAC.
pub fn compute_register_mac(key: &[u8; 32], payload: &[u8]) -> [u8; 16] {
    let hash = blake3::keyed_hash(key, payload);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&hash.as_bytes()[0..16]);
    mac
}

/// Constant-time verification of `mac` against the expected BLAKE3 registration MAC.
pub fn verify_register_mac(key: &[u8; 32], payload: &[u8], mac: &[u8; 16]) -> bool {
    let expected = compute_register_mac(key, payload);
    expected.ct_eq(mac).into()
}

/// 24-byte payload for registration MAC: `node(16) || counter(8)`.
pub fn register_auth_payload(node: &NodeId, counter: u64) -> [u8; 24] {
    let mut payload = [0u8; 24];
    payload[0..16].copy_from_slice(node);
    payload[16..24].copy_from_slice(&counter.to_be_bytes());
    payload
}

/// Derive a 32-byte registration auth key from a 16-byte obfuscation key.
pub fn derive_reg_auth_key(obf_key: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key(RENDEZVOUS_REG_AUTH_KEY_CONTEXT_V2, obf_key)
}

/// Compute a 128-bit MAC for authenticated rootless rendezvous registration.
pub fn compute_register_auth_mac(obf_key: &[u8; 16], node: &NodeId, counter: u64) -> [u8; 16] {
    let key = derive_reg_auth_key(obf_key);
    let payload = register_auth_payload(node, counter);
    compute_register_mac(&key, &payload)
}

/// Constant-time verification of `mac` against the expected registration auth MAC.
pub fn verify_register_auth_mac(
    obf_key: &[u8; 16],
    node: &NodeId,
    counter: u64,
    mac: &[u8; 16],
) -> bool {
    let key = derive_reg_auth_key(obf_key);
    let payload = register_auth_payload(node, counter);
    verify_register_mac(&key, &payload, mac)
}

/// Canonical 88-byte signing payload for `Message::RegisterSignedV2`:
/// `b"YIP-RDV-REG-V2\0" || relay_id(32) || [transport] || nonce(16) || node_id(16) || seq.to_be_bytes()(8)`.
pub fn reg_v2_signing_body(
    relay_id: &[u8; 32],
    transport: u8,
    nonce: &[u8; 16],
    node_id: &NodeId,
    seq: u64,
) -> [u8; 88] {
    let mut out = [0u8; 88];
    out[0..15].copy_from_slice(REG_V2_SIGNING_CONTEXT);
    out[15..47].copy_from_slice(relay_id);
    out[47] = transport;
    out[48..64].copy_from_slice(nonce);
    out[64..80].copy_from_slice(node_id);
    out[80..88].copy_from_slice(&seq.to_be_bytes());
    out
}

/// Sign a `Message::RegisterSignedV2` proof with the member's 32-byte Ed25519
/// signing key seed.
pub fn sign_reg_v2(
    member_sign_priv: &[u8; 32],
    relay_id: &[u8; 32],
    transport: u8,
    nonce: &[u8; 16],
    node_id: &NodeId,
    seq: u64,
) -> [u8; 64] {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(member_sign_priv);
    let body = reg_v2_signing_body(relay_id, transport, nonce, node_id, seq);
    sk.sign(&body).to_bytes()
}

/// Verify a `Message::RegisterSignedV2` Ed25519 proof against
/// `member_sign_pubkey`.
pub fn verify_reg_v2(
    member_sign_pubkey: &[u8; 32],
    relay_id: &[u8; 32],
    transport: u8,
    nonce: &[u8; 16],
    node_id: &NodeId,
    seq: u64,
    reg_sig: &[u8; 64],
) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(member_sign_pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(reg_sig);
    let body = reg_v2_signing_body(relay_id, transport, nonce, node_id, seq);
    vk.verify(&body, &sig).is_ok()
}

/// The largest message a relay takes, obfuscated. A signed registration with
/// an ML-KEM-1024 certificate and 8 endpoints is over 2 KiB.
pub const MAX_MESSAGE: usize = 4096;

/// The body of a `RegChallenge`: relay id, transport and nonce. The request
/// is padded to it.
const REG_CHALLENGE_BODY: usize = 32 + 1 + 16;

/// Message-type discriminants (the only permitted `as u8` in this crate).
#[repr(u8)]
enum Tag {
    Register = 0,
    Lookup = 1,
    PeerInfo = 2,
    NotFound = 3,
    PunchHint = 4,
    RelaySend = 5,
    RelayDeliver = 6,
    RegisterSigned = 7,
    RegisterAuth = 8,
    Reflect = 9,
    Reflected = 10,
    NatObs = 11,
    RegChallengeReq = 12,
    RegChallenge = 13,
    RegisterSignedV2 = 14,
}

/// [`Message::Reflect`] flag: answer from the server's other IP address
/// (RFC 5780's CHANGE-REQUEST "change IP" bit, same value).
pub const CHANGE_IP: u8 = 0x04;
/// [`Message::Reflect`] flag: answer from the server's other port (RFC 5780's
/// "change port" bit, same value).
pub const CHANGE_PORT: u8 = 0x02;
/// The encoded length of every [`Message::Reflect`]: the tag, txid and flags,
/// zero-padded. It is longer than the longest [`Message::Reflected`]
/// ([`REFLECTED_MAX_LEN`]), so the reply to a spoofed source is never larger
/// than the request (no amplification).
pub const REFLECT_LEN: usize = 64;
/// The longest encoded [`Message::Reflected`]: tag, txid, flags, an IPv6
/// observed address, the other port and an IPv6 other address.
pub const REFLECTED_MAX_LEN: usize = 1 + 8 + 1 + 19 + 2 + 19;

/// Most addresses one [`NatObservations`] carries.
pub const MAX_NAT_OBS: usize = 8;
/// Domain separation for a [`NatObservations`] signature: never a valid
/// directory record or any other signed object.
pub const NAT_OBS_CONTEXT: &[u8] = b"yip-nat-obs-v1";

/// A member's NAT observations (#568): the public addresses its newest NAT
/// mappings got, signed with its record-signing key. Not a directory record
/// and never gossiped: it rides only in [`Message::NatObs`]. An empty list
/// withdraws earlier observations. The cert is carried so a receiver can
/// verify it without the member's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatObservations {
    pub cert: Cert,
    /// Strictly increasing per member (its registration counter).
    pub seq: u64,
    pub addrs: Vec<SocketAddr>,
    pub sig: [u8; 64],
}

impl NatObservations {
    /// The signed bytes: [`NAT_OBS_CONTEXT`], the network id, the node id,
    /// `seq`, the address count and the addresses.
    pub fn signing_body(cert: &Cert, seq: u64, addrs: &[SocketAddr]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + addrs.len() * 19);
        out.extend_from_slice(NAT_OBS_CONTEXT);
        out.extend_from_slice(&cert.network_id);
        out.extend_from_slice(&node_id(&cert.member_pubkey));
        out.extend_from_slice(&seq.to_be_bytes());
        out.push(u8::try_from(addrs.len()).unwrap_or(u8::MAX));
        for a in addrs {
            put_addr(&mut out, a);
        }
        out
    }

    /// Sign `addrs` (at most [`MAX_NAT_OBS`] are kept) at `seq` with the
    /// member's record-signing key.
    pub fn sign(cert: Cert, seq: u64, addrs: &[SocketAddr], sign_priv: &[u8; 32]) -> Self {
        let addrs: Vec<SocketAddr> = addrs.iter().copied().take(MAX_NAT_OBS).collect();
        let body = Self::signing_body(&cert, seq, &addrs);
        let sig = yip_membership::record::sign(&body, sign_priv);
        Self {
            cert,
            seq,
            addrs,
            sig,
        }
    }

    /// The member's node id (from its cert).
    pub fn node(&self) -> NodeId {
        node_id(&self.cert.member_pubkey)
    }

    /// Whether `sig` is the cert's record-signing key's signature over the
    /// body. The cert itself is not checked here: against the CA by the
    /// receiver, against the stored registration by the server.
    pub fn sig_ok(&self) -> bool {
        if self.addrs.len() > MAX_NAT_OBS {
            return false;
        }
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&self.cert.member_sign_pubkey) else {
            return false;
        };
        let body = Self::signing_body(&self.cert, self.seq, &self.addrs);
        key.verify_strict(&body, &ed25519_dalek::Signature::from_bytes(&self.sig))
            .is_ok()
    }
}

/// A rendezvous/relay control message. See the 2b spec for direction/semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Register {
        node: NodeId,
        /// Monotonic per-node freshness counter (anti-replay). Strictly
        /// increasing across a node's registrations; the relay rejects any
        /// Register whose counter is not greater than the last seen.
        counter: u64,
    },
    Lookup {
        node: NodeId,
    },
    PeerInfo {
        node: NodeId,
        reflexive: SocketAddr,
        /// The requested node's signed directory record, when the relay has
        /// one on file. `None` for legacy datagrams (no trailing presence
        /// byte) or when no record is available.
        record: Option<Record>,
    },
    NotFound {
        node: NodeId,
    },
    PunchHint {
        node: NodeId,
        reflexive: SocketAddr,
    },
    RelaySend {
        src: NodeId,
        dst: NodeId,
        payload: Vec<u8>,
    },
    RelayDeliver {
        src: NodeId,
        payload: Vec<u8>,
    },
    /// A self-authenticating registration: the relay verifies `record`
    /// itself rather than trusting an unauthenticated `counter`.
    RegisterSigned {
        record: Record,
    },
    /// A symmetric MAC-authenticated registration for rootless relay/rendezvous:
    /// verified via `verify_register_mac` under `obf_psk` to prevent false upgrades.
    RegisterAuth {
        node: NodeId,
        counter: u64,
        mac: [u8; 16],
    },
    /// Client -> server (#568): "what address do you see me at?". The server
    /// answers [`Message::Reflected`] to the source address only, from its
    /// other IP and/or port when `change` asks for it ([`CHANGE_IP`],
    /// [`CHANGE_PORT`]) and it has one. Stateless: it never registers or
    /// moves a registration. Always encoded as [`REFLECT_LEN`] bytes.
    Reflect {
        /// Echoed in the answer, so the client matches it to its test.
        txid: [u8; 8],
        change: u8,
    },
    /// Server -> client: the answer to a [`Message::Reflect`].
    Reflected {
        txid: [u8; 8],
        /// The `change` bits the server applied (those it has an address for).
        applied: u8,
        /// The source address the server saw the `Reflect` come from.
        observed: SocketAddr,
        /// The server's other port (`--nat-alt-port`), if it has one.
        other_port: Option<u16>,
        /// The server's other IP address (`--nat-alt-ip`), if it has one.
        other_ip: Option<IpAddr>,
    },
    /// A member's signed NAT observations (#568). Client -> server: `seen`
    /// is `None`; the server keeps the latest for the sender's registration.
    /// Server -> client: `seen` is where the server sees that member, and
    /// the message goes to a member that looked it up, and to a member it
    /// looked up. Members before #568 do not decode the tag and ignore it.
    NatObs {
        seen: Option<SocketAddr>,
        obs: Box<NatObservations>,
    },
    /// Request a stateless registration challenge before sending
    /// `RegisterSignedV2`.
    RegChallengeReq,
    /// Stateless registration challenge binding `(relay_id, transport,
    /// source/connection, time_bucket)` in `nonce`.
    RegChallenge {
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
    },
    /// Relay- and transport-bound signed registration (v0.3.0): carries a
    /// member Ed25519 proof over `(relay_id, transport, nonce, node_id, seq)`.
    RegisterSignedV2 {
        record: Box<Record>,
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
        reg_sig: [u8; 64],
    },
}

/// Encode `record` onto `out` as a big-endian `u16` length prefix followed
/// by its `Record::encode` bytes, mirroring how `record_signing_body`
/// length-prefixes the embedded cert (`Record::decode` requires an exact
/// slice, so a self-delimiting length prefix is required to embed one
/// record inside another message).
#[expect(
    clippy::expect_used,
    reason = "encoded directory records are bounded well below u16::MAX"
)]
fn put_record(out: &mut Vec<u8>, record: &Record) {
    let mut bytes = Vec::new();
    record.encode(&mut bytes);
    let len = u16::try_from(bytes.len()).expect("record fits in u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes);
}

/// Parse a length-prefixed record from the front of `buf`. Returns the
/// record, or `None` if the length prefix, slice, or record contents are
/// invalid/truncated (fail-closed).
fn take_record(buf: &[u8]) -> Option<Record> {
    let len = usize::from(u16::from_be_bytes(buf.get(..2)?.try_into().ok()?));
    let record_bytes = buf.get(2..2 + len)?;
    Record::decode(record_bytes)
}

fn put_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn take_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let (&fam, rest) = buf.split_first()?;
    let (ip, used): (IpAddr, usize) = match fam {
        4 => {
            let o: [u8; 4] = rest.get(..4)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(o)), 4)
        }
        6 => {
            let o: [u8; 16] = rest.get(..16)?.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(o)), 16)
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = rest.get(used..used + 2)?.try_into().ok()?;
    let port = u16::from_be_bytes(port_bytes);
    Some((SocketAddr::new(ip, port), 1 + used + 2))
}

/// Serialize `msg` onto `out` (appends; caller clears if reusing).
pub fn encode(msg: &Message, out: &mut Vec<u8>) {
    match msg {
        Message::Register { node, counter } => {
            out.push(Tag::Register as u8);
            out.extend_from_slice(node);
            out.extend_from_slice(&counter.to_be_bytes());
        }
        Message::Lookup { node } => {
            out.push(Tag::Lookup as u8);
            out.extend_from_slice(node);
        }
        Message::PeerInfo {
            node,
            reflexive,
            record,
        } => {
            out.push(Tag::PeerInfo as u8);
            out.extend_from_slice(node);
            put_addr(out, reflexive);
            match record {
                Some(r) => {
                    out.push(1);
                    put_record(out, r);
                }
                None => out.push(0),
            }
        }
        Message::NotFound { node } => {
            out.push(Tag::NotFound as u8);
            out.extend_from_slice(node);
        }
        Message::PunchHint { node, reflexive } => {
            out.push(Tag::PunchHint as u8);
            out.extend_from_slice(node);
            put_addr(out, reflexive);
        }
        Message::RelaySend { src, dst, payload } => {
            out.push(Tag::RelaySend as u8);
            out.extend_from_slice(src);
            out.extend_from_slice(dst);
            out.extend_from_slice(payload);
        }
        Message::RelayDeliver { src, payload } => {
            out.push(Tag::RelayDeliver as u8);
            out.extend_from_slice(src);
            out.extend_from_slice(payload);
        }
        Message::RegisterSigned { record } => {
            out.push(Tag::RegisterSigned as u8);
            put_record(out, record);
        }
        Message::RegisterAuth { node, counter, mac } => {
            out.push(Tag::RegisterAuth as u8);
            out.extend_from_slice(node);
            out.extend_from_slice(&counter.to_be_bytes());
            out.extend_from_slice(mac);
        }
        Message::Reflect { txid, change } => {
            let start = out.len();
            out.push(Tag::Reflect as u8);
            out.extend_from_slice(txid);
            out.push(*change);
            out.resize(start + REFLECT_LEN, 0);
        }
        Message::Reflected {
            txid,
            applied,
            observed,
            other_port,
            other_ip,
        } => {
            out.push(Tag::Reflected as u8);
            out.extend_from_slice(txid);
            out.push(*applied);
            put_addr(out, observed);
            out.extend_from_slice(&other_port.unwrap_or(0).to_be_bytes());
            match other_ip {
                Some(ip) => put_addr(out, &SocketAddr::new(*ip, 0)),
                None => out.push(0),
            }
        }
        Message::NatObs { seen, obs } => {
            out.push(Tag::NatObs as u8);
            match seen {
                Some(a) => put_addr(out, a),
                None => out.push(0),
            }
            let mut cert = Vec::new();
            obs.cert.encode(&mut cert);
            #[expect(
                clippy::expect_used,
                reason = "encoded certificates are bounded well below u16::MAX"
            )]
            let len = u16::try_from(cert.len()).expect("cert fits in u16");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&cert);
            out.extend_from_slice(&obs.seq.to_be_bytes());
            let n = obs.addrs.len().min(MAX_NAT_OBS);
            out.push(u8::try_from(n).unwrap_or(0));
            for a in &obs.addrs[..n] {
                put_addr(out, a);
            }
            out.extend_from_slice(&obs.sig);
        }
        Message::RegChallengeReq => {
            out.push(Tag::RegChallengeReq as u8);
            // As long as the answer, which goes to an unproven address.
            out.resize(out.len() + REG_CHALLENGE_BODY, 0);
        }
        Message::RegChallenge {
            relay_id,
            transport,
            nonce,
        } => {
            out.push(Tag::RegChallenge as u8);
            out.extend_from_slice(relay_id);
            out.push(*transport);
            out.extend_from_slice(nonce);
        }
        Message::RegisterSignedV2 {
            record,
            relay_id,
            transport,
            nonce,
            reg_sig,
        } => {
            out.push(Tag::RegisterSignedV2 as u8);
            out.extend_from_slice(relay_id);
            out.push(*transport);
            out.extend_from_slice(nonce);
            out.extend_from_slice(reg_sig);
            put_record(out, record);
        }
    }
}

/// The body of a [`Message::NatObs`]; every byte must be used.
fn decode_nat_obs(buf: &[u8]) -> Option<Message> {
    let (seen, mut pos) = match buf.first()? {
        0 => (None, 1),
        _ => {
            let (a, used) = take_addr(buf)?;
            (Some(a), used)
        }
    };
    let cert_len = usize::from(u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?));
    pos += 2;
    let cert = Cert::decode(buf.get(pos..pos + cert_len)?)?;
    pos += cert_len;
    let seq = u64::from_be_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
    pos += 8;
    let n = usize::from(*buf.get(pos)?);
    pos += 1;
    if n > MAX_NAT_OBS {
        return None;
    }
    let mut addrs = Vec::with_capacity(n);
    for _ in 0..n {
        let (a, used) = take_addr(buf.get(pos..)?)?;
        addrs.push(a);
        pos += used;
    }
    let sig: [u8; 64] = buf.get(pos..pos + 64)?.try_into().ok()?;
    if pos + 64 != buf.len() {
        return None;
    }
    Some(Message::NatObs {
        seen,
        obs: Box::new(NatObservations {
            cert,
            seq,
            addrs,
            sig,
        }),
    })
}

/// Parse one datagram into a `Message`, or `None` if malformed/truncated.
pub fn decode(buf: &[u8]) -> Option<Message> {
    let (&tag, rest) = buf.split_first()?;
    let node16 = |b: &[u8]| -> Option<NodeId> { b.get(..16)?.try_into().ok() };
    match tag {
        t if t == Tag::Register as u8 => {
            let node = node16(rest)?;
            let counter = u64::from_be_bytes(rest.get(16..24)?.try_into().ok()?);
            Some(Message::Register { node, counter })
        }
        t if t == Tag::Lookup as u8 => Some(Message::Lookup {
            node: node16(rest)?,
        }),
        t if t == Tag::NotFound as u8 => Some(Message::NotFound {
            node: node16(rest)?,
        }),
        t if t == Tag::PeerInfo as u8 => {
            let node = node16(rest)?;
            let (reflexive, used) = take_addr(rest.get(16..)?)?;
            let after_addr = rest.get(16 + used..)?;
            let record = match after_addr.first() {
                Some(0) => None,
                Some(1) => {
                    let record = take_record(after_addr.get(1..)?)?;
                    Some(record)
                }
                Some(_) => return None,
                // No trailing presence byte: a legacy datagram. Treat as
                // `None` for backward compatibility.
                None => None,
            };
            Some(Message::PeerInfo {
                node,
                reflexive,
                record,
            })
        }
        t if t == Tag::PunchHint as u8 => {
            let node = node16(rest)?;
            let (reflexive, _) = take_addr(rest.get(16..)?)?;
            Some(Message::PunchHint { node, reflexive })
        }
        t if t == Tag::RelaySend as u8 => {
            let src = node16(rest)?;
            let dst = node16(rest.get(16..)?)?;
            Some(Message::RelaySend {
                src,
                dst,
                payload: rest.get(32..)?.to_vec(),
            })
        }
        t if t == Tag::RelayDeliver as u8 => {
            let src = node16(rest)?;
            Some(Message::RelayDeliver {
                src,
                payload: rest.get(16..)?.to_vec(),
            })
        }
        t if t == Tag::RegisterSigned as u8 => {
            let record = take_record(rest)?;
            Some(Message::RegisterSigned { record })
        }
        t if t == Tag::RegisterAuth as u8 => {
            if rest.len() != 40 {
                return None;
            }
            let node = node16(rest)?;
            let counter = u64::from_be_bytes(rest.get(16..24)?.try_into().ok()?);
            let mac: [u8; 16] = rest.get(24..40)?.try_into().ok()?;
            Some(Message::RegisterAuth { node, counter, mac })
        }
        t if t == Tag::Reflect as u8 => {
            // Shorter than REFLECT_LEN: could be answered with more bytes
            // than it carried, so it is not a Reflect.
            if buf.len() < REFLECT_LEN {
                return None;
            }
            let txid: [u8; 8] = rest.get(..8)?.try_into().ok()?;
            Some(Message::Reflect {
                txid,
                change: *rest.get(8)?,
            })
        }
        t if t == Tag::Reflected as u8 => {
            let txid: [u8; 8] = rest.get(..8)?.try_into().ok()?;
            let applied = *rest.get(8)?;
            let (observed, used) = take_addr(rest.get(9..)?)?;
            let after = rest.get(9 + used..)?;
            let port = u16::from_be_bytes(after.get(..2)?.try_into().ok()?);
            let other_ip = match after.get(2)? {
                0 => None,
                _ => Some(take_addr(after.get(2..)?)?.0.ip()),
            };
            Some(Message::Reflected {
                txid,
                applied,
                observed,
                other_port: (port != 0).then_some(port),
                other_ip,
            })
        }
        t if t == Tag::NatObs as u8 => decode_nat_obs(rest),
        t if t == Tag::RegChallengeReq as u8 => {
            if rest.len() != REG_CHALLENGE_BODY {
                return None;
            }
            Some(Message::RegChallengeReq)
        }
        t if t == Tag::RegChallenge as u8 => {
            if rest.len() != REG_CHALLENGE_BODY {
                return None;
            }
            let relay_id: [u8; 32] = rest.get(0..32)?.try_into().ok()?;
            let transport = *rest.get(32)?;
            let nonce: [u8; 16] = rest.get(33..49)?.try_into().ok()?;
            Some(Message::RegChallenge {
                relay_id,
                transport,
                nonce,
            })
        }
        t if t == Tag::RegisterSignedV2 as u8 => {
            let relay_id: [u8; 32] = rest.get(0..32)?.try_into().ok()?;
            let transport = *rest.get(32)?;
            let nonce: [u8; 16] = rest.get(33..49)?.try_into().ok()?;
            let reg_sig: [u8; 64] = rest.get(49..113)?.try_into().ok()?;
            let rec_slice = rest.get(113..)?;
            let rec_len = usize::from(u16::from_be_bytes(rec_slice.get(..2)?.try_into().ok()?));
            if rec_slice.len() != 2 + rec_len {
                return None;
            }
            let record = Record::decode(rec_slice.get(2..2 + rec_len)?)?;
            Some(Message::RegisterSignedV2 {
                record: Box::new(record),
                relay_id,
                transport,
                nonce,
                reg_sig,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn node_id_is_deterministic_and_16_bytes() {
        let pk = [7u8; 32];
        let a = node_id(&pk);
        assert_eq!(a.len(), 16);
        assert_eq!(node_id(&pk), a);
        assert_ne!(node_id(&pk), node_id(&[8u8; 32]));
    }

    #[test]
    fn test_blake3_node_id_kat() {
        let pk = [7u8; 32];
        let id = derive_node_id(&pk);
        let digest = blake3::derive_key(RENDEZVOUS_NODE_ID_CONTEXT_V2, &pk);
        assert_eq!(id, digest[0..16]);
        assert_eq!(id, node_id(&pk));
    }

    fn roundtrip(msg: Message) {
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(decode(&buf), Some(msg));
    }

    #[test]
    fn decode_rejects_invalid_address_family() {
        // A PeerInfo whose address family byte is neither 4 nor 6 must be
        // rejected (fail-closed), not misparsed.
        let mut buf = vec![Tag::PeerInfo as u8];
        buf.extend_from_slice(&[7u8; 16]); // node
        buf.push(99); // invalid family (valid are 4 / 6)
        buf.extend_from_slice(&[0u8; 4]);
        assert_eq!(decode(&buf), None);
    }

    #[test]
    fn all_messages_roundtrip() {
        let n = [1u8; 16];
        let v4: SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        roundtrip(Message::Register {
            node: n,
            counter: 1,
        });
        roundtrip(Message::Lookup { node: n });
        roundtrip(Message::PeerInfo {
            node: n,
            reflexive: v4,
            record: None,
        });
        roundtrip(Message::PeerInfo {
            node: n,
            reflexive: v6,
            record: None,
        });
        roundtrip(Message::NotFound { node: n });
        roundtrip(Message::PunchHint {
            node: n,
            reflexive: v4,
        });
        roundtrip(Message::RelaySend {
            src: [3u8; 16],
            dst: n,
            payload: vec![9, 8, 7],
        });
        roundtrip(Message::RelayDeliver {
            src: n,
            payload: vec![1, 2, 3, 4],
        });
        roundtrip(Message::RegisterAuth {
            node: n,
            counter: 42,
            mac: [0xaa; 16],
        });
        roundtrip(Message::RegChallengeReq);
        roundtrip(Message::RegChallenge {
            relay_id: [0x11; 32],
            transport: REG_TRANSPORT_UDP,
            nonce: [0x22; 16],
        });
        roundtrip(Message::RegisterSignedV2 {
            record: Box::new(sample_record()),
            relay_id: [0x33; 32],
            transport: REG_TRANSPORT_TLS,
            nonce: [0x44; 16],
            reg_sig: [0x55; 64],
        });
    }

    #[test]
    fn decode_rejects_garbage_and_truncation() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0xFF]), None); // unknown discriminant
        let mut buf = Vec::new();
        encode(
            &Message::PeerInfo {
                node: [2u8; 16],
                reflexive: "1.2.3.4:5".parse().unwrap(),
                record: None,
            },
            &mut buf,
        );
        // Cut 2 bytes: the trailing `record: None` presence byte plus the
        // last byte of the port, so the address itself is genuinely
        // truncated (not just the presence byte, which legacy decode
        // tolerates).
        buf.truncate(buf.len() - 2);
        assert_eq!(decode(&buf), None); // truncated addr
    }

    #[test]
    fn register_roundtrips_with_counter() {
        let n = node_id(&[7u8; 32]);
        let msg = Message::Register {
            node: n,
            counter: 0x0102_0304_0506_0708,
        };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(decode(&buf), Some(msg));
    }

    #[test]
    fn register_truncated_counter_is_none() {
        // tag(1) + node(16) + only 4 of the 8 counter bytes
        let mut buf = vec![0u8]; // Tag::Register
        buf.extend_from_slice(&[9u8; 16]);
        buf.extend_from_slice(&[0u8; 4]);
        assert_eq!(decode(&buf), None);
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Build a decode-valid `Record`: a CA-signed `Cert` binding a member
    /// key, and the record itself signed with the member's record-signing
    /// key. Mirrors `yip_membership::record`'s own `make_signed_record` test
    /// fixture (not exposed outside that crate, so reconstructed here).
    fn sample_record() -> Record {
        use ed25519_dalek::{Signer, SigningKey};
        use getrandom::SysRng;
        use rand_core::UnwrapErr;
        use yip_membership::cert::cert_signing_body;
        use yip_membership::record::{record_signing_body, sign};
        use yip_membership::{node_id, Cert};

        let ca = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_pubkey = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pubkey = member_sign_key.verifying_key().to_bytes();
        let network_id = [7u8; 16];

        let mut cert = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey,
            network_id,
            not_before: 100,
            not_after: 200,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();

        let mut record = Record {
            node_id: node_id(&member_pubkey),
            cert,
            endpoints: vec![addr("192.0.2.1:8080")],
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&record);
        record.sig = sign(
            &body,
            member_sign_key.to_bytes().as_ref().try_into().unwrap(),
        );
        record
    }

    /// A member's signed NAT observations, and its record-signing key.
    fn sample_nat_obs(addrs: &[SocketAddr]) -> (NatObservations, [u8; 32]) {
        use ed25519_dalek::SigningKey;
        use getrandom::SysRng;
        use rand_core::UnwrapErr;
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let mut cert = sample_record().cert;
        cert.member_sign_pubkey = key.verifying_key().to_bytes();
        let priv_ = key.to_bytes();
        (NatObservations::sign(cert, 9, addrs, &priv_), priv_)
    }

    #[test]
    fn nat_observations_roundtrip_and_verify() {
        let addrs = [addr("198.51.100.7:20002"), addr("[2001:db8::7]:20003")];
        let (obs, _) = sample_nat_obs(&addrs);
        assert!(obs.sig_ok());
        assert_eq!(obs.node(), node_id(&obs.cert.member_pubkey));
        roundtrip(Message::NatObs {
            seen: None,
            obs: Box::new(obs.clone()),
        });
        roundtrip(Message::NatObs {
            seen: Some(addr("198.51.100.7:20000")),
            obs: Box::new(obs.clone()),
        });
        // Withdrawal: no addresses.
        let (empty, _) = sample_nat_obs(&[]);
        assert!(empty.sig_ok());
        roundtrip(Message::NatObs {
            seen: None,
            obs: Box::new(empty),
        });

        // Any change to the signed fields breaks the signature.
        let mut moved = obs.clone();
        moved.addrs[0] = addr("198.51.100.7:20009");
        assert!(!moved.sig_ok());
        let mut older = obs.clone();
        older.seq -= 1;
        assert!(!older.sig_ok());
    }

    #[test]
    fn nat_observations_are_not_a_record_signature() {
        // The same key signing the same addresses as a record gives another
        // signature: neither can be passed off as the other.
        let addrs = [addr("198.51.100.7:20002")];
        let (obs, priv_) = sample_nat_obs(&addrs);
        let rec = Record {
            node_id: obs.node(),
            cert: obs.cert.clone(),
            endpoints: addrs.to_vec(),
            seq: obs.seq,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let rec_sig = yip_membership::record::sign(
            &yip_membership::record::record_signing_body(&rec),
            &priv_,
        );
        assert_ne!(rec_sig, obs.sig);
        assert!(
            NatObservations::signing_body(&obs.cert, obs.seq, &obs.addrs)
                .starts_with(NAT_OBS_CONTEXT)
        );
    }

    #[test]
    fn nat_observations_refuse_trailing_bytes_and_too_many_addresses() {
        let (obs, _) = sample_nat_obs(&[addr("198.51.100.7:20002")]);
        let mut buf = Vec::new();
        encode(
            &Message::NatObs {
                seen: None,
                obs: Box::new(obs),
            },
            &mut buf,
        );
        let mut long = buf.clone();
        long.push(0);
        assert_eq!(decode(&long), None);
        assert_eq!(decode(&buf[..buf.len() - 1]), None);

        let many: Vec<SocketAddr> = (0..=MAX_NAT_OBS as u16)
            .map(|i| SocketAddr::from(([198, 51, 100, 7], 20_000 + i)))
            .collect();
        let (mut obs, _) = sample_nat_obs(&many);
        assert_eq!(
            obs.addrs.len(),
            MAX_NAT_OBS,
            "signing keeps the first eight"
        );
        obs.addrs = many;
        assert!(!obs.sig_ok());
    }

    #[test]
    fn register_signed_roundtrips() {
        let rec = sample_record();
        roundtrip(Message::RegisterSigned { record: rec });
    }

    #[test]
    fn peerinfo_with_record_roundtrips() {
        roundtrip(Message::PeerInfo {
            node: [7u8; 16],
            reflexive: addr("198.51.100.7:41000"),
            record: Some(sample_record()),
        });
    }

    #[test]
    fn peerinfo_without_record_roundtrips_and_is_backward_compatible() {
        roundtrip(Message::PeerInfo {
            node: [7u8; 16],
            reflexive: addr("198.51.100.7:41000"),
            record: None,
        });
    }

    #[test]
    fn peerinfo_legacy_datagram_with_no_presence_byte_decodes_as_none() {
        // A legacy encoder that predates the `record` field never writes the
        // trailing presence byte at all. Decode must still accept it and
        // treat it as `record: None`.
        let mut buf = vec![Tag::PeerInfo as u8];
        buf.extend_from_slice(&[7u8; 16]); // node
        put_addr(&mut buf, &addr("198.51.100.7:41000")); // no presence byte after
        assert_eq!(
            decode(&buf),
            Some(Message::PeerInfo {
                node: [7u8; 16],
                reflexive: addr("198.51.100.7:41000"),
                record: None,
            })
        );
    }

    #[test]
    fn register_signed_length_prefix_exceeding_buffer_is_none() {
        // A `RegisterSigned` whose u16 length prefix claims more bytes than
        // are actually present must fail closed, not panic.
        let mut buf = vec![Tag::RegisterSigned as u8];
        buf.extend_from_slice(&0xFFFFu16.to_be_bytes()); // claims 65535 bytes
        buf.extend_from_slice(&[0u8; 4]); // far fewer bytes actually follow
        assert_eq!(decode(&buf), None);
    }

    #[test]
    fn peerinfo_record_length_prefix_exceeding_buffer_is_none() {
        let mut buf = vec![Tag::PeerInfo as u8];
        buf.extend_from_slice(&[7u8; 16]); // node
        put_addr(&mut buf, &addr("198.51.100.7:41000"));
        buf.push(1); // presence byte: record follows
        buf.extend_from_slice(&0xFFFFu16.to_be_bytes()); // claims 65535 bytes
        buf.extend_from_slice(&[0u8; 4]); // far fewer bytes actually follow
        assert_eq!(decode(&buf), None);
    }

    #[test]
    fn test_compute_register_mac_kat_and_verify() {
        let key = [0x42u8; 32];
        let payload = b"test payload for registration mac";
        let mac = compute_register_mac(&key, payload);
        assert_ne!(mac, [0u8; 16]);
        let expected = blake3::keyed_hash(&key, payload);
        assert_eq!(mac, expected.as_bytes()[0..16]);
        assert!(verify_register_mac(&key, payload, &mac));

        // Tampered key
        let mut bad_key = key;
        bad_key[0] ^= 1;
        assert!(!verify_register_mac(&bad_key, payload, &mac));

        // Tampered payload
        let bad_payload = b"test payload for registration mad";
        assert!(!verify_register_mac(&key, bad_payload, &mac));

        // Tampered mac byte
        let mut bad_mac = mac;
        bad_mac[0] ^= 1;
        assert!(!verify_register_mac(&key, payload, &bad_mac));

        // Also verify the auth mac helper with obf_key, node, counter
        let obf_key = [0x42u8; 16];
        let node = derive_node_id(&[0x11u8; 32]);
        let counter = 12345u64;
        let auth_mac = compute_register_auth_mac(&obf_key, &node, counter);
        assert_ne!(auth_mac, [0u8; 16]);
        assert!(verify_register_auth_mac(
            &obf_key, &node, counter, &auth_mac
        ));

        let bad_obf_key = [0x43u8; 16];
        assert!(!verify_register_auth_mac(
            &bad_obf_key,
            &node,
            counter,
            &auth_mac
        ));

        let bad_node = derive_node_id(&[0x22u8; 32]);
        assert!(!verify_register_auth_mac(
            &obf_key, &bad_node, counter, &auth_mac
        ));

        assert!(!verify_register_auth_mac(
            &obf_key,
            &node,
            counter + 1,
            &auth_mac
        ));
    }

    #[test]
    fn test_register_auth_encode_decode_roundtrip() {
        let node = node_id(&[0x55u8; 32]);
        let counter = 9999u64;
        let mac = [0x77u8; 16];
        let msg = Message::RegisterAuth { node, counter, mac };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(buf.len(), 1 + 16 + 8 + 16);
        assert_eq!(buf[0], 8);
        let decoded = decode(&buf).expect("decodes RegisterAuth");
        assert_eq!(decoded, msg);
    }

    #[test]
    fn register_auth_rejects_trailing_garbage_or_truncation() {
        let node = node_id(&[0x55u8; 32]);
        let counter = 9999u64;
        let mac = [0x77u8; 16];
        let msg = Message::RegisterAuth { node, counter, mac };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(decode(&buf), Some(msg));

        // Trailing garbage
        let mut with_trailing = buf.clone();
        with_trailing.push(0x00);
        assert_eq!(
            decode(&with_trailing),
            None,
            "trailing garbage must be rejected"
        );

        // Truncation
        let mut truncated = buf;
        truncated.pop();
        assert_eq!(
            decode(&truncated),
            None,
            "truncated datagram must be rejected"
        );
    }

    #[test]
    fn reflect_roundtrips_at_its_fixed_length() {
        let msg = Message::Reflect {
            txid: [7u8; 8],
            change: CHANGE_IP | CHANGE_PORT,
        };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(buf.len(), REFLECT_LEN);
        assert_eq!(decode(&buf), Some(msg));
    }

    /// A Reflect shorter than REFLECT_LEN would let a spoofed source get a
    /// reply larger than what was sent: refused.
    #[test]
    fn a_short_reflect_is_refused() {
        let mut buf = Vec::new();
        encode(
            &Message::Reflect {
                txid: [1u8; 8],
                change: 0,
            },
            &mut buf,
        );
        buf.truncate(REFLECT_LEN - 1);
        assert_eq!(decode(&buf), None);
        assert_eq!(decode(&buf[..10]), None);
    }

    #[test]
    fn reflected_roundtrips_and_never_exceeds_a_reflect() {
        let v6: SocketAddr = "[2001:db8::7]:40000".parse().unwrap();
        let v4: SocketAddr = "198.51.100.11:443".parse().unwrap();
        for msg in [
            Message::Reflected {
                txid: [9u8; 8],
                applied: CHANGE_PORT,
                observed: v4,
                other_port: Some(3479),
                other_ip: Some("198.51.100.2".parse().unwrap()),
            },
            Message::Reflected {
                txid: [9u8; 8],
                applied: 0,
                observed: v4,
                other_port: None,
                other_ip: None,
            },
            Message::Reflected {
                txid: [3u8; 8],
                applied: CHANGE_IP | CHANGE_PORT,
                observed: v6,
                other_port: Some(1),
                other_ip: Some("2001:db8::2".parse().unwrap()),
            },
        ] {
            let mut buf = Vec::new();
            encode(&msg, &mut buf);
            assert!(buf.len() <= REFLECTED_MAX_LEN, "{} bytes", buf.len());
            assert_eq!(decode(&buf), Some(msg));
        }
        const { assert!(REFLECTED_MAX_LEN < REFLECT_LEN) };
    }

    #[test]
    fn reflected_truncations_are_refused() {
        let mut buf = Vec::new();
        encode(
            &Message::Reflected {
                txid: [9u8; 8],
                applied: 0,
                observed: "198.51.100.11:443".parse().unwrap(),
                other_port: Some(3479),
                other_ip: Some("198.51.100.2".parse().unwrap()),
            },
            &mut buf,
        );
        for cut in 1..buf.len() {
            assert_eq!(decode(&buf[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn a_v2_registration_signs_every_field_in_order() {
        let body = reg_v2_signing_body(&[1; 32], 2, &[3; 16], &[4; 16], 0x0506_0708_090a_0b0c);
        let mut want = b"YIP-RDV-REG-V2\0".to_vec();
        want.extend([1; 32]);
        want.push(2);
        want.extend([3; 16]);
        want.extend([4; 16]);
        want.extend([5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(body.as_slice(), want);
    }

    #[test]
    fn decode_unknown_tag_returns_none() {
        let mut buf = vec![99u8];
        buf.extend_from_slice(&[0u8; 40]);
        assert_eq!(decode(&buf), None);

        // A valid NatObs body under an unknown tag must still be rejected.
        let max_addrs: Vec<SocketAddr> = (0..MAX_NAT_OBS)
            .map(|i| SocketAddr::from(([198, 51, 100, 1], 20_000 + i as u16)))
            .collect();
        let (obs, _) = sample_nat_obs(&max_addrs);
        assert!(obs.sig_ok(), "exactly MAX_NAT_OBS addrs must verify");
        let mut encoded = Vec::new();
        encode(
            &Message::NatObs {
                seen: None,
                obs: Box::new(obs),
            },
            &mut encoded,
        );
        assert!(decode(&encoded).is_some(), "exactly MAX_NAT_OBS decodes");
        let mut bad_tag = encoded;
        bad_tag[0] = 99;
        assert_eq!(decode(&bad_tag), None, "unknown tag with NatObs body");

        // So must a valid registration's.
        let mut encoded = Vec::new();
        encode(
            &Message::RegisterSignedV2 {
                record: Box::new(sample_record()),
                relay_id: [0x33; 32],
                transport: REG_TRANSPORT_TLS,
                nonce: [0x44; 16],
                reg_sig: [0x55; 64],
            },
            &mut encoded,
        );
        assert!(decode(&encoded).is_some());
        encoded[0] = 99;
        assert_eq!(decode(&encoded), None, "unknown tag with a registration");

        // MAX_NAT_OBS + 1 addrs must be rejected by both sig_ok and decode.
        let (mut over_obs, priv_) = sample_nat_obs(&max_addrs);
        over_obs
            .addrs
            .push(SocketAddr::from(([198, 51, 100, 1], 21_000)));
        over_obs.sig = yip_membership::record::sign(
            &NatObservations::signing_body(&over_obs.cert, over_obs.seq, &over_obs.addrs),
            &priv_,
        );
        assert!(!over_obs.sig_ok(), "over MAX_NAT_OBS must fail sig_ok");
        // Wire payload declaring n = MAX_NAT_OBS + 1 must not decode.
        let mut over_buf = Vec::new();
        let mut cert_bytes = Vec::new();
        over_obs.cert.encode(&mut cert_bytes);
        over_buf.push(Tag::NatObs as u8);
        over_buf.push(0); // seen = None
        over_buf.extend_from_slice(&(cert_bytes.len() as u16).to_be_bytes());
        over_buf.extend_from_slice(&cert_bytes);
        over_buf.extend_from_slice(&over_obs.seq.to_be_bytes());
        over_buf.push((MAX_NAT_OBS + 1) as u8);
        for a in &over_obs.addrs {
            put_addr(&mut over_buf, a);
        }
        over_buf.extend_from_slice(&over_obs.sig);
        assert_eq!(decode(&over_buf), None, "over MAX_NAT_OBS must not decode");
    }
}
