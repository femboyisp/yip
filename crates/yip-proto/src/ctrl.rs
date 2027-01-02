//! Coordination service (`yip-ctrl`) wire protocol types and canonical request
//! signing helpers (#370).
//!
//! All messages are JSON-serialized over HTTP/1.1 (with NDJSON streaming for
//! resumable per-node sync). Cryptographic signing and verification use
//! `ed25519_dalek` in callers (`yip-ctrl` and `yipd`) over the canonical bytes
//! produced by [`ctrl_request_signing_bytes`].

use serde::{Deserialize, Serialize};

/// Domain separation prefix for authenticated `yip-ctrl` HTTP requests.
pub const CTRL_REQ_CONTEXT: &[u8] = b"YIP-CTRL-REQ-V1";

/// Maximum clock skew (seconds) accepted for `YipSig` request timestamps.
pub const CTRL_AUTH_SKEW_SECS: u64 = 300;

/// Maximum HTTP response body or single NDJSON frame (including its newline)
/// accepted by the sync client and budgeted by the controller.
pub const MAX_CTRL_BODY_BYTES: usize = 16 * 1024 * 1024;

/// A peer entry delivered to a node inside a [`NetmapDelta`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlPeer {
    /// Stable node identifier (lowercase hex of BLAKE3 node_id or pubkey).
    pub node_id: String,
    /// Optional human-readable node name / alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Peer's static X25519 public key (64 hex chars).
    pub public_key: String,
    /// Peer's Ed25519 signing public key (64 hex chars).
    pub sign_pubkey: String,
    /// Optional post-quantum KEM public key (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// Optional verified `yip-ca` certificate (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_hex: Option<String>,
    /// Latest known UDP endpoint (`ip:port` or `[ipv6]:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Allocated overlay IPv4 CIDR (e.g. `10.42.0.5/32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    /// Allocated overlay IPv6 CIDR (e.g. `fd...::1/128`).
    pub ipv6: String,
    /// Additional IPv4 CIDRs routed behind this peer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes_v4: Vec<String>,
    /// Additional IPv6 CIDRs routed behind this peer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes_v6: Vec<String>,
    /// Whether the peer has sent a recent heartbeat (ephemeral presence).
    #[serde(default)]
    pub online: bool,
}

/// Request body for `POST /v1/enroll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlEnrollRequest {
    /// Enrolment ticket issued by `yip-ctrl`.
    pub ticket: String,
    /// Node's static X25519 public key (64 hex chars).
    pub public_key: String,
    /// Node's Ed25519 signing public key (64 hex chars).
    pub sign_pubkey: String,
    /// Optional post-quantum KEM public key (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// Optional advertised UDP endpoint (`ip:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// The node's UDP listen port: without `endpoint`, the controller pairs
    /// it with the address the request came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// Optional human-readable node name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Response body for `POST /v1/enroll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlEnrollResponse {
    /// Mesh identifier the node joined.
    pub mesh_id: String,
    /// Assigned node identifier (64 hex chars, derived from `public_key`).
    pub node_id: String,
    /// Allocated overlay IPv4 address with mesh prefix (e.g. `10.42.0.2/16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    /// Allocated overlay IPv6 address (e.g. `fd...::/128`).
    pub ipv6: String,
    /// Current mesh revision after this enrolment.
    pub revision: u64,
    /// Optional `yip-ca` coordinator address (`host:port`) for FROST cert issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_addr: Option<String>,
    /// Optional trusted CA verifying public keys (64 hex chars each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_pubkeys: Vec<String>,
    /// Optional `yip-ca` bootstrap token (hex) attached to the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_token_hex: Option<String>,
    /// The controller's network map signing key (Ed25519, 64 hex chars,
    /// #464): the node pins it and verifies every [`NetmapFrame`] with it.
    /// `None` from a controller that does not sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netmap_pubkey: Option<String>,
}

/// Request body for `POST /v1/meshes/{mesh_id}/cert`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlUploadCertRequest {
    /// Encoded `yip_membership::Cert` bytes as lowercase hex.
    pub cert_hex: String,
}

/// Request body for `POST /v1/meshes/{mesh_id}/heartbeat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlHeartbeat {
    /// Optional updated UDP endpoint (`ip:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// The node's UDP listen port: without `endpoint`, the controller pairs
    /// it with the address the request came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
}

/// One controller-distributed split-DNS forwarding rule (#375).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlSplitDnsRule {
    /// Multi-label DNS domain suffix (e.g. `corp.example`).
    pub domain: String,
    /// Upstream resolver addresses (`ip` or `ip:port` / `[ipv6]:port`).
    pub upstreams: Vec<String>,
}

/// Optional DNS configuration distributed to a mesh inside [`NetmapDelta`] (#375).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlDnsConfig {
    /// Optional mesh network name (used when the node does not override `network_name` locally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_name: Option<String>,
    /// Per-domain split-DNS forwarding rules for this mesh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_dns: Vec<CtrlSplitDnsRule>,
}

/// One NDJSON frame emitted on `GET /v1/meshes/{mesh_id}/sync?since=<rev>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetmapDelta {
    /// Monotonic mesh revision represented by this delta.
    pub rev: u64,
    /// Complete set of CA-delegated revocation notices, as hex. Empty on
    /// legacy maps and on incremental frames without a change to the set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<String>,
    /// When `true`, `upsert_peers` is the complete visible peer set and the
    /// client should replace any peers not present in `upsert_peers`.
    #[serde(default)]
    pub full_snapshot: bool,
    /// This node's current overlay IPv4 CIDR (included on snapshots/address changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_ipv4: Option<String>,
    /// This node's current overlay IPv6 CIDR (included on snapshots/address changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_ipv6: Option<String>,
    /// Peers added or updated in this delta (filtered to peers this node may see).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upsert_peers: Vec<CtrlPeer>,
    /// Public keys (64 hex chars) of peers removed or no longer visible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_peers: Vec<String>,
    /// When `true`, this is a periodic keepalive with no state changes.
    #[serde(default)]
    pub keepalive: bool,
    /// Relay endpoints this node should use for this mesh (#386). `None`
    /// means "unchanged / not controller-managed".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays: Option<Vec<RelayEndpoint>>,
    /// Controller-managed DNS and split-DNS configuration for this mesh (#375).
    /// `None` means "unchanged / not controller-managed".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<CtrlDnsConfig>,
    /// Authoritative replacement for this receiver. Some([]) denies
    /// everything. Omission preserves the current policy, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<Vec<crate::policy::IngressRule>>,
}

/// One NDJSON line of a node's sync stream (#464): a [`NetmapDelta`] (its
/// fields flattened, so a reader that knows only `NetmapDelta` decodes the
/// same line) and the controller's signature over [`netmap_signing_bytes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetmapFrame {
    #[serde(flatten)]
    pub delta: NetmapDelta,
    /// Position in this stream: 0 for the first frame, then one more each.
    #[serde(default)]
    pub seq: u64,
    /// The revision the frame was built on: the `since` the node asked
    /// with, then the `rev` of the frame before.
    #[serde(default)]
    pub base_rev: u64,
    /// Ed25519 signature (128 hex chars); `None` from a controller that
    /// does not sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// A key rotation, on the first frame of a stream while the controller
    /// has a previous key; the frame itself is signed by `rotate.to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate: Option<CtrlKeyRotation>,
}

/// The controller's statement that its network map key moved from `from`
/// to `to`, signed by `from` over [`rotation_signing_bytes`] (#464).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlKeyRotation {
    /// The previous public key (64 hex chars).
    pub from: String,
    /// The new public key (64 hex chars).
    pub to: String,
    /// `from`'s signature (128 hex chars).
    pub sig: String,
}

/// Domain separation prefix for network map frame signatures.
pub const NETMAP_FRAME_CONTEXT: &[u8] = b"yip-ctrl netmap frame v1\0";

/// Domain separation prefix for network map key rotations.
pub const NETMAP_ROTATION_CONTEXT: &[u8] = b"yip-ctrl netmap key rotation v1\0";

/// Canonical bytes the controller signs, and the node verifies, for one
/// frame of the sync stream for `node_id` in `mesh_id` opened with the
/// request nonce `stream_nonce` (#464).
///
/// Every field of the delta is covered, in declaration order, each string
/// after its length as a `u32` BE, each list after its count as a `u32` BE,
/// each `Option` after a tag byte (0 none, 1 some), so distinct frames
/// cannot encode identically. The delta and its peers are destructured in
/// full: a field added to either fails to compile here instead of going
/// out unsigned. `sig` and `rotate` are not covered (`rotate` carries its
/// own signature).
///
/// # Panics
///
/// If a string or list is longer than `u32::MAX` (it never truncates). A
/// node never reads a frame above 16 MiB.
pub fn netmap_signing_bytes(
    mesh_id: &str,
    node_id: &str,
    stream_nonce: &str,
    frame: &NetmapFrame,
) -> Vec<u8> {
    #[expect(
        clippy::expect_used,
        reason = "documented invariant: netmap frames are bounded below 16 MiB so field lengths fit u32"
    )]
    fn len32(n: usize) -> [u8; 4] {
        u32::try_from(n)
            .expect("netmap field fits u32")
            .to_be_bytes()
    }
    fn put_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&len32(s.len()));
        out.extend_from_slice(s.as_bytes());
    }
    fn put_opt(out: &mut Vec<u8>, s: &Option<String>) {
        match s {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                put_str(out, s);
            }
        }
    }
    fn put_list(out: &mut Vec<u8>, l: &[String]) {
        out.extend_from_slice(&len32(l.len()));
        for s in l {
            put_str(out, s);
        }
    }
    let NetmapFrame {
        delta,
        seq,
        base_rev,
        sig: _,
        rotate: _,
    } = frame;
    let NetmapDelta {
        rev,
        revocations,
        full_snapshot,
        self_ipv4,
        self_ipv6,
        upsert_peers,
        remove_peers,
        keepalive,
        relays,
        dns,
        ingress,
    } = delta;
    let mut out = Vec::new();
    if revocations.is_empty() {
        out.extend_from_slice(NETMAP_FRAME_CONTEXT);
    } else {
        out.extend_from_slice(b"yip-ctrl netmap frame with revocations v1\0");
        put_list(&mut out, revocations);
    }
    put_str(&mut out, mesh_id);
    put_str(&mut out, node_id);
    put_str(&mut out, stream_nonce);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&base_rev.to_be_bytes());
    out.extend_from_slice(&rev.to_be_bytes());
    out.push(u8::from(*full_snapshot));
    out.push(u8::from(*keepalive));
    put_opt(&mut out, self_ipv4);
    put_opt(&mut out, self_ipv6);
    out.extend_from_slice(&len32(upsert_peers.len()));
    for p in upsert_peers {
        let CtrlPeer {
            node_id,
            name,
            public_key,
            sign_pubkey,
            pq_public_key,
            cert_hex,
            endpoint,
            ipv4,
            ipv6,
            routes_v4,
            routes_v6,
            online,
        } = p;
        put_str(&mut out, node_id);
        put_opt(&mut out, name);
        put_str(&mut out, public_key);
        put_str(&mut out, sign_pubkey);
        put_opt(&mut out, pq_public_key);
        put_opt(&mut out, cert_hex);
        put_opt(&mut out, endpoint);
        put_opt(&mut out, ipv4);
        put_str(&mut out, ipv6);
        put_list(&mut out, routes_v4);
        put_list(&mut out, routes_v6);
        out.push(u8::from(*online));
    }
    put_list(&mut out, remove_peers);
    match relays {
        None => out.push(0),
        Some(list) => {
            out.push(1);
            out.extend_from_slice(&len32(list.len()));
            for RelayEndpoint { id, uri } in list {
                put_str(&mut out, id);
                put_str(&mut out, uri);
            }
        }
    }
    // Rolling-upgrade wire compatibility (#375): append the canonical `dns`
    // section ONLY when `dns` is `Some`, so frames with `dns: None` produce
    // 100% byte-identical signing bytes to prior versions.
    if let Some(CtrlDnsConfig {
        mesh_name,
        split_dns,
    }) = dns
    {
        out.push(1);
        put_opt(&mut out, mesh_name);
        out.extend_from_slice(&len32(split_dns.len()));
        for CtrlSplitDnsRule { domain, upstreams } in split_dns {
            put_str(&mut out, domain);
            put_list(&mut out, upstreams);
        }
    }
    // Tagged suffix so unmanaged meshes retain the v1 signing bytes.
    if let Some(rules) = ingress {
        use crate::policy::{IngressRule, Network, Protocol, Service};
        out.extend_from_slice(b"yip ingress v1\0");
        out.extend_from_slice(&len32(rules.len()));
        for IngressRule {
            source,
            destination: Network { address, bits },
            service:
                Service {
                    protocol,
                    first,
                    last,
                },
        } in rules
        {
            out.extend_from_slice(source);
            match address {
                std::net::IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.push(*bits);
            out.push(match protocol {
                Protocol::Any => 0,
                Protocol::Tcp => 6,
                Protocol::Udp => 17,
                Protocol::Icmp => 1,
                Protocol::Icmp6 => 58,
            });
            out.extend_from_slice(&first.to_be_bytes());
            out.extend_from_slice(&last.to_be_bytes());
        }
    }
    out
}

/// Canonical bytes the previous key signs to hand over to the next one.
pub fn rotation_signing_bytes(from: &[u8; 32], to: &[u8; 32]) -> Vec<u8> {
    let mut out = NETMAP_ROTATION_CONTEXT.to_vec();
    out.extend_from_slice(from);
    out.extend_from_slice(to);
    out
}

/// A relay assigned to a mesh by the controller (#386).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    /// Stable relay identifier.
    pub id: String,
    /// UDP endpoint (`ip:port` or `host:port`).
    pub uri: String,
}

/// Request body to register a relay with the controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRelayRequest {
    pub id: String,
    pub uri: String,
    pub region: String,
    pub asn: u32,
    #[serde(default = "default_one")]
    pub weight: u32,
}

/// Response to relay registration; `token` authenticates the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRelayResponse {
    pub id: String,
    pub token: String,
}

/// Partial update of a relay's attributes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRelayRequest {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub weight: Option<u32>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
}

/// Set the trusted CA root chain (and optional per-network relay obfuscation
/// PSKs, #628) for a mesh network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutMeshRootsRequest {
    pub network_id: String,
    pub roots_hex: String,
    /// Optional 1–2 hex-encoded 32-byte obfuscation PSKs for this network
    /// (primary, plus optional grace key for rotation). Omitted or empty
    /// clears per-network relay obfuscation keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obf_psks_hex: Vec<String>,
}

/// Pin a mesh to explicit relay ids; `None` clears the pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinMeshRelaysRequest {
    pub relays: Option<Vec<String>>,
}

/// A relay-set change in progress for a mesh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveView {
    /// `add_slot`, `replace_slot` or `remove_slot`.
    pub kind: String,
    pub from: Option<String>,
    pub to: Option<String>,
    /// `hydrate` or `dwell`.
    pub phase: String,
}

/// A mesh's relay assignment as reported by the controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRelaysResponse {
    pub relays: Vec<String>,
    pub pinned: bool,
    pub moving: Option<MoveView>,
    pub note: Option<String>,
}

/// Root chain (and optional per-network obfuscation PSKs, #628) for one
/// network id as delivered to a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootsEntry {
    pub network_id: String,
    /// Chain links, oldest first.
    pub chain_hex: Vec<String>,
    /// Optional 1–2 hex-encoded 32-byte obfuscation PSKs for this network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obf_psks_hex: Vec<String>,
}

/// Roots manifest the controller serves to one relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayManifest {
    pub relay_id: String,
    pub rev: u64,
    /// The random tag the controller drew when it issued `rev` for this
    /// relay ([`is_rev_tag`]), or empty at rev 0. The relay sends it back
    /// with `since=rev` (`&tag=…`); a controller restored from a backup
    /// never drew it, so it answers with a full snapshot instead of taking
    /// `since` as an acknowledgement of its own, different, revision.
    pub rev_tag: String,
    /// The `(rev, tag)` a delta is built on: the `since` and `tag` the
    /// relay asked with (#457). A relay applies a delta only on exactly that
    /// state, so a delta captured on another timeline (a controller
    /// restored from a backup) cannot be replayed onto it. `(0, "")` for a
    /// full snapshot.
    pub base_rev: u64,
    /// See [`base_rev`](Self::base_rev): empty, or [`is_rev_tag`].
    pub base_tag: String,
    pub full_snapshot: bool,
    /// A full snapshot comes in pages (#453): this page lists the networks
    /// after this id (32 lowercase hex), in id order; empty for the first
    /// page and for a delta.
    pub page_after: String,
    /// More pages of this full snapshot follow (ask `since=0&after=<last
    /// id listed>`); always `false` for a delta.
    pub more: bool,
    pub upserts: Vec<RootsEntry>,
    pub removals: Vec<String>,
}

/// A [`RelayManifest`] with the controller's ed25519 signature over
/// [`manifest_signing_bytes`] (hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayManifest {
    pub manifest: RelayManifest,
    pub sig_hex: String,
}

/// Most network ids a relay reports as failed on one pull
/// (`GET /v1/relays/roots?since=N&failed=<id>,<id>…`, #386): ids it refused
/// or could not load as of rev `N`. A relay with more sends this many,
/// rotating through them from pull to pull, and `failed_more=1`; the
/// controller ignores ids past this many and, while reports are
/// truncated, trusts none of that relay's acks. Small
/// enough (about 2.1 KB of ids) that the request line passes reverse
/// proxies with an 8 KB line limit.
pub const MAX_REPORTED_FAILURES: usize = 64;

/// Most bytes of root set chains (the JSON of their hex links) in one page
/// of a relay's full snapshot (#453): a page holds networks until the next
/// would pass this, and always at least one. With
/// [`MAX_NETWORK_CHAIN_BYTES`] a page stays far below a relay's 64 MiB
/// body cap however many networks the relay serves.
pub const SNAPSHOT_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Most bytes of one network's root set chain (the JSON of its hex links)
/// the controller accepts (#453).
pub const MAX_NETWORK_CHAIN_BYTES: usize = 1024 * 1024;

/// Whether `s` is a well-formed [`RelayManifest::rev_tag`]: exactly 32
/// lowercase hex digits (128 random bits).
pub fn is_rev_tag(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Domain separation prefix for relay manifest signatures.
pub const RELAY_MANIFEST_CONTEXT: &[u8] = b"yip-ctrl relay manifest v2\0";

/// Canonical bytes the controller signs and relays verify.
///
/// Every field is covered (`rev_tag` right after `rev`, then `base_rev`
/// and `base_tag`; `page_after` and `more` after `full_snapshot`) and every
/// variable-length item is length-prefixed (ids and the rev tag `u16` BE,
/// chain links `u32` BE, counts `u32`/`u16` BE), so distinct manifests
/// cannot encode identically. Callers (controller before signing, relay
/// before verifying) must validate that ids are <= `u16::MAX` bytes, chains
/// <= `u16::MAX` links and links/counts fit `u32`, and the rev and base
/// tags are empty or [`is_rev_tag`], and both do.
///
/// # Panics
///
/// If a width does not fit (unvalidated input): it never truncates.
pub fn manifest_signing_bytes(m: &RelayManifest) -> Vec<u8> {
    // Widths are validated before signing and before verifying, so these
    // never fire; a truncating cast here would let two manifests share
    // signing bytes.
    #[expect(
        clippy::expect_used,
        reason = "documented invariant: manifest widths are validated before signing/verifying"
    )]
    fn u16_len(n: usize) -> [u8; 2] {
        u16::try_from(n)
            .expect("manifest field validated to fit u16")
            .to_be_bytes()
    }
    #[expect(
        clippy::expect_used,
        reason = "documented invariant: manifest widths are validated before signing/verifying"
    )]
    fn u32_len(n: usize) -> [u8; 4] {
        u32::try_from(n)
            .expect("manifest field validated to fit u32")
            .to_be_bytes()
    }
    fn put_u16_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&u16_len(s.len()));
        out.extend_from_slice(s.as_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(RELAY_MANIFEST_CONTEXT);
    put_u16_str(&mut out, &m.relay_id);
    out.extend_from_slice(&m.rev.to_be_bytes());
    put_u16_str(&mut out, &m.rev_tag);
    out.extend_from_slice(&m.base_rev.to_be_bytes());
    put_u16_str(&mut out, &m.base_tag);
    out.push(u8::from(m.full_snapshot));
    put_u16_str(&mut out, &m.page_after);
    out.push(u8::from(m.more));
    out.extend_from_slice(&u32_len(m.upserts.len()));
    for u in &m.upserts {
        put_u16_str(&mut out, &u.network_id);
        out.extend_from_slice(&u16_len(u.chain_hex.len()));
        for link in &u.chain_hex {
            out.extend_from_slice(&u32_len(link.len()));
            out.extend_from_slice(link.as_bytes());
        }
    }
    out.extend_from_slice(&u32_len(m.removals.len()));
    for r in &m.removals {
        put_u16_str(&mut out, r);
    }
    if m.upserts.iter().any(|u| !u.obf_psks_hex.is_empty()) {
        out.push(1);
        for u in &m.upserts {
            out.extend_from_slice(&u16_len(u.obf_psks_hex.len()));
            for psk in &u.obf_psks_hex {
                put_u16_str(&mut out, psk);
            }
        }
    }
    out
}

/// Request body for `POST /v1/admin/meshes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMeshRequest {
    pub name: String,
    /// IPv4 CIDR pool for overlay IPAM (e.g. `10.42.0.0/16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_cidr: Option<String>,
    /// Optional IPv6 ULA CIDR pool (e.g. `fd42:1234:5678::/48`); when omitted,
    /// each node uses its cryptographic `fd00::/8` address derived from `public_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_cidr: Option<String>,
    /// Optional `yip-ca` coordinator address (`ip:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_addr: Option<String>,
    /// Optional trusted CA verifying public keys (64 hex chars each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_pubkeys: Vec<String>,
    /// Default peer visibility: `true` = full mesh, `false` = explicit pairs only.
    #[serde(default = "default_true")]
    pub allow_all: bool,
}

fn default_true() -> bool {
    true
}

/// Response body for `POST /v1/admin/meshes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMeshResponse {
    pub mesh_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_cidr: Option<String>,
    pub allow_all: bool,
    pub revision: u64,
}

/// Request body for `POST /v1/admin/meshes/{mesh_id}/tickets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTicketRequest {
    /// Maximum number of nodes that may enrol with this ticket (default 1).
    #[serde(default = "default_one")]
    pub max_uses: u32,
    /// Ticket validity in seconds from now (default 3600).
    #[serde(default = "default_ticket_ttl")]
    pub ttl_secs: u64,
    /// Optional `yip-ca` bootstrap token (hex) handed to the enrolling node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_token_hex: Option<String>,
}

fn default_one() -> u32 {
    1
}

fn default_ticket_ttl() -> u64 {
    3_600
}

/// Response body for `POST /v1/admin/meshes/{mesh_id}/tickets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTicketResponse {
    pub ticket: String,
    pub mesh_id: String,
    pub max_uses: u32,
    pub expires_at: u64,
}

/// Request body for `PUT /v1/admin/meshes/{mesh_id}/nodes/{node_id}/routes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRoutesRequest {
    #[serde(default)]
    pub routes_v4: Vec<String>,
    #[serde(default)]
    pub routes_v6: Vec<String>,
}

/// Request body for `PUT /v1/admin/meshes/{mesh_id}/visibility`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVisibilityRequest {
    pub allow_all: bool,
    /// Explicit directed `(viewer_node_id, target_node_id)` visibility pairs
    /// used when `allow_all == false`.
    #[serde(default)]
    pub pairs: Vec<(String, String)>,
}

/// Parsed fields from an `Authorization: YipSig ...` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedYipSig {
    pub node_id: String,
    pub unix_secs: u64,
    pub nonce_hex: String,
    pub sig_bytes: [u8; 64],
}

/// Builds the canonical domain-separated bytes signed by a node's Ed25519 key
/// for an authenticated `yip-ctrl` HTTP request.
pub fn ctrl_request_signing_bytes(
    method: &str,
    path_and_query: &str,
    unix_secs: u64,
    nonce_hex: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = blake3::hash(body);
    let mut out = Vec::with_capacity(
        CTRL_REQ_CONTEXT.len() + method.len() + path_and_query.len() + nonce_hex.len() + 64,
    );
    out.extend_from_slice(CTRL_REQ_CONTEXT);
    out.push(b'\n');
    out.extend_from_slice(method.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(path_and_query.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(unix_secs.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(nonce_hex.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body_hash.as_bytes());
    out
}

/// Formats an `Authorization` header value:
/// `YipSig <node_id>:<unix_secs>:<nonce_hex>:<sig_hex>`.
pub fn format_yip_sig_header(
    node_id: &str,
    unix_secs: u64,
    nonce_hex: &str,
    sig_bytes: &[u8; 64],
) -> String {
    let mut sig_hex = String::with_capacity(128);
    for b in sig_bytes {
        use std::fmt::Write;
        let _ = write!(sig_hex, "{b:02x}");
    }
    format!("YipSig {node_id}:{unix_secs}:{nonce_hex}:{sig_hex}")
}

/// Parses an `Authorization: YipSig <node_id>:<unix_secs>:<nonce_hex>:<sig_hex>` header.
pub fn parse_yip_sig_header(header: &str) -> Result<ParsedYipSig, &'static str> {
    let rest = header
        .trim()
        .strip_prefix("YipSig ")
        .ok_or("missing YipSig scheme")?;
    let mut parts = rest.split(':');
    let node_id = parts.next().ok_or("missing node_id")?.trim();
    let ts_str = parts.next().ok_or("missing timestamp")?.trim();
    let nonce_hex = parts.next().ok_or("missing nonce")?.trim();
    let sig_hex = parts.next().ok_or("missing signature")?.trim();
    if parts.next().is_some() {
        return Err("unexpected extra fields in YipSig header");
    }
    if node_id.is_empty() || nonce_hex.is_empty() {
        return Err("empty node_id or nonce in YipSig header");
    }
    let unix_secs: u64 = ts_str.parse().map_err(|_| "invalid timestamp")?;
    let sig_bytes = decode_hex_64(sig_hex)?;
    Ok(ParsedYipSig {
        node_id: node_id.to_string(),
        unix_secs,
        nonce_hex: nonce_hex.to_string(),
        sig_bytes,
    })
}

fn decode_hex_64(hex: &str) -> Result<[u8; 64], &'static str> {
    if hex.len() != 128 {
        return Err("signature must be 128 hex characters");
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 64];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in signature"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed input, exact bytes: a relay and a controller upgraded
    /// separately must keep signing and verifying the same encoding.
    #[test]
    fn manifest_signing_bytes_golden_vector() {
        let m = RelayManifest {
            relay_id: "r1".into(),
            rev: 0x0102_0304_0506_0708,
            rev_tag: "00112233445566778899aabbccddeeff".into(),
            base_rev: 0x1112_1314_1516_1718,
            base_tag: "ffeeddccbbaa99887766554433221100".into(),
            full_snapshot: true,
            page_after: "01".into(),
            more: true,
            upserts: vec![RootsEntry {
                network_id: "ab".into(),
                chain_hex: vec!["c0ff".into(), "e".into()],
                obf_psks_hex: Vec::new(),
            }],
            removals: vec!["cd".into()],
        };
        let mut want: Vec<u8> = b"yip-ctrl relay manifest v2\0".to_vec();
        for part in [
            &b"\x00\x02r1"[..],                               // relay id
            &b"\x01\x02\x03\x04\x05\x06\x07\x08"[..],         // rev
            &b"\x00\x2000112233445566778899aabbccddeeff"[..], // rev tag
            &b"\x11\x12\x13\x14\x15\x16\x17\x18"[..],         // base rev
            &b"\x00\x20ffeeddccbbaa99887766554433221100"[..], // base tag
            &b"\x01"[..],                                     // full snapshot
            &b"\x00\x0201"[..],                               // page after
            &b"\x01"[..],                                     // more
            &b"\x00\x00\x00\x01"[..],                         // 1 upsert
            &b"\x00\x02ab"[..],                               // network id
            &b"\x00\x02"[..],                                 // 2 links
            &b"\x00\x00\x00\x04c0ff"[..],
            &b"\x00\x00\x00\x01e"[..],
            &b"\x00\x00\x00\x01"[..], // 1 removal
            &b"\x00\x02cd"[..],
        ] {
            want.extend_from_slice(part);
        }
        assert_eq!(manifest_signing_bytes(&m), want);
        let empty = RelayManifest {
            relay_id: String::new(),
            rev: 0,
            rev_tag: String::new(),
            base_rev: 0,
            base_tag: String::new(),
            full_snapshot: false,
            page_after: String::new(),
            more: false,
            upserts: Vec::new(),
            removals: Vec::new(),
        };
        let mut want: Vec<u8> = b"yip-ctrl relay manifest v2\0".to_vec();
        want.extend_from_slice(&[0; 2 + 8 + 2 + 8 + 2 + 1 + 2 + 1 + 4 + 4]);
        assert_eq!(manifest_signing_bytes(&empty), want);
    }

    #[test]
    fn rev_tags_are_exactly_32_lowercase_hex() {
        assert!(is_rev_tag("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdeg0123456789abcdef",
            "0123456789abcdef 123456789abcdef",
            "0123456789abcdef0123456789abcd\u{e9}",
        ] {
            assert!(!is_rev_tag(bad), "{bad:?}");
        }
    }

    #[test]
    #[should_panic(expected = "validated to fit u16")]
    fn manifest_signing_bytes_never_truncates_an_oversized_id() {
        let m = RelayManifest {
            relay_id: "r".repeat(usize::from(u16::MAX) + 1),
            rev: 0,
            rev_tag: String::new(),
            base_rev: 0,
            base_tag: String::new(),
            full_snapshot: false,
            page_after: String::new(),
            more: false,
            upserts: Vec::new(),
            removals: Vec::new(),
        };
        let _ = manifest_signing_bytes(&m);
    }

    #[test]
    fn yip_sig_header_roundtrips_and_rejects_malformed() {
        let sig = [0xab; 64];
        let hdr = format_yip_sig_header("node01", 1_700_000_000, "deadbeef", &sig);
        let parsed = parse_yip_sig_header(&hdr).expect("valid YipSig");
        assert_eq!(parsed.node_id, "node01");
        assert_eq!(parsed.unix_secs, 1_700_000_000);
        assert_eq!(parsed.nonce_hex, "deadbeef");
        assert_eq!(parsed.sig_bytes, sig);

        assert!(parse_yip_sig_header("Bearer abc").is_err());
        assert!(parse_yip_sig_header("YipSig :100:aa:bb").is_err());
        assert!(parse_yip_sig_header("YipSig n1:notanint:aa:bb").is_err());
        assert!(parse_yip_sig_header("YipSig n1:100:aa:short").is_err());
        assert!(parse_yip_sig_header(&format!("{hdr}:extra")).is_err());
    }

    #[test]
    fn ctrl_signing_bytes_bind_every_field() {
        let base = ctrl_request_signing_bytes("GET", "/v1/meshes/m1/sync?since=0", 100, "n1", b"");
        assert_ne!(
            base,
            ctrl_request_signing_bytes("POST", "/v1/meshes/m1/sync?since=0", 100, "n1", b"")
        );
        assert_ne!(
            base,
            ctrl_request_signing_bytes("GET", "/v1/meshes/m1/sync?since=1", 100, "n1", b"")
        );
        assert_ne!(
            base,
            ctrl_request_signing_bytes("GET", "/v1/meshes/m1/sync?since=0", 101, "n1", b"")
        );
        assert_ne!(
            base,
            ctrl_request_signing_bytes("GET", "/v1/meshes/m1/sync?since=0", 100, "n2", b"")
        );
        assert_ne!(
            base,
            ctrl_request_signing_bytes("GET", "/v1/meshes/m1/sync?since=0", 100, "n1", b"{}")
        );
    }

    #[test]
    fn netmap_delta_json_roundtrip() {
        let delta = NetmapDelta {
            rev: 7,
            revocations: Vec::new(),
            full_snapshot: false,
            self_ipv4: Some("10.42.0.2/16".into()),
            self_ipv6: Some("fd00::1/128".into()),
            upsert_peers: vec![CtrlPeer {
                node_id: "aa".repeat(16),
                name: Some("router".into()),
                public_key: "11".repeat(32),
                sign_pubkey: "22".repeat(32),
                pq_public_key: None,
                cert_hex: None,
                endpoint: Some("198.51.100.1:443".into()),
                ipv4: Some("10.42.0.3/32".into()),
                ipv6: "fd00::2/128".into(),
                routes_v4: vec!["192.168.1.0/24".into()],
                routes_v6: vec!["fdcd:edcb:d76f::/64".into()],
                online: true,
            }],
            remove_peers: vec!["33".repeat(32)],
            keepalive: false,
            relays: None,
            dns: None,
            ingress: None,
        };
        let json = serde_json::to_string(&delta).unwrap();
        let back: NetmapDelta = serde_json::from_str(&json).unwrap();
        assert_eq!(back, delta);
    }

    #[test]
    fn netmap_delta_without_relays_round_trips_and_omits_the_field() {
        let d = NetmapDelta {
            rev: 3,
            revocations: Vec::new(),
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
            dns: None,
            ingress: None,
        };
        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("\"relays\""), "{json}");
        let old = r#"{"rev":3,"full_snapshot":true}"#;
        let back: NetmapDelta = serde_json::from_str(old).unwrap();
        assert_eq!(back.relays, None);
        let with = NetmapDelta {
            relays: Some(vec![RelayEndpoint {
                id: "r1".into(),
                uri: "1.2.3.4:5".into(),
            }]),
            ..d
        };
        let rt: NetmapDelta = serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(rt, with);
    }

    fn sample_peer() -> CtrlPeer {
        CtrlPeer {
            node_id: "n".into(),
            name: Some("nm".into()),
            public_key: "pk".into(),
            sign_pubkey: "sk".into(),
            pq_public_key: Some("pq".into()),
            cert_hex: Some("c".into()),
            endpoint: Some("e".into()),
            ipv4: Some("4".into()),
            ipv6: "6".into(),
            routes_v4: vec!["r4".into()],
            routes_v6: vec!["r6".into()],
            online: true,
        }
    }

    fn sample_frame() -> NetmapFrame {
        NetmapFrame {
            delta: NetmapDelta {
                rev: 7,
                revocations: Vec::new(),
                full_snapshot: false,
                self_ipv4: Some("a".into()),
                self_ipv6: Some("b".into()),
                upsert_peers: vec![sample_peer()],
                remove_peers: vec!["gone".into()],
                keepalive: false,
                relays: Some(vec![RelayEndpoint {
                    id: "r".into(),
                    uri: "u".into(),
                }]),
                dns: None,
                ingress: None,
            },
            seq: 3,
            base_rev: 6,
            sig: None,
            rotate: None,
        }
    }

    /// Fixed input, exact bytes: a node and a controller upgraded
    /// separately must keep signing and verifying the same encoding.
    #[test]
    fn netmap_signing_bytes_golden_vector() {
        let mut f = sample_frame();
        f.delta.rev = 0x0102_0304_0506_0708;
        f.delta.full_snapshot = true;
        f.delta.keepalive = true;
        f.delta.self_ipv6 = None;
        f.seq = 0x1112_1314_1516_1718;
        f.base_rev = 0x2122_2324_2526_2728;
        f.delta.upsert_peers[0].name = None;
        f.delta.upsert_peers[0].online = false;
        let mut want: Vec<u8> = b"yip-ctrl netmap frame v1\0".to_vec();
        for part in [
            &b"\x00\x00\x00\x02m1"[..],               // mesh id
            &b"\x00\x00\x00\x02n1"[..],               // node id
            &b"\x00\x00\x00\x03abc"[..],              // stream nonce
            &b"\x11\x12\x13\x14\x15\x16\x17\x18"[..], // seq
            &b"\x21\x22\x23\x24\x25\x26\x27\x28"[..], // base rev
            &b"\x01\x02\x03\x04\x05\x06\x07\x08"[..], // rev
            &b"\x01\x01"[..],                         // full snapshot, keepalive
            &b"\x01\x00\x00\x00\x01a"[..],            // self ipv4
            &b"\x00"[..],                             // self ipv6: none
            &b"\x00\x00\x00\x01"[..],                 // 1 peer
            &b"\x00\x00\x00\x01n"[..],                // node id
            &b"\x00"[..],                             // name: none
            &b"\x00\x00\x00\x02pk"[..],
            &b"\x00\x00\x00\x02sk"[..],
            &b"\x01\x00\x00\x00\x02pq"[..],
            &b"\x01\x00\x00\x00\x01c"[..],
            &b"\x01\x00\x00\x00\x01e"[..],
            &b"\x01\x00\x00\x00\x014"[..],
            &b"\x00\x00\x00\x016"[..],
            &b"\x00\x00\x00\x01\x00\x00\x00\x02r4"[..],
            &b"\x00\x00\x00\x01\x00\x00\x00\x02r6"[..],
            &b"\x00"[..],                                  // offline
            &b"\x00\x00\x00\x01\x00\x00\x00\x04gone"[..],  // removals
            &b"\x01\x00\x00\x00\x01\x00\x00\x00\x01r"[..], // relays: 1, id
            &b"\x00\x00\x00\x01u"[..],                     // uri
        ] {
            want.extend_from_slice(part);
        }
        assert_eq!(netmap_signing_bytes("m1", "n1", "abc", &f), want);

        // With `dns: Some(...)`, canonical DNS bytes are appended deterministically
        // without changing the `dns: None` prefix.
        let mut with_dns = f.clone();
        with_dns.delta.dns = Some(CtrlDnsConfig {
            mesh_name: Some("corp".into()),
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: vec!["10.0.0.53:53".into()],
            }],
        });
        let mut want_dns = want.clone();
        for part in [
            &b"\x01"[..],                                         // dns: Some
            &b"\x01\x00\x00\x00\x04corp"[..],                     // mesh_name: Some("corp")
            &b"\x00\x00\x00\x01"[..],                             // 1 split rule
            &b"\x00\x00\x00\x0ccorp.example"[..],                 // domain
            &b"\x00\x00\x00\x01\x00\x00\x00\x0c10.0.0.53:53"[..], // 1 upstream
        ] {
            want_dns.extend_from_slice(part);
        }
        assert_eq!(netmap_signing_bytes("m1", "n1", "abc", &with_dns), want_dns);

        let empty = NetmapFrame {
            delta: NetmapDelta {
                rev: 0,
                revocations: Vec::new(),
                full_snapshot: false,
                self_ipv4: None,
                self_ipv6: None,
                upsert_peers: vec![],
                remove_peers: vec![],
                keepalive: false,
                relays: None,
                dns: None,
                ingress: None,
            },
            seq: 0,
            base_rev: 0,
            sig: None,
            rotate: None,
        };
        let mut want: Vec<u8> = b"yip-ctrl netmap frame v1\0".to_vec();
        want.extend_from_slice(&[0; 4 * 3 + 8 * 3 + 2 + 1 + 1 + 4 + 4 + 1]);
        assert_eq!(netmap_signing_bytes("", "", "", &empty), want);
    }

    #[test]
    fn netmap_signing_bytes_change_with_every_field_but_the_signature() {
        let base = netmap_signing_bytes("m", "n", "x", &sample_frame());
        assert!(base.starts_with(NETMAP_FRAME_CONTEXT));
        assert_ne!(base, netmap_signing_bytes("m2", "n", "x", &sample_frame()));
        assert_ne!(base, netmap_signing_bytes("m", "n2", "x", &sample_frame()));
        assert_ne!(base, netmap_signing_bytes("m", "n", "y", &sample_frame()));
        let edits: Vec<fn(&mut NetmapFrame)> = vec![
            |f| f.seq += 1,
            |f| f.base_rev += 1,
            |f| f.delta.rev += 1,
            |f| f.delta.revocations.push("signed".into()),
            |f| f.delta.full_snapshot = true,
            |f| f.delta.keepalive = true,
            |f| f.delta.self_ipv4 = None,
            |f| f.delta.self_ipv4 = Some("c".into()),
            |f| f.delta.self_ipv6 = None,
            |f| f.delta.self_ipv6 = Some("c".into()),
            |f| f.delta.upsert_peers.clear(),
            |f| f.delta.upsert_peers.push(sample_peer()),
            |f| f.delta.upsert_peers[0].node_id = "o".into(),
            |f| f.delta.upsert_peers[0].name = None,
            |f| f.delta.upsert_peers[0].name = Some("nn".into()),
            |f| f.delta.upsert_peers[0].public_key = "pl".into(),
            |f| f.delta.upsert_peers[0].sign_pubkey = "sl".into(),
            |f| f.delta.upsert_peers[0].pq_public_key = None,
            |f| f.delta.upsert_peers[0].cert_hex = None,
            |f| f.delta.upsert_peers[0].endpoint = None,
            |f| f.delta.upsert_peers[0].ipv4 = None,
            |f| f.delta.upsert_peers[0].ipv6 = "7".into(),
            |f| f.delta.upsert_peers[0].routes_v4.clear(),
            |f| f.delta.upsert_peers[0].routes_v4[0] = "r5".into(),
            |f| f.delta.upsert_peers[0].routes_v6.clear(),
            |f| f.delta.upsert_peers[0].routes_v6[0] = "r7".into(),
            |f| f.delta.upsert_peers[0].online = false,
            |f| f.delta.remove_peers.clear(),
            |f| f.delta.remove_peers[0] = "gonf".into(),
            |f| f.delta.relays = None,
            |f| f.delta.relays = Some(vec![]),
            |f| f.delta.relays.as_mut().unwrap()[0].id = "s".into(),
            |f| f.delta.relays.as_mut().unwrap()[0].uri = "v".into(),
            |f| {
                f.delta.dns = Some(CtrlDnsConfig {
                    mesh_name: None,
                    split_dns: vec![],
                });
            },
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut f = sample_frame();
            edit(&mut f);
            assert_ne!(netmap_signing_bytes("m", "n", "x", &f), base, "edit {i}");
        }
        let mut f = sample_frame();
        f.sig = Some("ab".repeat(64));
        f.rotate = Some(CtrlKeyRotation {
            from: "a".into(),
            to: "b".into(),
            sig: "c".into(),
        });
        assert_eq!(netmap_signing_bytes("m", "n", "x", &f), base);
    }

    #[test]
    fn netmap_signing_bytes_bind_ingress_and_explicit_deny_all() {
        use crate::policy::IngressRule;
        let encode = |f: &NetmapFrame| netmap_signing_bytes("m", "n", "x", f);
        let mut frame = sample_frame();
        let unmanaged = encode(&frame);
        assert!(!serde_json::to_string(&frame).unwrap().contains("ingress"));
        frame.delta.ingress = Some(vec![]);
        let empty = encode(&frame);
        assert_ne!(empty, unmanaged);
        let rule = IngressRule {
            source: [1; 32],
            destination: "10.0.0.1/32".parse().unwrap(),
            service: "udp:53".parse().unwrap(),
        };
        frame.delta.ingress = Some(vec![rule]);
        let base = encode(&frame);
        assert_ne!(empty, base);
        let mut seen = std::collections::HashSet::from([base]);
        for service in ["tcp:53", "udp:52-53", "udp:53-54", "icmp", "icmp6", "*"] {
            frame.delta.ingress = Some(vec![IngressRule {
                service: service.parse().unwrap(),
                ..rule
            }]);
            assert!(seen.insert(encode(&frame)));
        }
        for network in ["10.0.0.1/24", "10.0.0.2/32", "fd00::1/128"] {
            frame.delta.ingress = Some(vec![IngressRule {
                destination: network.parse().unwrap(),
                ..rule
            }]);
            assert!(seen.insert(encode(&frame)));
        }
        frame.delta.ingress = Some(vec![IngressRule {
            source: [2; 32],
            ..rule
        }]);
        assert!(seen.insert(encode(&frame)));
    }

    #[test]
    fn netmap_signing_bytes_bind_all_dns_fields() {
        let mut base_frame = sample_frame();
        base_frame.delta.dns = Some(CtrlDnsConfig {
            mesh_name: Some("corp".into()),
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: vec!["10.0.0.53".into(), "10.0.0.54:5353".into()],
            }],
        });
        let base = netmap_signing_bytes("m", "n", "x", &base_frame);

        let dns_edits: Vec<fn(&mut NetmapFrame)> = vec![
            |f| f.delta.dns = None,
            |f| f.delta.dns.as_mut().unwrap().mesh_name = None,
            |f| f.delta.dns.as_mut().unwrap().mesh_name = Some("acme".into()),
            |f| f.delta.dns.as_mut().unwrap().split_dns.clear(),
            |f| f.delta.dns.as_mut().unwrap().split_dns[0].domain = "evil.example".into(),
            |f| f.delta.dns.as_mut().unwrap().split_dns[0].upstreams[0] = "10.0.0.99".into(),
            |f| {
                f.delta.dns.as_mut().unwrap().split_dns[0].upstreams.pop();
            },
            |f| {
                f.delta
                    .dns
                    .as_mut()
                    .unwrap()
                    .split_dns
                    .push(CtrlSplitDnsRule {
                        domain: "lab.example".into(),
                        upstreams: vec!["10.1.0.53".into()],
                    });
            },
        ];
        for (i, edit) in dns_edits.iter().enumerate() {
            let mut f = base_frame.clone();
            edit(&mut f);
            assert_ne!(
                netmap_signing_bytes("m", "n", "x", &f),
                base,
                "dns edit {i}"
            );
        }

        // JSON roundtrip and rolling-upgrade omission when `dns: None`.
        let json_none = serde_json::to_string(&sample_frame().delta).unwrap();
        assert!(!json_none.contains("\"dns\""), "{json_none}");
        let json_some = serde_json::to_string(&base_frame.delta).unwrap();
        assert!(json_some.contains("\"dns\""), "{json_some}");
        let rt: NetmapDelta = serde_json::from_str(&json_some).unwrap();
        assert_eq!(rt, base_frame.delta);
    }

    #[test]
    fn netmap_signing_bytes_are_unambiguous() {
        // Bytes moved across a string boundary.
        assert_ne!(
            netmap_signing_bytes("ab", "c", "x", &sample_frame()),
            netmap_signing_bytes("a", "bc", "x", &sample_frame())
        );
        // A route in v4 vs the same route in v6.
        let mut a = sample_frame();
        a.delta.upsert_peers[0].routes_v4 = vec!["x".into()];
        a.delta.upsert_peers[0].routes_v6 = vec![];
        let mut b = sample_frame();
        b.delta.upsert_peers[0].routes_v4 = vec![];
        b.delta.upsert_peers[0].routes_v6 = vec!["x".into()];
        assert_ne!(
            netmap_signing_bytes("m", "n", "x", &a),
            netmap_signing_bytes("m", "n", "x", &b)
        );
        // `None` vs `Some("")`.
        let mut c = sample_frame();
        c.delta.self_ipv4 = Some(String::new());
        let mut d = sample_frame();
        d.delta.self_ipv4 = None;
        assert_ne!(
            netmap_signing_bytes("m", "n", "x", &c),
            netmap_signing_bytes("m", "n", "x", &d)
        );
    }

    #[test]
    fn rotation_signing_bytes_are_domain_separated_and_ordered() {
        let b = rotation_signing_bytes(&[1; 32], &[2; 32]);
        let mut want = b"yip-ctrl netmap key rotation v1\0".to_vec();
        want.extend_from_slice(&[1; 32]);
        want.extend_from_slice(&[2; 32]);
        assert_eq!(b, want);
        assert_ne!(b, rotation_signing_bytes(&[2; 32], &[1; 32]));
    }

    /// A `yipd` that knows only `NetmapDelta` reads a signed frame, and a
    /// frame from a controller that does not sign reads with no signature.
    #[test]
    fn a_frame_reads_as_a_delta_and_an_unsigned_delta_reads_as_a_frame() {
        let mut f = sample_frame();
        f.sig = Some("ab".repeat(64));
        f.rotate = Some(CtrlKeyRotation {
            from: "a".into(),
            to: "b".into(),
            sig: "c".into(),
        });
        let json = serde_json::to_string(&f).unwrap();
        let old: NetmapDelta = serde_json::from_str(&json).unwrap();
        assert_eq!(old, f.delta);
        let back: NetmapFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f);

        let unsigned = serde_json::to_string(&f.delta).unwrap();
        let read: NetmapFrame = serde_json::from_str(&unsigned).unwrap();
        assert_eq!(read.delta, f.delta);
        assert_eq!((read.seq, read.base_rev), (0, 0));
        assert_eq!(read.sig, None);
        assert_eq!(read.rotate, None);
        assert!(!unsigned.contains("\"sig\""));
    }

    #[test]
    fn an_enrol_response_without_a_netmap_key_still_reads() {
        let old = r#"{"mesh_id":"m","node_id":"n","ipv6":"fd00::1/128","revision":1}"#;
        let r: CtrlEnrollResponse = serde_json::from_str(old).unwrap();
        assert_eq!(r.netmap_pubkey, None);
    }

    fn sample_manifest() -> RelayManifest {
        RelayManifest {
            relay_id: "r1".into(),
            rev: 7,
            rev_tag: "0123456789abcdef0123456789abcdef".into(),
            base_rev: 6,
            base_tag: "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0".into(),
            full_snapshot: false,
            page_after: String::new(),
            more: false,
            upserts: vec![RootsEntry {
                network_id: "net".into(),
                chain_hex: vec!["aa".into(), "bb".into()],
                obf_psks_hex: Vec::new(),
            }],
            removals: vec!["gone".into()],
        }
    }

    #[test]
    fn manifest_signing_bytes_change_with_every_field() {
        let base = manifest_signing_bytes(&sample_manifest());
        let mut variants = Vec::new();
        let mut m = sample_manifest();
        m.relay_id = "r2".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.rev = 8;
        variants.push(m);
        let mut m = sample_manifest();
        m.rev_tag = "f123456789abcdef0123456789abcdef".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.rev_tag.clear();
        variants.push(m);
        let mut m = sample_manifest();
        m.base_rev = 7;
        variants.push(m);
        let mut m = sample_manifest();
        m.base_tag = "e123456789abcdef0123456789abcdef".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.base_tag.clear();
        variants.push(m);
        let mut m = sample_manifest();
        m.full_snapshot = true;
        variants.push(m);
        let mut m = sample_manifest();
        m.page_after = "00".repeat(16);
        variants.push(m);
        let mut m = sample_manifest();
        m.more = true;
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts[0].network_id = "nex".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts[0].chain_hex[1] = "bc".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts[0].chain_hex.push("cc".into());
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts[0].obf_psks_hex.push("11".repeat(32));
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts[0].obf_psks_hex = vec!["11".repeat(32), "22".repeat(32)];
        variants.push(m);
        let mut m = sample_manifest();
        m.upserts.clear();
        variants.push(m);
        let mut m = sample_manifest();
        m.removals[0] = "gonf".into();
        variants.push(m);
        let mut m = sample_manifest();
        m.removals.clear();
        variants.push(m);
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(manifest_signing_bytes(v), base, "variant {i}");
        }
        assert!(base.starts_with(b"yip-ctrl relay manifest v2\0"));
    }

    #[test]
    fn manifest_signing_bytes_are_unambiguous() {
        let mk = |net: &str, chain: &[&str]| RelayManifest {
            relay_id: "r".into(),
            rev: 1,
            rev_tag: String::new(),
            base_rev: 0,
            base_tag: String::new(),
            full_snapshot: true,
            page_after: String::new(),
            more: false,
            upserts: vec![RootsEntry {
                network_id: net.into(),
                chain_hex: chain.iter().map(|s| s.to_string()).collect(),
                obf_psks_hex: Vec::new(),
            }],
            removals: vec![],
        };
        assert_ne!(
            manifest_signing_bytes(&mk("ab", &["c"])),
            manifest_signing_bytes(&mk("a", &["bc"]))
        );
        // upsert vs removal with the same string must differ too.
        let mut a = mk("x", &[]);
        a.removals = vec![];
        let mut b = mk("x", &[]);
        b.upserts.clear();
        b.removals = vec!["x".into()];
        assert_ne!(manifest_signing_bytes(&a), manifest_signing_bytes(&b));
    }

    #[test]
    fn max_ctrl_body_bytes_is_16_mib() {
        assert_eq!(MAX_CTRL_BODY_BYTES, 16_777_216);
    }
}
