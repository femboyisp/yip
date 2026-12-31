//! Single-shard message types for Windows (`Wintun` is single-queue).

use std::net::Ipv6Addr;
use std::sync::atomic::AtomicU64;

use zeroize::Zeroize;

pub type V4Owners = std::sync::Arc<Vec<(std::net::Ipv4Addr, Option<[u8; 32]>)>>;

pub fn shard_for_addr(_addr: Ipv6Addr, _num_shards: usize) -> usize {
    0
}

pub fn shard_for_pubkey(_pubkey: &[u8; 32], _num_shards: usize) -> usize {
    0
}

pub fn shard_for_packet(_packet: &[u8], _is_tap: bool, _num_shards: usize) -> usize {
    0
}

#[inline]
pub fn is_peer_control(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let pt = payload[0];
    pt == crate::handshake::PacketType::HandshakeInit as u8
        || pt == crate::handshake::PacketType::HandshakeResp as u8
        || pt == crate::handshake::PacketType::HandshakeFrag as u8
        || pt == crate::handshake::PacketType::HandshakeCookie as u8
        || pt == crate::handshake::PacketType::HandshakeInitCookie as u8
        || pt == crate::handshake::PacketType::Gossip as u8
        || pt == crate::handshake::PacketType::EncryptedControl as u8
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathHintMsg {
    pub peer_pk: [u8; 32],
    pub conn_tag: u64,
    pub hint: crate::dataplane::PathHint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardMsg {
    Packet(Vec<u8>),
    SessionEpoch(Box<SessionEpochMsg>),
    PeerDatagram(Vec<u8>, std::net::SocketAddr),
    HandshakeForward(Vec<u8>, std::net::SocketAddr),
    SharedControl(SharedControlMsg),
    PathHint(PathHintMsg),
    EpochConfirmed {
        peer_pk: [u8; 32],
        conn_tag: u64,
        direct: bool,
    },
    ForceRekey {
        peer_pk: [u8; 32],
        conn_tag: u64,
    },
    DataFrom {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    PeerRoamed {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    PeerRemoval([u8; 32]),
    RemovePeer([u8; 32]),
    SessionDropped([u8; 32]),
    ConfigReload(std::sync::Arc<ShardReload>),
    ReloadConfig(std::sync::Arc<ShardReload>),
    NetmapDelta(Box<ShardDelta>),
    RelayVia {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    RelayAddrs(Vec<std::net::SocketAddr>),
    NatProbeAddrs(Vec<std::net::SocketAddr>),
    CertRoutesV4 {
        peer_pk: [u8; 32],
        routes: Vec<(std::net::Ipv4Addr, u8)>,
        withheld: bool,
    },
    CtrlRoutesV4 {
        peer_pk: [u8; 32],
        routes: Vec<(std::net::Ipv4Addr, u8)>,
    },
    CtrlYieldV4(V4Owners),
    CtrlPeerReleased {
        peer_pk: [u8; 32],
        endpoint: Option<std::net::SocketAddr>,
        alias: Option<String>,
        pq_public_key: Option<Vec<u8>>,
    },
    TrafficDefense(Box<crate::config::TrafficDefenseConfig>),
    FecConfig(crate::control::FecConfig),
    SplitTunnel(crate::control::SplitTunnelConfig),
}

pub type TrafficHold = std::sync::Arc<std::sync::atomic::AtomicBool>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardDelta {
    pub delta: yip_proto::ctrl::NetmapDelta,
    pub checked_v4: Vec<CheckedV4>,
}

pub type CheckedV4 = ([u8; 32], Vec<(std::net::Ipv4Addr, u8)>);

pub struct ShardReload {
    pub path: std::path::PathBuf,
    pub config: crate::config::Config,
}

impl std::fmt::Debug for ShardReload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardReload")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ShardReload {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for ShardReload {}

#[derive(Clone)]
pub struct SessionEpochMsg {
    pub peer_pk: [u8; 32],
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub auth_key: [u8; 16],
    pub hp_key: [u8; 16],
    pub endpoint: Option<std::net::SocketAddr>,
    pub confirmed_endpoint: Option<std::net::SocketAddr>,
    pub confirmed: bool,
    pub replay: yip_crypto::SharedReplay,
    pub relay: bool,
    pub cert_routes_v4: Vec<(std::net::Ipv4Addr, u8)>,
    pub cert_routes_v4_withheld: bool,
}

impl Drop for SessionEpochMsg {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.auth_key.zeroize();
        self.hp_key.zeroize();
    }
}

impl std::fmt::Debug for SessionEpochMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionEpochMsg")
            .field("peer_pk", &self.peer_pk)
            .field("endpoint", &self.endpoint)
            .field("confirmed", &self.confirmed)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl PartialEq for SessionEpochMsg {
    fn eq(&self, other: &Self) -> bool {
        self.peer_pk == other.peer_pk
            && self.send_key == other.send_key
            && self.recv_key == other.recv_key
            && self.auth_key == other.auth_key
            && self.hp_key == other.hp_key
            && self.endpoint == other.endpoint
            && self.confirmed_endpoint == other.confirmed_endpoint
            && self.confirmed == other.confirmed
            && self.relay == other.relay
            && self.cert_routes_v4 == other.cert_routes_v4
            && self.cert_routes_v4_withheld == other.cert_routes_v4_withheld
            && self.replay.same_window(&other.replay)
    }
}
impl Eq for SessionEpochMsg {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedControlMsg {
    pub peer_pk: [u8; 32],
    pub conn_tag: u64,
    pub counter: u64,
    pub payload: Vec<u8>,
    pub src: std::net::SocketAddr,
}

pub static SPSC_QUEUE_DROPS: AtomicU64 = AtomicU64::new(0);
