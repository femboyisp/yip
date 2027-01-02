#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! OS-agnostic wire, IPC, ticket, and overlay address protocol definitions for yip.

pub mod addr;
pub mod bert;
pub mod control;
pub mod ctrl;
pub mod edge;
pub mod metrics;
pub mod peer;
pub mod policy;
pub mod ticket;

// Re-exports
pub use addr::{
    derive_overlay_ipv6, node_addr, verify_addr, MESH_PREFIX_LEN, OVERLAY_ADDR_CONTEXT_V2,
};
pub use bert::{
    BertErrorHistogram, BertNicDelta, BertParams, BertPattern, BertPhase, BertReport, BertStatus,
    BertTransport,
};
pub use control::{
    extract_ip_dst, ip_matches_cidr, parse_cidr, ControlCmd, ControlResponse, ControlTier,
    DaemonConfig, DaitaConfig, DaitaPreset, ErrorCode, FecConfig, FecPreset, HopTrace,
    LatencyCategory, MeshTopologyGraph, NatProbeResult, NatStatus, PeerConfigEntry,
    PeerCryptoStatus, PingPeerResult, RelayStatus, RouteEntry, SplitMode, SplitTunnelConfig,
    SplitTunnelTelemetry, TelemetryFrame, TopologyLink, TopologyNode, VersionRange, XdpMode,
    MAX_TELEMETRY_INTERVAL_MS, MIN_PROTOCOL_VERSION, MIN_TELEMETRY_INTERVAL_MS, PROTOCOL_VERSION,
};
pub use metrics::{
    CryptoTelemetry, DaitaTelemetry, FecTelemetry, PeerTelemetryItem, PeersTelemetry,
    TelemetrySnapshot, TrafficTelemetry,
};
pub use peer::{PeerState, PeerStats};
pub use ticket::{render_qr_terminal, NetworkTicket, TICKET_VERSION};
