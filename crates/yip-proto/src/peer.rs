//! Peer state and telemetry representations.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Connection lifecycle and session state for a remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PeerState {
    /// No handshake has been completed; waiting for initiation or packets.
    #[default]
    Idle,
    /// Handshake negotiation is in flight.
    Handshaking,
    /// Crypto session is active and verified; dataplane traffic allowed.
    Established,
}

impl PeerState {
    /// Return the canonical string identifier for this peer state.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Handshaking => "handshaking",
            Self::Established => "established",
        }
    }
}

impl fmt::Display for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl FromStr for PeerState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "idle" => Ok(Self::Idle),
            "handshaking" => Ok(Self::Handshaking),
            "established" => Ok(Self::Established),
            other => Err(format!(
                "unknown peer state: '{other}' (valid: idle, handshaking, established)"
            )),
        }
    }
}

/// Summary telemetry and status for an individual peer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerStats {
    pub public_key: [u8; 32],
    /// The local operator's alias for the peer (`[peer] alias=`,
    /// `yipctl peer add --alias`), never a name anybody else chose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// The controller's name for the peer: a label to show, not to trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_name: Option<String>,
    pub endpoint: Option<SocketAddr>,
    pub node_addr: Ipv6Addr,
    pub state: String,
    pub last_activity_ms: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub fec_recovered: u64,
    pub transport: String,
    /// The last round trip measured to the peer on its current path, in
    /// milliseconds (sub-millisecond precision); `None` until measured.
    pub rtt_ms: Option<f64>,
    pub fec_ratio_pct: u8,
    #[serde(default = "default_cert_status")]
    pub cert_status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    /// How traffic reaches the peer (#568): `direct` (a configured or
    /// published endpoint), `punched` (a hole punched through NAT), `relay`
    /// (through the rendezvous server's relay) or `pending` (no session).
    /// `direct` and `punched` follow how far this node's own dialling had
    /// got when the session came up, so for a peer that dialled in either
    /// can be shown: a punched path and a peer that reached this node on
    /// its own look the same. Absent from daemons before #568.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Resolved DNS device name from `NameTable` (#383).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Provenance of the resolved device name (`local_alias`, `ca_pinned`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<String>,
    /// Whether this peer's base name collided with another node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_collision: bool,
}

fn default_cert_status() -> String {
    "unknown".to_string()
}
