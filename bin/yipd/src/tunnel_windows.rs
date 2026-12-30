//! Portable tunnel constants and helpers for Windows.

pub(crate) const DEFAULT_TUN_MTU: u32 = 1400;
pub(crate) const RAW_UDP_PAYLOAD_OVERHEAD: usize = 52;
pub(crate) const IPV4_WIRE_OVERHEAD: usize = 20 + 8 + RAW_UDP_PAYLOAD_OVERHEAD;
pub(crate) const IPV6_WIRE_OVERHEAD: usize = 40 + 8 + RAW_UDP_PAYLOAD_OVERHEAD;

pub(crate) fn relay_id(r: &crate::config::Rendezvous) -> String {
    match r {
        crate::config::Rendezvous::Udp(addr) => addr.to_string(),
        crate::config::Rendezvous::HostUdp { host, port } => format!("{host}:{port}"),
        crate::config::Rendezvous::Tls { host, port } => format!("tls://{host}:{port}"),
        crate::config::Rendezvous::Reality { host, port, .. } => {
            format!("reality://{host}:{port}")
        }
    }
}

pub(crate) fn mesh_v4_prefix(prefix: u8) -> u8 {
    if prefix < 8 {
        32
    } else {
        prefix
    }
}
