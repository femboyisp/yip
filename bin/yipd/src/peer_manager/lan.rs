//! Pairwise LAN hints for relayed members behind the same NAT (#600).
//!
//! The smaller key requests an upgrade with the public IPv4 it learned from
//! the primary relay. The larger key replies with that IPv4, its UDP port
//! (big endian) and up to four private IPv4 addresses. Both messages are
//! encrypted session control frames. Neither enters the directory or NatObs.
//! An older peer ignores the unknown type and the relayed session continues.

use super::*;
use crate::epoch::RekeyRetry;
use crate::membership::{is_local, not_own, publishable_ip};
use yip_io::LocalInterfaceInfo;

const MAX_ADDRS: usize = 4;
const MAX_SENDS: u8 = 3;
const RETRY_MS: u64 = 2_000;

#[cfg(test)]
mod tests;

/// Each side has the same small budget, for requests or replies. A reply
/// can cause at most one direct trial for the lifetime of the observation.
#[derive(Debug, Default, Clone)]
pub(super) struct LanExchange {
    pub(super) seen_by: Option<SocketAddr>,
    sends: u8,
    next_ms: u64,
    done: bool,
}

impl LanExchange {
    fn take_send(&mut self, now_ms: u64) -> bool {
        if self.done || self.sends >= MAX_SENDS || now_ms < self.next_ms {
            return false;
        }
        self.sends += 1;
        self.next_ms = now_ms.saturating_add(RETRY_MS);
        true
    }
}

/// Only directly attached, private IPv4 LANs. TUN addresses and the
/// subnets this node routes for the mesh must never become LAN hints.
fn interfaces<'a>(
    ifaces: &'a [LocalInterfaceInfo],
    cert: &Cert,
) -> impl Iterator<Item = (Ipv4Addr, Ipv4Addr)> + 'a {
    let own = node_addr(&cert.member_pubkey);
    let v4 = cert.node_ipv4().map(|(ip, _)| ip);
    let routes = cert.advertised_routes_v4();
    ifaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback && !i.is_point_to_point)
        .filter_map(|i| i.ipv4)
        .filter(move |&(a, mask)| {
            !mask.is_unspecified() && is_local(a.into()) && not_own(a.into(), own, v4, &routes)
        })
}

fn target(reply: &[u8], ifaces: &[LocalInterfaceInfo], cert: &Cert) -> Option<SocketAddr> {
    let (&[hi, lo], addrs) = reply.split_first_chunk()?;
    let port = u16::from_be_bytes([hi, lo]);
    let (addresses, trailing) = addrs.as_chunks::<4>();
    if port == 0 || addresses.len() > MAX_ADDRS || !trailing.is_empty() {
        return None;
    }
    let local: Vec<_> = interfaces(ifaces, cert).collect();
    let ip = addresses.iter().find_map(|&octets| {
        let ip = Ipv4Addr::from(octets);
        if !is_local(ip.into()) || ifaces.iter().any(|i| i.all_addrs.contains(&ip.into())) {
            return None;
        }
        local
            .iter()
            .any(|&(own, mask)| {
                let host = ip & !mask;
                ip & mask == own & mask && !host.is_unspecified() && host != !mask
            })
            .then_some(ip)
    })?;
    Some(SocketAddr::new(ip.into(), port))
}

impl PeerManager {
    pub fn set_lan_discovery(&mut self, enabled: bool) {
        self.nat.lan_enabled = enabled;
    }

    /// Check both directions, including replies. The configured primary
    /// relay must recently have observed the same public IP for both of us.
    fn shared_public_ip(&self, i: usize, now_ms: u64) -> Option<Ipv4Addr> {
        let p = &self.peers[i];
        if !self.nat.lan_enabled
            || self.relay_only
            || !p.relay
            || !self.listen_ip.is_unspecified()
            || self.listen_port == 0
            || self.membership.is_none()
            || !matches!(p.state, PeerSessionState::Established(_))
        {
            return None;
        }
        let pn = self.nat.peers.get(&p.pubkey)?;
        if pn.lan.seen_by? != self.nat.prober.server()?
            || now_ms.saturating_sub(pn.at_ms) >= super::nat::PEER_NAT_TTL_MS
        {
            return None;
        }
        let ip = self.nat.prober.result()?.mapped?.ip().to_canonical();
        let IpAddr::V4(v4) = ip else { return None };
        (pn.seen?.ip().to_canonical() == ip
            && publishable_ip(ip)
            && p.admitted_cert_not_after? > now_secs())
        .then_some(v4)
    }

    fn lan_frame(&mut self, i: usize, payload: &[u8]) -> Option<EgressDatagram> {
        let bucket = self.control_bucket();
        let epochs = self.peers[i].state.as_established_mut()?;
        let bytes = super::gossip::seal_control(
            epochs,
            crate::control_codec::INNER_TYPE_LAN,
            payload,
            bucket,
        )?;
        self.relay_wrap(i, bytes)
    }

    pub(super) fn request_lan_hint(&mut self, i: usize, now_ms: u64) {
        let pk = self.peers[i].pubkey;
        if self.local_pub >= pk {
            return;
        }
        let Some(public) = self.shared_public_ip(i, now_ms) else {
            return;
        };
        if self
            .nat
            .peers
            .get_mut(&pk)
            .is_some_and(|pn| pn.lan.take_send(now_ms))
        {
            if let Some(d) = self.lan_frame(i, &public.octets()) {
                self.tick_egress.push(d);
            }
        }
    }

    pub(super) fn on_lan_hint(
        &mut self,
        i: usize,
        payload: &[u8],
        now_ms: u64,
        list: impl FnOnce() -> std::io::Result<Vec<LocalInterfaceInfo>>,
    ) -> DispatchOut<'_> {
        let Some(public) = self.shared_public_ip(i, now_ms) else {
            return DispatchOut::None;
        };
        let Some(reply) = payload.strip_prefix(&public.octets()) else {
            return DispatchOut::None;
        };
        let pk = self.peers[i].pubkey;
        let Some(pn) = self.nat.peers.get_mut(&pk) else {
            return DispatchOut::None;
        };
        let Some(m) = self.membership.as_ref() else {
            return DispatchOut::None;
        };
        self.egress.clear();
        if self.local_pub >= pk {
            if !reply.is_empty() || !pn.lan.take_send(now_ms) {
                return DispatchOut::None;
            }
            let ifaces = list().unwrap_or_default();
            let mut out = payload.to_vec();
            out.extend_from_slice(&self.listen_port.to_be_bytes());
            for (ip, _) in interfaces(&ifaces, m.own_cert()).take(MAX_ADDRS) {
                out.extend_from_slice(&ip.octets());
            }
            if out.len() > 6 {
                if let Some(d) = self.lan_frame(i, &out) {
                    self.egress.push(d);
                }
            }
        } else {
            if pn.lan.sends == 0 || pn.lan.done || reply.is_empty() {
                return DispatchOut::None;
            }
            pn.lan.done = true;
            let ifaces = list().unwrap_or_default();
            if let Some(dst) = target(reply, &ifaces, m.own_cert()) {
                // The address is a hint only. Commit it after an authenticated
                // response to a fresh direct handshake while the relay works.
                self.egress =
                    self.start_direct_upgrade_rekey(i, dst, RekeyRetry::SingleAttempt, now_ms);
            }
        }
        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            self.egress_peer = Some(i);
            DispatchOut::Udp(&self.egress)
        }
    }
}
