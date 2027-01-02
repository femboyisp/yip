//! Per-peer transports (#565): which transport each peer's traffic rides,
//! switching it live, and the glue between [`PeerManager`]'s `Dispatch` and
//! the QUIC/TLS [`Carriers`].
//!
//! A peer's transport is its own `transport=` (config `[peer]` block, `yipctl
//! peer add --transport`, `yipctl peer set-transport`), or the node-wide one.
//! Raw-UDP peers are untouched by all of this; a QUIC or TLS peer's egress is
//! moved onto its carrier, and what the carriers receive enters
//! [`PeerManager::on_udp`] exactly like a raw datagram from the peer's
//! endpoint.

use std::net::SocketAddr;
use std::time::Instant;

use yip_io::poll::{DispatchOut, EgressDatagram};

use super::{PeerManager, PeerSessionState};
use crate::carrier::{Carriers, Inbound, QUIC_PEER_SYMBOL_SIZE};
use crate::config::TransportMode;

/// Why a node without carriers can't switch a peer's transport.
pub(crate) mod no_carriers {
    /// The default, for the sharded and AF_XDP loops (and any loop that
    /// never says).
    pub(crate) const DEFAULT: &str =
        "this node can't switch a peer's transport: per-peer transports run on the \
         single-shard poll driver (not with shards > 1 or AF_XDP); put transport= in \
         the peer's [peer] block and restart";
    /// `rendezvous=tls://` or `reality://`.
    pub(crate) const RELAY_ONLY: &str =
        "this node can't switch a peer's transport: rendezvous=tls:// and reality:// \
         relay every peer";
    /// A node-wide `transport=quic|tls`, run by `run_quic`/`run_tls`.
    pub(crate) const NODE_WIDE: &str =
        "this node can't switch a peer's transport: it runs a node-wide \
         transport=quic|tls; per-peer transports need transport=udp (the default)";
    /// The io_uring driver.
    pub(crate) const URING: &str =
        "this node can't switch a peer's transport: the io_uring driver does not \
         host per-peer transports; put transport= in the peer's [peer] block and restart";
    /// `pipeline = on`.
    pub(crate) const PIPELINE: &str =
        "this node can't switch a peer's transport: the threaded pipeline does not host \
         per-peer transports; put transport= in the peer's [peer] block and restart";
}

impl PeerManager {
    /// Host per-peer QUIC/TLS carriers (the single-shard poll driver only).
    pub(crate) fn enable_carriers(&mut self, carriers: Carriers) {
        self.carriers = Some(Box::new(carriers));
        self.ingress_carrier = TransportMode::RawUdp;
    }

    /// Carriers bound to an ephemeral loopback port, for unit tests.
    #[cfg(test)]
    pub(crate) fn enable_test_carriers(&mut self) {
        let carriers = Carriers::new(
            self.local_pub,
            "127.0.0.1:0".parse().expect("loopback"),
            crate::config::DEFAULT_TLS_SNI,
        )
        .expect("carriers");
        self.enable_carriers(carriers);
    }

    /// Say why this node can't switch transports, for the refusal.
    pub(crate) fn set_carriers_refusal(&mut self, why: &'static str) {
        self.carriers_refusal = why;
    }

    /// The transport peer `idx`'s traffic rides.
    pub(crate) fn peer_transport_at(&self, idx: usize) -> TransportMode {
        self.peers[idx].transport.unwrap_or(self.transport_mode)
    }

    /// Once the inner peer is known, only its configured carrier may
    /// deliver packets. The outer port alone cannot identify a NAT peer.
    pub(super) fn accepts_ingress(&self, idx: usize) -> bool {
        self.carriers.is_none() || self.peer_transport_at(idx) == self.ingress_carrier
    }

    /// Whether any peer rides QUIC or TLS.
    pub(crate) fn any_costume_peer(&self) -> bool {
        (0..self.peers.len()).any(|i| self.peer_transport_at(i).is_costume())
    }

    /// Why peer `idx` can't ride `t` on this node, if it can't.
    pub(crate) fn transport_refusal(&self, idx: usize, t: TransportMode) -> Option<String> {
        if self.carriers.is_none() {
            return Some(self.carriers_refusal.to_owned());
        }
        crate::config::peer_transport_refusal(
            t,
            self.obf_key.is_some(),
            self.traffic_defense.cover_interval_ms.is_some(),
            self.traffic_defense.is_enabled(),
            self.peers[idx].endpoint.is_some(),
        )
        .or_else(|| self.relay_endpoint_conflict(t, self.peers[idx].endpoint))
    }

    // Include UDP relays resolved from hostnames after config parsing.
    fn relay_endpoint_conflict(
        &self,
        t: TransportMode,
        endpoint: Option<SocketAddr>,
    ) -> Option<String> {
        let ep = crate::config::canonical_endpoint(endpoint?);
        (t.is_costume()
            && self
                .rdv_server_addrs
                .iter()
                .any(|&r| crate::config::canonical_endpoint(r) == ep))
        .then(|| format!("QUIC or TLS peer endpoint {ep} conflicts with a UDP relay"))
    }

    /// A dynamic raw UDP peer cannot claim an address a carrier owns.
    pub(super) fn raw_endpoint_available(&self, ep: SocketAddr) -> bool {
        self.carriers
            .as_ref()
            .is_none_or(|c| c.kind_to(ep).is_none())
    }

    /// Validate a live add or transport switch against peers at that address.
    pub(super) fn check_endpoint_change(
        &self,
        pk: &[u8; 32],
        endpoint: Option<SocketAddr>,
        t: TransportMode,
    ) -> Result<(), String> {
        let (Some(carriers), Some(ep)) = (&self.carriers, endpoint) else {
            return Ok(());
        };
        if let Some(why) = self.relay_endpoint_conflict(t, endpoint) {
            return Err(why);
        }
        let ep = crate::config::canonical_endpoint(ep);
        // Only a switch to a carrier needs to check raw UDP peers too.
        // Live changes are rare and the packet-path index deliberately
        // preserves the original socket addresses, including mapped IPv4.
        if (t.is_costume() || carriers.kind_to(ep).is_some())
            && self.peers.iter().any(|peer| {
                peer.pubkey != *pk
                    && peer.endpoint.map(crate::config::canonical_endpoint) == Some(ep)
            })
        {
            return Err(format!(
                "duplicate peer endpoint {ep}: each QUIC or TLS peer needs a distinct IP:port"
            ));
        }
        Ok(())
    }

    /// Move peer `pubkey` onto transport `t` (`yipctl peer set-transport`).
    /// Its old carrier is torn down and its session rehandshaken over the new
    /// one. An unknown peer, or a transport this node can't run for it, is an
    /// error and changes nothing.
    pub fn set_peer_transport(
        &mut self,
        pubkey: &[u8; 32],
        t: TransportMode,
    ) -> Result<String, String> {
        let Some(idx) = self.index_of_pubkey(pubkey) else {
            return Err("unknown peer".into());
        };
        if self.peer_transport_at(idx) == t {
            return Ok(format!("peer already uses {}", t.as_str()));
        }
        self.check_endpoint_change(pubkey, self.peers[idx].endpoint, t)?;
        let now_ms = self.last_tick_ms;
        self.apply_peer_transport(idx, t, now_ms)?;
        Ok(format!("peer moved to {}; rehandshaking", t.as_str()))
    }

    /// A pending Init belongs to the route it was created for. If the
    /// route changes or is removed before the next poll, discard that Init.
    pub(super) fn discard_pending_handshake(&mut self, idx: usize) {
        if let Some(endpoint) = self.peers[idx].endpoint {
            self.carrier_pending.retain(|dg| dg.dst != endpoint);
        }
    }

    /// [`PeerManager::set_peer_transport`] for peer `idx`, already known to
    /// differ from its transport now.
    pub(crate) fn apply_peer_transport(
        &mut self,
        idx: usize,
        t: TransportMode,
        now_ms: u64,
    ) -> Result<(), String> {
        if let Some(why) = self.transport_refusal(idx, t) {
            return Err(why);
        }
        let Some(carriers) = self.carriers.as_mut() else {
            return Err(self.carriers_refusal.to_owned());
        };
        if t == TransportMode::Tls {
            carriers.prepare_tls(&self.peers[idx].pubkey)?;
        }
        let pubkey = self.peers[idx].pubkey;
        let endpoint = self.peers[idx].endpoint;
        carriers.set_route(pubkey, endpoint, t, Instant::now())?;
        self.discard_pending_handshake(idx);
        self.peers[idx].transport = Some(t);
        self.peers[idx].path.set_direct_only(t.is_costume(), now_ms);
        // Challenges belong to the old session and its transport.
        self.peers[idx].roam = Default::default();
        self.peers[idx].relay = false;
        self.peers[idx].rtt_us = None;
        self.peers[idx].path_transport = None;
        // The old session's `DataPlane` keeps its symbol size for life, and
        // its path is the old carrier: start over on the new one.
        if !matches!(self.peers[idx].state, PeerSessionState::Idle) {
            self.drop_session(idx, now_ms);
        }
        self.start_carrier_handshake(idx, now_ms);
        self.peer_stats_dirty = true;
        Ok(())
    }

    fn start_carrier_handshake(&mut self, idx: usize, now_ms: u64) {
        if let Some(ep) = self.peers[idx].endpoint {
            if let Some(mut dgs) = self.begin_handshake(idx, ep, false, now_ms) {
                // A raw peer's endpoint can change under obf_psk. This
                // queue drains after tick's normal obfuscation pass.
                if self.obf_key.is_some() {
                    self.obf_egress_by(&mut dgs, |_| Some(idx));
                }
                self.carrier_pending.extend(dgs);
            }
        }
    }

    /// Carry peer `idx` per its transport from the start (config `[peer]`
    /// `transport=`): no session exists yet, so nothing to rehandshake.
    pub(crate) fn init_peer_transport(
        &mut self,
        idx: usize,
        t: TransportMode,
    ) -> Result<(), String> {
        if self.peers[idx].transport == Some(t) {
            return Ok(());
        }
        if let Some(why) = self.transport_refusal(idx, t) {
            return Err(why);
        }
        let Some(carriers) = self.carriers.as_mut() else {
            return Err(self.carriers_refusal.to_owned());
        };
        if t == TransportMode::Tls {
            carriers.prepare_tls(&self.peers[idx].pubkey)?;
        }
        let pubkey = self.peers[idx].pubkey;
        let endpoint = self.peers[idx].endpoint;
        carriers.set_route(pubkey, endpoint, t, Instant::now())?;
        self.peers[idx].transport = Some(t);
        self.peers[idx]
            .path
            .set_direct_only(t.is_costume(), self.last_tick_ms);
        Ok(())
    }

    /// Follow an endpoint change on the carrier-capable poll driver.
    /// Even a raw peer may have given its old address to a carrier.
    pub(crate) fn refresh_peer_route(&mut self, idx: usize) {
        let t = self.peer_transport_at(idx);
        let pubkey = self.peers[idx].pubkey;
        let endpoint = self.peers[idx].endpoint;
        let Some(c) = self.carriers.as_mut() else {
            return;
        };
        if t.is_costume() {
            if let Err(e) = c.set_route(pubkey, endpoint, t, Instant::now()) {
                eprintln!("yipd: carrier route refresh failed: {e}");
                return;
            }
        }
        // Established sessions already follow the configured endpoint.
        // A cold Init has its own retry target and can carry a cookie for
        // the old address. Start fresh without clearing pending_tun.
        if matches!(&self.peers[idx].state, PeerSessionState::Handshaking(h) if !h.via_relay) {
            let now_ms = self.last_tick_ms;
            self.peers[idx].state = PeerSessionState::Idle;
            self.start_carrier_handshake(idx, now_ms);
        }
    }

    /// The peer manager fragments Inits before handing them to the
    /// carrier. A HandshakeFrag cannot be split a second time in QUIC.
    pub(super) fn peer_handshake_limit(&self, idx: usize) -> usize {
        let max = super::handshake_frag_len_for(self.max_egress_len);
        if self.carriers.is_some() && self.peer_transport_at(idx) == TransportMode::Quic {
            max.min(crate::quic::quic_datagram_budget())
        } else {
            max
        }
    }

    /// The FEC symbol size of a new session with peer `idx`, and whether it
    /// keeps it for life. A QUIC peer's is QUIC's, pinned, as `run_quic`
    /// pins it; every other peer gets the node's.
    pub(super) fn dp_symbol(&self, idx: usize) -> (u16, bool) {
        if self.carriers.is_some() && self.peer_transport_at(idx) == TransportMode::Quic {
            (QUIC_PEER_SYMBOL_SIZE, true)
        } else {
            (self.data_symbol_size, self.data_symbol_pinned)
        }
    }

    /// Whether peer `idx`'s sessions run the MTU checks: not over QUIC,
    /// whose MTU is fixed and sized for its symbols.
    pub(super) fn mtu_checks_for(&self, idx: usize) -> bool {
        self.blackhole_check
            && !(self.carriers.is_some() && self.peer_transport_at(idx) == TransportMode::Quic)
    }

    // ── Dispatch glue ──────────────────────────────────────────────────────

    /// Whether the carriers have anything to do; when not, `Dispatch` runs
    /// the raw path exactly as without them.
    pub(super) fn carriers_engaged(&self) -> bool {
        self.carriers.as_ref().is_some_and(|c| c.engaged())
    }

    /// `Dispatch::on_udp` while carriers are engaged: QUIC datagrams go to
    /// quinn, the rest to the raw path, and the egress either produces is
    /// moved onto its carrier. Decoded inner packets are returned as one
    /// batch (copied, so the egress can be post-processed).
    ///
    /// Carrier output (QUIC packets) is addressed to the costume peer's
    /// endpoint too, so it joins `out` only after the yip egress has been
    /// taken: it must never be wrapped again.
    pub(super) fn carried_on_udp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_> {
        let start = out.len();
        let mut tun = std::mem::take(&mut self.carried_tun);
        tun.clear();
        let mut wire = std::mem::take(&mut self.carrier_wire);
        let now = Instant::now();
        let took = self
            .carriers
            .as_mut()
            .is_some_and(|c| c.ingest_udp(now, src, dg, &mut wire));
        if took {
            self.deliver_carrier_inbound(now_ms, out, &mut tun, &mut wire);
        } else {
            self.ingress_carrier = TransportMode::RawUdp;
            if !self.raw_endpoint_available(src) {
                self.raw_from_costume += 1;
                self.metrics.record_drop(1);
            } else {
                let disp = self.on_udp(src, dg, now_ms);
                collect_out(disp, &mut tun, out);
            }
        }
        self.carrier_egress(now, out, start);
        out.append(&mut wire);
        self.carrier_wire = wire;
        self.carrier_timeout_hint_ms = self.carrier_timeout_ms();
        self.carried_tun = tun;
        if self.carried_tun.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::TunBatch(&self.carried_tun)
        }
    }

    /// Feed what the carriers received to the inner protocol; decoded inner
    /// packets go to `tun`, direct QUIC replies to `wire`, and remaining
    /// yip egress to `out` for the ordinary carrier pass.
    fn deliver_carrier_inbound(
        &mut self,
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
        tun: &mut Vec<Vec<u8>>,
        wire: &mut Vec<EgressDatagram>,
    ) {
        let mut inbound: Vec<Inbound> = Vec::new();
        if let Some(c) = self.carriers.as_mut() {
            c.take_inbound(&mut inbound);
        }
        for d in inbound {
            self.ingress_carrier = d.via;
            let start = out.len();
            let disp = self.on_udp(d.src, &d.bytes, now_ms);
            collect_out(disp, tun, out);
            if let Some(token) = d.verify_tls_slot {
                if let Some(peer) = self.take_proven_sender() {
                    if let Some(c) = self.carriers.as_mut() {
                        c.prove_tls_dial(token, &peer);
                    } else {
                        // No carrier left to send these on the stream.
                        discard_replies_to(out, start, d.src);
                    }
                }
            } else if let Some(handle) = d.quic_handle {
                let proven = self.take_proven_sender();
                let Some(c) = self.carriers.as_mut() else {
                    discard_replies_to(out, start, d.src);
                    continue;
                };
                if let Some(peer) = proven {
                    c.prove_quic(handle, &peer);
                }
                // Only replies to this datagram go back on its connection.
                // Keep all other output for the usual egress pass.
                if out.len() > start {
                    let now = Instant::now();
                    for reply in out.extract_if(start.., |reply| reply.dst == d.src) {
                        c.send_quic(now, &reply, Some(handle), wire);
                    }
                }
            }
        }
        self.ingress_carrier = TransportMode::RawUdp;
    }

    /// Every accepted TLS stream stays unassigned
    /// until the ordinary inner protocol proves its sender. Send challenges
    /// back down the same stream, never to its ephemeral port over UDP.
    pub(super) fn deliver_pending_tls(
        &mut self,
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
        tun: &mut Vec<Vec<u8>>,
    ) {
        let Some(c) = self.carriers.as_mut() else {
            return;
        };
        let frames = c.take_pending_tls();
        self.ingress_carrier = TransportMode::Tls;
        for (token, datagrams) in frames {
            let mut bound = None;
            for d in datagrams {
                let src = bound.unwrap_or(d.src);
                let start = out.len();
                let before = tun.len();
                collect_out(self.on_udp(src, &d.bytes, now_ms), tun, out);
                if bound.is_some() {
                    continue;
                }
                let sender = self.take_proven_sender();
                let Some(c) = self.carriers.as_mut() else {
                    out.truncate(start);
                    tun.truncate(before);
                    continue;
                };
                let Some(pubkey) = sender else {
                    // on_udp may also release scheduled traffic for other peers.
                    for dg in out.extract_if(start.., |d| d.dst == src) {
                        c.reply_pending_tls(token, &dg.bytes);
                    }
                    tun.truncate(before);
                    continue;
                };
                let Some(endpoint) = c.attach_tls(token, &pubkey, Instant::now()) else {
                    out.truncate(start);
                    tun.truncate(before);
                    break;
                };
                self.bind_peer_endpoint(&pubkey, endpoint);
                // On a reconnect the dialer needs fresh proof from us too.
                self.stream_up(&pubkey);
                for dg in &mut out[start..] {
                    if dg.dst == src {
                        dg.dst = endpoint;
                    }
                }
                bound = Some(endpoint);
            }
        }
        self.ingress_carrier = TransportMode::RawUdp;
    }

    /// On a new dialed stream speak first, even when the only queued
    /// application packet is at the server. The server may have no way
    /// to select our slot until it receives this Init or keepalive.
    fn tls_stream_up(&mut self, pubkey: &[u8; 32], now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let Some(idx) = self.index_of_pubkey(pubkey) else {
            return;
        };
        if matches!(self.peers[idx].state, PeerSessionState::Idle) {
            if let Some(ep) = self.peers[idx].endpoint {
                if let Some(init) = self.begin_handshake(idx, ep, false, now_ms) {
                    out.extend(init);
                }
            }
        } else {
            self.stream_up(pubkey);
        }
    }

    /// Move the yip egress in `out[start..]` for costume peers onto their
    /// carriers. `out[start..]` must hold no carrier output.
    pub(super) fn carrier_egress(
        &mut self,
        now: Instant,
        out: &mut Vec<EgressDatagram>,
        start: usize,
    ) {
        if let Some(c) = self.carriers.as_mut() {
            c.take_egress(now, out, start);
        }
    }

    /// The carriers' share of `Dispatch::tick` and `Dispatch::on_aux`:
    /// egress left by a transport switch, timers, dials, accepts and reads,
    /// and whatever arrived. Call it after the caller's own yip egress is on
    /// its carriers.
    pub(super) fn carrier_poll(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let now = Instant::now();
        let start = out.len();
        out.append(&mut self.carrier_pending);
        let mut wire = std::mem::take(&mut self.carrier_wire);
        if let Some(c) = self.carriers.as_mut() {
            c.poll(now, &mut wire);
            for peer in c.take_tls_connected() {
                self.tls_stream_up(&peer, now_ms, out);
            }
        }
        let mut tun = std::mem::take(&mut self.carrier_tun);
        self.deliver_pending_tls(now_ms, out, &mut tun);
        self.deliver_carrier_inbound(now_ms, out, &mut tun, &mut wire);
        self.carrier_tun = tun;
        self.carrier_egress(now, out, start);
        out.append(&mut wire);
        self.carrier_wire = wire;
        self.carrier_timeout_hint_ms = self.carrier_timeout_ms();
    }

    /// The carriers' next timer, for `Dispatch::next_tick_ms`.
    fn carrier_timeout_ms(&mut self) -> Option<u64> {
        self.carriers
            .as_mut()
            .and_then(|c| c.next_timeout_ms(Instant::now()))
    }
}

/// Drop replies to `dst` that this batch appended. Datagrams already in
/// `out` before `start`, and replies to anyone else, stay.
///
/// The iterator has to be consumed. Dropping it puts every element back.
fn discard_replies_to(out: &mut Vec<EgressDatagram>, start: usize, dst: SocketAddr) {
    out.extract_if(start.., |reply| reply.dst == dst)
        .for_each(drop);
}

/// Copy an `on_udp` outcome: inner packets to `tun`, datagrams to `out`.
fn collect_out(disp: DispatchOut<'_>, tun: &mut Vec<Vec<u8>>, out: &mut Vec<EgressDatagram>) {
    match disp {
        DispatchOut::None => {}
        DispatchOut::Tun(inner) => tun.push(inner.to_vec()),
        DispatchOut::Udp(pkts) => out.extend(pkts.iter().cloned()),
        DispatchOut::Both(inner, pkts) => {
            tun.push(inner.to_vec());
            out.extend(pkts.iter().cloned());
        }
        DispatchOut::TunBatch(batch) => tun.extend(batch.iter().cloned()),
        DispatchOut::TunBatchThenUdp(batch, pkts) => {
            tun.extend(batch.iter().cloned());
            out.extend(pkts.iter().cloned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dg(dst: SocketAddr) -> EgressDatagram {
        EgressDatagram {
            fate: 1,
            dst,
            bytes: vec![1],
            df_clear: false,
        }
    }

    #[test]
    fn discard_replies_to_removes_only_that_destination_after_start() {
        let peer: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let other: SocketAddr = "192.0.2.2:9".parse().unwrap();
        let mut out = vec![dg(peer), dg(peer), dg(other), dg(peer)];
        discard_replies_to(&mut out, 1, peer);
        let left: Vec<SocketAddr> = out.iter().map(|d| d.dst).collect();
        assert_eq!(left, vec![peer, other]);
    }
}
