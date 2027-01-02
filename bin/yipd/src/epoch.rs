//! The per-peer session-epoch set (milestone 9a). Holds the live `current`
//! DataPlane plus, during a ~120s rekey overlap, an optional responder-side
//! `next` (derived from a rekey Init, not yet used for sending) and an
//! optional receive-only `previous` (the just-superseded epoch, kept for
//! in-flight frames until a grace deadline). Pure/I-O-free: `PeerManager`
//! drives the schedule and feeds it handshake results.

use std::net::SocketAddr;

use crate::dataplane::{DataPlane, Outcome};
use crate::handshake::HandshakeState;
use yip_io::poll::EgressDatagram;

/// Production rekey cadence (§ Global Constraints). Test-overridden via
/// `YIP_REKEY_INTERVAL_MS` at `PeerManager` construction.
pub const REKEY_INTERVAL_MS: u64 = 120_000;
/// How long the superseded `previous` epoch stays open for inbound after a
/// switch — generous vs. reordering/loss, bounded so keys don't linger.
pub const PREVIOUS_EPOCH_GRACE_MS: u64 = 15_000;

/// An in-flight initiator rekey handshake, held alongside the live `current`
/// so the session never pauses. Mirrors `HandshakingState`'s retransmit fields.
pub struct RekeyInFlight {
    /// Read by rekey *completion* (`PeerManager::handle_rekey_resp`'s
    /// `rk.hs.read_reply(dg)`, Task 4). Task 3 only schedules/
    /// retransmits/abandons.
    pub hs: HandshakeState,
    pub init_pkt: Vec<u8>,
    pub started_ms: u64,
    pub last_sent_ms: u64,
    /// When the Init first went out on the microsecond ping clock
    /// (`PeerManager::ping_clock`): the rekey's round trip, if it is never
    /// resent, is timed from it (#558).
    pub sent_us: u64,
    pub retry_ms: u64,
    pub target: SocketAddr,
    /// Whether this rekey Init travels over the relay (false for direct rekeys
    /// and for a relayed peer's direct-path upgrade attempt).
    pub via_relay: bool,
}

/// Owned inbound result (the `PeerManager` demux already copies the borrowed
/// `Outcome` into owned Vecs at its call sites, so returning owned here is
/// free — and it sidesteps the multi-epoch borrow-return limitation).
///
/// `Send`/`TunThenSend` carry the full [`EgressDatagram`] (not just its
/// bytes) so each datagram's real `dst` and `fate` survive the trip through
/// `EpochSet` — `dst` cannot be losslessly reconstructed from
/// `self.peers[idx].endpoint` for relay-established peers (their
/// `DataPlane::peer_addr` is a `server_addr()` placeholder; the real
/// destination is only known per-datagram), and dropping `fate` would forgo
/// GSO fate-coalescing on ARQ-retransmit bursts.
pub enum EpochInbound {
    None,
    Tun(Vec<u8>),
    Send(Vec<EgressDatagram>),
    TunThenSend(Vec<u8>, Vec<EgressDatagram>),
    TunBatch(Vec<Vec<u8>>),
    TunBatchThenSend(Vec<Vec<u8>>, Vec<EgressDatagram>),
}

/// The responder's unconfirmed rekey epoch (§ `EpochSet::install_next`).
/// Carries not just the derived [`DataPlane`] but the initiator ephemeral
/// that produced it and the exact `[HandshakeResp]` bytes sent in reply, so
/// a RETRANSMIT of the same rekey `Init` (identified by that ephemeral) can
/// be answered idempotently — resend `cached_resp` verbatim, do not mint a
/// second session (milestone 9a final review, the Critical fix: without
/// this, a responder that re-ran `start_responder` on every retransmitted
/// Init produced a NEW session each time, discarding the previous `next`,
/// while the initiator locks onto the FIRST `[HandshakeResp]` it reads —
/// the two sides diverge onto different epochs whenever the initiator
/// retransmits before seeing the first reply (RTT > retry_ms) or a
/// `[HandshakeResp]` is reordered/duplicated, black-holing the tunnel).
pub struct NextEpoch {
    pub(crate) dp: Box<DataPlane>,
    pub(crate) init_eph: [u8; 32],
    pub(crate) cached_resp: Vec<u8>,
    /// When it was installed, on the clock its key steps follow: the
    /// responder answers the Init then, and the initiator switches to the
    /// epoch when that answer arrives, so its key steps count from here,
    /// however late the responder switches.
    pub(crate) created_ms: u64,
    /// Immutable wall-clock timestamp when `next` was first installed; bounds
    /// how long `cached_resp` may be re-emitted (`HANDSHAKE_TOTAL_MS`).
    pub(crate) first_created_ms: u64,
    /// Direct source address of the Init that installed `next` (`None` for
    /// relayed Inits). Direct repeats are only answered to this address.
    pub(crate) src: Option<SocketAddr>,
}

pub struct EpochSet {
    pub(crate) current: Box<DataPlane>,
    pub(crate) current_created_ms: u64,
    pub(crate) next: Option<NextEpoch>,
    pub(crate) previous: Option<Box<DataPlane>>,
    pub(crate) previous_retire_ms: u64,
    pub(crate) rekey: Option<RekeyInFlight>,
    /// A timed-out round must not immediately start over for an absent peer.
    pub(crate) rekey_timed_out: bool,
    pub(crate) force_rekey: bool,
    /// The current epoch's step clock looks out of line with the peer's (see
    /// [`DataPlane::count_failed_open`]): it wants a new handshake.
    desync_rekey: bool,
    /// See [`Self::take_unproven`].
    unproven: bool,
    /// When a desync last forced a rekey. Kept across epochs.
    desync_rekey_ms: Option<u64>,
    /// A worker shard's desync request that the gap refused (see
    /// [`Self::request_desync_rekey`]), held for the current epoch until
    /// the gap passes.
    desync_rekey_pending: bool,
    pub(crate) epoch: u64,
}

/// Result of opening an inbound datagram into a caller-provided reusable
/// `tun_buf`, avoiding a per-packet `Vec` heap allocation and free on the
/// common single-packet TUN delivery path.
pub enum EpochInboundInto {
    None,
    /// Single TUN packet written into the caller's `tun_buf`.
    TunInBuf,
    Send(Vec<EgressDatagram>),
    /// Single TUN packet written into `tun_buf`, plus egress datagrams.
    TunInBufThenSend(Vec<EgressDatagram>),
    TunBatch(Vec<Vec<u8>>),
    TunBatchThenSend(Vec<Vec<u8>>, Vec<EgressDatagram>),
}

impl EpochSet {
    pub fn new(mut current: Box<DataPlane>, now_ms: u64) -> Self {
        current.set_created_ms(now_ms);
        Self {
            current,
            current_created_ms: now_ms,
            next: None,
            previous: None,
            previous_retire_ms: 0,
            rekey: None,
            rekey_timed_out: false,
            force_rekey: false,
            desync_rekey: false,
            unproven: false,
            desync_rekey_ms: None,
            desync_rekey_pending: false,
            epoch: 1,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn current_created_ms(&self) -> u64 {
        self.current_created_ms
    }

    pub fn next_epoch(&self) -> Option<u64> {
        if self.next.is_some() {
            Some(self.epoch.saturating_add(1))
        } else {
            None
        }
    }

    pub fn previous_epoch(&self) -> Option<u64> {
        if self.previous.is_some() && self.epoch > 1 {
            Some(self.epoch.saturating_sub(1))
        } else {
            None
        }
    }

    pub fn rekey_in_flight(&self) -> bool {
        self.rekey.is_some()
    }

    #[cfg(test)]
    pub fn rekey(&self) -> Option<&RekeyInFlight> {
        self.rekey.as_ref()
    }

    pub fn current_send_counter(&self) -> u64 {
        self.current.send_counter()
    }

    pub fn current_replay_latest(&self) -> u64 {
        self.current.replay_latest()
    }

    pub fn current_replay_floor(&self) -> u64 {
        self.current.replay_floor()
    }

    pub fn current(&self) -> &DataPlane {
        &self.current
    }
    pub fn current_mut(&mut self) -> &mut DataPlane {
        &mut self.current
    }

    pub fn previous_mut(&mut self) -> Option<&mut DataPlane> {
        self.previous.as_deref_mut()
    }

    /// The earliest copy owed by `current` or, during its grace, `previous`:
    /// a NACK the old epoch answers schedules its copies on its own line.
    pub fn next_copy_due_ms(&self) -> Option<u64> {
        let prev = self
            .previous
            .as_deref()
            .and_then(DataPlane::next_copy_due_ms);
        match (self.current.next_copy_due_ms(), prev) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn bulk_repair_ratio(&self) -> f32 {
        self.current.bulk_repair_ratio()
    }

    pub fn apply_fec_config(&mut self, config: &yip_proto::control::FecConfig) {
        self.current.apply_fec_config(config);
        if let Some(ref mut n) = self.next {
            n.dp.apply_fec_config(config);
        }
        // During its grace the old epoch still answers NACKs.
        if let Some(ref mut p) = self.previous {
            p.apply_fec_config(config);
        }
    }

    pub fn total_symbols_tx(&self) -> u64 {
        self.current.total_symbols_tx()
    }

    pub fn fec_recovered_count(&self) -> u64 {
        self.current.fec_recovered_count()
    }

    pub fn arq_retransmit_count(&self) -> u64 {
        self.current.arq_retransmit_count()
    }

    pub fn fec_unrecoverable_count(&self) -> u64 {
        self.current.fec_unrecoverable_count()
    }

    pub fn fec_adaptive_status(&self) -> yip_proto::control::FecAdaptiveStatus {
        self.current.fec_adaptive_status()
    }

    pub fn current_obf_key(&self) -> Option<[u8; 16]> {
        self.current.obf_key()
    }

    pub fn candidate_obf_keys(&self) -> Vec<[u8; 16]> {
        let mut keys = Vec::with_capacity(3);
        if let Some(k) = self.current.obf_key() {
            keys.push(k);
        }
        if let Some(ref n) = self.next {
            if let Some(k) = n.dp.obf_key() {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        if let Some(ref p) = self.previous {
            if let Some(k) = p.obf_key() {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        keys
    }

    /// Point every live epoch's egress at `addr` — WireGuard-style roaming after
    /// the peer's authenticated source moved (M2). Applies to `current`, the
    /// unconfirmed `next`, and the grace `previous`, so a roam is not undone by a
    /// pending or recently-rotated epoch.
    ///
    /// Also redirects any in-flight rekey's `target`: a `RekeyInFlight` captured
    /// its `target` from the pre-roam `endpoint`, and when it completes,
    /// `rekey_resp_core`/`rekey_init_core` stamp the promoted epoch's `peer_addr`
    /// from that `target`. Without this the roam would be undone on the next
    /// rekey completion (a fresh black hole until the following rekey), and it
    /// would not self-heal because a roam is only followed when the
    /// observed `src` differs from the already-updated `endpoint`.
    pub fn set_peer_addr(&mut self, addr: std::net::SocketAddr) {
        self.current.set_peer_addr(addr);
        if let Some(n) = self.next.as_mut() {
            n.dp.set_peer_addr(addr);
        }
        if let Some(p) = self.previous.as_mut() {
            p.set_peer_addr(addr);
        }
        if let Some(rk) = self.rekey.as_mut() {
            rk.target = addr;
        }
    }

    /// Convert a borrowed `Outcome` into the owned `EpochInbound` (same copies
    /// the caller already performed). Returns `None` for `Outcome::None`.
    fn own(outcome: Outcome<'_>) -> EpochInbound {
        match outcome {
            Outcome::None => EpochInbound::None,
            Outcome::TunWrite(b) => EpochInbound::Tun(b.to_vec()),
            Outcome::Send(pkts) => EpochInbound::Send(pkts.to_vec()),
            Outcome::TunWriteThenSend(b, pkts) => {
                EpochInbound::TunThenSend(b.to_vec(), pkts.to_vec())
            }
            Outcome::TunWriteBatch(batch) => EpochInbound::TunBatch(batch.to_vec()),
            Outcome::TunWriteBatchThenSend(batch, pkts) => {
                EpochInbound::TunBatchThenSend(batch.to_vec(), pkts.to_vec())
            }
        }
    }

    fn own_into(outcome: Outcome<'_>, tun_buf: &mut Vec<u8>) -> EpochInboundInto {
        match outcome {
            Outcome::None => EpochInboundInto::None,
            Outcome::TunWrite(b) => {
                tun_buf.clear();
                tun_buf.extend_from_slice(b);
                EpochInboundInto::TunInBuf
            }
            Outcome::Send(pkts) => EpochInboundInto::Send(pkts.to_vec()),
            Outcome::TunWriteThenSend(b, pkts) => {
                tun_buf.clear();
                tun_buf.extend_from_slice(b);
                EpochInboundInto::TunInBufThenSend(pkts.to_vec())
            }
            Outcome::TunWriteBatch(batch) => EpochInboundInto::TunBatch(batch.to_vec()),
            Outcome::TunWriteBatchThenSend(batch, pkts) => {
                EpochInboundInto::TunBatchThenSend(batch.to_vec(), pkts.to_vec())
            }
        }
    }

    pub fn from_owned_into(out: EpochInbound, tun_buf: &mut Vec<u8>) -> EpochInboundInto {
        match out {
            EpochInbound::None => EpochInboundInto::None,
            EpochInbound::Tun(b) => {
                tun_buf.clear();
                tun_buf.extend_from_slice(&b);
                EpochInboundInto::TunInBuf
            }
            EpochInbound::Send(pkts) => EpochInboundInto::Send(pkts),
            EpochInbound::TunThenSend(b, pkts) => {
                tun_buf.clear();
                tun_buf.extend_from_slice(&b);
                EpochInboundInto::TunInBufThenSend(pkts)
            }
            EpochInbound::TunBatch(batch) => EpochInboundInto::TunBatch(batch),
            EpochInbound::TunBatchThenSend(batch, pkts) => {
                EpochInboundInto::TunBatchThenSend(batch, pkts)
            }
        }
    }

    /// Drain any pending decoded packets across active epochs into `out`.
    pub fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        self.current.drain_tun(out);
        if let Some(ref mut next) = self.next {
            next.dp.drain_tun(out);
        }
        if let Some(ref mut prev) = self.previous {
            prev.drain_tun(out);
        }
    }

    /// Deliver an already opened symbol to the epoch that opened it.
    pub fn inbound_preopened_single_symbol(
        &mut self,
        epoch: u64,
        counter: u64,
        phase: bool,
        class: yip_transport::FlowClass,
        plaintext: &[u8],
        now_ms: u64,
    ) -> EpochInbound {
        if self.epoch == epoch {
            return Self::own(
                self.current
                    .on_preopened_single_symbol(counter, phase, class, plaintext, now_ms),
            );
        }
        if self.epoch == epoch.saturating_add(1) {
            if let Some(prev) = self.previous.as_mut() {
                let out = Self::own(
                    prev.on_preopened_single_symbol(counter, phase, class, plaintext, now_ms),
                );
                let waiting = prev.has_outstanding_repairs();
                self.current.set_held_for_previous(waiting);
                return self.reorder_through_current(out, now_ms);
            }
        }
        EpochInbound::None
    }

    /// Zero-allocation variant of [`Self::inbound_preopened_single_symbol`] that
    /// writes a single TUN packet into `tun_buf` on the steady-state current-epoch path.
    #[expect(
        clippy::too_many_arguments,
        reason = "preopened worker result metadata, as `dispatch_preopened`"
    )]
    pub fn inbound_preopened_single_symbol_into(
        &mut self,
        epoch: u64,
        counter: u64,
        phase: bool,
        class: yip_transport::FlowClass,
        plaintext: &[u8],
        now_ms: u64,
        tun_buf: &mut Vec<u8>,
    ) -> EpochInboundInto {
        if self.epoch == epoch {
            return Self::own_into(
                self.current
                    .on_preopened_single_symbol(counter, phase, class, plaintext, now_ms),
                tun_buf,
            );
        }
        Self::from_owned_into(
            self.inbound_preopened_single_symbol(epoch, counter, phase, class, plaintext, now_ms),
            tun_buf,
        )
    }

    /// Zero-allocation variant of [`Self::inbound_open`] that writes a single
    /// TUN packet into `tun_buf` on the steady-state current-epoch path.
    pub fn inbound_open_into(
        &mut self,
        dg: &[u8],
        now_ms: u64,
        tun_buf: &mut Vec<u8>,
    ) -> EpochInboundInto {
        let out = Self::own_into(self.current.on_udp_datagram(dg, now_ms), tun_buf);
        self.unproven = !self.current.last_opened();
        if !matches!(out, EpochInboundInto::None) {
            return out;
        }
        if let Some(out) = self.open_next(dg, now_ms) {
            return Self::from_owned_into(out, tun_buf);
        }
        if let Some(prev) = self.previous.as_mut() {
            let out = Self::own(prev.on_udp_datagram(dg, now_ms));
            // One epoch opening it is enough.
            self.unproven &= !prev.last_opened();
            let waiting = prev.has_outstanding_repairs();
            self.current.set_held_for_previous(waiting);
            return Self::from_owned_into(self.reorder_through_current(out, now_ms), tun_buf);
        }
        EpochInboundInto::None
    }

    /// If the first confirmation was lost, a keepalive may be the only
    /// packet the responder sees under the new keys. It authenticates even
    /// when there is nothing to deliver or send back. Conversely, feedback
    /// on a partial FEC object alone cannot confirm a switch.
    fn open_next(&mut self, dg: &[u8], now_ms: u64) -> Option<EpochInbound> {
        let next = self.next.as_mut()?;
        let out = Self::own(next.dp.on_udp_datagram(dg, now_ms));
        if !next.dp.last_opened() {
            return (!matches!(out, EpochInbound::None)).then_some(out);
        }
        self.unproven = false;
        self.promote_next(now_ms);
        // Order the confirming packet behind anything the old epoch held.
        Some(self.reorder_through_current(out, now_ms))
    }

    /// Try current, the responder's unconfirmed next epoch, then previous.
    pub fn inbound_open(&mut self, dg: &[u8], now_ms: u64) -> EpochInbound {
        // current
        let out = Self::own(self.current.on_udp_datagram(dg, now_ms));
        self.unproven = !self.current.last_opened();
        if !matches!(out, EpochInbound::None) {
            return out;
        }
        // next (responder-side unconfirmed new epoch)
        if let Some(out) = self.open_next(dg, now_ms) {
            return out;
        }
        // previous (grace): its inner packets go through current's reorder
        // buffer, which holds what the old epoch left behind a gap.
        if let Some(prev) = self.previous.as_mut() {
            let out = Self::own(prev.on_udp_datagram(dg, now_ms));
            // One epoch opening it is enough.
            self.unproven &= !prev.last_opened();
            let waiting = prev.has_outstanding_repairs();
            self.current.set_held_for_previous(waiting);
            return self.reorder_through_current(out, now_ms);
        }
        EpochInbound::None
    }

    /// Whether the last datagram given to [`Self::inbound_open`] got an answer
    /// without having opened: a part of an object that is not complete, say,
    /// that made loss feedback due. It proves nothing about who sent it, so
    /// it must not move the peer's endpoint.
    pub fn take_unproven(&mut self) -> bool {
        std::mem::take(&mut self.unproven)
    }

    /// After [`Self::inbound_open`] took a datagram that is this peer's (data
    /// that got past the header's MAC, or a control packet from its address
    /// that is no other peer's): if `current` failed to open it and neither other epoch opened
    /// it, count it against `current`'s step clock (see
    /// [`Self::take_desync_rekey`]). A packet another epoch opens (the peer's
    /// old epoch during its grace, or its new one) is no sign of trouble.
    pub fn count_failed_open(&mut self, now_ms: u64) {
        let elsewhere = self.next.as_ref().is_some_and(|n| n.dp.last_opened())
            || self.previous.as_ref().is_some_and(|p| p.last_opened());
        // A request the gap refuses is not granted, so a later failure asks
        // again: once the gap has passed, it is.
        if !elsewhere && self.current.count_failed_open(now_ms) && self.desync_rekey_allowed(now_ms)
        {
            self.current.desync_rekey_granted();
            self.desync_rekey = true;
        }
    }

    /// Shard 0, for a worker shard's desync request: force a rekey now if the
    /// gap allows, otherwise hold the request until it does (see
    /// [`Self::poll_desync_rekey`]). The worker asks once per epoch, or every
    /// 15 s while its data goes unanswered (#618).
    pub fn request_desync_rekey(&mut self, now_ms: u64) -> bool {
        if self.desync_rekey_allowed(now_ms) {
            self.force_rekey = true;
            self.desync_rekey_pending = false;
            true
        } else {
            self.desync_rekey_pending = true;
            false
        }
    }

    /// Force the rekey a held desync request asked for, once the gap allows.
    pub fn poll_desync_rekey(&mut self, now_ms: u64) {
        if self.desync_rekey_pending {
            self.request_desync_rekey(now_ms);
        }
    }

    /// Whether a desync may force a rekey at `now_ms`: at most one per
    /// [`DESYNC_REKEY_GAP_MS`]. If so, it is taken.
    pub fn desync_rekey_allowed(&mut self, now_ms: u64) -> bool {
        if self
            .desync_rekey_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < DESYNC_REKEY_GAP_MS)
        {
            return false;
        }
        self.desync_rekey_ms = Some(now_ms);
        true
    }

    /// Whether the current epoch asked for a new handshake because its step
    /// clock looks out of line with the peer's; asking clears it.
    pub fn take_desync_rekey(&mut self) -> bool {
        std::mem::take(&mut self.desync_rekey)
    }

    /// Run the TUN packets of an inbound result through `current`'s reorder buffer.
    fn reorder_through_current(&mut self, out: EpochInbound, now_ms: u64) -> EpochInbound {
        let (tun, send) = match out {
            EpochInbound::Tun(p) => (vec![p], None),
            EpochInbound::TunBatch(b) => (b, None),
            EpochInbound::TunThenSend(p, s) => (vec![p], Some(s)),
            EpochInbound::TunBatchThenSend(b, s) => (b, Some(s)),
            other => return other,
        };
        let mut ready = self.current.reorder_inner(tun, now_ms);
        match (ready.len(), send) {
            (0, None) => EpochInbound::None,
            (0, Some(s)) => EpochInbound::Send(s),
            (1, None) => match ready.pop() {
                Some(p) => EpochInbound::Tun(p),
                None => EpochInbound::None,
            },
            (1, Some(s)) => match ready.pop() {
                Some(p) => EpochInbound::TunThenSend(p, s),
                None => EpochInbound::Send(s),
            },
            (_, None) => EpochInbound::TunBatch(ready),
            (_, Some(s)) => EpochInbound::TunBatchThenSend(ready, s),
        }
    }

    /// The epochs in the order inbound datagrams are tried against them.
    fn epochs_mut(&mut self) -> impl Iterator<Item = &mut DataPlane> {
        std::iter::once(&mut *self.current)
            .chain(self.next.as_mut().map(|n| &mut *n.dp))
            .chain(self.previous.as_deref_mut())
    }

    /// The authenticated control packet the last inbound call took, whichever
    /// epoch it was under (see [`DataPlane::take_control_heard`]).
    pub(crate) fn take_control_heard(&mut self) -> Option<crate::dataplane::ControlHeard> {
        self.epochs_mut()
            .filter_map(DataPlane::take_control_heard)
            .last()
    }

    /// Whether the last inbound call took authentic data, under any epoch.
    pub(crate) fn take_data_heard(&mut self) -> bool {
        self.epochs_mut()
            .fold(false, |heard, dp| dp.take_data_heard().max(heard))
    }

    /// Whether `dg` can be this peer's (see [`DataPlane::may_open`]).
    pub(crate) fn may_open(&self, dg: &[u8]) -> bool {
        let next = self.next.as_ref().map(|n| &*n.dp);
        [Some(&*self.current), next, self.previous.as_deref()]
            .into_iter()
            .flatten()
            .any(|dp| dp.may_open(dg))
    }

    /// A control packet just opened here that the other shards need, as
    /// `(conn_tag, counter, payload)`.
    pub fn take_opened_control(&mut self) -> Option<(u64, u64, Vec<u8>)> {
        self.epochs_mut().find_map(|dp| {
            let (counter, payload) = dp.take_opened_control()?;
            Some((dp.conn_tag(), counter, payload))
        })
    }

    /// A path RTT/loss hint just measured here that other shards can warm up
    /// from (#625), as `(conn_tag, hint)`.
    pub fn take_path_hint(&mut self) -> Option<(u64, crate::dataplane::PathHint)> {
        self.epochs_mut()
            .find_map(|dp| dp.take_path_hint().map(|hint| (dp.conn_tag(), hint)))
    }

    /// Apply a path RTT/loss hint measured by another shard under `conn_tag` (#625).
    pub fn inbound_shared_path_hint(
        &mut self,
        conn_tag: u64,
        hint: &crate::dataplane::PathHint,
        now_ms: u64,
    ) {
        if let Some(dp) = self.epochs_mut().find(|dp| dp.conn_tag() == conn_tag) {
            dp.on_shared_path_hint(hint, now_ms);
        }
    }

    /// Process a control packet another shard opened under the epoch `conn_tag`.
    pub fn inbound_shared_control(
        &mut self,
        conn_tag: u64,
        counter: u64,
        payload: &[u8],
        now_ms: u64,
    ) -> EpochInbound {
        let dp = self.epochs_mut().find(|dp| dp.conn_tag() == conn_tag);
        dp.map_or(EpochInbound::None, |dp| {
            Self::own(dp.on_shared_control(counter, payload, now_ms))
        })
    }

    /// Promote `next` if it is the epoch `conn_tag`: another shard saw the peer
    /// use it. Returns whether it was promoted.
    pub fn confirm_next(&mut self, conn_tag: u64, now_ms: u64) -> bool {
        let confirmed = self
            .next
            .as_ref()
            .is_some_and(|n| n.dp.conn_tag() == conn_tag);
        if confirmed {
            self.promote_next(now_ms);
        }
        confirmed
    }

    /// `current` began at `now_ms`: its rekey schedule and its key steps both
    /// count from here.
    fn set_current_created_ms(&mut self, now_ms: u64) {
        self.current_created_ms = now_ms;
        self.current.set_created_ms(now_ms);
    }

    /// Switch to `next`: the old epoch becomes receive-only `previous`.
    fn promote_next(&mut self, now_ms: u64) {
        let Some(new) = self.next.take() else {
            return;
        };
        let mut old = std::mem::replace(&mut self.current, new.dp);
        self.current.adopt_path_state(&mut old);
        // The rekey schedule counts from the switch; the key steps from when
        // the epoch was installed (see `NextEpoch::created_ms`).
        self.current_created_ms = now_ms;
        self.rekey_timed_out = false;
        self.current.set_created_on_ratchet_clock(new.created_ms);
        self.previous = Some(old);
        self.desync_rekey_pending = false;
        self.previous_retire_ms = now_ms.saturating_add(PREVIOUS_EPOCH_GRACE_MS);
        self.epoch = self.epoch.saturating_add(1);
    }

    /// Open an inbound encrypted control datagram against the epochs in order
    /// (current, then responder's `next`, then grace `previous`).
    pub fn inbound_open_control(
        &mut self,
        dg: &[u8],
        now_ms: u64,
    ) -> Result<(u8, Vec<u8>), crate::control_codec::ControlError> {
        // current
        let res = Self::open_control(&mut self.current, dg, now_ms);
        if res.is_ok() {
            return res;
        }

        // next (responder unconfirmed new epoch)
        if let Some(next) = self.next.as_mut() {
            let next_res = Self::open_control(&mut next.dp, dg, now_ms);
            if next_res.is_ok() {
                // Confirmed: promote next -> current, old current -> previous
                self.promote_next(now_ms);
                return next_res;
            }
        }

        // previous (grace)
        if let Some(prev) = self.previous.as_mut() {
            let prev_res = Self::open_control(prev, dg, now_ms);
            if prev_res.is_ok() {
                return prev_res;
            }
        }

        res
    }

    /// Open an encrypted control datagram under `dp`'s control keys, stepped
    /// to where the clock says first.
    fn open_control(
        dp: &mut DataPlane,
        dg: &[u8],
        now_ms: u64,
    ) -> Result<(u8, Vec<u8>), crate::control_codec::ControlError> {
        dp.step_keys(now_ms);
        let allow_next = dp.allow_next(now_ms);
        dp.ctrl_codec.open(&mut dp.ctrl_replay, dg, allow_next)
    }

    /// Initiator switch on rekey completion: it now holds `new` AND knows the
    /// responder installed it (the responder sent the Resp), so switch outbound
    /// immediately; the old epoch becomes receive-only `previous`.
    pub fn promote_from_rekey(&mut self, mut new_dp: Box<DataPlane>, now_ms: u64) {
        new_dp.adopt_path_state(&mut self.current);
        let old = std::mem::replace(&mut self.current, new_dp);
        self.set_current_created_ms(now_ms);
        self.previous = Some(old);
        self.previous_retire_ms = now_ms.saturating_add(PREVIOUS_EPOCH_GRACE_MS);
        self.rekey = None;
        self.rekey_timed_out = false;
        self.force_rekey = false;
        self.desync_rekey_pending = false;
        self.epoch = self.epoch.saturating_add(1);
    }

    /// Responder: a new epoch derived from a received rekey Init, kept for
    /// inbound but NOT used for sending until confirmed (see `inbound_open`).
    /// Replaces any previously-held `next` — callers must only invoke this
    /// for a GENUINELY new rekey round (a new `init_eph`); a retransmit of
    /// the same round must be answered via [`Self::next_cached_resp_for`]
    /// instead (see `NextEpoch`'s doc comment).
    pub fn install_next(
        &mut self,
        new_dp: Box<DataPlane>,
        init_eph: [u8; 32],
        cached_resp: Vec<u8>,
        src: Option<SocketAddr>,
        now_ms: u64,
    ) {
        let created_ms = new_dp.ratchet_clock(now_ms);
        self.next = Some(NextEpoch {
            dp: new_dp,
            init_eph,
            cached_resp,
            created_ms,
            first_created_ms: now_ms,
            src: src.map(|a| SocketAddr::new(a.ip().to_canonical(), a.port())),
        });
    }

    /// If `next` was installed from an Init bearing this exact `init_eph`,
    /// return its cached `[HandshakeResp]` bytes — the idempotent reply for
    /// a retransmit of that SAME rekey round. `None` if `next` is unset or
    /// was installed from a DIFFERENT (or no) round, in which case the
    /// caller must treat the Init as a new round (see `NextEpoch`'s doc
    /// comment).
    pub fn next_cached_resp_for(&self, init_eph: &[u8; 32]) -> Option<&[u8]> {
        self.next
            .as_ref()
            .filter(|n| &n.init_eph == init_eph)
            .map(|n| n.cached_resp.as_slice())
    }

    /// Answer a retransmit of the Init `next` was installed from, if this
    /// is one, with its cached `[HandshakeResp]` (see
    /// [`Self::next_cached_resp_for`]). The initiator may switch on this
    /// answer rather than the first, so `next`'s key steps count from now.
    ///
    /// `direct_src` is where the repeat came from, `None` over the relay. An
    /// address other than the first Init's gets no answer unless `trusted`
    /// (see `PeerManager::repeat_is_trusted`).
    pub fn answer_init_again(
        &mut self,
        init_eph: &[u8; 32],
        direct_src: Option<SocketAddr>,
        trusted: bool,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let next = self.next.as_mut().filter(|n| &n.init_eph == init_eph)?;
        if now_ms.saturating_sub(next.first_created_ms) > crate::peer_manager::HANDSHAKE_TOTAL_MS {
            return None;
        }
        let direct_src = direct_src.map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()));
        if !trusted && direct_src.is_some() && next.src != direct_src {
            return None;
        }
        next.created_ms = next.dp.ratchet_clock(now_ms);
        Some(next.cached_resp.clone())
    }

    /// The unconfirmed epoch, if any.
    pub fn next_mut(&mut self) -> Option<&mut DataPlane> {
        self.next.as_mut().map(|n| &mut *n.dp)
    }

    /// Tick the superseded epoch during its grace: it still asks for repairs
    /// of what it is missing, and `current` keeps a repair hold while it does.
    pub fn tick_previous(&mut self, now_ms: u64) -> Vec<EgressDatagram> {
        let Some(prev) = self.previous.as_mut() else {
            return Vec::new();
        };
        let out = prev
            .tick_feedback(now_ms)
            .map(<[_]>::to_vec)
            .unwrap_or_default();
        let waiting = prev.has_outstanding_repairs();
        self.current.set_held_for_previous(waiting);
        out
    }

    pub fn retire_previous_if_due(&mut self, now_ms: u64) {
        if self.previous.is_some() && now_ms >= self.previous_retire_ms {
            self.current.set_held_for_previous(false);
            self.previous = None;
        }
    }

    /// The system has now spent `ms` suspended: see
    /// [`DataPlane::set_clock_offset`].
    pub fn set_clock_offset(&mut self, ms: u64) {
        for dp in self.epochs_mut() {
            dp.set_clock_offset(ms);
        }
    }

    /// Trigger an immediate session rekey at the next scheduler opportunity.
    pub fn trigger_rekey(&mut self) {
        self.force_rekey = true;
    }

    /// Whether an immediate rekey has been triggered.
    pub fn is_rekey_forced(&self) -> bool {
        self.force_rekey
    }

    /// Always try the scheduled Init and a retry. If the peer has gone
    /// silent, keep accepting late replies until the usual timeout but
    /// wait for data or a keepalive before sending more Inits (#604).
    pub(crate) fn rekey_paused(&self, now_ms: u64) -> bool {
        let tried = self
            .rekey
            .as_ref()
            .map_or(self.rekey_timed_out, |r| r.last_sent_ms != r.started_ms);
        tried
            && !self.force_rekey
            && self
                .current
                .silent_for_rekey(self.current_created_ms, now_ms)
    }

    /// Initiator schedule: rekey when `current` is old enough, none in flight,
    /// and this side is the glare-winner — OR the loser-fallback fires
    /// (`current` aged past 2× the interval and the winner never rekeyed),
    /// OR a forced rekey was requested (e.g. control nonce saturation),
    /// OR the peer seems to have lost the session (#618).
    pub fn needs_rekey(&self, now_ms: u64, is_glare_winner: bool, interval_ms: u64) -> bool {
        if self.rekey.is_some() {
            return false;
        }
        // This side gives way when both rekey at once (`rekey_init_core`):
        // it does not start again while the peer's new epoch may still be
        // confirmed (#618).
        let fresh = |n: &NextEpoch| now_ms.saturating_sub(n.first_created_ms) < GIVE_WAY_MS;
        if !is_glare_winner && self.next.as_ref().is_some_and(fresh) {
            return false;
        }
        // Either side: the one that restarted may have nothing to send.
        if self.force_rekey || self.current.unanswered(now_ms) {
            return true;
        }
        if self.rekey_paused(now_ms) {
            return false;
        }
        let age = now_ms.saturating_sub(self.current_created_ms);
        // A shard count from the peer that the replay state was not sized for
        // drops a slow shard's packets until a rekey sizes it again. Not more
        // often than desynced clocks force one, however often the count moves.
        if self.current.replay_mismatched() && age >= DESYNC_REKEY_GAP_MS {
            return true;
        }
        // An epoch that carried data is rekeyed on the interval whether or not
        // data is still moving, so the key behind the last burst is retired
        // within one interval of it. An epoch that never carried data (only
        // keepalives, feedback and other control) waits for the much longer
        // IDLE_REKEY_MS: idle peers cost few handshakes, yet no key lives
        // forever. When data moves, an epoch past the interval is rekeyed at
        // once.
        let interval_ms = if self.current.carried_data() {
            interval_ms
        } else {
            interval_ms.max(IDLE_REKEY_MS)
        };
        let interval_ms = rekey_interval_for(interval_ms, self.current.conn_tag());
        if is_glare_winner {
            age >= interval_ms
        } else {
            age >= interval_ms.saturating_mul(2)
        }
    }
}

/// How long the side with the larger key leaves an epoch the peer just started
/// to be confirmed. Not for good: the peer may be gone after its Init.
const GIVE_WAY_MS: u64 = 5_000;

/// The rekey interval of an epoch that carried no data: 10 minutes, or the
/// configured interval if longer. Spread like the interval itself.
pub(crate) const IDLE_REKEY_MS: u64 = 10 * 60_000;

/// The least time between two rekeys forced by step clocks out of line (see
/// [`EpochSet::count_failed_open`]). A packet on the `Control` path is not
/// authenticated before the AEAD, so junk spoofed from the peer's address
/// could otherwise drive one full handshake per epoch, back to back. A real
/// desync needs another suspend or pause to recur.
pub(crate) const DESYNC_REKEY_GAP_MS: u64 = crate::dataplane::RATCHET_MS;

/// This session's rekey interval: `interval_ms` shortened by up to 20%,
/// chosen by the session's random connection tag, so sessions that came up
/// together do not all rekey in the same tick. Never longer than
/// `interval_ms`, so no key outlives the configured interval.
pub(crate) fn rekey_interval_for(interval_ms: u64, conn_tag: u64) -> u64 {
    let spread = interval_ms / 5;
    interval_ms - conn_tag % spread.saturating_add(1)
}

impl std::ops::Deref for EpochSet {
    type Target = DataPlane;

    fn deref(&self) -> &Self::Target {
        &self.current
    }
}

impl std::ops::DerefMut for EpochSet {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::conn_tag_from_keys;
    use crate::handshake::{Established, HandshakeState};
    use crate::mode::TunnelMode;
    use crate::wire_glue::derive_wire_keys;
    use yip_crypto::{generate_keypair, Handshake};

    /// Build a fresh pair of talking `DataPlane`s (a "new epoch") via a real
    /// in-process Noise-IK handshake — mirrors `dataplane::tests::dataplane_pair`.
    /// Returns `(sender, opener)`: `sender.on_tun_packet` produces frames that
    /// `opener` (fed into an `EpochSet` under test) must be able to open.
    fn epoch_pair_obf(obf_on: bool) -> (Box<DataPlane>, Box<DataPlane>) {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();

        let mut ini = Handshake::initiator(&init_kp.private, &resp_kp.public).unwrap();
        let mut res = Handshake::responder(&resp_kp.private).unwrap();

        let m1 = ini.write_message(&[]).unwrap();
        let _ = res.read_message(&m1).unwrap();
        let m2 = res.write_message(&[]).unwrap();
        let _ = ini.read_message(&m2).unwrap();
        assert!(ini.is_finished() && res.is_finished());

        let cb_i = ini.channel_binding();
        let cb_r = res.channel_binding();
        assert_eq!(cb_i, cb_r);

        let (auth_key, hp_key) = derive_wire_keys(&cb_i);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (res_send_k, res_recv_k) = res.raw_split_keys();
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);

        let est_i = Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };
        let est_r = Established {
            session: res.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: res_send_k,
            raw_recv_key: res_recv_k,
            ctrl_codec: crate::control_codec::ControlCodec::new(resp_ctrl, init_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };

        let conn_tag = conn_tag_from_keys(&auth_key, &hp_key);
        let addr_a: SocketAddr = "203.0.113.1:51820".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.2:51820".parse().unwrap();

        (
            Box::new(DataPlane::new(
                est_i,
                conn_tag,
                TunnelMode::L3Tun,
                addr_b,
                obf_on,
                1200,
            )),
            Box::new(DataPlane::new(
                est_r,
                conn_tag,
                TunnelMode::L3Tun,
                addr_a,
                obf_on,
                1200,
            )),
        )
    }

    fn epoch_pair() -> (Box<DataPlane>, Box<DataPlane>) {
        epoch_pair_obf(false)
    }

    /// Seal `payload` with `sender`, feed every resulting datagram into
    /// `set.inbound_open`, and return the first non-`None` result (or
    /// `EpochInbound::None` if nothing opened it).
    fn feed(
        sender: &mut DataPlane,
        set: &mut EpochSet,
        payload: &[u8],
        now_ms: u64,
    ) -> EpochInbound {
        let dgrams = sender.on_tun_packet(payload, now_ms).to_vec();
        for dg in &dgrams {
            let out = set.inbound_open(&dg.bytes, now_ms);
            if !matches!(out, EpochInbound::None) {
                return out;
            }
        }
        EpochInbound::None
    }

    fn rekey_in_flight(target: SocketAddr) -> RekeyInFlight {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let (hs, init_pkt) =
            HandshakeState::start_initiator(&init_kp.private, &resp_kp.public, &[]).unwrap();
        RekeyInFlight {
            hs,
            init_pkt,
            started_ms: 0,
            last_sent_ms: 0,
            sent_us: 0,
            retry_ms: 0,
            target,
            via_relay: false,
        }
    }

    fn tcp_packet(seq: u32, payload: &[u8]) -> Vec<u8> {
        let total_len = u16::try_from(40 + payload.len()).unwrap();
        let mut pkt = vec![0x45, 0x00];
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        pkt.extend_from_slice(&1234u16.to_be_bytes());
        pkt.extend_from_slice(&80u16.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]);
        pkt.extend_from_slice(payload);
        pkt
    }

    fn tcp_seq(pkt: &[u8]) -> u32 {
        u32::from_be_bytes(pkt[24..28].try_into().unwrap())
    }

    /// The TUN packets an inbound result carries, in order.
    fn tun_of(out: EpochInbound) -> Vec<Vec<u8>> {
        match out {
            EpochInbound::Tun(p) | EpochInbound::TunThenSend(p, _) => vec![p],
            EpochInbound::TunBatch(b) | EpochInbound::TunBatchThenSend(b, _) => b,
            EpochInbound::None | EpochInbound::Send(_) => Vec::new(),
        }
    }

    /// Feed every datagram, collecting the TCP sequence numbers that reach the TUN.
    fn deliver(set: &mut EpochSet, dgrams: &[Vec<u8>], now_ms: u64) -> Vec<u32> {
        dgrams
            .iter()
            .flat_map(|dg| tun_of(set.inbound_open(dg, now_ms)))
            .map(|p| tcp_seq(&p))
            .collect()
    }

    fn seal(sender: &mut DataPlane, seq: u32, now_ms: u64) -> Vec<Vec<u8>> {
        let payload = [0xabu8; 100];
        sender
            .on_tun_packet(&tcp_packet(seq, &payload), now_ms)
            .iter()
            .map(|d| d.bytes.clone())
            .collect()
    }

    /// A pair of epochs whose `set` side is installed at `created` and whose
    /// peer began at the same time, both past the capability exchange.
    fn ratcheting_set(created: u64) -> (Box<DataPlane>, EpochSet, u64) {
        let (mut peer, mut us) = epoch_pair();
        peer.settle_capabilities();
        us.settle_capabilities();
        peer.set_created_ms(created);
        let set = EpochSet::new(us, created);
        let interval = rekey_interval_for(crate::dataplane::RATCHET_MS, set.current().conn_tag());
        (peer, set, interval)
    }

    /// The step interval of `set`'s current epoch.
    fn interval_of(set: &EpochSet) -> u64 {
        rekey_interval_for(crate::dataplane::RATCHET_MS, set.current().conn_tag())
    }

    /// #560: FEC off survives a rekey, both ways a new epoch becomes
    /// current (a relayed session's rekeys go through the same switch).
    #[test]
    fn fec_off_is_kept_across_a_rekey() {
        let off = yip_proto::control::FecPreset::Off.default_config();
        let (_, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        set.apply_fec_config(&off);
        let (_, us_new) = epoch_pair();
        set.promote_from_rekey(us_new, 5_000);
        assert!(set.current().fec_off(), "initiator's switch");
        let (_, us_next) = epoch_pair();
        let tag = us_next.conn_tag();
        set.install_next(us_next, [0; 32], Vec::new(), None, 6_000);
        assert!(set.confirm_next(tag, 7_000));
        assert!(set.current().fec_off(), "responder's switch");
    }

    #[test]
    fn every_way_an_epoch_becomes_current_starts_its_clock() {
        let (_, set, interval) = ratcheting_set(1_000);
        assert_eq!(set.current().ratchet_step(1_000 + interval - 1), 0);
        assert_eq!(set.current().ratchet_step(1_000 + interval), 1);

        let (_, mut set, _) = ratcheting_set(0);
        let (_, mut us_new) = epoch_pair();
        us_new.settle_capabilities();
        set.promote_from_rekey(us_new, 5_000);
        let interval = interval_of(&set);
        assert_eq!(set.current().ratchet_step(5_000 + interval - 1), 0);
        assert_eq!(set.current().ratchet_step(5_000 + interval), 1);

        let (_, mut set, _) = ratcheting_set(0);
        let (_, mut us_next) = epoch_pair();
        us_next.settle_capabilities();
        let tag = us_next.conn_tag();
        assert_eq!(
            us_next.ratchet_step(u64::MAX / 2),
            0,
            "an epoch not yet current does not step"
        );
        set.install_next(us_next, [0; 32], Vec::new(), None, 6_000);
        assert!(set.confirm_next(tag, 7_000));
        assert_eq!(set.current_created_ms(), 7_000, "the rekey schedule");
        // The key steps count from the install, when the responder answered.
        let interval = interval_of(&set);
        assert_eq!(set.current().ratchet_step(6_000 + interval - 1), 0);
        assert_eq!(set.current().ratchet_step(6_000 + interval), 1);
    }

    /// M5: a retransmitted Init is answered again from the cached Resp, and
    /// the initiator may switch on that later answer; `next`'s key steps
    /// count from the latest answer, so a long run of retries cannot put the
    /// responder past the grace behind it.
    #[test]
    fn answering_a_retransmitted_init_restarts_the_next_epochs_clock() {
        let (_, mut set, _) = ratcheting_set(0);
        let (_, mut us_next) = epoch_pair();
        us_next.settle_capabilities();
        let tag = us_next.conn_tag();
        let eph = [0x42; 32];
        set.install_next(us_next, eph, b"resp".to_vec(), None, 6_000);
        assert_eq!(
            set.answer_init_again(&[0x43; 32], None, false, 30_000),
            None
        );
        assert_eq!(
            set.answer_init_again(&eph, None, false, 9_000).as_deref(),
            Some(&b"resp"[..])
        );
        assert!(set.confirm_next(tag, 10_000));
        let interval = interval_of(&set);
        assert_eq!(set.current().ratchet_step(9_000 + interval - 1), 0);
        assert_eq!(set.current().ratchet_step(9_000 + interval), 1);
    }

    /// It is answered for as long as a handshake may take, and not after.
    #[test]
    fn an_init_is_answered_again_until_its_handshake_is_over() {
        let (_, mut set, _) = ratcheting_set(0);
        let eph = [0x42; 32];
        set.install_next(epoch_pair().1, eph, b"resp".to_vec(), None, 6_000);
        let end = 6_000 + crate::peer_manager::HANDSHAKE_TOTAL_MS;
        assert!(set.answer_init_again(&eph, None, false, end).is_some());
        assert_eq!(set.answer_init_again(&eph, None, false, end + 1), None);
    }

    /// The superseded epoch keeps stepping on its own clock during its grace,
    /// so the peer's old epoch can still reach it across a boundary.
    #[test]
    fn a_superseded_epoch_opens_what_its_peer_sealed_after_a_step() {
        let (mut peer_old, mut set, interval) = ratcheting_set(0);
        let (_, mut us_new) = epoch_pair();
        us_new.settle_capabilities();
        set.promote_from_rekey(us_new, interval - 5_000);
        let after = interval + 1_000;
        let _ = peer_old.tick(after);
        assert_eq!(peer_old.session().send_step(), 1);
        let got = deliver(
            &mut set,
            &peer_old
                .on_tun_packet(&tcp_packet(7, b"late"), after)
                .iter()
                .map(|d| d.bytes.clone())
                .collect::<Vec<_>>(),
            after,
        );
        assert_eq!(got, [7]);
        assert_eq!(
            set.current().session().recv_step(),
            0,
            "the new epoch is new"
        );
    }

    #[test]
    fn control_frames_open_across_a_step() {
        let (mut peer, mut set, interval) = ratcheting_set(0);
        let _ = peer.tick(interval);
        assert_eq!(peer.ctrl_codec.send_step(), 1);
        let dg = peer
            .ctrl_codec
            .seal(0, crate::control_codec::INNER_TYPE_GOSSIP, b"hello", 0);
        // Before `set` ticks: opening steps it first.
        let (_, payload) = set.inbound_open_control(&dg, interval + 1).unwrap();
        assert_eq!(payload, b"hello");
        // Sealed a little before the boundary on a clock that runs ahead.
        let (mut peer, mut set, interval) = ratcheting_set(0);
        let early = interval - 2_000;
        let _ = peer.tick(interval);
        let dg = peer
            .ctrl_codec
            .seal(1, crate::control_codec::INNER_TYPE_GOSSIP, b"ahead", 0);
        let (_, payload) = set.inbound_open_control(&dg, early).unwrap();
        assert_eq!(payload, b"ahead");
        assert_eq!(set.current().ctrl_codec.recv_step(), 0);
    }

    /// [`deliver`], counting what fails to open as the peer manager does
    /// for a datagram from the peer's own address.
    fn deliver_counting(set: &mut EpochSet, dgrams: &[Vec<u8>], now_ms: u64) -> Vec<u32> {
        let mut seqs = Vec::new();
        for dg in dgrams {
            let out = set.inbound_open(dg, now_ms);
            set.count_failed_open(now_ms);
            seqs.extend(tun_of(out).iter().map(|p| tcp_seq(p)));
        }
        seqs
    }

    /// A pair whose `set` side's step clock lags the peer's by more than the
    /// grace, from a moment well inside step 0 (on `set`'s clock) when the
    /// peer has already stepped. Returns the pair, how far the peer is ahead,
    /// that moment, and a packet the peer sealed at step 0.
    fn desynced_set() -> (Box<DataPlane>, EpochSet, u64, u64, Vec<Vec<u8>>) {
        let (mut peer, set, interval) = ratcheting_set(0);
        let ahead = crate::dataplane::PHASE_GRACE_MS + 25_000;
        let t0 = interval - crate::dataplane::PHASE_GRACE_MS - 20_000;
        let stale = seal(&mut peer, 1, 1_000);
        let _ = peer.tick(t0 + ahead);
        assert_eq!(peer.session().send_step(), 1);
        (peer, set, ahead, t0, stale)
    }

    /// One packet the peer seals at `t` on our clock fails to open here.
    fn fail_one(peer: &mut DataPlane, set: &mut EpochSet, ahead: u64, t: u64) {
        let dgrams = seal(peer, 7, t + ahead);
        assert!(deliver_counting(set, &dgrams, t).is_empty(), "{t}");
    }

    /// C1 (R10 a): after a suspend or a paused VM, one side's step clock lags
    /// the other's by more than the grace, and nothing the peer seals past a
    /// boundary opens. A few such failures over a couple of seconds ask for a
    /// new handshake, which starts both clocks again.
    #[test]
    fn desynced_step_clocks_force_a_rekey() {
        let (mut peer, mut set, ahead, t0, _) = desynced_set();
        fail_one(&mut peer, &mut set, ahead, t0);
        fail_one(&mut peer, &mut set, ahead, t0 + 1_000);
        assert!(!set.take_desync_rekey(), "two failures are not enough");
        fail_one(&mut peer, &mut set, ahead, t0 + 2_000);
        assert!(set.take_desync_rekey());
        // Once per epoch.
        for t in [t0 + 3_000, t0 + 4_000, t0 + 9_000] {
            fail_one(&mut peer, &mut set, ahead, t);
        }
        assert!(!set.take_desync_rekey(), "asked once");
    }

    /// The failures must span the full two seconds, however many there are.
    #[test]
    fn failures_closer_together_than_the_span_do_not_force_a_rekey() {
        let (mut peer, mut set, ahead, t0, _) = desynced_set();
        for t in [t0, t0 + 500, t0 + 1_000, t0 + 1_999] {
            fail_one(&mut peer, &mut set, ahead, t);
        }
        assert!(!set.take_desync_rekey());
        fail_one(&mut peer, &mut set, ahead, t0 + 2_000);
        assert!(set.take_desync_rekey());
    }

    /// Two failures, however far apart, are not enough.
    #[test]
    fn two_failures_do_not_force_a_rekey() {
        let (mut peer, mut set, ahead, t0, _) = desynced_set();
        fail_one(&mut peer, &mut set, ahead, t0);
        fail_one(&mut peer, &mut set, ahead, t0 + 5_000);
        assert!(!set.take_desync_rekey());
        fail_one(&mut peer, &mut set, ahead, t0 + 5_001);
        assert!(set.take_desync_rekey());
    }

    /// A packet that opens between failures starts the count again.
    #[test]
    fn an_open_between_failures_starts_the_count_again() {
        let (mut peer, mut set, ahead, t0, stale) = desynced_set();
        fail_one(&mut peer, &mut set, ahead, t0);
        fail_one(&mut peer, &mut set, ahead, t0 + 1_000);
        assert_eq!(deliver_counting(&mut set, &stale, t0 + 1_500), [1]);
        fail_one(&mut peer, &mut set, ahead, t0 + 2_000);
        fail_one(&mut peer, &mut set, ahead, t0 + 3_000);
        assert!(!set.take_desync_rekey(), "counted from the open");
        fail_one(&mut peer, &mut set, ahead, t0 + 4_000);
        assert!(set.take_desync_rekey());
    }

    /// A `Control` packet the peer did not seal: it reaches the AEAD and fails.
    fn junk_control(counter: u64) -> Vec<u8> {
        let mut dg = vec![crate::handshake::PacketType::Control as u8];
        dg.extend_from_slice(&counter.to_be_bytes());
        dg.extend_from_slice(&[0x5a; 40]);
        dg
    }

    /// Junk that fails to open in every epoch forces at most one rekey per
    /// [`DESYNC_REKEY_GAP_MS`], however many epochs it reaches. A request the
    /// gap refuses is not lost: the next failure once the gap has passed asks
    /// again, in the same epoch.
    #[test]
    fn desync_rekeys_are_spaced_out() {
        let (_, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        set.current_mut().settle_capabilities();
        let mut counter = 0;
        let mut junk_at = |set: &mut EpochSet, times: &[u64]| {
            for &t in times {
                counter += 1;
                let _ = deliver_counting(set, &[junk_control(counter)], t);
            }
            set.take_desync_rekey()
        };
        assert!(junk_at(&mut set, &[0, 1_000, 2_000]));
        let first = 2_000;
        let gap = DESYNC_REKEY_GAP_MS;
        // A new epoch falls out of line within the gap: refused.
        let (_, mut us_new) = epoch_pair();
        us_new.settle_capabilities();
        let at = first + gap - 4_000;
        set.promote_from_rekey(us_new, at);
        assert!(!junk_at(&mut set, &[at, at + 1_000, at + 2_000]));
        assert!(
            !junk_at(&mut set, &[first + gap - 1]),
            "still within the gap"
        );
        // The same epoch, once the gap has passed: granted, and only once.
        assert!(
            junk_at(&mut set, &[first + gap]),
            "asks again after the gap"
        );
        assert!(
            !junk_at(&mut set, &[first + 2 * gap]),
            "asked once per epoch"
        );
    }

    /// Shard 0 holds a worker shard's request that the gap refused, and
    /// forces the rekey once the gap has passed, unless a new epoch came first.
    #[test]
    fn a_refused_worker_request_waits_for_the_gap() {
        let (_, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        let gap = DESYNC_REKEY_GAP_MS;
        assert!(set.request_desync_rekey(1_000));
        set.force_rekey = false;
        assert!(!set.request_desync_rekey(2_000));
        set.poll_desync_rekey(1_000 + gap - 1);
        assert!(!set.is_rekey_forced(), "within the gap");
        set.poll_desync_rekey(1_000 + gap);
        assert!(set.is_rekey_forced(), "after it");
        set.force_rekey = false;
        set.poll_desync_rekey(1_000 + 3 * gap);
        assert!(!set.is_rekey_forced(), "granted once");
        // A new epoch drops a held request.
        assert!(!set.request_desync_rekey(1_000 + gap + 1));
        let (_, us_new) = epoch_pair();
        set.promote_from_rekey(us_new, 1_000 + gap + 2);
        set.poll_desync_rekey(1_000 + 3 * gap);
        assert!(!set.is_rekey_forced(), "the new epoch asks for itself");
    }

    /// An epoch that does not step its keys cannot fall out of step: its
    /// failures ask for nothing.
    #[test]
    fn only_a_ratcheting_epoch_counts_failures() {
        for ratcheting in [false, true] {
            let (_, us) = epoch_pair();
            let mut set = EpochSet::new(us, 0);
            if ratcheting {
                set.current_mut().settle_capabilities();
            }
            for (i, t) in [0, 1_000, 2_000].into_iter().enumerate() {
                let _ = deliver_counting(&mut set, &[junk_control(i as u64 + 1)], t);
            }
            assert_eq!(set.take_desync_rekey(), ratcheting);
        }
    }

    /// Feedback from the peer's old epoch during its grace fails under the
    /// current epoch but opens under the previous one: no sign of trouble.
    #[test]
    fn what_another_epoch_opens_is_no_failure() {
        let (mut peer_old, mut set, _) = ratcheting_set(0);
        let (_, mut us_new) = epoch_pair();
        us_new.settle_capabilities();
        set.promote_from_rekey(us_new, 1_000);
        for t in [1_000, 2_000, 3_000, 4_000] {
            let sealed = peer_old.session_mut().seal(b"old").unwrap();
            let mut dg = vec![crate::handshake::PacketType::Control as u8];
            dg.extend_from_slice(&sealed.counter.to_be_bytes());
            dg.extend_from_slice(&sealed.ciphertext);
            let _ = deliver_counting(&mut set, &[dg], t);
        }
        assert!(!set.take_desync_rekey());
        // Junk opens under neither, and counts.
        for (i, t) in [5_000, 6_000, 7_000].into_iter().enumerate() {
            let _ = deliver_counting(&mut set, &[junk_control(100 + i as u64)], t);
        }
        assert!(set.take_desync_rekey());
    }

    /// #312: a rekey must not let the new epoch's packets reach TCP ahead of
    /// what the old epoch still holds behind a gap. TCP would take the whole
    /// held window for lost and send it again.
    #[test]
    fn new_epoch_waits_behind_what_the_old_epoch_holds() {
        let (mut peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);

        assert_eq!(
            deliver(&mut set, &seal(&mut peer_old, 1000, 0), 0),
            vec![1000]
        );
        let lost = seal(&mut peer_old, 1100, 1);
        assert!(
            deliver(&mut set, &seal(&mut peer_old, 1200, 2), 2).is_empty(),
            "1200 waits behind the gap at 1100"
        );

        let (mut peer_new, us_new) = epoch_pair();
        set.install_next(us_new, [0x31u8; 32], vec![], None, 0);
        assert!(
            deliver(&mut set, &seal(&mut peer_new, 1300, 3), 3).is_empty(),
            "the new epoch's 1300 must wait behind the old epoch's gap"
        );
        assert!(set.previous.is_some(), "the new epoch was promoted");

        // A second rekey is pending when the repair arrives. It still
        // belongs to the previous epoch and cannot confirm the next one.
        set.install_next(epoch_pair().1, [0x32; 32], vec![], None, 4);
        assert_eq!(deliver(&mut set, &lost, 4), vec![1100, 1200, 1300]);
        assert_eq!(set.epoch(), 2);
        assert!(set.next.is_some());
    }

    /// The initiator's switch (`promote_from_rekey`) keeps the same order.
    #[test]
    fn initiator_switch_waits_behind_what_the_old_epoch_holds() {
        let (mut peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);
        assert_eq!(
            deliver(&mut set, &seal(&mut peer_old, 1000, 0), 0),
            vec![1000]
        );
        let lost = seal(&mut peer_old, 1100, 1);
        assert!(deliver(&mut set, &seal(&mut peer_old, 1200, 2), 2).is_empty());

        let (mut peer_new, us_new) = epoch_pair();
        set.promote_from_rekey(us_new, 3);
        assert!(
            deliver(&mut set, &seal(&mut peer_new, 1300, 3), 3).is_empty(),
            "the new epoch's 1300 must wait behind the old epoch's gap"
        );
        assert_eq!(deliver(&mut set, &lost, 4), vec![1100, 1200, 1300]);
    }

    /// After the switch the old epoch still asks for what it is missing.
    #[test]
    fn superseded_epoch_still_asks_for_repairs() {
        let (mut peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);
        deliver(&mut set, &seal(&mut peer_old, 1000, 0), 0);
        let lost = seal(&mut peer_old, 1100, 1);
        deliver(&mut set, &seal(&mut peer_old, 1200, 2), 2);

        let (_peer_new, us_new) = epoch_pair();
        set.promote_from_rekey(us_new, 3);
        let asked = (3..2_000)
            .step_by(10)
            .any(|t| !set.tick_previous(t).is_empty());
        assert!(
            asked,
            "the superseded epoch never asked for the missing packet"
        );

        // Once the repair lands there is nothing more to ask for.
        assert_eq!(deliver(&mut set, &lost, 2_000), vec![1100, 1200]);
        assert!(
            (2_010..4_000)
                .step_by(10)
                .all(|t| set.tick_previous(t).is_empty()),
            "asked again after the repair arrived"
        );
    }

    #[test]
    fn steady_state_inbound_uses_current_only() {
        let (mut peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);

        let payload = vec![0x11u8; 64];
        match feed(&mut peer, &mut set, &payload, 0) {
            EpochInbound::Tun(got) => assert_eq!(got, payload),
            _ => panic!("expected Tun outcome from current"),
        }
        assert!(set.next.is_none());
        assert!(set.previous.is_none());
    }

    #[test]
    fn initiator_promote_switches_outbound_and_grace_keeps_previous() {
        let (mut peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);

        let (mut peer_new, us_new) = epoch_pair();
        let new_conn_tag = us_new.conn_tag();

        set.promote_from_rekey(us_new, 1000);
        assert_eq!(set.current().conn_tag(), new_conn_tag);
        assert_eq!(set.current_created_ms, 1000);
        assert_eq!(set.previous_retire_ms, 1000 + PREVIOUS_EPOCH_GRACE_MS);
        assert!(set.previous.is_some());
        assert!(set.rekey.is_none());

        // Old-epoch frame still opens (via `previous`).
        let old_payload = vec![0x22u8; 32];
        match feed(&mut peer_old, &mut set, &old_payload, 1001) {
            EpochInbound::Tun(got) => assert_eq!(got, old_payload),
            _ => panic!("expected old-epoch frame to open via previous"),
        }

        // New-epoch frame opens (via `current`).
        let new_payload = vec![0x33u8; 32];
        match feed(&mut peer_new, &mut set, &new_payload, 1002) {
            EpochInbound::Tun(got) => assert_eq!(got, new_payload),
            _ => panic!("expected new-epoch frame to open via current"),
        }
    }

    #[test]
    fn responder_install_next_then_first_inbound_promotes() {
        let (mut peer_old, us_old) = epoch_pair();
        let old_conn_tag = us_old.conn_tag();
        let mut set = EpochSet::new(us_old, 0);

        let (mut peer_new, us_new) = epoch_pair();
        let new_conn_tag = us_new.conn_tag();

        set.install_next(us_new, [0x11u8; 32], vec![0xEEu8; 4], None, 0);
        assert_eq!(set.current().conn_tag(), old_conn_tag, "current unchanged");
        assert!(set.next.is_some());

        let payload = vec![0x44u8; 32];
        match feed(&mut peer_new, &mut set, &payload, 500) {
            EpochInbound::Tun(got) => assert_eq!(got, payload),
            _ => panic!("expected next-epoch frame to open and promote"),
        }

        assert_eq!(
            set.current().conn_tag(),
            new_conn_tag,
            "next promoted to current"
        );
        assert!(set.next.is_none());
        assert!(set.previous.is_some());
        assert_eq!(set.previous.as_ref().unwrap().conn_tag(), old_conn_tag);
        assert_eq!(set.previous_retire_ms, 500 + PREVIOUS_EPOCH_GRACE_MS);
        // The promotion must REFRESH current_created_ms (the rekey schedule
        // ages from it) — a stale value here would make `needs_rekey` misfire.
        assert_eq!(set.current_created_ms, 500, "promotion refreshes epoch age");

        // Old-epoch frames still open too, via `previous`.
        let old_payload = vec![0x55u8; 32];
        match feed(&mut peer_old, &mut set, &old_payload, 501) {
            EpochInbound::Tun(got) => assert_eq!(got, old_payload),
            _ => panic!("expected old-epoch frame to still open via previous"),
        }
    }

    #[test]
    fn a_keepalive_that_needs_no_reply_confirms_the_next_epoch() {
        for into in [false, true] {
            let (_, us) = epoch_pair();
            let (mut peer, next) = epoch_pair();
            let mut set = EpochSet::new(us, 0);
            let tag = next.conn_tag();
            set.install_next(next, [0; 32], Vec::new(), None, 1);
            let now = crate::dataplane::IDLE_KEEPALIVE_MS;
            let dg = &peer.tick(now).expect("keepalive")[0].bytes;
            let mut corrupt = dg.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            for bytes in [&corrupt, dg] {
                if into {
                    assert!(matches!(
                        set.inbound_open_into(bytes, now, &mut Vec::new()),
                        EpochInboundInto::None
                    ));
                } else {
                    assert!(matches!(set.inbound_open(bytes, now), EpochInbound::None));
                }
                assert_eq!(set.current().conn_tag() == tag, bytes == dg);
            }
            assert!(set.take_control_heard().is_some());
            assert!(set.next.is_none());
        }
    }

    #[test]
    fn next_cached_resp_for_matches_only_its_own_init_eph() {
        // Critical-bug regression (9a final review): `install_next` must
        // remember WHICH Init round produced `next` (its initiator
        // ephemeral) and expose the cached resp only for that exact
        // ephemeral, so a caller can distinguish "retransmit of the SAME
        // round" (resend cached, don't rebuild) from "a genuinely new
        // round" (rebuild).
        let (_peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);

        let (_peer_new, us_new) = epoch_pair();
        let eph = [0x77u8; 32];
        let cached = vec![0xAAu8; 12];
        set.install_next(us_new, eph, cached.clone(), None, 0);

        assert_eq!(
            set.next_cached_resp_for(&eph),
            Some(cached.as_slice()),
            "the SAME init_eph must hit the cache"
        );
        assert_eq!(
            set.next_cached_resp_for(&[0x88u8; 32]),
            None,
            "a DIFFERENT init_eph must miss the cache"
        );

        // No `next` installed at all: always a miss.
        let (_peer_bare, us_bare) = epoch_pair();
        let bare = EpochSet::new(us_bare, 0);
        assert_eq!(bare.next_cached_resp_for(&eph), None);
    }

    #[test]
    fn lost_msg2_leaves_both_on_old_no_blackhole() {
        let (mut peer_old, us_old) = epoch_pair();
        let old_conn_tag = us_old.conn_tag();
        let mut set = EpochSet::new(us_old, 0);

        let (_peer_new, us_new) = epoch_pair();
        set.install_next(us_new, [0x22u8; 32], vec![0xFFu8; 4], None, 0);
        assert!(set.next.is_some());

        // Never feed a `next` frame (models a lost msg2). Old-epoch frames
        // must keep opening via `current`, unaffected.
        let payload = vec![0x66u8; 32];
        match feed(&mut peer_old, &mut set, &payload, 10) {
            EpochInbound::Tun(got) => assert_eq!(got, payload),
            _ => panic!("expected old-epoch frame to open via current"),
        }
        assert_eq!(
            set.current().conn_tag(),
            old_conn_tag,
            "no promotion occurred"
        );
        assert!(set.next.is_some(), "next remains installed, unused");
    }

    #[test]
    fn previous_retired_at_grace_deadline() {
        let (mut peer_old, us_old) = epoch_pair();
        let mut set = EpochSet::new(us_old, 0);

        let (_peer_new, us_new) = epoch_pair();
        set.promote_from_rekey(us_new, 1000);
        let retire_at = set.previous_retire_ms;
        assert!(set.previous.is_some());

        // Before the deadline: previous survives, old-epoch frame still opens.
        set.retire_previous_if_due(retire_at - 1);
        assert!(set.previous.is_some());
        let payload = vec![0x77u8; 32];
        match feed(&mut peer_old, &mut set, &payload, retire_at - 1) {
            EpochInbound::Tun(got) => assert_eq!(got, payload),
            _ => panic!("expected old-epoch frame to still open before grace deadline"),
        }

        // At/after the deadline: previous is dropped.
        set.retire_previous_if_due(retire_at);
        assert!(set.previous.is_none());
        let payload2 = vec![0x88u8; 32];
        match feed(&mut peer_old, &mut set, &payload2, retire_at) {
            EpochInbound::None => {}
            _ => panic!("expected old-epoch frame to no longer open after retirement"),
        }
    }

    /// A shard count the replay state was not sized for asks for a rekey on
    /// either side of the glare, but not before the epoch is
    /// `DESYNC_REKEY_GAP_MS` old; a count that agrees asks for none.
    #[test]
    fn a_disagreeing_shard_count_asks_for_a_rekey_at_most_so_often() {
        let interval = 60 * 60_000;
        let (_peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 1_000);
        set.current.size_replay_for_peer(Some(1));
        set.current.hear_peer_shards(1);
        assert!(!set.needs_rekey(1_000 + DESYNC_REKEY_GAP_MS, true, interval));
        set.current.hear_peer_shards(4);
        for winner in [true, false] {
            assert!(!set.needs_rekey(1_000 + DESYNC_REKEY_GAP_MS - 1, winner, interval));
            assert!(set.needs_rekey(1_000 + DESYNC_REKEY_GAP_MS, winner, interval));
        }
    }

    /// #618: the side that gives way waits for the peer's new epoch, 5 s long.
    #[test]
    fn a_fresh_next_epoch_holds_back_only_the_side_that_gives_way() {
        let (_, mut set, _) = ratcheting_set(0);
        set.trigger_rekey();
        assert!(set.needs_rekey(1_000, false, 1_000_000));
        set.install_next(epoch_pair().1, [7; 32], Vec::new(), None, 1_000);
        assert!(set.needs_rekey(1_000, true, 1_000_000));
        assert!(!set.needs_rekey(1_000 + GIVE_WAY_MS - 1, false, 1_000_000));
        assert!(set.needs_rekey(1_000 + GIVE_WAY_MS, false, 1_000_000));
    }

    /// #618: only data that still goes out, with nothing back for 15 s, asks for
    /// a new handshake; whichever side the glare rule favours.
    #[test]
    fn unanswered_data_asks_for_a_rekey() {
        use crate::dataplane::UNANSWERED_REKEY_MS as WAIT;
        let (mut peer, mut set, _) = ratcheting_set(0);
        let interval = 1_000_000;
        let due = |set: &EpochSet, now| {
            let either = [true, false].map(|winner| set.needs_rekey(now, winner, interval));
            assert_eq!(either[0], either[1]);
            either[0]
        };
        assert!(!due(&set, WAIT), "nothing was sent");
        seal(set.current_mut(), 1, 1_000);
        assert!(!due(&set, 1_000 + WAIT), "one packet, and no more since");
        seal(set.current_mut(), 2, 1_000 + WAIT / 2);
        assert!(!due(&set, 999 + WAIT));
        assert!(due(&set, 1_000 + WAIT));
        assert!(!due(&set, 1_000 + WAIT / 2 + WAIT), "sending stopped");
        seal(set.current_mut(), 9, 1_000 + WAIT / 2 + WAIT);
        assert!(
            !due(&set, 1_000 + WAIT / 2 + WAIT),
            "one more after a pause"
        );
        // Any data of the peer's is an answer, and so is feedback.
        for dg in seal(&mut peer, 1, 1_000 + WAIT) {
            set.inbound_open(&dg, 1_000 + WAIT);
        }
        assert!(!due(&set, 1_000 + WAIT));
        seal(set.current_mut(), 3, 20_000);
        let feedback = peer.tick(20_500).expect("feedback")[0].bytes.clone();
        set.inbound_open(&feedback, 20_500);
        seal(set.current_mut(), 4, 34_900);
        assert!(!due(&set, 20_000 + WAIT));
        assert!(!due(&set, 34_899 + WAIT));
    }

    /// #390: an epoch that carried no data waits for IDLE_REKEY_MS instead of
    /// the interval; once data moves, an old epoch is rekeyed at once. A
    /// forced rekey (nonce exhaustion) is not gated.
    #[test]
    fn idle_epochs_are_rekeyed_only_once_data_moves() {
        let (_peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        let interval = 1000u64;
        assert!(!set.current.carried_data());
        // The idle cap is minutes, not the interval: never before 8 minutes
        // (the earliest a 10-minute cap reaches after its spread), always
        // by 10.
        assert!(!set.needs_rekey(8 * 60_000 - 1, true, interval));
        assert!(set.needs_rekey(10 * 60_000, true, interval));
        let idle = rekey_interval_for(IDLE_REKEY_MS, set.current.conn_tag());
        assert!(idle >= IDLE_REKEY_MS * 4 / 5);
        assert!(!set.needs_rekey(idle - 1, true, interval), "idle winner");
        assert!(set.needs_rekey(idle, true, interval), "idle cap");
        assert!(
            !set.needs_rekey(2 * idle - 1, false, interval),
            "idle loser"
        );
        assert!(set.needs_rekey(2 * idle, false, interval), "idle loser cap");
        // A configured interval longer than the cap wins.
        let long = 2 * IDLE_REKEY_MS;
        let long_idle = rekey_interval_for(long, set.current.conn_tag());
        assert!(!set.needs_rekey(long_idle - 1, true, long));
        assert!(set.needs_rekey(long_idle, true, long));
        set.force_rekey = true;
        assert!(set.needs_rekey(1, true, interval), "forced");
        set.force_rekey = false;
        set.current.note_data();
        assert!(set.current.carried_data());
        assert!(set.needs_rekey(1_000_000, true, interval));
        assert!(set.needs_rekey(1_000_000, false, interval));
    }

    /// #390: the per-session interval is spread over 80-100% of the
    /// configured one by the connection tag, and never exceeds it.
    #[test]
    fn rekey_interval_is_spread_and_never_longer() {
        assert_eq!(rekey_interval_for(120_000, 0), 120_000);
        assert_eq!(rekey_interval_for(120_000, 24_000), 96_000);
        assert_eq!(rekey_interval_for(120_000, 24_001), 120_000);
        assert_eq!(rekey_interval_for(120_000, 7), 119_993);
        assert_eq!(rekey_interval_for(4, u64::MAX), 4);
        assert_eq!(rekey_interval_for(0, 12_345), 0);
        let spread: std::collections::BTreeSet<u64> = (0..1_000u64)
            .map(|i| rekey_interval_for(120_000, i.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        assert!(spread.iter().all(|&v| (96_000..=120_000).contains(&v)));
        assert!(spread.len() > 900, "tags spread the interval");
        // The schedule uses it: a session whose tag shortens the interval
        // rekeys early.
        let (_peer, us) = epoch_pair();
        let set = EpochSet::new(us, 0);
        set.current.note_data();
        let mine = rekey_interval_for(1_000, set.current.conn_tag());
        assert!(!set.needs_rekey(mine - 1, true, 1_000));
        assert!(set.needs_rekey(mine, true, 1_000));
        assert!(!set.needs_rekey(2 * mine - 1, false, 1_000));
        assert!(set.needs_rekey(2 * mine, false, 1_000));
    }

    #[test]
    fn rekey_pause_counts_from_activity_and_never_blocks_a_forced_round() {
        let (_peer, us) = epoch_pair();
        let created = 10_000;
        let mut set = EpochSet::new(us, created);
        let silence = 2 * crate::dataplane::IDLE_KEEPALIVE_MS;
        set.current.note_data();
        set.rekey_timed_out = true;
        assert!(!set.rekey_paused(created + silence - 1));
        assert!(set.rekey_paused(created + silence));

        let sent = created + silence + 1;
        set.current.on_tun_packet(&[0x45; 60], sent);
        assert!(!set.rekey_paused(sent + silence - 1));
        let now = sent + silence;
        assert!(set.rekey_paused(now));
        assert!(!set.needs_rekey(now, true, 1_000));
        set.trigger_rekey();
        assert!(!set.rekey_paused(now));
        assert!(set.needs_rekey(now, true, 1_000));
    }

    #[test]
    fn needs_rekey_trigger_and_one_in_flight_guard() {
        let (_peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        let interval = 1000u64;
        set.current.note_data();

        // Not old enough yet.
        assert!(!set.needs_rekey(500, true, interval));
        // Winner: age >= interval, no rekey in flight => triggers.
        assert!(set.needs_rekey(1000, true, interval));

        // One-in-flight guard: even though the winner condition holds, an
        // in-flight rekey suppresses another trigger.
        set.rekey = Some(rekey_in_flight("203.0.113.9:1".parse().unwrap()));
        assert!(!set.needs_rekey(10_000, true, interval));
        set.rekey = None;

        // Loser: doesn't trigger until 2x the interval (fallback).
        assert!(!set.needs_rekey(1500, false, interval));
        assert!(set.needs_rekey(2000, false, interval));
    }

    #[test]
    fn set_peer_addr_redirects_current_and_in_flight_rekey() {
        let (_peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        let old: SocketAddr = "203.0.113.9:1".parse().unwrap();
        let new: SocketAddr = "198.51.100.7:41000".parse().unwrap();
        // A rekey is in flight, its target captured from the pre-roam endpoint.
        set.rekey = Some(rekey_in_flight(old));

        set.set_peer_addr(new);

        // The in-flight rekey's target follows the roam, so the epoch it
        // promotes will egress to the new source (not the stale one).
        assert_eq!(
            set.rekey.as_ref().unwrap().target,
            new,
            "an in-flight rekey's target must follow the roam",
        );
        // And the current epoch's egress is redirected too.
        let dg = set
            .current_mut()
            .on_tun_packet(&[0x60, 0, 0, 0, 0, 0, 0, 64], 1)
            .to_vec();
        assert!(!dg.is_empty());
        assert_eq!(dg[0].dst, new, "current epoch egress must follow the roam");
    }

    #[test]
    fn epoch_set_yields_candidate_obf_keys_across_lifecycle() {
        let (_peer1, dp1) = epoch_pair_obf(true);
        let k1 = dp1.obf_key().unwrap();
        let mut epochs = EpochSet::new(dp1, 1000);
        assert_eq!(epochs.current_obf_key(), Some(k1));
        assert_eq!(epochs.candidate_obf_keys(), vec![k1]);

        // Staging next epoch adds its key
        let (_peer3, dp3) = epoch_pair_obf(true);
        let k3 = dp3.obf_key().unwrap();
        epochs.install_next(dp3, [1u8; 32], vec![], None, 0);
        assert_eq!(epochs.candidate_obf_keys().len(), 2);
        assert!(epochs.candidate_obf_keys().contains(&k1));
        assert!(epochs.candidate_obf_keys().contains(&k3));

        // Promoting next makes it current, moves old current to previous
        let (_peer4, dp4) = epoch_pair_obf(true);
        let k4 = dp4.obf_key().unwrap();
        epochs.promote_from_rekey(dp4, 2000);
        assert_eq!(epochs.current_obf_key(), Some(k4));
        let candidates = epochs.candidate_obf_keys();
        assert!(candidates.len() >= 2);
        assert!(candidates.contains(&k4));
        assert!(candidates.contains(&k1));
    }

    #[test]
    fn epoch_set_crypto_accessors() {
        let (_peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 1234);
        assert_eq!(set.epoch(), 1);
        assert_eq!(set.current_created_ms(), 1234);
        assert_eq!(set.next_epoch(), None);
        assert_eq!(set.previous_epoch(), None);
        assert!(!set.rekey_in_flight());
        assert_eq!(set.current_send_counter(), 0);
        assert_eq!(set.current_replay_latest(), 0);
        assert_eq!(set.current_replay_floor(), 0);

        // Install next
        let (_peer2, us2) = epoch_pair();
        set.install_next(us2, [2u8; 32], vec![], None, 0);
        assert_eq!(set.next_epoch(), Some(2));
        assert_eq!(set.previous_epoch(), None);

        // Rekey in flight
        let target: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        set.rekey = Some(rekey_in_flight(target));
        assert!(set.rekey_in_flight());
        assert_eq!(set.rekey().unwrap().target, target);

        // Promote
        let (_peer3, us3) = epoch_pair();
        set.promote_from_rekey(us3, 5678);
        assert_eq!(set.epoch(), 2);
        assert_eq!(set.current_created_ms(), 5678);
        assert_eq!(set.previous_epoch(), Some(1));
        assert!(!set.rekey_in_flight());
    }

    #[test]
    fn inbound_preopened_single_symbol_routes_current_previous_and_rejects_stale() {
        let (_peer1, us1) = epoch_pair();
        let mut set = EpochSet::new(us1, 0);
        let inner1 = vec![0x45u8; 40];
        assert!(matches!(
            set.inbound_preopened_single_symbol(
                1,
                0,
                false,
                yip_transport::FlowClass::Default,
                &inner1,
                10
            ),
            EpochInbound::Tun(_) | EpochInbound::TunThenSend(_, _)
        ));

        let (_peer2, us2) = epoch_pair();
        set.promote_from_rekey(us2, 20);
        assert_eq!(set.epoch(), 2);
        // Epoch 1 (previous) still delivers via previous_mut + reorder_through_current.
        assert!(matches!(
            set.inbound_preopened_single_symbol(
                1,
                1,
                false,
                yip_transport::FlowClass::Default,
                &inner1,
                20
            ),
            EpochInbound::Tun(_)
                | EpochInbound::TunBatch(_)
                | EpochInbound::TunThenSend(_, _)
                | EpochInbound::TunBatchThenSend(_, _)
        ));
        // Stale epoch 0 is rejected.
        assert!(matches!(
            set.inbound_preopened_single_symbol(
                0,
                2,
                false,
                yip_transport::FlowClass::Default,
                &inner1,
                20
            ),
            EpochInbound::None
        ));
    }

    #[test]
    fn inbound_open_into_and_preopened_into_reuse_tun_buf() {
        let (mut peer, us) = epoch_pair();
        let mut set = EpochSet::new(us, 0);
        let mut tun_buf = Vec::with_capacity(2048);
        let initial_ptr = tun_buf.as_ptr();

        // Steady-state inbound_open_into writes directly into tun_buf without reallocating.
        let inner = vec![0x60u8; 64];
        let dgs = peer.on_tun_packet(&inner, 10);
        let res = set.inbound_open_into(&dgs[0].bytes, 10, &mut tun_buf);
        assert!(matches!(res, EpochInboundInto::TunInBuf));
        assert_eq!(tun_buf, inner);
        assert_eq!(tun_buf.as_ptr(), initial_ptr);

        // Steady-state inbound_preopened_single_symbol_into also reuses tun_buf.
        let inner2 = vec![0x61u8; 80];
        let res2 = set.inbound_preopened_single_symbol_into(
            1,
            5,
            false,
            yip_transport::FlowClass::Default,
            &inner2,
            11,
            &mut tun_buf,
        );
        assert!(matches!(res2, EpochInboundInto::TunInBuf));
        assert_eq!(tun_buf, inner2);
        assert_eq!(tun_buf.as_ptr(), initial_ptr);

        // Stale epoch 0 must be rejected (kills `== -> !=` on `self.epoch == epoch`).
        let res_stale = set.inbound_preopened_single_symbol_into(
            0,
            6,
            false,
            yip_transport::FlowClass::Default,
            &inner2,
            12,
            &mut tun_buf,
        );
        assert!(matches!(res_stale, EpochInboundInto::None));
    }

    /// A datagram that the next or the previous epoch opened is proof of who
    /// sent it, and a part of an object is none, whichever epoch it is of.
    #[test]
    fn a_datagram_any_epoch_opens_is_proven() {
        for into in [false, true] {
            let unproven = |set: &mut EpochSet, dg: &[u8], now_ms: u64| {
                if into {
                    set.inbound_open_into(dg, now_ms, &mut Vec::new());
                } else {
                    set.inbound_open(dg, now_ms);
                }
                set.take_unproven()
            };
            let (mut old, us) = epoch_pair();
            let (mut new, us_next) = epoch_pair();
            let mut set = EpochSet::new(us, 0);
            assert!(!unproven(&mut set, &seal(&mut old, 1, 10)[0], 10));
            set.install_next(us_next, [0; 32], Vec::new(), None, 20);
            let tag = set.current().conn_tag();
            assert!(!unproven(&mut set, &seal(&mut new, 1, 30)[0], 30));
            assert_ne!(set.current().conn_tag(), tag, "the next epoch took over");
            assert!(!unproven(&mut set, &seal(&mut old, 2, 40)[0], 40));
            for sender in [&mut old, &mut new] {
                let parts = sender.on_tun_packet(&tcp_packet(3, &[7; 1_900]), 50);
                assert!(parts.len() >= 2);
                let part = parts[0].bytes.clone();
                assert!(unproven(&mut set, &part, 50));
            }
        }
    }
}
