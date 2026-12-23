//! Following a peer to a new underlay address (#576).
//!
//! An authenticated packet from a new address proves only that the peer sent
//! it, not that the peer is at that address: whoever sees a packet can send a
//! copy from somewhere else, and win if the copy arrives first. So a new
//! source is only a candidate. Shard 0 sends it a sealed challenge, and the
//! peer's traffic moves there once the answer to that challenge comes back
//! from that same address (as QUIC does, RFC 9000 section 9.3).
//!
//! - Control packets, sealed gossip and accepted rekey Inits leave the peer's
//!   listen socket, so their source, port included, is where the peer can be
//!   reached. Data may leave from an egress pool nobody reads
//!   (`YIP_EGRESS_POOL`). Its source is challenged too, but takes only half
//!   the room, and is left alone for a while if nobody answered there.
//! - A move clears every other challenge, so an answer that counts was always
//!   sealed after the last move: it is newer than whatever caused that one,
//!   in whichever epoch or peer shard it was sealed.
//! - The address left behind is challenged at once. If the peer is still
//!   there after all, its answer moves the traffic back.
//! - The challenge is an `MtuProbe` without padding, which peers of every
//!   version acknowledge.

use super::*;

/// Addresses of one peer challenged at a time; one more replaces the oldest.
const MAX_CANDIDATES: usize = 4;
/// Milliseconds from each challenge to the next, or, after the last one, to
/// giving up.
const CHALLENGE_GAPS_MS: [u64; 4] = [250, 500, 1_000, 2_000];
/// Challenges of new addresses begun for one peer per second. It limits how
/// often a member can guess a challenge's id to send its own traffic to an
/// address that is not its own.
const MAX_STARTS_PER_SEC: u8 = 8;

/// How long data from an address that did not answer starts no challenge.
const SILENT_MS: u64 = 60_000;
/// Such addresses remembered per peer.
const MAX_SILENT: usize = 32;
/// The least time between two `ShardMsg::DataFrom` for one peer.
const DATA_FROM_GAP_MS: u64 = 50;

/// An address a peer may have moved to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    addr: SocketAddr,
    id: u16,
    sent: usize,
    next_ms: u64,
}

/// The addresses a peer may have moved to and has not answered from yet.
#[derive(Debug, Default)]
pub(super) struct RoamState {
    candidates: Vec<Candidate>,
    /// When the current second of [`MAX_STARTS_PER_SEC`] began, and the starts
    /// in it.
    starts: (u64, u8),
    /// Addresses that did not answer, and when.
    silent: Vec<(SocketAddr, u64)>,
    /// A worker: when it last told shard 0 where data came from.
    told_ms: Option<u64>,
    /// A worker's queue dropped the last `ShardMsg::PeerRoamed`: say it again.
    announce: bool,
}

/// What came of an acknowledgement of a challenge.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// It answers the challenge sent to the address it came from.
    Valid,
    /// It does not.
    Wrong,
}

impl RoamState {
    /// Whether `tick` has anything to do for this peer.
    pub(super) fn pending(&self) -> bool {
        self.announce || !self.candidates.is_empty()
    }

    /// Begin to challenge `addr`, unless it already is or too many were begun
    /// this second. Returns whether it began.
    fn start(&mut self, addr: SocketAddr, id: u16, now_ms: u64) -> bool {
        if self.candidates.iter().any(|c| c.addr == addr) {
            return false;
        }
        if now_ms.saturating_sub(self.starts.0) >= 1_000 {
            self.starts = (now_ms, 0);
        }
        if self.starts.1 >= MAX_STARTS_PER_SEC {
            return false;
        }
        self.starts.1 += 1;
        if self.candidates.len() >= MAX_CANDIDATES {
            self.candidates.remove(0);
        }
        self.candidates.push(Candidate {
            addr,
            id,
            sent: 0,
            next_ms: now_ms,
        });
        true
    }

    /// Whether data from `addr` is reason to challenge it.
    fn data_counts(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let starts = match now_ms.saturating_sub(self.starts.0) {
            0..1_000 => self.starts.1,
            _ => 0,
        };
        self.candidates.len() < MAX_CANDIDATES / 2
            && starts < MAX_STARTS_PER_SEC / 2
            && !self.candidates.iter().any(|c| c.addr == addr)
            && !self
                .silent
                .iter()
                .any(|&(a, at)| a == addr && now_ms.saturating_sub(at) < SILENT_MS)
    }

    /// The peer acknowledged challenge `id` from `src`. A wrong id ends the
    /// challenge of `src`: each one allows a single guess.
    fn answer(&mut self, src: SocketAddr, id: u16) -> Answer {
        match self.candidates.iter().position(|c| c.addr == src) {
            Some(at) if self.candidates.remove(at).id == id => {
                self.candidates.clear();
                Answer::Valid
            }
            _ => Answer::Wrong,
        }
    }

    /// The challenges due at `now_ms`; those left unanswered are dropped.
    fn due(&mut self, now_ms: u64) -> Vec<(SocketAddr, u16)> {
        let mut due = Vec::new();
        let silent = &mut self.silent;
        self.candidates.retain_mut(|c| {
            if now_ms < c.next_ms {
                return true;
            }
            let Some(gap) = CHALLENGE_GAPS_MS.get(c.sent) else {
                silent.retain(|&(a, _)| a != c.addr);
                if silent.len() >= MAX_SILENT {
                    silent.remove(0);
                }
                silent.push((c.addr, now_ms));
                return false;
            };
            c.sent += 1;
            c.next_ms = now_ms.saturating_add(*gap);
            due.push((c.addr, c.id));
            true
        });
        due
    }
}

/// A challenge id an observer of our other traffic cannot predict.
fn challenge_id() -> u16 {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("OS RNG");
    u16::from_le_bytes(b)
}

impl PeerManager {
    /// Peer `idx` sent an authenticated, fresh packet from its listen socket,
    /// and it arrived from `src`. `path_ack`: the challenge it acknowledges.
    /// Only shard 0 follows roams: the others hand it what they open.
    pub(super) fn heard_from(
        &mut self,
        idx: usize,
        src: SocketAddr,
        path_ack: Option<u16>,
        now_ms: u64,
    ) {
        // A relayed peer's endpoint is a placeholder, and a relay's address is
        // never the peer's own.
        if self.shard_id != 0 || self.peers[idx].relay || self.relays.slot_of(src).is_some() {
            return;
        }
        if path_ack.is_some_and(|id| self.peers[idx].roam.answer(src, id) == Answer::Valid) {
            self.roam_to(idx, src, now_ms);
        } else if !self.sends_to(idx, src) {
            self.challenge(idx, src, now_ms);
        }
    }

    /// Peer `idx`'s data arrived from `src`: it authenticated, but may
    /// be a copy (see `DataPlane::take_data_heard`), so it only has `src`
    /// asked. Data is activity; control packets are not.
    pub(super) fn heard_data(&mut self, idx: usize, src: SocketAddr, now_ms: u64) {
        self.peers[idx].last_activity_ms = now_ms;
        self.wake_peer(idx);
        if self.peers[idx].endpoint != Some(src) {
            self.data_from_elsewhere(idx, src, now_ms);
        }
    }

    fn data_from_elsewhere(&mut self, idx: usize, src: SocketAddr, now_ms: u64) {
        if self.peers[idx].relay || self.relays.slot_of(src).is_some() {
            return;
        }
        if self.shard_id == 0 {
            if self.peers[idx].roam.data_counts(src, now_ms) && !self.sends_to(idx, src) {
                self.challenge(idx, src, now_ms);
            }
            return;
        }
        let told = &mut self.peers[idx].roam.told_ms;
        if told.is_none_or(|at| now_ms.saturating_sub(at) >= DATA_FROM_GAP_MS) {
            *told = Some(now_ms);
            let peer_pk = self.peers[idx].pubkey;
            self.shard_msgs
                .push(crate::sharding::ShardMsg::DataFrom { peer_pk, addr: src });
        }
    }

    /// A worker got data of peer `peer_pk` from `addr`.
    pub fn data_from(&mut self, peer_pk: &[u8; 32], addr: SocketAddr, now_ms: u64) {
        if self.shard_id != 0 {
            return;
        }
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            self.data_from_elsewhere(idx, addr, now_ms);
        }
    }

    /// Whether `addr` is both peer `idx`'s endpoint and where its session
    /// sends.
    fn sends_to(&self, idx: usize, addr: SocketAddr) -> bool {
        let p = &self.peers[idx];
        let session = match &p.state {
            PeerSessionState::Established(epochs) => epochs.current().peer_addr() == addr,
            _ => true,
        };
        p.endpoint == Some(addr) && session
    }

    fn challenge(&mut self, idx: usize, addr: SocketAddr, now_ms: u64) {
        if self.peers[idx].roam.start(addr, challenge_id(), now_ms) {
            self.wake_peer(idx);
        }
    }

    /// Peer `idx` answered from `addr`: move there, tell the other shards, and
    /// ask the old address whether the peer is still there.
    pub(super) fn roam_to(&mut self, idx: usize, addr: SocketAddr, now_ms: u64) {
        let old = self.peers[idx].endpoint.filter(|&old| old != addr);
        self.move_endpoint(idx, addr);
        if self.num_shards > 1 {
            self.announce_roam(idx);
        }
        if let Some(old) = old {
            self.challenge(idx, old, now_ms);
        }
    }

    fn announce_roam(&mut self, idx: usize) {
        self.peers[idx].roam.announce = false;
        let Some(addr) = self.peers[idx].endpoint else {
            return;
        };
        let peer_pk = self.peers[idx].pubkey;
        self.shard_msgs
            .push(crate::sharding::ShardMsg::PeerRoamed { peer_pk, addr });
    }

    /// Shard 0: a worker's queue dropped the `PeerRoamed` for `peer_pk`. The
    /// next tick sends it again.
    pub fn roam_lost(&mut self, peer_pk: &[u8; 32]) {
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            self.peers[idx].roam.announce = true;
            self.wake_peer(idx);
        }
    }

    /// Shard 0 moved peer `peer_pk` to `addr`.
    pub fn follow_roam(&mut self, peer_pk: &[u8; 32], addr: SocketAddr) {
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            self.move_endpoint(idx, addr);
        }
    }

    /// Send peer `idx`'s traffic to `addr`, which it answered from. Every live
    /// epoch follows: egress goes where the epoch says, not to
    /// `Peer::endpoint`.
    pub(super) fn move_endpoint(&mut self, idx: usize, addr: SocketAddr) {
        if self.peers[idx].relay {
            return;
        }
        let old = self.peers[idx].endpoint;
        if old != Some(addr) {
            // Another peer still listed there has left: its address now says
            // nothing about who sends from it.
            let gone = self.endpoint_index.get(&addr).cloned().unwrap_or_default();
            for i in gone {
                self.peers[i].confirmed_endpoint = None;
            }
            self.write_endpoint(idx, Some(addr));
            if old.map(|o| o.ip()) != Some(addr.ip()) {
                self.repin_after_roam(idx, std::time::Instant::now());
            }
            eprintln!("peer_manager: relearn_endpoint: peer {idx} roamed to {addr}");
        }
        self.peers[idx].confirmed_endpoint = Some(addr);
        if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
            epochs.set_peer_addr(addr);
        }
    }

    /// Queue the challenges of peer `idx` that are due in `tick_egress`,
    /// sealed under its current epoch, and any lost announcement.
    pub(super) fn tick_roam(&mut self, idx: usize, now_ms: u64) {
        if !self.peers[idx].roam.pending() {
            return;
        }
        if self.peers[idx].roam.announce {
            self.announce_roam(idx);
        }
        for (addr, id) in self.peers[idx].roam.due(now_ms) {
            let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                return;
            };
            if let Some(dg) = epochs.current_mut().path_challenge(id, addr, now_ms) {
                self.tick_egress.push(dg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 7], port))
    }

    #[test]
    fn a_challenge_is_repeated_then_given_up() {
        let mut r = RoamState::default();
        assert!(r.start(addr(1), 7, 100));
        assert!(!r.start(addr(1), 8, 100), "already challenged");
        let sent: Vec<u64> = (100..10_000)
            .filter(|&t| r.due(t) == [(addr(1), 7)])
            .collect();
        assert_eq!(sent, [100, 350, 850, 1_850]);
        assert!(!r.pending(), "given up");
    }

    #[test]
    fn only_the_right_id_from_the_right_address_counts() {
        let mut r = RoamState::default();
        r.start(addr(1), 7, 0);
        r.start(addr(2), 8, 0);
        assert_eq!(r.answer(addr(3), 7), Answer::Wrong);
        assert_eq!(r.answer(addr(2), 7), Answer::Wrong);
        assert_eq!(r.answer(addr(2), 8), Answer::Wrong, "one guess only");
        assert_eq!(r.answer(addr(1), 7), Answer::Valid);
        assert_eq!(r.answer(addr(1), 7), Answer::Wrong, "used up");
    }

    /// Data starts fewer challenges, and none where nobody answered.
    #[test]
    fn data_leaves_room_for_control() {
        let mut r = RoamState::default();
        let mut started = 0;
        for p in 0..10 {
            if r.data_counts(addr(p), 0) {
                assert!(r.start(addr(p), p, 0));
                started += 1;
            }
        }
        assert_eq!(started, 2);
        assert!(r.start(addr(50), 1, 0) && r.start(addr(51), 1, 0));
        for t in (0..4_000).step_by(10) {
            r.due(t);
        }
        assert!(!r.pending(), "nobody answered");
        assert!(!r.data_counts(addr(0), 4_000));
        assert!(r.data_counts(addr(60), 4_000));
        assert!(r.data_counts(addr(0), 4_000 + SILENT_MS));
        assert!(r.start(addr(0), 1, 4_000), "control still counts");
        for (p, t) in (100..200).zip((5_000..).step_by(10_000)) {
            r.start(addr(p), 1, t);
            for t in (t..t + 10_000).step_by(100) {
                r.due(t);
            }
        }
        assert_eq!(r.silent.len(), MAX_SILENT);
    }

    /// Half the starts a second are for data, and an address that stayed
    /// silent counts again after exactly [`SILENT_MS`].
    #[test]
    fn data_is_limited_in_starts_and_by_silence() {
        let mut r = RoamState::default();
        for p in 0..10 {
            if r.data_counts(addr(p), 5) {
                r.start(addr(p), p, 5);
                r.candidates.clear();
            }
        }
        assert_eq!(r.starts, (0, MAX_STARTS_PER_SEC / 2));
        assert!(!r.data_counts(addr(20), 999));
        assert!(r.data_counts(addr(20), 1_000));

        r.silent.push((addr(20), 2_000));
        assert!(!r.data_counts(addr(20), 2_000 + SILENT_MS - 1));
        assert!(r.data_counts(addr(20), 2_000 + SILENT_MS));
        assert!(r.data_counts(addr(21), 2_000));
    }

    #[test]
    fn candidates_and_starts_are_bounded() {
        let mut r = RoamState::default();
        let started = (0..100).filter(|&p| r.start(addr(p), p, 5)).count();
        assert_eq!(started, usize::from(MAX_STARTS_PER_SEC));
        assert_eq!(r.candidates.len(), MAX_CANDIDATES);
        assert_eq!(r.candidates.last().map(|c| c.addr), Some(addr(7)));
        assert!(!r.start(addr(200), 1, 999));
        assert!(r.start(addr(200), 1, 1_000));
    }
}
