//! Following a peer to a new underlay address (#576).
//!
//! An authenticated packet from a new address proves only that the peer sent
//! it, not that the peer is at that address: whoever sees a packet can send a
//! copy from somewhere else, and win if the copy arrives first. So a new
//! source is only a candidate. Shard 0 sends it a sealed challenge, and the
//! peer's traffic moves there once the answer to that challenge comes back
//! from that same address (as QUIC does, RFC 9000 section 9.3).
//!
//! - Control packets and accepted rekey Inits leave the peer's listen socket,
//!   so their source, port included, is where the peer can be reached. Data
//!   may leave from an egress pool nobody reads (`YIP_EGRESS_POOL`). Its
//!   source is challenged too, but takes only half the room, and is left
//!   alone for a while if nobody answered there. Sealed gossip is taken only
//!   from an address known to be the peer's, so it starts nothing.
//! - A move clears every other challenge, so an answer that counts was always
//!   sealed after the last move: it is newer than whatever caused that one,
//!   in whichever epoch or peer shard it was sealed.
//! - The address left behind is challenged at once, whatever else is being
//!   challenged. If the peer is still there after all, its answer moves the
//!   traffic back.
//! - The challenge is an `MtuProbe` without padding, which peers of every
//!   version acknowledge. `obf_psk` pads it like any control packet.

use super::*;

/// Addresses of one peer challenged at a time; one more replaces the oldest.
const MAX_CANDIDATES: usize = 4;
/// Milliseconds from each challenge to the next, or, after the last one, to
/// giving up. Each is drawn from a quarter less to a quarter more.
const CHALLENGE_GAPS_MS: [u64; 4] = [250, 500, 1_000, 2_000];
/// Challenges of new addresses begun for one peer per second. It limits how
/// often a member can guess a challenge's id to send its own traffic to an
/// address that is not its own.
const MAX_STARTS_PER_SEC: u8 = 8;

/// How long data from an address that did not answer starts no challenge.
const SILENT_MS: u64 = 60_000;
/// Such addresses remembered per peer. A peer sends data from its shards times
/// its pool size (4 by default): with more than this many, those that nobody
/// answers at are asked again sooner.
const MAX_SILENT: usize = 128;
/// Challenge ids remembered per peer: more than are sent and acknowledged
/// within the life of one challenge.
const MAX_ISSUED: usize = 64;
/// The least time between two `ShardMsg::DataFrom` for one peer.
const DATA_FROM_GAP_MS: u64 = 50;
/// The most time between two for one address, which doubles each time. Shard 0
/// leaves an address that did not answer alone for longer ([`SILENT_MS`]).
const MAX_DATA_FROM_GAP_MS: u64 = 15_000;
/// Addresses a worker remembers having told of per peer.
const MAX_TOLD: usize = MAX_SILENT;
/// The least time between two log lines about one peer's moves.
const LOG_GAP: std::time::Duration = std::time::Duration::from_secs(10);

/// An address a peer may have moved to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    addr: SocketAddr,
    id: u16,
    sent: usize,
    next_ms: u64,
    /// The peer's traffic just left this address.
    left: bool,
}

/// An address a worker told shard 0 of.
#[derive(Debug)]
struct Told {
    addr: SocketAddr,
    gap_ms: u64,
    next_ms: u64,
}

/// The addresses a peer may have moved to and has not answered from yet.
#[derive(Debug, Default)]
pub(super) struct RoamState {
    candidates: Vec<Candidate>,
    /// When the current second of [`MAX_STARTS_PER_SEC`] began, and the starts
    /// in it.
    starts: (u64, u8),
    /// The ids of the last [`MAX_ISSUED`] challenges.
    issued: VecDeque<u16>,
    /// Addresses that did not answer, and when.
    silent: Vec<(SocketAddr, u64)>,
    /// A worker: the addresses it told shard 0 of, and when it may tell again.
    told: Vec<Told>,
    tell_from_ms: u64,
    /// When a move was last logged, and the moves since.
    logged: Option<std::time::Instant>,
    unlogged: u32,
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
        !self.candidates.is_empty()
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
        self.add(addr, id, false, now_ms);
        true
    }

    /// Begin to challenge `addr`, which the peer's traffic just left. That is
    /// not limited, and no newer address replaces it: else whoever has many
    /// addresses challenged could keep traffic it diverted. There is one per
    /// move, which itself took an answer.
    fn start_left(&mut self, addr: SocketAddr, id: u16, now_ms: u64) {
        self.add(addr, id, true, now_ms);
    }

    /// An id for a new challenge, from `draw`, that none of the last ones had.
    /// `answer` forgives those, so whoever got one of them could otherwise try
    /// it on every new challenge for free, and be right some day.
    fn fresh_id(&self, mut draw: impl FnMut() -> u16) -> u16 {
        loop {
            let id = draw();
            if !self.issued.contains(&id) {
                return id;
            }
        }
    }

    fn add(&mut self, addr: SocketAddr, id: u16, left: bool, now_ms: u64) {
        if self.candidates.len() >= MAX_CANDIDATES {
            if let Some(oldest) = self.candidates.iter().position(|c| !c.left) {
                self.candidates.remove(oldest);
            }
        }
        if self.issued.len() >= MAX_ISSUED {
            self.issued.pop_front();
        }
        self.issued.push_back(id);
        self.candidates.push(Candidate {
            addr,
            id,
            sent: 0,
            next_ms: now_ms,
            left,
        });
    }

    /// Whether data from `addr` is reason to challenge it.
    fn data_counts(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let starts = match now_ms.saturating_sub(self.starts.0) {
            0..1_000 => self.starts.1,
            _ => 0,
        };
        self.candidates.iter().filter(|c| !c.left).count() < MAX_CANDIDATES / 2
            && starts < MAX_STARTS_PER_SEC / 2
            && !self.candidates.iter().any(|c| c.addr == addr)
            && !self
                .silent
                .iter()
                .any(|&(a, at)| a == addr && now_ms.saturating_sub(at) < SILENT_MS)
    }

    /// The peer moved: how many moves went unlogged before, if this one is to
    /// be logged. A member with two addresses can move with every round trip.
    fn log_move(&mut self, now: std::time::Instant) -> Option<u32> {
        if self
            .logged
            .is_some_and(|at| now.duration_since(at) < LOG_GAP)
        {
            self.unlogged = self.unlogged.saturating_add(1);
            return None;
        }
        self.logged = Some(now);
        Some(std::mem::take(&mut self.unlogged))
    }

    /// The peer acknowledged challenge `id` from `src`. A made-up id ends the
    /// challenge of `src`: each one allows a single guess. The id of another
    /// recent challenge is a late answer to that one, and changes nothing: it
    /// cannot be right here (see [`Self::fresh_id`]).
    fn answer(&mut self, src: SocketAddr, id: u16) -> Answer {
        match self.candidates.iter().position(|c| c.addr == src) {
            Some(at) if self.candidates[at].id == id => {
                self.candidates.clear();
                self.silent.retain(|&(a, _)| a != src);
                Answer::Valid
            }
            Some(at) if !self.issued.contains(&id) => {
                self.candidates.remove(at);
                Answer::Wrong
            }
            _ => Answer::Wrong,
        }
    }

    /// The challenges due at `now_ms`; those left unanswered are dropped. The
    /// address the peer left is not noted as silent: it may come back.
    fn due(&mut self, now_ms: u64) -> Vec<(SocketAddr, u16)> {
        let mut due = Vec::new();
        let silent = &mut self.silent;
        self.candidates.retain_mut(|c| {
            if now_ms < c.next_ms {
                return true;
            }
            let Some(gap) = CHALLENGE_GAPS_MS.get(c.sent) else {
                if c.left {
                    return false;
                }
                silent.retain(|&(a, _)| a != c.addr);
                if silent.len() >= MAX_SILENT {
                    silent.remove(0);
                }
                silent.push((c.addr, now_ms));
                return false;
            };
            c.sent += 1;
            c.next_ms = now_ms.saturating_add(jitter_ms(*gap));
            due.push((c.addr, c.id));
            true
        });
        due
    }

    /// A worker got data from `addr`: whether to tell shard 0. The same
    /// address is told of again, as shard 0 may have had no room for it, but
    /// ever more rarely: it may be one that nobody answers at.
    fn tell(&mut self, addr: SocketAddr, now_ms: u64) -> bool {
        if now_ms < self.tell_from_ms {
            return false;
        }
        let gap_ms = match self.told.iter().position(|t| t.addr == addr) {
            Some(at) if now_ms < self.told[at].next_ms => return false,
            Some(at) => (self.told.remove(at).gap_ms * 2).min(MAX_DATA_FROM_GAP_MS),
            None => DATA_FROM_GAP_MS,
        };
        if self.told.len() >= MAX_TOLD {
            self.told.remove(0);
        }
        self.told.push(Told {
            addr,
            gap_ms,
            next_ms: now_ms.saturating_add(gap_ms),
        });
        self.tell_from_ms = now_ms.saturating_add(DATA_FROM_GAP_MS);
        true
    }
}

/// A challenge id an observer of our other traffic cannot predict.
#[expect(clippy::expect_used, reason = "OS RNG failure is unrecoverable")]
fn challenge_id() -> u16 {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("OS RNG");
    u16::from_le_bytes(b)
}

impl PeerManager {
    /// Only UDP peers can change addresses, and a configured QUIC or
    /// TLS endpoint cannot become the destination of a raw UDP peer.
    fn can_roam_to(&self, idx: usize, addr: SocketAddr) -> bool {
        !self.peers[idx].path.is_direct_only() && self.raw_endpoint_available(addr)
    }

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
        if self.shard_id != 0
            || self.peers[idx].relay
            || self.relays.slot_of(src).is_some()
            || !self.can_roam_to(idx, src)
        {
            return;
        }
        if path_ack.is_some_and(|id| self.peers[idx].roam.answer(src, id) == Answer::Valid) {
            self.roam_to(idx, src, now_ms);
        } else if !self.sends_to(idx, src) {
            self.challenge(idx, src, now_ms);
        }
    }

    /// Peer `idx`'s data arrived from `src`: that is no proof the peer
    /// is there, so it only has `src` asked. Data is activity; control packets
    /// are not.
    pub(super) fn heard_data(&mut self, idx: usize, src: SocketAddr, now_ms: u64) {
        self.peers[idx].last_activity_ms = now_ms;
        self.wake_peer(idx);
        if self.peers[idx].endpoint != Some(src) {
            self.data_from_elsewhere(idx, src, now_ms);
        }
    }

    fn data_from_elsewhere(&mut self, idx: usize, src: SocketAddr, now_ms: u64) {
        if self.peers[idx].relay
            || self.relays.slot_of(src).is_some()
            || !self.can_roam_to(idx, src)
        {
            return;
        }
        if self.shard_id == 0 {
            if self.peers[idx].roam.data_counts(src, now_ms) && !self.sends_to(idx, src) {
                self.challenge(idx, src, now_ms);
            }
            return;
        }
        if self.peers[idx].roam.tell(src, now_ms) {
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
        let id = self.peers[idx].roam.fresh_id(challenge_id);
        if self.peers[idx].roam.start(addr, id, now_ms) {
            self.wake_peer(idx);
        }
    }

    /// Peer `idx` answered from `addr`: move there, tell the other shards, and
    /// ask the old address whether the peer is still there.
    pub(super) fn roam_to(&mut self, idx: usize, addr: SocketAddr, now_ms: u64) {
        if !self.can_roam_to(idx, addr) {
            return;
        }
        let old = self.peers[idx].endpoint.filter(|&old| old != addr);
        self.move_endpoint(idx, addr);
        if self.num_shards > 1 {
            let peer_pk = self.peers[idx].pubkey;
            self.shard_msgs
                .push(crate::sharding::ShardMsg::PeerRoamed { peer_pk, addr });
        }
        if let Some(old) = old {
            let id = self.peers[idx].roam.fresh_id(challenge_id);
            self.peers[idx].roam.start_left(old, id, now_ms);
            self.wake_peer(idx);
        }
    }

    /// Shard 0 moved peer `peer_pk` to `addr`.
    pub fn follow_roam(&mut self, peer_pk: &[u8; 32], addr: SocketAddr) {
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            if !self.can_roam_to(idx, addr) {
                return;
            }
            // Shard 0 moves only a peer that is off the relay. If it still is
            // on it here, the `EpochConfirmed` that takes it off is on its way
            // from another worker (#568): it then goes to `addr`.
            if self.peers[idx].relay {
                if let Some(np) = self.peers[idx].next_path.as_mut().filter(|np| !np.relay) {
                    np.addr = addr;
                }
            }
            self.move_endpoint(idx, addr);
            // What came from where before says nothing now.
            self.peers[idx].roam.told.clear();
        }
    }

    /// Send peer `idx`'s traffic to `addr`, which it answered from. Every live
    /// epoch follows: egress goes where the epoch says, not to
    /// `Peer::endpoint`.
    pub(super) fn move_endpoint(&mut self, idx: usize, addr: SocketAddr) {
        if self.peers[idx].relay || !self.can_roam_to(idx, addr) {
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
            let now = std::time::Instant::now();
            match self.peers[idx].roam.log_move(now) {
                Some(0) => {
                    eprintln!("peer_manager: relearn_endpoint: peer {idx} roamed to {addr}");
                }
                Some(n) => eprintln!(
                    "peer_manager: relearn_endpoint: peer {idx} roamed to {addr} ({n} moves before not logged)"
                ),
                None => {}
            }
        }
        self.peers[idx].confirmed_endpoint = Some(addr);
        if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
            epochs.set_peer_addr(addr);
        }
    }

    /// Queue the challenges of peer `idx` that are due in `tick_egress`,
    /// sealed under its current epoch.
    pub(super) fn tick_roam(&mut self, idx: usize, now_ms: u64) {
        if !self.peers[idx].roam.pending() {
            return;
        }
        for (addr, id) in self.peers[idx].roam.due(now_ms) {
            if !self.can_roam_to(idx, addr) {
                continue;
            }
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
        let mut runs = std::collections::HashSet::new();
        for _ in 0..8 {
            let sent: Vec<u64> = (100..10_000)
                .filter(|&t| r.due(t) == [(addr(1), 7)])
                .collect();
            assert_eq!((sent.len(), sent[0]), (4, 100));
            for (pair, gap) in sent.windows(2).zip(CHALLENGE_GAPS_MS) {
                let quarter = gap / 4;
                assert!((gap - quarter..=gap + quarter).contains(&(pair[1] - pair[0])));
            }
            runs.insert(sent);
            assert!(!r.pending(), "given up");
            r = RoamState::default();
            r.start(addr(1), 7, 100);
        }
        assert!(runs.len() > 1, "no fixed times");
    }

    #[test]
    fn only_the_right_id_from_the_right_address_counts() {
        let mut r = RoamState::default();
        r.start(addr(1), 7, 0);
        r.start(addr(2), 8, 0);
        assert_eq!(r.answer(addr(3), 7), Answer::Wrong);
        assert_eq!(r.answer(addr(2), 9), Answer::Wrong);
        assert_eq!(r.answer(addr(2), 8), Answer::Wrong, "one guess only");
        assert_eq!(r.answer(addr(1), 8), Answer::Wrong, "late, not a guess");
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
        for t in (0..5_000).step_by(10) {
            r.due(t);
        }
        assert!(!r.pending(), "nobody answered");
        assert!(!r.data_counts(addr(0), 5_000));
        assert!(r.data_counts(addr(60), 5_000));
        assert!(r.data_counts(addr(0), 5_000 + SILENT_MS));
        assert!(r.start(addr(0), 1, 5_000), "control still counts");
        for (p, t) in (100..300).zip((6_000..).step_by(10_000)) {
            r.start(addr(p), 1, t);
            for t in (t..t + 10_000).step_by(100) {
                r.due(t);
            }
        }
        assert_eq!(r.silent.len(), MAX_SILENT);
    }

    /// The address the traffic left takes none of the room data has.
    #[test]
    fn the_address_left_behind_leaves_data_its_room() {
        let mut r = RoamState::default();
        r.start_left(addr(50), 1, 0);
        for p in 0..2 {
            assert!(r.data_counts(addr(p), 0), "address {p}");
            r.start(addr(p), 2, 0);
        }
        assert!(!r.data_counts(addr(2), 0));
    }

    #[test]
    fn moves_are_logged_sparingly() {
        let mut r = RoamState::default();
        let t = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        assert_eq!(r.log_move(t), Some(0));
        assert_eq!(r.log_move(t + ms(50)), None);
        assert_eq!(r.log_move(t + ms(9_999)), None);
        assert_eq!(r.log_move(t + ms(10_000)), Some(2));
        assert_eq!(r.log_move(t + ms(20_000)), Some(0));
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
        for t in 1..100 {
            r.start(addr(300), 1, t * 1_000);
            r.candidates.clear();
        }
        assert_eq!(r.issued.len(), MAX_ISSUED);
    }

    /// Whoever got the last 64 ids and tries each on a new challenge of an
    /// address that is not its own is never right, even if the random numbers
    /// repeat themselves.
    #[test]
    fn earlier_ids_are_never_right_for_a_new_challenge() {
        let mut r = RoamState::default();
        let mut random = (0..100).chain(0..200);
        for n in 0..100 {
            let id = r.fresh_id(|| random.next().unwrap());
            assert_eq!(id, n);
            assert!(r.start(addr(1), id, u64::from(n) * 1_000));
            r.candidates.clear();
        }
        // It would draw 0..=35 next, which are forgotten.
        let mut random = random.skip(36);
        for left in [false, true] {
            let issued = r.issued.clone();
            assert_eq!(issued.len(), MAX_ISSUED);
            let id = r.fresh_id(|| random.next().unwrap());
            assert!(!issued.contains(&id), "{id} was drawn again");
            if left {
                r.start_left(addr(2), id, 200_000);
            } else {
                assert!(r.start(addr(2), id, 200_000));
            }
            for old in r.issued.clone().into_iter().filter(|&old| old != id) {
                assert_eq!(r.answer(addr(2), old), Answer::Wrong);
            }
            assert_eq!(r.answer(addr(2), id), Answer::Valid, "still asked");
        }
    }

    /// The address the traffic left is asked with all starts spent, and stays
    /// however many come after it.
    #[test]
    fn the_address_left_behind_always_has_room() {
        let mut r = RoamState::default();
        while r.start(addr(r.starts.1.into()), 1, 5) {}
        r.candidates.clear();
        r.start_left(addr(50), 7, 6);
        for p in 100..120 {
            r.start(addr(p), 1, 1_000 * u64::from(p));
        }
        let asked: Vec<_> = r.candidates.iter().map(|c| c.addr).collect();
        assert_eq!(asked, [addr(50), addr(117), addr(118), addr(119)]);
        assert_eq!(r.answer(addr(50), 7), Answer::Valid);
    }

    /// An address the peer left or answered from is not one that nobody
    /// answers at: data from there counts again at once.
    #[test]
    fn a_peer_may_come_back_to_an_address_soon() {
        let mut r = RoamState::default();
        r.start_left(addr(1), 7, 0);
        for t in (0..5_000).step_by(10) {
            r.due(t);
        }
        assert!(!r.pending());
        assert!(r.data_counts(addr(1), 5_000));

        r.silent = vec![(addr(1), 5_000), (addr(2), 5_000)];
        r.start(addr(1), 8, 5_000);
        assert_eq!(r.answer(addr(1), 8), Answer::Valid);
        assert_eq!(r.silent, [(addr(2), 5_000)]);
    }

    /// A worker repeats an address ever more rarely, and others keep their
    /// turn.
    #[test]
    fn a_worker_repeats_an_address_ever_more_rarely() {
        let mut r = RoamState::default();
        let told: Vec<u64> = (0..90_000).filter(|&t| r.tell(addr(1), t)).collect();
        let gaps: Vec<u64> = told.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..4], [50, 100, 200, 400]);
        assert_eq!(gaps[8..], [12_800, 15_000, 15_000, 15_000, 15_000]);

        assert!(r.tell(addr(2), 90_000));
        assert!(!r.tell(addr(3), 90_049));
        assert!(r.tell(addr(3), 90_050));
        for (p, t) in (10..200).zip((100_000..).step_by(50)) {
            assert!(r.tell(addr(p), t));
        }
        assert_eq!(r.told.len(), MAX_TOLD);
    }
}
