//! Spacing for the copies of one-symbol objects (#522).
//!
//! A one-symbol object can only be protected by sending it again. Sent right
//! behind the packet, the copy shares its fate under burst loss: a run of
//! losses takes both. Under random loss at rate p a packet and its copy are
//! both lost with probability p²; under Gilbert-Elliott loss in runs of 4 the
//! next packet is lost too three times in four, so a copy right behind its
//! packet leaves about p × 0.75. Batching
//! copies behind their batch (#524) spaces them only as far as the batch is
//! long, and a slow flow sends batches of one packet.
//!
//! The copy line holds each copy until [`CopyLine::depth`] more objects have
//! gone to the peer (`k` depths for the `k`-th copy), or [`COPY_GAP_MS`] has
//! passed, whichever comes first. The depth follows the loss runs the peer
//! reports: four times their mean length, within [`MIN_DEPTH`]..=[`MAX_DEPTH`].
//!
//! Pure logic; the data plane builds and sends the copies.

use std::collections::{BTreeSet, HashMap};

/// Longest any copy waits for later traffic. Timed to land inside the
/// receiver's 5 ms reordering grace, so a gap a copy fills is not NACKed
/// first; under load a copy may land later, even past 80% of the grace, and
/// that never widens it, since the receiver reads a copy as a repair, not a
/// packet overtaken (`LossDetector::on_seen_repair`, #522). The copies
/// of one object share this window: of `n` copies, the `k`-th waits
/// `ceil(k * COPY_GAP_MS / n)` ms, so a second copy does not leave in the
/// same instant as the first, where one loss burst would take both.
pub const COPY_GAP_MS: u64 = 2;

/// Objects between a packet and its first copy, at least. Gilbert-Elliott
/// loss with mean runs of 4 leaves the packet 16 later lost with the first
/// with probability 0.75^16 ≈ 1%, so the two fail nearly independently.
pub const MIN_DEPTH: u64 = 16;

/// Objects between a packet and its first copy, at most.
pub const MAX_DEPTH: u64 = 128;

/// Copies held at most; past it the oldest goes out at once.
pub const MAX_PENDING: usize = 4_096;

/// Weight of each report's mean loss run in [`CopyLine::burst_run`].
const RUN_GAIN: f64 = 0.125;

/// How long the `k`-th of `copies` copies waits on time alone, at least:
/// the copies spread over [`COPY_GAP_MS`], the last at its end.
pub fn copy_wait_ms(k: u32, copies: u32) -> u64 {
    (COPY_GAP_MS * u64::from(k)).div_ceil(u64::from(copies.max(1)))
}

/// When, on the millisecond clock, the `k`-th of `copies` copies of a packet
/// sent at `now_ms` falls due on time alone. `now_ms` floors the real time,
/// which may be up to 1 ms later, so the copy is due a millisecond after its
/// wait: its real wait is then more than [`copy_wait_ms`] and at most 1 ms
/// more, never a copy right behind its packet.
pub fn copy_due_ms(now_ms: u64, k: u32, copies: u32) -> u64 {
    now_ms
        .saturating_add(copy_wait_ms(k, copies))
        .saturating_add(1)
}

/// Longest real time a copy waits on time alone, in µs.
pub const MAX_COPY_WAIT_US: u64 = (COPY_GAP_MS + 1) * 1_000;

/// A copy owed to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCopy {
    /// The object's counter (plain, not the wire counter).
    pub counter: u64,
    /// Which repair symbol this is (1-based).
    pub index: u32,
    /// The copy belongs to an ARQ retransmission rather than to proactive
    /// protection (telemetry only).
    pub retransmit: bool,
    due_seq: u64,
    due_ms: u64,
}

/// Copies waiting to be sent, indexed both by the object count and by the
/// time they fall due, so whichever comes first releases them: a copy that is
/// due on time never waits behind one that is not.
#[derive(Debug, Clone)]
pub struct CopyLine {
    /// Owed copies by insertion id.
    entries: HashMap<u64, PendingCopy>,
    /// `(due_seq, id)` of every owed copy.
    by_seq: BTreeSet<(u64, u64)>,
    /// `(due_ms, id)` of every owed copy.
    by_ms: BTreeSet<(u64, u64)>,
    /// Owed copies per counter, and how many of them are retransmissions,
    /// for [`CopyLine::is_pending`] and [`CopyLine::is_retransmit_pending`].
    per_counter: HashMap<u64, (u32, u32)>,
    /// Next insertion id.
    next_id: u64,
    /// Objects sent to the peer so far.
    sent: u64,
    /// Mean length of the peer's reported loss runs, in counters, smoothed.
    burst_run: f64,
}

impl Default for CopyLine {
    fn default() -> Self {
        Self::new()
    }
}

impl CopyLine {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_seq: BTreeSet::new(),
            by_ms: BTreeSet::new(),
            per_counter: HashMap::new(),
            next_id: 0,
            sent: 0,
            burst_run: 1.0,
        }
    }

    /// Take over from the line of an epoch a rekey supersedes: the path's
    /// loss runs carry over; its owed copies, sealed under the old keys,
    /// stay behind and are dropped.
    pub fn adopt_from(&mut self, old: &mut Self) {
        self.burst_run = old.burst_run;
        old.clear();
    }

    /// A new path has no measured bursts. Leave already scheduled copies alone.
    pub fn reset_loss_runs(&mut self) {
        self.burst_run = 1.0;
    }

    /// Count `n` more objects sent to the peer.
    pub fn on_sent(&mut self, n: u64) {
        self.sent = self.sent.saturating_add(n);
    }

    /// Objects between a packet and its first copy.
    pub fn depth(&self) -> u64 {
        let want = (4.0 * self.burst_run).round();
        if want >= MAX_DEPTH as f64 {
            MAX_DEPTH
        } else if want <= MIN_DEPTH as f64 {
            MIN_DEPTH
        } else {
            // In range, so the cast is exact.
            want as u64
        }
    }

    /// Smoothed mean length of the loss runs the peer reported.
    pub fn burst_run(&self) -> f64 {
        self.burst_run
    }

    /// Owe `copies` copies of `counter`, the k-th due `k * depth` objects or
    /// at [`copy_due_ms`], whichever comes first. Returns the copies
    /// pushed out by [`MAX_PENDING`], which the caller sends at once.
    pub fn schedule(
        &mut self,
        counter: u64,
        copies: u32,
        retransmit: bool,
        now_ms: u64,
    ) -> Vec<PendingCopy> {
        let depth = self.depth();
        let mut overflow = Vec::new();
        for k in 1..=copies {
            let copy = PendingCopy {
                counter,
                index: k,
                retransmit,
                due_seq: self.sent.saturating_add(depth.saturating_mul(u64::from(k))),
                due_ms: copy_due_ms(now_ms, k, copies),
            };
            let id = self.next_id;
            self.next_id += 1;
            self.by_seq.insert((copy.due_seq, id));
            self.by_ms.insert((copy.due_ms, id));
            let owed = self.per_counter.entry(counter).or_insert((0, 0));
            owed.0 += 1;
            owed.1 += u32::from(retransmit);
            self.entries.insert(id, copy);
            if self.entries.len() > MAX_PENDING {
                let oldest = self.by_seq.first().map(|&(_, id)| id);
                overflow.extend(oldest.and_then(|id| self.remove(id)));
            }
        }
        overflow
    }

    /// Take copy `id` off the line.
    fn remove(&mut self, id: u64) -> Option<PendingCopy> {
        let copy = self.entries.remove(&id)?;
        self.by_seq.remove(&(copy.due_seq, id));
        self.by_ms.remove(&(copy.due_ms, id));
        if let Some(owed) = self.per_counter.get_mut(&copy.counter) {
            owed.0 -= 1;
            owed.1 -= u32::from(copy.retransmit);
            if owed.0 == 0 {
                self.per_counter.remove(&copy.counter);
            }
        }
        Some(copy)
    }

    /// A copy due at `now_ms` (enough objects sent since, or its time
    /// passed), if any: those due by count first, in the order they fell due.
    pub fn pop_due(&mut self, now_ms: u64) -> Option<PendingCopy> {
        let by_count = self
            .by_seq
            .first()
            .filter(|&&(seq, _)| seq <= self.sent)
            .map(|&(_, id)| id);
        let id = by_count.or_else(|| {
            self.by_ms
                .first()
                .filter(|&&(ms, _)| ms <= now_ms)
                .map(|&(_, id)| id)
        })?;
        self.remove(id)
    }

    /// Whether a copy of `counter` is still waiting to go out.
    pub fn is_pending(&self, counter: u64) -> bool {
        self.per_counter.contains_key(&counter)
    }

    /// Whether a copy of `counter` waiting to go out belongs to an ARQ
    /// retransmission (#570: always a plain copy, never an RLNC repair).
    pub fn is_retransmit_pending(&self, counter: u64) -> bool {
        self.per_counter
            .get(&counter)
            .is_some_and(|&(_, retx)| retx > 0)
    }

    /// When the earliest copy falls due on time alone: whatever [`Self::pop_due`]
    /// would not release before then waits for more objects or for this.
    pub fn next_due_ms(&self) -> Option<u64> {
        self.by_ms.first().map(|&(ms, _)| ms)
    }

    /// Copies waiting.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Forget every copy owed (the session they belong to is gone).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.by_seq.clear();
        self.by_ms.clear();
        self.per_counter.clear();
    }

    /// Fold in a loss report's missing counters: runs of counters `stride`
    /// apart are one burst. Counters may come in any order and may
    /// include earlier objects that predate the current path.
    pub fn observe_missing(&mut self, missing: &[u64], stride: u64, path_start: u64) {
        let mut sorted = missing.to_vec();
        sorted.retain(|&c| c >= path_start);
        if sorted.is_empty() {
            return;
        }
        let stride = stride.max(1);
        sorted.sort_unstable();
        sorted.dedup();
        let runs = 1 + sorted
            .windows(2)
            .filter(|w| w[1].wrapping_sub(w[0]) != stride)
            .count();
        let mean = sorted.len() as f64 / runs as f64;
        self.burst_run += RUN_GAIN * (mean - self.burst_run);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_waits_for_depth_objects_then_goes() {
        let mut line = CopyLine::new();
        assert_eq!(line.depth(), MIN_DEPTH);
        assert!(line.is_empty());
        assert!(line.schedule(7, 1, false, 0).is_empty());
        assert!(!line.is_empty());
        assert!(line.is_pending(7));
        assert!(!line.is_pending(8));
        line.on_sent(MIN_DEPTH - 1);
        assert_eq!(line.pop_due(0), None, "one object short");
        line.on_sent(1);
        let c = line.pop_due(0).expect("due");
        assert_eq!((c.counter, c.index, c.retransmit), (7, 1, false));
        assert!(line.is_empty());
        assert!(!line.is_pending(7));
    }

    /// #570: which pending copies are retransmissions, as they come and go.
    #[test]
    fn a_pending_retransmission_copy_is_told_apart() {
        let mut line = CopyLine::new();
        let _ = line.schedule(7, 1, false, 0);
        assert!(line.is_pending(7) && !line.is_retransmit_pending(7));
        let _ = line.schedule(7, 2, true, 0);
        assert!(line.is_retransmit_pending(7));
        assert!(!line.is_retransmit_pending(8));
        // The proactive copy goes first (due at depth), the two
        // retransmission copies after it.
        line.on_sent(MIN_DEPTH);
        assert!(!line.pop_due(0).expect("due").retransmit);
        assert!(line.is_retransmit_pending(7));
        let late = copy_due_ms(0, 2, 2);
        assert!(line.pop_due(late).expect("due").retransmit);
        assert!(line.is_retransmit_pending(7), "one still owed");
        assert!(line.pop_due(late).expect("due").retransmit);
        assert!(!line.is_pending(7) && !line.is_retransmit_pending(7));
    }

    #[test]
    fn retransmit_count_clears_while_a_proactive_copy_is_still_pending() {
        let mut line = CopyLine::new();
        line.schedule(7, 1, true, 0);
        line.schedule(7, 1, false, 1);
        assert!(line.is_retransmit_pending(7));
        assert!(line.pop_due(copy_due_ms(0, 1, 1)).unwrap().retransmit);
        assert!(line.is_pending(7));
        assert!(!line.is_retransmit_pending(7));
    }

    #[test]
    fn a_copy_goes_after_the_gap_when_nothing_else_is_sent() {
        let mut line = CopyLine::new();
        line.schedule(1, 1, true, 100);
        let due = copy_due_ms(100, 1, 1);
        assert_eq!(due, 100 + COPY_GAP_MS + 1);
        assert_eq!(line.next_due_ms(), Some(due));
        assert_eq!(line.pop_due(due - 1), None);
        let c = line.pop_due(due).expect("due on time");
        assert!(c.retransmit);
        assert_eq!(line.next_due_ms(), None);
    }

    #[test]
    fn second_copies_are_spaced_from_the_first() {
        let mut line = CopyLine::new();
        line.schedule(1, 2, false, 0);
        assert_eq!(line.len(), 2);
        assert_eq!(line.next_due_ms(), Some(copy_due_ms(0, 1, 2)));
        line.on_sent(MIN_DEPTH);
        assert_eq!(line.pop_due(0).map(|c| c.index), Some(1));
        assert_eq!(line.pop_due(0), None, "the second waits another depth");
        line.on_sent(MIN_DEPTH);
        assert_eq!(line.pop_due(0).map(|c| c.index), Some(2));
        // On time alone, at a low packet rate, they leave at different
        // times, both within the gap: one burst does not take both, and
        // both are timed to reach the receiver inside its reordering grace.
        line.schedule(2, 2, false, 0);
        let (first, second) = (copy_due_ms(0, 1, 2), copy_due_ms(0, 2, 2));
        assert_eq!(line.pop_due(first - 1), None);
        assert_eq!(line.pop_due(first).map(|c| c.index), Some(1));
        assert_eq!(
            line.pop_due(first),
            None,
            "the second is not due with the first"
        );
        assert_eq!(line.pop_due(second).map(|c| c.index), Some(2));
        assert!(line.is_empty());
    }

    /// Whatever the sub-millisecond phase of the send, a copy released on
    /// time alone leaves at least its wait and at most 1 ms more after its
    /// packet, in real time, and two copies leave apart.
    #[test]
    fn a_timed_copy_waits_its_real_time_at_any_phase() {
        for phase_us in (0..1_000u64).step_by(7) {
            let sent_us = 50_000 + phase_us;
            let mut line = CopyLine::new();
            line.schedule(1, 2, false, sent_us / 1_000);
            let mut left = Vec::new();
            // A loop that wakes every 100 µs on a floored ms clock.
            let mut t_us = sent_us;
            while left.len() < 2 {
                t_us += 100;
                while let Some(c) = line.pop_due(t_us / 1_000) {
                    left.push((c.index, t_us - sent_us));
                }
            }
            let (first, second) = (left[0].1, left[1].1);
            assert_eq!((left[0].0, left[1].0), (1, 2));
            assert!(first >= 1_000, "copy 1 {first} µs after its packet");
            assert!(second >= 2_000, "copy 2 {second} µs after its packet");
            assert!(second > first, "the copies leave apart");
            // Wakes are 100 µs apart, so a release is up to 100 µs late.
            assert!(second <= MAX_COPY_WAIT_US + 100, "copy 2 {second} µs");
        }
    }

    #[test]
    fn copies_spread_over_the_gap() {
        assert_eq!(copy_wait_ms(1, 1), COPY_GAP_MS, "one copy: as late as safe");
        assert_eq!(copy_wait_ms(1, 2), 1);
        assert_eq!(copy_wait_ms(2, 2), COPY_GAP_MS);
        assert_eq!(copy_wait_ms(1, 0), COPY_GAP_MS);
        for n in 1..=4 {
            for k in 1..=n {
                assert!(copy_wait_ms(k, n) <= COPY_GAP_MS);
                assert!(k == 1 || copy_wait_ms(k, n) >= copy_wait_ms(k - 1, n));
            }
        }
    }

    #[test]
    fn copies_leave_in_the_order_they_fall_due() {
        let mut line = CopyLine::new();
        line.schedule(1, 2, false, 0); // due at 16 and 32 objects
        line.on_sent(4);
        line.schedule(2, 1, false, 0); // due at 20
        line.on_sent(16);
        assert_eq!(line.pop_due(0).map(|c| (c.counter, c.index)), Some((1, 1)));
        assert_eq!(line.pop_due(0).map(|c| (c.counter, c.index)), Some((2, 1)));
        assert_eq!(line.pop_due(0), None);
        line.on_sent(12);
        assert_eq!(line.pop_due(0).map(|c| (c.counter, c.index)), Some((1, 2)));
    }

    #[test]
    fn depth_follows_reported_loss_runs() {
        let mut line = CopyLine::new();
        // Isolated losses: the floor.
        for _ in 0..100 {
            line.observe_missing(&[10, 20, 30], 1, 0);
        }
        assert!((line.burst_run() - 1.0).abs() < 1e-9);
        assert_eq!(line.depth(), MIN_DEPTH);
        // Runs of 8 (with stride 2, as on a two-shard session).
        let run: Vec<u64> = (0..8).map(|i| 100 + 2 * i).collect();
        for _ in 0..200 {
            line.observe_missing(&run, 2, 0);
        }
        assert!(
            (line.burst_run() - 8.0).abs() < 1e-3,
            "{}",
            line.burst_run()
        );
        assert_eq!(line.depth(), 32);
        // Very long runs are capped.
        let long: Vec<u64> = (0..64).collect();
        for _ in 0..200 {
            line.observe_missing(&long, 1, 0);
        }
        assert_eq!(line.depth(), MAX_DEPTH);
        // An empty report says nothing.
        let before = line.burst_run();
        line.observe_missing(&[], 1, 0);
        assert!((line.burst_run() - before).abs() < f64::EPSILON);
    }

    #[test]
    fn one_report_moves_the_run_estimate_by_its_gain() {
        let mut line = CopyLine::new();
        // Unsorted, with a duplicate: one run of 4 and one of 1.
        line.observe_missing(&[13, 10, 12, 11, 11, 40], 1, 0);
        let want = 1.0 + RUN_GAIN * (2.5 - 1.0);
        assert!(
            (line.burst_run() - want).abs() < 1e-12,
            "{}",
            line.burst_run()
        );
        // Stride 0 is treated as 1.
        let mut s0 = CopyLine::new();
        s0.observe_missing(&[1, 2], 0, 0);
        assert!((s0.burst_run() - (1.0 + RUN_GAIN)).abs() < 1e-12);
    }

    #[test]
    fn depth_rounds_and_clamps() {
        let mut line = CopyLine::new();
        line.burst_run = 4.0;
        assert_eq!(line.depth(), 16);
        line.burst_run = 5.0;
        assert_eq!(line.depth(), 20);
        line.burst_run = 5.1;
        assert_eq!(line.depth(), 20, "rounds to nearest");
        line.burst_run = 5.2;
        assert_eq!(line.depth(), 21);
        line.burst_run = 32.0;
        assert_eq!(line.depth(), MAX_DEPTH);
        line.burst_run = 31.9;
        assert_eq!(line.depth(), MAX_DEPTH, "127.6 rounds to 128");
        line.burst_run = 31.8;
        assert_eq!(line.depth(), 127);
    }

    #[test]
    fn overflow_sends_the_oldest_at_once_and_clear_forgets() {
        let mut line = CopyLine::new();
        for c in 0..MAX_PENDING as u64 {
            assert!(line.schedule(c, 1, false, 0).is_empty());
        }
        let out = line.schedule(99_999, 1, false, 0);
        assert_eq!(out.len(), 1, "overflow");
        assert_eq!(out[0].counter, 0);
        assert_eq!(line.len(), MAX_PENDING);
        line.clear();
        assert!(line.is_empty());
        assert_eq!(line.next_due_ms(), None);
    }

    /// A copy due on time is released even when the copy first by count is
    /// not due: no copy waits behind another, and an empty `pop_due` means
    /// the next deadline is still ahead (the event loop does not spin).
    #[test]
    fn a_copy_due_on_time_never_waits_behind_one_that_is_not() {
        let one = copy_due_ms(0, 1, 1);
        let mut line = CopyLine::new();
        // Counter 1's copy: due at 128 objects or `one` ms.
        line.burst_run = 32.0;
        line.schedule(1, 1, false, 0);
        // Counter 2's: due at 16 objects (first by count) or 10 + `one` ms.
        line.burst_run = 1.0;
        line.schedule(2, 1, false, 10);
        let c = line.pop_due(one).expect("due on time");
        assert_eq!(c.counter, 1);
        assert_eq!(line.pop_due(one), None);
        let next = line.next_due_ms().expect("one owed");
        assert!(next > one, "nothing poppable: the deadline is ahead");
        assert_eq!(next, 10 + one);
        // A shrinking depth makes later copies due first by count.
        line.burst_run = 32.0;
        line.schedule(3, 1, false, 11);
        line.burst_run = 1.0;
        line.schedule(4, 1, false, 11);
        line.on_sent(16);
        assert_eq!(line.pop_due(11).map(|c| c.counter), Some(2), "16 <= 16");
        assert_eq!(
            line.pop_due(11).map(|c| c.counter),
            Some(4),
            "also 16 <= 16"
        );
        assert_eq!(line.pop_due(11), None);
        assert!(line.is_pending(3) && !line.is_pending(4));
    }

    /// Both copies of an object pushed out of a full line go out at once.
    #[test]
    fn overflow_returns_every_copy_pushed_out() {
        let mut line = CopyLine::new();
        for c in 0..MAX_PENDING as u64 {
            assert!(line.schedule(c, 1, false, 0).is_empty());
        }
        let out = line.schedule(99_999, 2, false, 0);
        let counters: Vec<u64> = out.iter().map(|c| c.counter).collect();
        assert_eq!(counters, vec![0, 1]);
        assert_eq!(line.len(), MAX_PENDING);
        assert!(!line.is_pending(0) && !line.is_pending(1));
        assert!(line.is_pending(99_999));
    }

    #[test]
    fn pending_counts_each_copy_of_a_counter() {
        let mut line = CopyLine::new();
        line.schedule(5, 2, false, 0);
        assert!(line.is_pending(5));
        assert!(line.pop_due(copy_due_ms(0, 1, 2)).is_some());
        assert!(line.is_pending(5), "the second copy is still owed");
        assert!(line.pop_due(copy_due_ms(0, 2, 2)).is_some());
        assert!(!line.is_pending(5));
    }

    #[test]
    fn a_rekey_carries_the_loss_runs_and_drops_the_old_copies() {
        let mut old = CopyLine::new();
        old.burst_run = 6.0;
        old.schedule(1, 1, false, 0);
        let mut new = CopyLine::new();
        new.adopt_from(&mut old);
        assert!((new.burst_run() - 6.0).abs() < f64::EPSILON);
        assert_eq!(new.depth(), 24);
        assert!(old.is_empty() && !old.is_pending(1));
        assert!(new.is_empty());
    }
}
