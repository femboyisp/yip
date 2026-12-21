//! Spacing for the copies of one-symbol objects (#522).
//!
//! A one-symbol object can only be protected by sending it again. Sent right
//! behind the packet, the copy shares its fate under burst loss: a run of
//! losses takes both. Measured locally with one copy per packet, UDP at
//! 20 Mbit/s and 62 ms: 5% random loss left 0.21-0.30% of packets lost
//! (about p², as it should), but 5% Gilbert-Elliott loss in runs of 4 left
//! 3.5-4.0% (about p × 0.75, the chance the next packet is lost too). Batching
//! copies behind their batch (#524) spaces them only as far as the batch is
//! long, and a slow flow sends batches of one packet.
//!
//! The copy line holds each copy until [`CopyLine::depth`] more objects have
//! gone to the peer, or [`COPY_GAP_MS`] has passed, whichever comes first. The
//! depth follows the loss runs the peer reports: four times their mean length,
//! within [`MIN_DEPTH`]..=[`MAX_DEPTH`].
//!
//! Pure logic; the data plane builds and sends the copies.

use std::collections::VecDeque;

/// Longest a copy waits for later traffic, per copy of the object: the
/// second copy waits twice as long. Below the receiver's base reordering
/// grace (5 ms), so a copy filling a gap does not read as a loss to it.
pub const COPY_GAP_MS: u64 = 4;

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

/// Copies waiting to be sent, in order of the objects sent between.
#[derive(Debug, Clone)]
pub struct CopyLine {
    pending: VecDeque<PendingCopy>,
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
            pending: VecDeque::new(),
            sent: 0,
            burst_run: 1.0,
        }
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
    /// `k * COPY_GAP_MS` from now, whichever comes first. Returns a copy
    /// pushed out by [`MAX_PENDING`], which the caller sends at once.
    pub fn schedule(
        &mut self,
        counter: u64,
        copies: u32,
        retransmit: bool,
        now_ms: u64,
    ) -> Option<PendingCopy> {
        let depth = self.depth();
        let mut overflow = None;
        for k in 1..=copies {
            let copy = PendingCopy {
                counter,
                index: k,
                retransmit,
                due_seq: self.sent.saturating_add(depth.saturating_mul(u64::from(k))),
                due_ms: now_ms.saturating_add(COPY_GAP_MS.saturating_mul(u64::from(k))),
            };
            // Mostly an append: later copies are due later.
            let at = self.pending.partition_point(|p| p.due_seq <= copy.due_seq);
            self.pending.insert(at, copy);
            if self.pending.len() > MAX_PENDING {
                overflow = self.pending.pop_front().or(overflow);
            }
        }
        overflow
    }

    /// The next copy due at `now_ms`, if any.
    pub fn pop_due(&mut self, now_ms: u64) -> Option<PendingCopy> {
        let front = self.pending.front()?;
        if front.due_seq <= self.sent || front.due_ms <= now_ms {
            self.pending.pop_front()
        } else {
            None
        }
    }

    /// Whether a copy of `counter` is still waiting to go out.
    pub fn is_pending(&self, counter: u64) -> bool {
        self.pending.iter().any(|p| p.counter == counter)
    }

    /// When the earliest copy falls due on time alone.
    pub fn next_due_ms(&self) -> Option<u64> {
        self.pending.iter().map(|p| p.due_ms).min()
    }

    /// Copies waiting.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Forget every copy owed (the session they belong to is gone).
    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Fold in a loss report's missing counters: runs of counters `stride`
    /// apart are one burst. Counters may come in any order.
    pub fn observe_missing(&mut self, missing: &[u64], stride: u64) {
        if missing.is_empty() {
            return;
        }
        let stride = stride.max(1);
        let mut sorted = missing.to_vec();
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
        assert!(line.schedule(7, 1, false, 0).is_none());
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

    #[test]
    fn a_copy_goes_after_the_gap_when_nothing_else_is_sent() {
        let mut line = CopyLine::new();
        line.schedule(1, 1, true, 100);
        assert_eq!(line.next_due_ms(), Some(100 + COPY_GAP_MS));
        assert_eq!(line.pop_due(100 + COPY_GAP_MS - 1), None);
        let c = line.pop_due(100 + COPY_GAP_MS).expect("due on time");
        assert!(c.retransmit);
        assert_eq!(line.next_due_ms(), None);
    }

    #[test]
    fn second_copies_are_spaced_from_the_first() {
        let mut line = CopyLine::new();
        line.schedule(1, 2, false, 0);
        assert_eq!(line.len(), 2);
        assert_eq!(line.next_due_ms(), Some(COPY_GAP_MS));
        line.on_sent(MIN_DEPTH);
        assert_eq!(line.pop_due(0).map(|c| c.index), Some(1));
        assert_eq!(line.pop_due(0), None, "the second waits another depth");
        line.on_sent(MIN_DEPTH);
        assert_eq!(line.pop_due(0).map(|c| c.index), Some(2));
        // On time alone, the second waits twice the gap.
        line.schedule(2, 2, false, 0);
        assert_eq!(line.pop_due(COPY_GAP_MS).map(|c| c.index), Some(1));
        assert_eq!(line.pop_due(2 * COPY_GAP_MS - 1), None);
        assert_eq!(line.pop_due(2 * COPY_GAP_MS).map(|c| c.index), Some(2));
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
            line.observe_missing(&[10, 20, 30], 1);
        }
        assert!((line.burst_run() - 1.0).abs() < 1e-9);
        assert_eq!(line.depth(), MIN_DEPTH);
        // Runs of 8 (with stride 2, as on a two-shard session).
        let run: Vec<u64> = (0..8).map(|i| 100 + 2 * i).collect();
        for _ in 0..200 {
            line.observe_missing(&run, 2);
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
            line.observe_missing(&long, 1);
        }
        assert_eq!(line.depth(), MAX_DEPTH);
        // An empty report says nothing.
        let before = line.burst_run();
        line.observe_missing(&[], 1);
        assert!((line.burst_run() - before).abs() < f64::EPSILON);
    }

    #[test]
    fn one_report_moves_the_run_estimate_by_its_gain() {
        let mut line = CopyLine::new();
        // Unsorted, with a duplicate: one run of 4 and one of 1.
        line.observe_missing(&[13, 10, 12, 11, 11, 40], 1);
        let want = 1.0 + RUN_GAIN * (2.5 - 1.0);
        assert!(
            (line.burst_run() - want).abs() < 1e-12,
            "{}",
            line.burst_run()
        );
        // Stride 0 is treated as 1.
        let mut s0 = CopyLine::new();
        s0.observe_missing(&[1, 2], 0);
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
            assert!(line.schedule(c, 1, false, 0).is_none());
        }
        let out = line.schedule(99_999, 1, false, 0).expect("overflow");
        assert_eq!(out.counter, 0);
        assert_eq!(line.len(), MAX_PENDING);
        line.clear();
        assert!(line.is_empty());
        assert_eq!(line.next_due_ms(), None);
    }
}
