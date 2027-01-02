//! Receiver-side loss detector.
//!
//! Turns a stream of seen/delivered packet counters into a [`LossReport`].
//! No I/O; pure logic.
//!
//! # Multi-Symbol Partial-Receive Tracking
//!
//! Multi-symbol FEC objects (where an object is split across multiple symbols)
//! can experience partial reception:
//! - When symbol 0 arrives but symbol 1 is lost, the counter remains in `pending`
//!   awaiting delivery until `grace_ms` expires, where [`report`](LossDetector::report)
//!   promotes it to `missing` and marks it in `resolved_set`.
//! - When repair symbols arrive and decode, [`on_delivered`](LossDetector::on_delivered)
//!   consumes the object, removing the counter from `pending` and marking it resolved
//!   so it is never reported missing.
//!
//! # Extreme Reordering Invariant
//!
//! The receiver bounds both its pending set and its out-of-order `resolved_set` to
//! `window` elements:
//! - If extreme reordering (> `window` packets) causes eviction from `resolved_set`
//!   above the watermark, any late duplicate arriving generates a benign spurious
//!   NACK that the sender's bounded `RetxBuffer` / TTL drops with zero side effects.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::{LossReport, MAX_NACK};

/// Times one counter is reported missing before it is given up on: four rounds,
/// each reported twice.
pub const MAX_NACKS_PER_COUNTER: u8 = 8;

/// Delay between the two reports of a round. A repair cannot have arrived yet
/// on a long path; the second covers the first being lost.
const QUICK_REPEAT_MS: u64 = 10;

/// Reported counters remembered for repeating, oldest dropped first. Bounds the
/// per-report scan when more is lost than can be repaired.
const MAX_NACKED: usize = 4_096;

/// With several shards, how long after its last data packet a stream still counts
/// as arriving at this one.
const DATA_RECENT_MS: u64 = 1_000;

/// How long the reordering grace holds without a sign of reordering before it
/// shrinks by an eighth of its excess over the base grace.
const REORDER_DECAY_MS: u64 = 1_000;

/// Ceiling on the reordering grace, whatever the round trip.
const MAX_REORDER_GRACE_MS: u64 = 100;

/// A gap filled after this share of the grace (percent) widens it.
const WIDEN_AT_FRACTION_PCT: u64 = 80;

/// A counter already reported missing, awaiting repair.
#[derive(Debug, Clone, Copy)]
struct Nacked {
    /// Times reported so far.
    count: u8,
    /// Most recent report, including a delayed repeat.
    last_ms: u64,
    /// When to report it again.
    next_ms: u64,
    /// When the counter was first seen or implied missing.
    opened_ms: u64,
    /// When it was first reported.
    reported_ms: u64,
}

impl Nacked {
    fn retry_at(&self, interval_ms: u64) -> u64 {
        let quick = QUICK_REPEAT_MS.min(interval_ms);
        let wait = if self.count % 2 == 1 {
            quick
        } else {
            interval_ms.saturating_sub(quick)
        };
        self.last_ms.saturating_add(wait.max(1))
    }
}

/// Receiver-side loss detector.
///
/// Call [`on_seen`](Self::on_seen) for every received sealed packet, and
/// [`on_delivered`](Self::on_delivered) when an object fully decodes (or when
/// a control packet is authenticated, treating it as immediately resolved).
/// Call [`report`](Self::report) periodically to obtain a [`LossReport`].
///
/// # Unified pending model
///
/// The detector maintains a *pending* set: every counter that has been seen or
/// implied but not yet delivered accumulates here with its first-seen timestamp.
///
/// When `on_seen(c, now_ms)` is called:
/// - If `c` is already resolved (delivered or previously reported missing) it is
///   silently ignored, preventing late duplicate symbols from re-opening a
///   resolved entry.
/// - If `c > high_counter + 1`, every counter in the gap
///   `(high_counter, c)` is inserted into the pending set as *implied-pending*
///   (if not already present and not already resolved).
/// - `c` itself is also inserted into the pending set as *seen-awaiting-delivery*
///   (if not already present).  Repeated calls for the same in-flight counter
///   are idempotent — the first-seen timestamp is preserved.
///
/// When `on_delivered(c)` is called, `c` is removed from the pending set and
/// marked as resolved so it is never re-added.
///
/// `report(now_ms)` promotes all pending entries older than `grace_ms` and
/// still undelivered into the `missing` list of the returned [`LossReport`].
/// Those counters are then marked resolved and removed from the pending set.
///
/// This correctly reports:
/// - Fully-absent counters (true sequence gaps — no symbol ever arrived).
/// - Multi-symbol FEC objects that received ≥1 symbol but never decoded
///   (seen but undelivered after the grace window). For example, when symbol 0 arrives
///   but symbol 1 is lost, the counter remains in `pending` awaiting delivery until
///   `grace_ms` expires, where `report()` promotes it to `missing` and marks it in
///   `resolved_set`. When repair symbols arrive and decode, `on_delivered` consumes the
///   object.
/// - Single-symbol / zero-repair objects (a loss is always a full gap).
///
/// Counters that arrive and are delivered within the grace window are silently
/// discarded, so transient reordering is not falsely reported.
///
/// # Resolved-counter tracking (bounded)
///
/// To prevent late duplicates from re-opening a resolved counter, the detector
/// tracks a monotone *resolved low-watermark* (`resolved_below`) plus a bounded
/// set of out-of-order resolved counters (`resolved_set`).  A counter `c` is
/// considered resolved if `c < resolved_below` or `resolved_set.contains(&c)`.
///
/// `resolved_set` is bounded to `window` entries.  When `on_delivered(c)` or a
/// `report` promotion marks a counter as resolved, the watermark is advanced as
/// far as possible (consuming any consecutive prefix of `resolved_set`) so that
/// `resolved_set` stays small even under sequential delivery.
///
/// **Reordering Invariant**: If extreme reordering (> `window` packets) causes eviction
/// from `resolved_set` above the watermark, any late duplicate arriving generates a
/// benign spurious NACK that the sender's bounded `RetxBuffer` / TTL drops with zero
/// side effects.
///
/// # Pending-set bound
///
/// The pending set is also bounded to `window` entries; when it would exceed
/// that size the smallest (oldest-sequence) entries are evicted.
/// # Retry
///
/// A report or the repair it asks for can itself be lost. With
/// [`LossDetector::set_retry_ms`] a reported counter is listed again until it is
/// delivered or has been listed [`MAX_NACKS_PER_COUNTER`] times. Each round lists
/// it twice in quick succession, to survive a lost report; rounds are spaced by
/// the retry interval.
///
/// # Adaptive reordering grace
///
/// The grace given to `new` is a floor; the detector widens it to cover the
/// reordering it observes (RACK's reordering window, RFC 8985 §6.2, measured at
/// the receiver). Spurious NACKs cost a whole retransmission each, which on a
/// rate-limited path takes the place of new data. Two signs widen it:
///
/// - A gap filled late in the grace, after at least
///   [`WIDEN_AT_FRACTION_PCT`] of it: reordering is reaching the limit.
/// - With retries on and the path's minimum round trip known
///   ([`LossDetector::set_round_trip`]), a reported counter whose packet
///   arrives sooner than half that after the report. No repair could be back
///   yet, so the packet was reordered and its NACK was spurious.
///
/// Either way the grace grows to a quarter more than the packet was overtaken
/// by, up to the smoothed round trip (RACK's bound) and never past
/// [`MAX_REORDER_GRACE_MS`]. Not the minimum: jitter wide enough to reorder
/// also drags the minimum far below the typical round trip. While the smoothed
/// round trip is unknown the grace stays at its base. Without either sign it
/// shrinks back by an eighth of its excess every [`REORDER_DECAY_MS`], steps
/// missed while no report ran included.
///
/// The grace jumps to the observed displacement rather than creeping up to
/// it: under heavy jitter the minimum round trip is a few ms, so a step sized
/// from it would take hundreds of events to cover a 40 ms displacement, and
/// every one of them is a spurious retransmission. The cost is the worst case
/// an on-path party can cause by holding back one packet per decay interval:
/// the grace pinned at `min(srtt, 100 ms)`, so real losses are NACKed that
/// much later (and the repair hold, which includes the excess, grows to
/// match). It cannot push the grace past one smoothed round trip, and it
/// could delay or drop the traffic outright anyway.
#[derive(Debug, Clone)]
struct StreamState {
    high_counter: u64,
    seen_any: bool,
    resolved_below: u64,
    /// When a data packet of this stream was last seen here.
    last_data_ms: Option<u64>,
}

impl StreamState {
    fn new(start: u64) -> Self {
        Self {
            high_counter: 0,
            seen_any: false,
            resolved_below: start,
            last_data_ms: None,
        }
    }
}

pub struct LossDetector {
    /// Base grace period in milliseconds before a pending entry is promoted to
    /// missing; the floor of `reorder_ms`.
    base_grace_ms: u64,
    /// Grace period in force: `base_grace_ms`, widened by observed reordering.
    reorder_ms: u64,
    /// When `reorder_ms` next shrinks if no reordering is seen before then.
    reorder_decay_at_ms: u64,
    /// Smallest recent round trip of the path, if known.
    min_rtt_ms: Option<u64>,
    /// Smoothed round trip of the path, if known.
    srtt_ms: Option<u64>,
    /// Maximum number of entries to keep in the pending set and in the resolved set.
    window: usize,
    /// Nonce stride increment for multi-shard streams.
    stride: u64,
    /// Per-stride stream state tracking high counters and resolved watermarks.
    streams: Vec<StreamState>,
    /// The stream whose high counter advanced last.
    latest_stream: usize,
    /// Pending counters: counter → timestamp when first seen/implied.
    pub(crate) pending: BTreeMap<u64, u64>,
    /// Objects delivered since the last `report` call.
    delivered: u32,
    /// All counters strictly below this value are considered resolved.
    pub(crate) resolved_below: u64,
    /// Out-of-order resolved counters at or above `resolved_below`.
    /// Bounded to `window` entries.
    pub(crate) resolved_set: BTreeMap<u64, ()>,
    /// Interval between repeated NACKs; 0 reports each counter only once.
    retry_ms: u64,
    /// Reported counters that may be reported again. Bounded to `window`.
    nacked: BTreeMap<u64, Nacked>,
    /// Earliest `next_ms` in `nacked`.
    next_retry_ms: u64,
    /// No pending entry was opened before this, if any is pending. Lets
    /// [`Self::has_expired_pending`], which runs per packet, skip scanning a
    /// pending set that a wide grace keeps full.
    earliest_pending_ms: Option<u64>,
    /// Pending counters implied by a later counter and not seen themselves.
    /// Only these, when they turn up, are a gap being filled; a pending
    /// counter seen before may get more symbols of its object at any time.
    implied: BTreeSet<u64>,
}

impl LossDetector {
    /// Create a new detector.
    ///
    /// - `grace_ms`: least reordering window; pending entries younger than the
    ///   window are not yet declared missing. The window widens from here with
    ///   the reordering observed (see "Adaptive reordering grace" above).
    /// - `window`: maximum number of entries in the pending set and the
    ///   resolved set.
    pub fn new(grace_ms: u64, window: usize) -> Self {
        Self {
            base_grace_ms: grace_ms,
            reorder_ms: grace_ms,
            reorder_decay_at_ms: 0,
            min_rtt_ms: None,
            srtt_ms: None,
            window,
            stride: 1,
            streams: vec![StreamState::new(0)],
            latest_stream: 0,
            pending: BTreeMap::new(),
            delivered: 0,
            resolved_below: 0,
            resolved_set: BTreeMap::new(),
            retry_ms: 0,
            nacked: BTreeMap::new(),
            next_retry_ms: u64::MAX,
            earliest_pending_ms: None,
            implied: BTreeSet::new(),
        }
    }

    /// Set the interval at which an undelivered counter is reported again.
    /// `0` (the default) cancels repeats and reports each new counter once.
    pub fn set_retry_ms(&mut self, retry_ms: u64) {
        let old = std::mem::replace(&mut self.retry_ms, retry_ms);
        if retry_ms == 0 {
            self.nacked.clear();
            self.next_retry_ms = u64::MAX;
        } else if retry_ms.cmp(&old).is_lt() {
            // The first RTT sample can arrive after both opening reports
            // went out. Their old timer can exceed the packet deadline.
            // Advance from the actual last send, never postpone a repeat
            // or reset the number of attempts when estimates fluctuate.
            // A delivered counter can still own the cached minimum.
            self.next_retry_ms = u64::MAX;
            for n in self.nacked.values_mut() {
                n.next_ms = n.next_ms.min(n.retry_at(retry_ms));
                self.next_retry_ms = self.next_retry_ms.min(n.next_ms);
            }
        }
    }

    /// Set the path's round trip, `None` while unknown. The recent minimum
    /// tells a reordered packet from a repair; the smoothed estimate caps the
    /// reordering grace.
    pub fn set_round_trip(&mut self, min_ms: Option<u64>, srtt_ms: Option<u64>) {
        self.min_rtt_ms = min_ms;
        self.srtt_ms = srtt_ms;
    }

    /// The grace in force: the base grace widened by observed reordering.
    pub fn grace_ms(&self) -> u64 {
        self.reorder_ms
    }

    /// How far observed reordering has widened the grace past its base.
    pub fn excess_grace_ms(&self) -> u64 {
        self.reorder_ms - self.base_grace_ms
    }

    /// Forget the path: the grace returns to its base and the round trip to
    /// unknown, so it stays there until the new path's round trip is measured.
    pub fn reset_reorder(&mut self) {
        self.reorder_ms = self.base_grace_ms;
        self.reorder_decay_at_ms = 0;
        self.min_rtt_ms = None;
        self.srtt_ms = None;
    }

    /// Take over the reordering grace and round trip `old` learned on the same
    /// path (a rekey starts a new detector for the new counters).
    pub fn adopt_reorder_from(&mut self, old: &Self) {
        self.reorder_ms = old.reorder_ms.max(self.base_grace_ms);
        self.reorder_decay_at_ms = old.reorder_decay_at_ms;
        self.min_rtt_ms = old.min_rtt_ms;
        self.srtt_ms = old.srtt_ms;
    }

    /// `counter`, already reported missing, has arrived at `now_ms`. If no
    /// repair could have arrived by now, widen the grace to cover how long the
    /// packet was overtaken.
    fn on_reported_arrival(&mut self, counter: u64, now_ms: u64) {
        let Some(rtt) = self.min_rtt_ms else {
            return;
        };
        let Some(n) = self.nacked.get(&counter) else {
            return;
        };
        if now_ms.saturating_sub(n.reported_ms) >= rtt / 2 {
            return;
        }
        let late = now_ms.saturating_sub(n.opened_ms);
        self.widen_reorder(late, now_ms);
    }

    /// A pending `counter` has arrived at `now_ms` behind later ones: if it
    /// came late in the grace, widen the grace. A `repair` filling it says
    /// nothing about reordering.
    fn on_gap_filled(&mut self, counter: u64, now_ms: u64, repair: bool) {
        // A repair leaves the gap open for widening: if it does not complete
        // a multi-symbol object, a source symbol landing late still shows
        // how far originals are overtaken.
        if repair || !self.implied.remove(&counter) {
            return;
        }
        let Some(&opened_ms) = self.pending.get(&counter) else {
            return;
        };
        let late = now_ms.saturating_sub(opened_ms);
        if late.saturating_mul(100) >= self.reorder_ms.saturating_mul(WIDEN_AT_FRACTION_PCT) {
            self.widen_reorder(late, now_ms);
        }
    }

    /// Widen the grace to cover a packet overtaken for `late` ms.
    fn widen_reorder(&mut self, late: u64, now_ms: u64) {
        let cap = self
            .srtt_ms
            .map_or(self.base_grace_ms, |rtt| rtt.min(MAX_REORDER_GRACE_MS))
            .max(self.base_grace_ms);
        let want = late.saturating_add(late / 4).saturating_add(1);
        self.reorder_ms = self.reorder_ms.max(want).min(cap);
        self.reorder_decay_at_ms = now_ms.saturating_add(REORDER_DECAY_MS);
    }

    /// Shrink the grace toward its base by a step per quiet
    /// [`REORDER_DECAY_MS`], counting intervals that passed with no report.
    fn decay_reorder(&mut self, now_ms: u64) {
        if now_ms < self.reorder_decay_at_ms {
            return;
        }
        let steps = (now_ms - self.reorder_decay_at_ms) / REORDER_DECAY_MS + 1;
        self.reorder_decay_at_ms = self
            .reorder_decay_at_ms
            .saturating_add(steps.saturating_mul(REORDER_DECAY_MS));
        for _ in 0..steps {
            let excess = self.reorder_ms - self.base_grace_ms;
            if excess == 0 {
                break;
            }
            self.reorder_ms -= excess.div_ceil(8);
        }
    }

    /// Whether any counter is still awaiting delivery or repair.
    pub fn has_outstanding(&self) -> bool {
        !self.pending.is_empty() || !self.nacked.is_empty()
    }

    /// Reconfigure the expected nonce stride increment for multi-shard streams.
    pub fn set_stride(&mut self, stride: u64) {
        let stride = stride.clamp(1, 64);
        if self.stride != stride {
            self.stride = stride;
            self.streams = (0..stride).map(StreamState::new).collect();
            self.latest_stream = 0;
            self.resolved_below = 0;
        }
    }

    #[inline]
    fn stream_idx(&self, counter: u64) -> usize {
        if self.stride <= 1 {
            0
        } else {
            usize::try_from(counter % self.stride).unwrap_or(0)
        }
    }

    /// Return `true` if `c` is already resolved (delivered or reported missing).
    fn is_resolved(&self, c: u64) -> bool {
        let s = self.stream_idx(c);
        c < self.streams[s].resolved_below || self.resolved_set.contains_key(&c)
    }

    /// Mark `c` as resolved and advance the low-watermark if possible.
    fn mark_resolved(&mut self, c: u64) {
        let s = self.stream_idx(c);
        if c < self.streams[s].resolved_below {
            // Already below the watermark — nothing to do.
            return;
        }
        self.resolved_set.insert(c, ());

        // Advance the watermark over any consecutive prefix for this stream.
        let stride = self.stride;
        while self
            .resolved_set
            .contains_key(&self.streams[s].resolved_below)
        {
            self.resolved_set.remove(&self.streams[s].resolved_below);
            self.streams[s].resolved_below = self.streams[s].resolved_below.saturating_add(stride);
        }
        if s == 0 {
            self.resolved_below = self.streams[0].resolved_below;
        }

        // Bound the resolved set: evict the smallest entries if over capacity.
        // This is safe because entries below `resolved_below` are captured by
        // the watermark; here we evict entries that are above the watermark but
        // old enough that we are unlikely to see late duplicates for them.
        //
        // The `pop_first().is_none()` guard is a hard stop once the map is
        // drained: under correct `>` semantics it never fires (the loop only
        // runs while `len() > window >= 0`, so the map is always non-empty on
        // entry), but it caps the loop to at most `resolved_set.len()`
        // iterations under any other comparison, instead of spinning forever
        // popping an already-empty map.
        while self.resolved_set.len() > self.window {
            if self.resolved_set.pop_first().is_none() {
                break;
            }
        }
    }

    /// Record that a sealed packet with the given `counter` was received at
    /// wall-clock time `now_ms`.
    ///
    /// - If `counter` is already resolved, this call is a no-op (handles late
    ///   duplicate symbols for already-delivered objects).
    /// - `counter` itself is inserted into the pending set (idempotent — the
    ///   first-seen timestamp is preserved).
    /// - If `counter > high_counter + 1`, every counter in the gap
    ///   `(high_counter, counter)` is inserted as implied-pending, up to the
    ///   latest `window` of them.
    pub fn on_seen(&mut self, counter: u64, now_ms: u64) {
        let s = self.stream_idx(counter);
        self.streams[s].last_data_ms = Some(now_ms);
        self.note_seen(counter, now_ms, false);
    }

    /// As [`Self::on_seen`], for a repair symbol (a copy or ARQ parity): a
    /// gap it fills was a loss repaired, not a packet overtaken, so however
    /// late it comes it never widens the reordering grace (#522). The caller
    /// classifies from the authenticated symbol; a sender that marks real
    /// reordering as repair only stops the grace widening for it.
    pub fn on_seen_repair(&mut self, counter: u64, now_ms: u64) {
        let s = self.stream_idx(counter);
        self.streams[s].last_data_ms = Some(now_ms);
        self.note_seen(counter, now_ms, true);
    }

    /// Record an authenticated control packet, which is delivered as it is seen.
    ///
    /// Like a data packet it reveals the gap before it — except that with several
    /// shards, control packets reach all of them while data reaches one. A shard
    /// that does not receive the stream's data must not take it for lost.
    pub fn on_control(&mut self, counter: u64, now_ms: u64) {
        let s = self.stream_idx(counter);
        let receives_data = self.stride <= 1
            || self.streams[s]
                .last_data_ms
                .is_some_and(|at| now_ms.saturating_sub(at) <= DATA_RECENT_MS);
        if receives_data {
            self.note_seen(counter, now_ms, false);
        } else if counter > self.streams[s].high_counter {
            self.streams[s].high_counter = counter;
            self.streams[s].seen_any = true;
            self.latest_stream = s;
        }
        self.on_delivered(counter);
    }

    fn note_seen(&mut self, counter: u64, now_ms: u64, repair: bool) {
        // If already resolved, ignore silently (handles late duplicates), but
        // learn from a reported original turning up after all.
        if self.is_resolved(counter) {
            if !repair {
                self.on_reported_arrival(counter, now_ms);
            }
            return;
        }
        self.on_gap_filled(counter, now_ms, repair);

        let s = self.stream_idx(counter);
        // Whatever is added below is added at `now_ms`.
        self.earliest_pending_ms = Some(self.earliest_pending_ms.map_or(now_ms, |e| e.min(now_ms)));
        let stream = &mut self.streams[s];

        if !stream.seen_any {
            stream.high_counter = counter;
            stream.seen_any = true;
            self.latest_stream = s;
            // Add counter itself to pending (seen-awaiting-delivery).
            self.pending.entry(counter).or_insert(now_ms);
            self.enforce_window();
            return;
        }

        if counter > stream.high_counter {
            // Mark every counter in the stream's gap as implied-pending, but
            // no more than the window keeps: `enforce_window` would evict the
            // rest, all older, right below.
            let stride = self.stride;
            let kept = u64::try_from(self.window)
                .unwrap_or(u64::MAX)
                .saturating_mul(stride);
            let mut c = stream
                .high_counter
                .saturating_add(stride)
                .max(counter.saturating_sub(kept));
            while c < counter {
                if !self.resolved_set.contains_key(&c) && !self.pending.contains_key(&c) {
                    self.pending.insert(c, now_ms);
                    self.implied.insert(c);
                }
                c = c.saturating_add(stride);
            }
            stream.high_counter = counter;
            self.latest_stream = s;
        }

        // Add counter itself to pending (seen-awaiting-delivery), idempotent.
        self.pending.entry(counter).or_insert(now_ms);

        self.enforce_window();
    }

    /// Enforce the window bound on the pending set, evicting smallest keys.
    ///
    /// The `pop_first().is_none()` guard mirrors the one in
    /// [`mark_resolved`](Self::mark_resolved): it never fires under correct
    /// `>` semantics, but caps the loop to at most `pending.len()`
    /// iterations under any other comparison, instead of spinning forever
    /// popping an already-empty map.
    fn enforce_window(&mut self) {
        while self.pending.len() > self.window {
            let Some((c, _)) = self.pending.pop_first() else {
                break;
            };
            self.implied.remove(&c);
        }
    }

    /// Record that the object for `counter` fully decoded (or was resolved by
    /// other means, e.g. an authenticated control packet).
    ///
    /// Removes `counter` from the pending set (so it is never reported missing)
    /// and increments the per-window delivered count.
    pub fn on_delivered(&mut self, counter: u64) {
        self.pending.remove(&counter);
        self.implied.remove(&counter);
        self.nacked.remove(&counter);
        self.mark_resolved(counter);
        self.delivered = self.delivered.saturating_add(1);
    }

    /// Return whether [`Self::report`] has something to say: a pending counter
    /// past its grace period, or a NACK due to be repeated.
    pub fn has_expired_pending(&mut self, now_ms: u64) -> bool {
        if now_ms >= self.next_retry_ms {
            return true;
        }
        let Some(earliest) = self.earliest_pending_ms else {
            return false;
        };
        if now_ms.saturating_sub(earliest) < self.reorder_ms {
            return false;
        }
        // The bound has passed; it may be an entry since delivered. Look.
        self.earliest_pending_ms = self.pending.values().copied().min();
        self.earliest_pending_ms
            .is_some_and(|first_ms| now_ms.saturating_sub(first_ms) >= self.reorder_ms)
    }

    /// Counters whose NACK is due again, at most `room`; gives up on those
    /// already reported [`MAX_NACKS_PER_COUNTER`] times.
    fn take_retries(&mut self, now_ms: u64, room: usize) -> Vec<u64> {
        let mut due = Vec::new();
        if now_ms < self.next_retry_ms {
            return due;
        }
        let retry_ms = self.retry_ms;
        self.nacked.retain(|&c, n| {
            if now_ms < n.next_ms {
                return true;
            }
            if n.count >= MAX_NACKS_PER_COUNTER {
                return false;
            }
            if due.len() < room {
                due.push(c);
                n.count += 1;
                n.last_ms = now_ms;
                n.next_ms = n.retry_at(retry_ms);
            }
            true
        });
        due
    }

    /// Emit a [`LossReport`] for the current window.
    ///
    /// Counters that have been pending for longer than `grace_ms` and have
    /// still not been delivered are promoted to `missing` and marked resolved.
    /// The `delivered_count` field reflects deliveries since the last call to
    /// `report`; it is reset afterwards.
    pub fn report(&mut self, now_ms: u64) -> LossReport {
        let mut missing: Vec<u64> = Vec::new();
        self.decay_reorder(now_ms);

        // Collect counters whose grace period has expired, as many as fit in one
        // report. The rest stay pending for the next one: marking a counter
        // resolved without reporting it would lose it for good.
        let promoted: Vec<(u64, u64)> = self
            .pending
            .iter()
            .filter(|&(_, &first_ms)| {
                // now_ms - first_ms >= reorder_ms  (saturating to avoid underflow)
                now_ms.saturating_sub(first_ms) >= self.reorder_ms
            })
            .map(|(&c, &first_ms)| (c, first_ms))
            .take(MAX_NACK)
            .collect();

        for (c, opened_ms) in promoted {
            self.pending.remove(&c);
            self.implied.remove(&c);
            self.mark_resolved(c);
            missing.push(c);
            if self.retry_ms > 0 {
                let next_ms = now_ms.saturating_add(QUICK_REPEAT_MS.min(self.retry_ms));
                self.nacked.insert(
                    c,
                    Nacked {
                        count: 1,
                        last_ms: now_ms,
                        next_ms,
                        opened_ms,
                        reported_ms: now_ms,
                    },
                );
            }
        }
        // Repeats take what room is left. A first report is worth more than another
        // repeat: under heavy loss, repeats alone could fill every report.
        let room = MAX_NACK - missing.len();
        missing.extend(self.take_retries(now_ms, room));
        while self.nacked.len() > MAX_NACKED.min(self.window) {
            if self.nacked.pop_first().is_none() {
                break;
            }
        }
        self.next_retry_ms = self
            .nacked
            .values()
            .map(|n| n.next_ms)
            .min()
            .unwrap_or(u64::MAX);

        // The streams' counters are unrelated, so the largest says nothing about
        // the others. Name the one heard from last: it is the one whose sender can
        // use the report for timing.
        let high_counter = self.streams[self.latest_stream].high_counter;
        let delivered_count = self.delivered;
        self.delivered = 0;

        LossReport {
            delivered_count,
            high_counter,
            missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A jump keeps what inserting its whole gap and then evicting the
    /// oldest entries kept: the latest `window` counters, across streams.
    #[test]
    fn a_jump_keeps_the_latest_window_of_the_gap() {
        for (window, stride, jump) in [
            (8usize, 1u64, 7u64),
            (8, 1, 8),
            (8, 1, 9),
            (8, 1, 1_000),
            (8, 4, 9),
            (8, 4, 1_000),
            (1, 1, 50),
            (0, 1, 50),
        ] {
            let mut d = LossDetector::new(5, window);
            d.set_stride(stride);
            let mut all = BTreeSet::new();
            // Each stream has begun, and all but the last have a gap open.
            for s in 0..stride {
                d.on_seen(s, 0);
                all.insert(s);
                if s + 1 < stride {
                    d.on_seen(s + 3 * stride, 0);
                    all.extend((0..=3).map(|i| s + i * stride));
                }
            }
            let last = stride - 1;
            d.on_seen(last + jump * stride, 1);
            all.extend((0..=jump).map(|i| last + i * stride));
            let want: Vec<u64> = all.iter().rev().take(window).rev().copied().collect();
            let got: Vec<u64> = d.pending.keys().copied().collect();
            assert_eq!(got, want, "window {window}, stride {stride}, jump {jump}");
            assert!(d.implied.iter().all(|c| d.pending.contains_key(c)));
        }
    }

    #[test]
    fn contiguous_no_loss() {
        let mut d = LossDetector::new(5, 1024);
        for c in 0..100u64 {
            d.on_seen(c, 0);
            d.on_delivered(c);
        }
        let r = d.report(100);
        assert!(r.missing.is_empty());
        assert_eq!(r.delivered_count, 100);
    }

    #[test]
    fn gap_reported_after_grace() {
        let mut d = LossDetector::new(5, 1024);
        // see 0,1,3 (2 is a gap); deliver the ones we saw
        for c in [0u64, 1, 3] {
            d.on_seen(c, 0);
            d.on_delivered(c);
        }
        // before grace elapses, 2 is not yet declared
        assert!(d.report(3).missing.is_empty());
        // after grace, 2 is missing
        let r = d.report(10);
        assert_eq!(r.missing, vec![2]);
    }

    #[test]
    fn reorder_within_grace_not_reported() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(0, 0);
        d.on_delivered(0);
        d.on_seen(2, 0);
        d.on_delivered(2); // 1 appears skipped...
        d.on_seen(1, 2);
        d.on_delivered(1); // ...but arrives within grace
        let r = d.report(10);
        assert!(
            r.missing.is_empty(),
            "in-grace reorder must not be reported lost"
        );
    }

    #[test]
    fn missing_set_is_bounded() {
        let mut d = LossDetector::new(0, 8); // grace 0 → immediate; window 8
        d.on_seen(0, 0);
        d.on_seen(1000, 1); // implies a huge gap
        let r = d.report(5);
        assert!(r.missing.len() <= 8); // bounded by window
    }

    // ── New tests for the unified pending model ───────────────────────────────

    /// A counter that is *seen* but never *delivered* must be reported as
    /// missing after the grace window.  This is the main new capability: on
    /// the old gap-only model, a seen-but-undelivered counter was invisible.
    #[test]
    fn seen_but_undelivered_reported_after_grace() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(5, 0);
        // No on_delivered — simulates a multi-symbol FEC object that received
        // some symbols but never decoded.

        // Before grace elapses: not yet declared.
        assert!(d.report(3).missing.is_empty());

        // After grace: must appear in missing.
        let r = d.report(10);
        assert!(
            r.missing.contains(&5),
            "seen-but-undelivered counter must be reported after grace; got {:?}",
            r.missing
        );
    }

    /// A late duplicate symbol arrives for a counter that was already delivered.
    /// The second `on_seen` must NOT re-open the counter or cause a false report.
    #[test]
    fn late_duplicate_after_delivery_not_reported() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(5, 0);
        d.on_delivered(5);

        // Late duplicate symbol for the same counter.
        d.on_seen(5, 100);

        // Report well past grace: counter 5 must NOT appear in missing.
        let r = d.report(200);
        assert!(
            !r.missing.contains(&5),
            "late duplicate after delivery must not cause a false missing report; got {:?}",
            r.missing
        );
    }

    /// An object that is seen and delivered within the grace window must never
    /// be reported as missing.
    #[test]
    fn delivered_within_grace_not_reported() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(10, 0);
        // Delivered at time 3, well within grace of 5 ms.
        d.on_delivered(10);
        let r = d.report(10);
        assert!(
            !r.missing.contains(&10),
            "counter delivered within grace must not be reported missing; got {:?}",
            r.missing
        );
    }

    /// Repeated on_seen calls for the same in-flight counter must be idempotent:
    /// grace is measured from the FIRST sight, not the latest.
    #[test]
    fn repeated_on_seen_is_idempotent() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(7, 0); // first sight at t=0
        d.on_seen(7, 8); // repeated sight at t=8 (past grace), must not reset timer

        // Because grace is measured from first sight (t=0), reporting at t=10
        // must declare 7 as missing (age = 10 >= grace 5).
        // If the second on_seen reset the timer, the age would be 2, and 7
        // would NOT be reported — which would be wrong.
        let r = d.report(10);
        assert!(
            r.missing.contains(&7),
            "grace must be from first on_seen; got {:?}",
            r.missing
        );
    }

    /// `c == resolved_below` exactly must NOT be a no-op — it must still be
    /// inserted into `resolved_set` and advance the watermark. Kills the
    /// `replace < with <=/== in LossDetector::mark_resolved` mutants (line
    /// 113): both wrongly treat `c == resolved_below` as "already resolved,
    /// nothing to do", silently dropping the resolution.
    #[test]
    fn mark_resolved_at_watermark_boundary_is_not_a_noop() {
        let mut d = LossDetector::new(5, 1024);
        d.mark_resolved(0); // resolved_below starts at 0; c == resolved_below
        assert_eq!(
            d.resolved_below, 1,
            "marking c == resolved_below must advance the watermark past it, \
             not silently return"
        );
    }

    /// `resolved_set` must stay bounded to exactly `window` entries across
    /// repeated marks — not over (mutant `<`, TIMEOUT: an infinite eviction
    /// loop once the set drains) and not under (mutants `==`/`>=`, which
    /// evict one entry too many). `window = 1` is deliberately chosen: after
    /// any insert, `resolved_set.len() >= 1`, so the mutated `<` condition
    /// (`len < window` = `len < 1`) is always false and never loops — this
    /// distinguishes all three mutants without ever hanging.
    #[test]
    fn resolved_set_bounded_to_window_across_multiple_marks() {
        let mut d = LossDetector::new(5, 1); // window = 1
        d.mark_resolved(10);
        d.mark_resolved(20); // distinct, non-adjacent -> watermark stays 0
        assert_eq!(
            d.resolved_set.len(),
            1,
            "resolved_set must stay bounded to window (1) after a second mark"
        );
        assert!(
            d.resolved_set.contains_key(&20),
            "the most recent entry must be kept, the oldest evicted"
        );
    }

    /// The very first `on_seen` call must set `seen_any` and record
    /// `high_counter`. Kills the `delete ! in LossDetector::on_seen` mutant
    /// (line 151): deleting the `!` makes the init guard `if self.seen_any`,
    /// which is never true on a fresh detector, so `seen_any` is never set —
    /// `report()` would then always show `high_counter == 0`.
    #[test]
    fn on_seen_first_call_sets_seen_any_and_high_counter() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(7, 0);
        let r = d.report(100);
        assert_eq!(
            r.high_counter, 7,
            "high_counter must reflect the first-seen counter, proving \
             seen_any was actually set on the first call"
        );
    }

    /// The pending set must stay bounded to exactly `window` entries across
    /// repeated `on_seen` calls — the same `window = 1` technique as above
    /// distinguishes the `>=` (MISSED) and `<` (TIMEOUT) mutants on
    /// `enforce_window` (line 179) without ever hanging: after any insert,
    /// `pending.len() >= 1`, so `len < 1` is always false.
    #[test]
    fn pending_set_bounded_to_window_across_multiple_seens() {
        let mut d = LossDetector::new(100, 1); // window = 1, generous grace
        d.on_seen(0, 0);
        d.on_seen(1, 0); // sequential -> no implied-gap entries, just 2 counters
        assert_eq!(
            d.pending.len(),
            1,
            "pending set must stay bounded to window (1) after a second on_seen"
        );
        assert!(
            d.pending.contains_key(&1),
            "the most recent (newest) entry must be kept, the oldest evicted"
        );
    }

    /// A counter that was previously reported as missing must not be re-reported
    /// if a very late symbol for it arrives (on_seen called after report promoted it).
    #[test]
    fn already_reported_missing_not_re_reported() {
        let mut d = LossDetector::new(5, 1024);
        d.on_seen(0, 0);
        d.on_seen(2, 0); // counter 1 is an implied gap
                         // Deliver 0 and 2 normally.
        d.on_delivered(0);
        d.on_delivered(2);

        // After grace, 1 is reported missing.
        let r = d.report(10);
        assert!(
            r.missing.contains(&1),
            "gap must be reported; got {:?}",
            r.missing
        );

        // Now a very late symbol for counter 1 arrives.
        d.on_seen(1, 20);

        // Must not appear in missing again.
        let r2 = d.report(30);
        assert!(
            !r2.missing.contains(&1),
            "already-reported counter must not be re-reported; got {:?}",
            r2.missing
        );
    }

    #[test]
    fn multisymbol_partial_receive_promoted_and_resolved() {
        let mut d = LossDetector::new(5, 1024);
        // Counter seen at t=0 (e.g. symbol 0 arrived, symbol 1 lost).
        d.on_seen(42, 0);

        // Before grace expires (t=3 < 5): not missing.
        assert!(d.report(3).missing.is_empty());

        // At t >= grace_ms (t=10 >= 5): promoted to missing and marked resolved.
        let r1 = d.report(10);
        assert_eq!(r1.missing, vec![42]);

        // Duplicate arrives at t+100 (t=110).
        d.on_seen(42, 110);

        // Even after another grace period (t=120 or beyond), not re-reported.
        let r2 = d.report(120);
        assert!(
            r2.missing.is_empty(),
            "counter 42 must not be re-reported after resolution; got {:?}",
            r2.missing
        );
    }

    #[test]
    fn watermark_advances_over_resolved_prefix_under_partial_receive() {
        let mut d = LossDetector::new(5, 1024);
        assert_eq!(d.resolved_below, 0);

        // Counter 0: seen and delivered at t=0.
        d.on_seen(0, 0);
        d.on_delivered(0);
        assert_eq!(d.resolved_below, 1);
        assert!(d.resolved_set.is_empty());

        // Counter 1: partial receive (symbol 0 received, symbol 1 lost; never delivered).
        d.on_seen(1, 0);

        // Counter 2: delivered out of order ahead of counter 1.
        d.on_seen(2, 0);
        d.on_delivered(2);
        // Watermark remains at 1 because counter 1 is still pending.
        assert_eq!(d.resolved_below, 1);
        assert_eq!(d.resolved_set.len(), 1);
        assert!(d.resolved_set.contains_key(&2));

        // At t=10 (>= grace_ms), report() promotes counter 1 to missing.
        // Both 1 (promoted) and 2 (delivered) now form a contiguous resolved prefix [1, 2].
        let rep1 = d.report(10);
        assert_eq!(rep1.missing, vec![1]);

        // resolved_below advances monotonically from 1 past 1 and 2 to 3,
        // draining resolved_set and bounding memory.
        assert_eq!(d.resolved_below, 3);
        assert!(
            d.resolved_set.is_empty(),
            "resolved_set must be drained when watermark advances"
        );

        // Consecutive pattern: counter 3 is partial receive, counters 4 and 5 delivered.
        d.on_seen(3, 10);
        d.on_seen(4, 10);
        d.on_delivered(4);
        d.on_seen(5, 10);
        d.on_delivered(5);

        assert_eq!(d.resolved_below, 3);
        assert_eq!(d.resolved_set.len(), 2);

        // Grace expires for counter 3 at t=20.
        let rep2 = d.report(20);
        assert_eq!(rep2.missing, vec![3]);
        assert_eq!(d.resolved_below, 6);
        assert!(
            d.resolved_set.is_empty(),
            "resolved_set must be drained when watermark advances to 6"
        );
    }

    #[test]
    fn test_stride_loss_detection_isolates_gaps() {
        let mut d = LossDetector::new(5, 1024);
        d.set_stride(4);

        // Shard 0 sends: 0, 4, 8, 12
        d.on_seen(0, 0);
        d.on_delivered(0);
        d.on_seen(4, 0);
        d.on_delivered(4);
        d.on_seen(8, 0);
        d.on_delivered(8);

        // There should be NO pending phantom entries for 1, 2, 3, 5, 6, 7!
        assert!(
            d.pending.is_empty(),
            "pending must be empty on zero loss under stride 4; got {:?}",
            d.pending
        );

        // Now simulate Shard 1 sending 1, then 9 (dropping packet 5)
        d.on_seen(1, 0);
        d.on_delivered(1);
        d.on_seen(9, 0);
        d.on_delivered(9);

        // Gap in Shard 1 is ONLY packet 5! (Not 2, 3, 6, 7)
        assert_eq!(d.pending.len(), 1);
        assert!(d.pending.contains_key(&5));

        // After grace period, report must contain only 5
        let rep = d.report(10);
        assert_eq!(rep.missing, vec![5]);
    }

    #[test]
    fn test_has_expired_pending() {
        let mut d = LossDetector::new(5, 64);
        assert!(!d.has_expired_pending(0));

        // Packet 0 delivered
        d.on_seen(0, 0);
        d.on_delivered(0);
        assert!(!d.has_expired_pending(0));

        // Packet 2 arrives at t=0, creating implied gap for packet 1
        d.on_seen(2, 0);
        d.on_delivered(2);
        assert!(!d.has_expired_pending(0));
        assert!(!d.has_expired_pending(4)); // age 4 < grace 5

        // At t=5, gap for packet 1 has expired
        assert!(d.has_expired_pending(5));
        assert!(d.has_expired_pending(10));

        // After report, gap is promoted and resolved
        let rep = d.report(5);
        assert_eq!(rep.missing, vec![1]);
        assert!(!d.has_expired_pending(5));
    }

    /// A lost counter beyond what one report can carry must be reported by the
    /// next one, not silently marked resolved.
    #[test]
    fn counters_past_the_report_limit_are_deferred_not_dropped() {
        let mut d = LossDetector::new(5, 4096);
        d.on_seen(0, 0);
        d.on_delivered(0);
        d.on_seen(151, 0);
        d.on_delivered(151);
        let mut all = Vec::new();
        for i in 0..4 {
            let r = d.report(10 + i);
            assert!(r.missing.len() <= MAX_NACK);
            all.extend(r.missing);
        }
        assert_eq!(all, (1..=150).collect::<Vec<u64>>());
    }

    fn one_hole(retry_ms: u64) -> LossDetector {
        let mut d = LossDetector::new(5, 4096);
        d.set_retry_ms(retry_ms);
        for c in [0, 2] {
            d.on_seen(c, 0);
            d.on_delivered(c);
        }
        d
    }

    #[test]
    fn a_shorter_path_advances_an_outstanding_retry_without_restarting_the_rounds() {
        let mut d = one_hole(100);
        assert_eq!(d.report(5).missing, [1]);
        assert_eq!(d.report(15).missing, [1]);
        // New RTT information arrives after both copies of the first
        // report were lost. Waiting until 105 ms would miss the deadline.
        d.set_retry_ms(20);
        assert!(!d.has_expired_pending(24));
        assert!(d.has_expired_pending(25));
        assert_eq!(d.report(25).missing, [1]);
        // An increase applies to future rounds, not a scheduled repeat.
        d.set_retry_ms(100);
        assert!(!d.has_expired_pending(34));
        assert_eq!(d.report(35).missing, [1]);
        assert!(d.report(64).missing.is_empty());
        d.set_retry_ms(40);
        assert!(!d.has_expired_pending(64));
        assert_eq!(d.report(65).missing, [1]);
        for now in [75, 105, 115] {
            assert_eq!(d.report(now).missing, [1]);
        }
        assert!(d.report(200).missing.is_empty());
        assert!(!d.has_outstanding());
    }

    #[test]
    fn a_shorter_retry_forgets_a_delivered_counters_cached_timer() {
        let mut d = one_hole(100);
        assert_eq!(d.report(5).missing, [1]);
        assert_eq!(d.report(15).missing, [1]);
        d.on_control(4, 50);
        assert_eq!(d.report(55).missing, [3]);
        assert_eq!(d.report(65).missing, [3]);
        d.on_delivered(1);
        d.set_retry_ms(80);
        assert!(!d.has_expired_pending(105));
        assert!(!d.has_expired_pending(134));
        assert!(d.has_expired_pending(135));
        assert_eq!(d.report(135).missing, [3]);
    }

    #[test]
    fn a_late_repeat_keeps_its_spacing_after_several_rtt_changes() {
        let mut d = one_hole(100);
        assert_eq!(d.report(5).missing, [1]);
        assert_eq!(d.report(32).missing, [1]);
        for interval in [40, 100, 60, 40] {
            d.set_retry_ms(interval);
            assert!(!d.has_expired_pending(61));
            assert!(d.has_expired_pending(62));
        }
        assert_eq!(d.report(62).missing, [1]);
        d.set_retry_ms(4);
        assert!(!d.has_expired_pending(65));
        assert_eq!(d.report(66).missing, [1]);
        assert!(d.report(66).missing.is_empty());
        assert_eq!(d.report(67).missing, [1]);
        d.set_retry_ms(0);
        assert!(!d.has_outstanding());
        assert!(!d.has_expired_pending(1_000));
        assert!(d.report(1_000).missing.is_empty());
    }

    #[test]
    fn unrepaired_counter_is_reported_again_until_given_up() {
        let mut d = one_hole(60);
        let mut reported_at = Vec::new();
        for now in 0..1000 {
            if d.has_expired_pending(now) && d.report(now).missing == [1] {
                reported_at.push(now);
            }
        }
        assert_eq!(reported_at, [5, 15, 65, 75, 125, 135, 185, 195]);
        assert!(!d.has_outstanding(), "given up after the last NACK");
    }

    #[test]
    fn repaired_counter_is_not_reported_again() {
        let mut d = one_hole(60);
        assert_eq!(d.report(5).missing, [1]);
        assert!(d.has_outstanding());
        d.on_delivered(1);
        assert!(!d.has_outstanding());
        assert!(d.report(1000).missing.is_empty());
    }

    #[test]
    fn short_path_retry_is_not_slower_than_the_quick_repeat() {
        let mut d = one_hole(4);
        assert_eq!(d.report(5).missing, [1]);
        assert!(!d.has_expired_pending(8));
        assert!(d.has_expired_pending(9));
        assert_eq!(d.report(9).missing, [1]);
    }

    /// Repeats must never crowd out losses that have not been reported at all.
    #[test]
    fn fresh_losses_are_reported_before_repeats() {
        let mut d = LossDetector::new(5, 4096);
        d.set_retry_ms(20);
        d.on_seen(0, 0);
        d.on_delivered(0);
        d.on_seen(65, 0); // 64 holes
        d.on_delivered(65);
        assert_eq!(d.report(5).missing, (1..=64).collect::<Vec<u64>>());

        d.on_seen(100, 10); // 34 more; repeats of the first 64 fall due at 15
        d.on_delivered(100);
        let second = d.report(20).missing;
        assert_eq!(second.len(), MAX_NACK);
        assert_eq!(second[..34], (66..=99).collect::<Vec<u64>>());
        assert_eq!(second[34..], (1..=30).collect::<Vec<u64>>());
    }

    #[test]
    fn retry_state_is_bounded() {
        let mut d = LossDetector::new(0, 100_000);
        d.set_retry_ms(1_000_000);
        d.on_seen(0, 0);
        d.on_seen(50_000, 0);
        for t in 0..2_000 {
            d.report(t);
        }
        assert_eq!(d.nacked.len(), MAX_NACKED);
    }

    /// A quiet stream with large counters must not mask a busy one.
    #[test]
    fn report_names_the_stream_heard_from_last() {
        let mut d = LossDetector::new(5, 4096);
        d.set_stride(4);
        for c in [8_001, 8_005] {
            d.on_seen(c, 0);
            d.on_delivered(c);
        }
        assert_eq!(d.report(1).high_counter, 8_005);
        for c in [2, 6] {
            d.on_seen(c, 2);
            d.on_delivered(c);
        }
        assert_eq!(d.report(3).high_counter, 6);
        d.on_seen(8_009, 4);
        d.on_seen(2, 5); // old news does not count as progress
        assert_eq!(d.report(6).high_counter, 8_009);
    }

    #[test]
    fn control_reveals_a_lost_tail_on_a_single_shard() {
        let mut d = LossDetector::new(5, 4096);
        d.on_seen(0, 0);
        d.on_delivered(0);
        d.on_control(3, 1);
        assert_eq!(d.report(10).missing, [1, 2]);
    }

    /// Control packets are broadcast to every shard; data is not.
    #[test]
    fn control_implies_no_loss_on_a_shard_that_does_not_get_the_data() {
        let mut d = LossDetector::new(5, 4096);
        d.set_stride(4);
        d.on_control(2, 0);
        d.on_control(402, 1); // 99 data packets went to another shard
        assert!(!d.has_outstanding());
        assert!(d.report(100).missing.is_empty());
        assert_eq!(d.report(100).high_counter, 402);

        // A repeated counter is not progress.
        d.on_control(8_001, 101);
        d.on_control(402, 102);
        assert_eq!(d.report(103).high_counter, 8_001);

        // Once this shard does receive the stream's data, gaps count again...
        d.on_seen(406, 200);
        d.on_delivered(406);
        d.on_control(414, 1_200);
        assert_eq!(d.report(1_300).missing, [410]);
        // ...until it has been quiet for a while.
        d.on_control(422, 1_201);
        assert!(!d.has_outstanding());
    }

    /// A detector as the data plane runs it: 5 ms base grace, retries on, and
    /// a known path round trip of `rtt_ms`.
    fn adaptive(rtt_ms: Option<u64>) -> LossDetector {
        let mut d = LossDetector::new(5, 1024);
        d.set_retry_ms(100);
        d.set_round_trip(rtt_ms, rtt_ms);
        d
    }

    /// Deliver `c`, seen at `now`.
    fn arrive(d: &mut LossDetector, c: u64, now: u64) {
        d.on_seen(c, now);
        d.on_delivered(c);
    }

    /// A duplicate of a delivered counter, as the data plane passes one:
    /// seen, not delivered again (its replay check drops it first).
    fn arrive_dup(d: &mut LossDetector, c: u64, now: u64) {
        d.on_seen(c, now);
    }

    /// Counter 1 goes missing at t=0 and is reported at t=5.
    fn nack_one(d: &mut LossDetector) {
        arrive(d, 0, 0);
        arrive(d, 2, 0);
        assert_eq!(d.report(5).missing, vec![1]);
    }

    /// The original of a reported counter arriving sooner than any repair could
    /// is reordering, not loss: the grace grows to cover how late it was.
    #[test]
    fn reordered_original_after_its_nack_widens_the_grace() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 12); // 7 ms after the NACK, 12 ms after the gap opened
        assert!(
            d.grace_ms() >= 12,
            "grace must cover a 12 ms displacement, got {}",
            d.grace_ms()
        );
        // The next gap of the same size is waited out, not reported.
        arrive(&mut d, 3, 20);
        arrive(&mut d, 5, 20);
        assert!(d.report(32).missing.is_empty(), "12 ms is within the grace");
        arrive(&mut d, 4, 32);
        assert!(d.report(60).missing.is_empty());
    }

    /// A repair takes at least a round trip after the NACK; one that arrives
    /// then says nothing about reordering.
    #[test]
    fn repair_arriving_a_round_trip_after_the_nack_leaves_the_grace() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 60);
        assert_eq!(d.grace_ms(), 5);
    }

    /// Without a round trip there is no telling a late original from a repair.
    #[test]
    fn grace_stays_put_while_the_round_trip_is_unknown() {
        let mut d = adaptive(None);
        nack_one(&mut d);
        arrive(&mut d, 1, 8);
        assert_eq!(d.grace_ms(), 5);
    }

    /// Duplicates of delivered counters (netem `duplicate`) are not reordering.
    #[test]
    fn late_duplicate_of_a_delivered_counter_leaves_the_grace() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 1, 0);
        arrive(&mut d, 1, 9);
        assert!(d.report(10).missing.is_empty());
        assert_eq!(d.grace_ms(), 5);
    }

    /// Waiting longer than a round trip would delay every real repair past the
    /// point where up-front parity is the better tool.
    #[test]
    fn grace_is_capped_at_the_round_trip() {
        // A gap that opened long ago and whose original turns up right after
        // its first report: displacement 300 ms.
        let mut d = adaptive(Some(40));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0);
        assert_eq!(d.report(295).missing, vec![1]);
        arrive(&mut d, 1, 300);
        assert_eq!(d.grace_ms(), 40);
    }

    /// Once reordering stops, the grace returns to its base, so repairs on a
    /// path that has calmed down are not delayed for good.
    #[test]
    fn grace_decays_back_to_its_base_when_reordering_stops() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 20);
        let widened = d.grace_ms();
        assert!(widened > 5);
        let mut last = widened;
        for c in 3..63 {
            let now = 30 + (c - 2) * 1_000;
            arrive(&mut d, c, now);
            let _ = d.report(now);
            assert!(d.grace_ms() <= last, "the grace only shrinks while quiet");
            last = d.grace_ms();
        }
        assert_eq!(d.grace_ms(), 5, "back to the base after a minute of quiet");
    }

    /// The expiry check skips its scan by keeping a bound on the oldest entry;
    /// once that entry is delivered the bound must not report expiry early.
    #[test]
    fn expiry_check_follows_the_oldest_entry_still_pending() {
        let mut d = LossDetector::new(5, 1024);
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0); // gap 1 opens at 0
        arrive(&mut d, 1, 3); // filled early in the grace: no widening
        arrive(&mut d, 4, 3); // gap 3 opens at 3
        assert_eq!(d.grace_ms(), 5);
        assert!(!d.has_expired_pending(6), "1 filled; 3 is 3 ms old");
        assert!(d.has_expired_pending(8));
        arrive(&mut d, 3, 8);
        assert!(!d.has_expired_pending(100), "nothing pending");
    }

    /// A pending counter is only "expired" once the widened grace has passed.
    #[test]
    fn expiry_check_uses_the_widened_grace() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 15);
        arrive(&mut d, 4, 20); // opens gap 3
        assert!(d.report(21).missing.is_empty(), "nothing due yet");
        assert!(!d.has_expired_pending(26));
        assert!(d.has_expired_pending(20 + d.grace_ms()));
    }

    /// Half a round trip after the report is the earliest a repair could be
    /// back; an arrival from then on is taken for one.
    #[test]
    fn arrival_half_a_round_trip_after_the_report_counts_as_a_repair() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 30); // 25 ms after the report at t=5
        assert_eq!(d.grace_ms(), 5);
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 29);
        assert_eq!(d.grace_ms(), 37, "29 ms late, plus a quarter, plus 1");
    }

    /// On a long path the grace still stops at its absolute ceiling.
    #[test]
    fn grace_never_exceeds_its_ceiling() {
        let mut d = adaptive(Some(1_000));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0);
        assert_eq!(d.report(400).missing, vec![1]);
        arrive(&mut d, 1, 410);
        assert_eq!(d.grace_ms(), MAX_REORDER_GRACE_MS);
    }

    /// A gap filled late in the grace means reordering reaches its limit: the
    /// grace grows.
    #[test]
    fn gap_filled_late_in_the_grace_widens_it() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0);
        arrive(&mut d, 1, 4); // 4 of 5 ms
        assert_eq!(d.grace_ms(), 6, "4 ms, plus a quarter, plus 1");
        arrive(&mut d, 4, 10);
        arrive(&mut d, 3, 15); // 5 of 6 ms
        assert_eq!(d.grace_ms(), 7);
        assert!(d.report(16).missing.is_empty());
    }

    /// #522: a copy or parity filling a gap repairs a loss, so it never
    /// widens the grace, inside the base grace or after it; an original as
    /// late does.
    #[test]
    fn gap_filled_by_a_repair_never_widens_it() {
        for late in [3, 4, 6, 40] {
            let mut d = adaptive(Some(50));
            arrive(&mut d, 0, 0);
            arrive(&mut d, 2, 0);
            d.on_seen_repair(1, late);
            d.on_delivered(1);
            assert_eq!(d.grace_ms(), 5, "a repair {late} ms late widened the grace");
            // The original turning up after its repair is a duplicate: it
            // neither widens nor is counted again.
            let delivered = d.report(late).delivered_count;
            arrive_dup(&mut d, 1, late + 1);
            assert_eq!(d.grace_ms(), 5, "the late original widened the grace");
            assert_eq!(delivered, 3);
            assert_eq!(d.report(late + 1).delivered_count, 0, "counted twice");
        }
        // The same gap filled by its original 4 or 6 ms late widens.
        for late in [4, 6] {
            let mut d = adaptive(Some(50));
            arrive(&mut d, 0, 0);
            arrive(&mut d, 2, 0);
            if late < 5 {
                arrive(&mut d, 1, late);
            } else {
                // Past the grace: reported, then the original turns up sooner
                // than any repair could.
                assert_eq!(d.report(5).missing, vec![1]);
                arrive(&mut d, 1, late);
            }
            assert!(d.grace_ms() > 5, "an original {late} ms late must widen");
        }
    }

    /// #522: a repair is still a packet seen: one past the newest counter
    /// reveals the gap before it, which is reported once its grace is over.
    #[test]
    fn a_repair_reveals_the_gap_before_it() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        d.on_seen_repair(3, 0);
        d.on_delivered(3);
        assert_eq!(d.report(10).missing, vec![1, 2]);
    }

    /// #522: parity of a multi-symbol object arriving first does not use up
    /// the gap: a source symbol of it landing late in the grace still widens.
    #[test]
    fn parity_first_then_a_late_source_symbol_widens() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0);
        d.on_seen_repair(1, 1);
        assert_eq!(d.grace_ms(), 5);
        d.on_seen(1, 4); // 4 of 5 ms
        d.on_delivered(1);
        assert_eq!(d.grace_ms(), 6, "the late source symbol must widen");
    }

    /// #522: a repair arriving after its gap was reported (a copy past the
    /// grace) does not widen either, and delivers the counter, so its NACK is
    /// not repeated: at most one spurious NACK per gap.
    #[test]
    fn repair_after_the_report_neither_widens_nor_renacks() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        d.on_seen_repair(1, 7);
        d.on_delivered(1);
        assert_eq!(d.grace_ms(), 5);
        for t in [8, 20, 60, 200, 1000] {
            assert!(
                d.report(t).missing.is_empty(),
                "counter 1 NACKed again at {t}"
            );
        }
    }

    /// Reordering well inside the grace leaves it alone.
    #[test]
    fn gap_filled_early_in_the_grace_leaves_it() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        arrive(&mut d, 2, 0);
        arrive(&mut d, 1, 3); // 3 of 5 ms: under 80%
        assert_eq!(d.grace_ms(), 5);
    }

    /// Later symbols of the newest object are not a filled gap.
    #[test]
    fn newest_counter_seen_again_is_not_a_filled_gap() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        d.on_seen(1, 0);
        d.on_seen(1, 4);
        assert_eq!(d.grace_ms(), 5);
    }

    /// Jitter wide enough to reorder drags the minimum round trip far below
    /// the smoothed one; the grace is bounded by the latter.
    #[test]
    fn grace_is_bounded_by_the_smoothed_round_trip_not_the_minimum() {
        let mut d = adaptive(None);
        d.set_round_trip(Some(2), Some(60));
        let mut c = 0;
        let mut now = 0;
        for _ in 0..40 {
            arrive(&mut d, c, now);
            arrive(&mut d, c + 2, now);
            now += d.grace_ms() - 1;
            arrive(&mut d, c + 1, now);
            c += 3;
        }
        assert_eq!(d.grace_ms(), 60);
    }

    /// Drive `rounds` gaps each filled one ms before the grace runs out.
    fn fill_late(d: &mut LossDetector, rounds: u64, start: u64) -> u64 {
        let mut c = start;
        let mut now = start;
        for _ in 0..rounds {
            arrive(d, c, now);
            arrive(d, c + 2, now);
            now += d.grace_ms() - 1;
            arrive(d, c + 1, now);
            c += 3;
        }
        now
    }

    /// While the smoothed round trip is unknown (a new path, or just after the
    /// address changed) nothing bounds the grace, so it stays at its base.
    #[test]
    fn grace_without_a_round_trip_stays_at_its_base() {
        let mut d = adaptive(None);
        fill_late(&mut d, 40, 0);
        assert_eq!(d.grace_ms(), 5);
    }

    /// A round trip shorter than the base grace never pulls the grace below it.
    #[test]
    fn round_trip_below_the_base_keeps_the_base() {
        let mut d = adaptive(Some(2));
        fill_late(&mut d, 40, 0);
        assert_eq!(d.grace_ms(), 5);
    }

    /// The grace shrinks exactly one step a full quiet interval after the last
    /// widening, and not a millisecond before.
    #[test]
    fn decay_steps_on_the_interval_boundary() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 29); // widened at t=29 to 37
        assert_eq!(d.grace_ms(), 37);
        let _ = d.report(29 + REORDER_DECAY_MS - 1);
        assert_eq!(d.grace_ms(), 37, "one ms short of a quiet interval");
        let _ = d.report(29 + REORDER_DECAY_MS);
        assert_eq!(d.grace_ms(), 37 - 32_u64.div_ceil(8));
    }

    /// Reports that stop for a while (an idle tunnel) do not freeze a wide
    /// grace: the steps missed in between are taken at the next report.
    #[test]
    fn decay_catches_up_on_missed_intervals() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 29);
        let _ = d.report(29 + 3 * REORDER_DECAY_MS);
        // 37 -> 33 -> 29 -> 26
        assert_eq!(d.grace_ms(), 26);
        let _ = d.report(29 + 4 * REORDER_DECAY_MS - 1);
        assert_eq!(d.grace_ms(), 26, "the cadence is kept, not restarted");
        let _ = d.report(29 + 4 * REORDER_DECAY_MS);
        assert_eq!(d.grace_ms(), 23);
        let _ = d.report(10 * 60 * REORDER_DECAY_MS);
        assert_eq!(d.grace_ms(), 5);
    }

    /// A new path starts from the base grace.
    #[test]
    fn reset_returns_the_grace_to_its_base() {
        let mut d = adaptive(Some(50));
        nack_one(&mut d);
        arrive(&mut d, 1, 29);
        assert_eq!(d.grace_ms(), 37);
        assert_eq!(d.excess_grace_ms(), 32);
        d.reset_reorder();
        assert_eq!(d.grace_ms(), 5);
        assert_eq!(d.excess_grace_ms(), 0);
        // The round trip is forgotten with it: no widening until it is measured.
        fill_late(&mut d, 10, 100);
        assert_eq!(d.grace_ms(), 5);
    }

    /// A rekey keeps the path, so the new epoch's detector starts with what
    /// the old one learned.
    #[test]
    fn adopted_detector_keeps_the_grace_and_round_trip() {
        let mut old = adaptive(Some(50));
        nack_one(&mut old);
        arrive(&mut old, 1, 29);
        let mut new = LossDetector::new(5, 1024);
        new.adopt_reorder_from(&old);
        assert_eq!(new.grace_ms(), 37);
        // The round trip came along: it can widen further, up to 50.
        fill_late(&mut new, 20, 1_000);
        assert_eq!(new.grace_ms(), 50);
        // And the decay cadence came along too.
        let mut quiet = LossDetector::new(5, 1024);
        quiet.adopt_reorder_from(&old);
        let _ = quiet.report(29 + REORDER_DECAY_MS - 1);
        assert_eq!(quiet.grace_ms(), 37);
    }

    /// A counter resolved before the stream reached it is not reopened as a
    /// gap when a later counter passes it.
    #[test]
    fn counter_resolved_ahead_of_the_stream_is_not_a_gap() {
        let mut d = adaptive(Some(50));
        arrive(&mut d, 0, 0);
        d.on_delivered(2);
        arrive(&mut d, 3, 1);
        assert_eq!(d.report(20).missing, vec![1]);
    }

    /// Several symbols of one object share its counter. A later symbol of an
    /// object already seen, arriving after the next object started, is not a
    /// gap being filled and says nothing about reordering.
    #[test]
    fn later_symbol_of_an_earlier_object_is_not_a_filled_gap() {
        let mut d = adaptive(Some(50));
        d.on_seen(0, 0); // symbol 0 of object 0
        d.on_seen(1, 0); // object 1 starts
        d.on_seen(0, 4); // symbol 1 of object 0, 4 of 5 ms on
        assert_eq!(d.grace_ms(), 5);
    }

    /// Another symbol of an object already seen does not make its stream the
    /// one heard from last.
    #[test]
    fn a_counter_seen_again_does_not_change_the_reported_stream() {
        let mut d = LossDetector::new(5, 64);
        d.set_stride(2);
        d.on_seen(10, 0);
        d.on_seen(11, 1);
        d.on_seen(10, 2);
        assert_eq!(d.streams[d.latest_stream].high_counter, 11);
    }
}
