//! Round-trip estimation from loss feedback.
//!
//! Every feedback report names the highest counter the peer has seen. Knowing
//! when that counter left gives a round-trip sample that also includes the
//! peer's feedback delay — exactly the time a NACK-driven repair takes, which
//! is what the reorder hold and the retransmit timers need.
#![forbid(unsafe_code)]

use std::collections::VecDeque;

/// Send timestamps retained. One entry per millisecond of sending, so this
/// covers about four seconds.
const MAX_SEND_TIMES: usize = 4096;

/// Samples above this are stale bookkeeping, not a path.
const MAX_SAMPLE_MS: u64 = 4_000;

/// How long a minimum is trusted before a newer one replaces it. The true floor
/// lies in the current or previous window, so it can follow a route change.
const MIN_WINDOW_MS: u64 = 10_000;

/// The same for the floor that a standing queue is told by. Much longer: a bulk
/// transfer can keep a queue from ever draining, and the full queue must not
/// become the measure. A route that gets longer counts as loaded until then.
const FLOOR_WINDOW_MS: u64 = 300_000;

/// Queueing allowance over the floor before a path counts as loaded. Covers
/// the jitter of the peer's feedback timer.
const HEADROOM_SLACK_MS: u64 = 25;

/// Shallow bottlenecks can overflow well before the standing-queue threshold.
/// Use this smaller rise only in conjunction with concentrated packet loss.
const QUEUE_RISE_MS: u64 = 5;

/// The round trip above which a path with this floor counts as loaded.
fn loaded_above(floor: u64) -> u64 {
    floor.saturating_add(HEADROOM_SLACK_MS.max(floor / 4))
}

/// The smaller of two minimums, either of which may be missing.
fn smaller(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Smoothed round-trip estimate (RFC 6298 gains) fed by counter feedback.
#[derive(Debug, Clone)]
pub struct RttEstimator {
    /// First counter sent in each millisecond, in ascending counter order.
    send_times: VecDeque<(u64, u64)>,
    last_high: Option<u64>,
    /// `(srtt, rttvar)` once a sample has been taken.
    estimate: Option<(f64, f64)>,
    /// The newest sample.
    last_sample: Option<u64>,
    /// Smallest sample in the current and previous windows.
    min_current: Option<u64>,
    min_previous: Option<u64>,
    window_start_ms: u64,
    /// Smallest sample in the current and previous [`FLOOR_WINDOW_MS`].
    floor_current: Option<u64>,
    floor_previous: Option<u64>,
    floor_start_ms: u64,
}

impl RttEstimator {
    /// An estimator with no samples. The send-time history is reserved on the
    /// first send rather than here, so idle sessions in a large mesh stay
    /// small while `on_send` stays allocation-free on a sending session.
    pub fn new() -> Self {
        Self {
            send_times: VecDeque::new(),
            last_high: None,
            estimate: None,
            last_sample: None,
            min_current: None,
            min_previous: None,
            window_start_ms: 0,
            floor_current: None,
            floor_previous: None,
            floor_start_ms: 0,
        }
    }

    /// Record that `counter` was sent at `now_ms`.
    pub fn on_send(&mut self, counter: u64, now_ms: u64) {
        if self.send_times.capacity() == 0 {
            self.send_times.reserve(MAX_SEND_TIMES);
        }
        if let Some(&(last_counter, last_ms)) = self.send_times.back() {
            if last_ms == now_ms || counter <= last_counter {
                return;
            }
        }
        if self.send_times.len() >= MAX_SEND_TIMES {
            self.send_times.pop_front();
        }
        self.send_times.push_back((counter, now_ms));
    }

    /// Take a sample from a report whose highest seen counter is `high_counter`.
    ///
    /// Only a report that advances `high_counter` is a sample: one that repeats
    /// it says nothing about when the counter arrived.
    pub fn on_feedback(&mut self, high_counter: u64, now_ms: u64) {
        self.sample_feedback(high_counter, now_ms);
    }

    /// As [`Self::on_feedback`], returning whether this report provided a new sample.
    pub fn sample_feedback(&mut self, high_counter: u64, now_ms: u64) -> bool {
        // A peer that has received nothing yet reports 0 as well, and keeps
        // reporting, as a keepalive. Taken as a sample, a report arriving right
        // after counter 0 left would pass for a round trip of a millisecond or two
        // and stay the minimum for its window. A genuine report of counter 0 is
        // one sample lost.
        if high_counter == 0 {
            return false;
        }
        if self.last_high.is_some_and(|last| high_counter <= last) {
            return false;
        }
        self.last_high = Some(high_counter);
        let idx = self
            .send_times
            .partition_point(|&(counter, _)| counter <= high_counter);
        let Some(&(_, sent_ms)) = idx.checked_sub(1).and_then(|i| self.send_times.get(i)) else {
            return false;
        };
        self.send_times.drain(..idx - 1);
        let sample = now_ms.saturating_sub(sent_ms);
        if sample > MAX_SAMPLE_MS {
            return false;
        }
        if now_ms.saturating_sub(self.window_start_ms) >= MIN_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.min_previous = self.min_current.take();
        }
        self.last_sample = Some(sample);
        self.min_current = Some(self.min_current.map_or(sample, |m| m.min(sample)));
        if now_ms.saturating_sub(self.floor_start_ms) >= FLOOR_WINDOW_MS {
            self.floor_start_ms = now_ms;
            self.floor_previous = self.floor_current.take();
        }
        self.floor_current = Some(self.floor_current.map_or(sample, |m| m.min(sample)));
        let sample = f64::from(u32::try_from(sample).unwrap_or(u32::MAX));
        self.estimate = Some(match self.estimate {
            None => (sample, sample / 2.0),
            Some((srtt, var)) => (
                0.875 * srtt + 0.125 * sample,
                0.75 * var + 0.25 * (srtt - sample).abs(),
            ),
        });
        true
    }

    /// Forget everything, e.g. when the peer's address changes.
    /// The estimate to start a new counter space with, such as a rekeyed
    /// session numbering its packets from the start again: what is known
    /// about the path (smoothed estimate, minimums), none of the old
    /// counters, which would hide every sample of the new ones.
    pub fn for_new_counters(&self) -> Self {
        Self {
            estimate: self.estimate,
            last_sample: self.last_sample,
            min_current: self.min_current,
            min_previous: self.min_previous,
            window_start_ms: self.window_start_ms,
            floor_current: self.floor_current,
            floor_previous: self.floor_previous,
            floor_start_ms: self.floor_start_ms,
            ..Self::new()
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Smoothed feedback round trip in milliseconds, if known.
    pub fn srtt_ms(&self) -> Option<u64> {
        self.estimate.map(|(srtt, _)| ceil_ms(srtt))
    }

    /// Smallest recent feedback round trip in milliseconds, if known.
    pub fn min_ms(&self) -> Option<u64> {
        smaller(self.min_current, self.min_previous)
    }

    /// Whether the path shows no sign of a standing queue. Extra load is only
    /// harmless while this holds.
    pub fn has_headroom(&self) -> bool {
        match (
            self.srtt_ms(),
            smaller(self.floor_current, self.floor_previous),
        ) {
            (Some(srtt), Some(floor)) => srtt <= loaded_above(floor),
            _ => false,
        }
    }

    /// Whether packets lost now may be a full queue's own: the newest round
    /// trip or the smoothed one is well above the path's floor. `false` while
    /// the path is unknown.
    pub fn queue_standing(&self) -> bool {
        smaller(self.floor_current, self.floor_previous)
            .is_some_and(|floor| self.srtt_ms().max(self.last_sample) > Some(loaded_above(floor)))
    }

    /// Whether delay has risen at least five milliseconds above the path floor.
    /// As in [`Self::queue_standing`], a loaded path can outlast the short minimum.
    pub fn queue_rising(&self) -> bool {
        smaller(self.floor_current, self.floor_previous).is_some_and(|floor| {
            self.srtt_ms().max(self.last_sample) >= Some(floor.saturating_add(QUEUE_RISE_MS))
        })
    }

    /// Time by which a round trip has almost certainly completed:
    /// `srtt + 4 * rttvar`, if known.
    pub fn upper_ms(&self) -> Option<u64> {
        self.estimate.map(|(srtt, var)| ceil_ms(srtt + 4.0 * var))
    }
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

/// Round a non-negative millisecond estimate up to an integer, via `Duration`
/// so no float-to-int cast is needed.
fn ceil_ms(v: f64) -> u64 {
    u64::try_from(std::time::Duration::from_secs_f64(v.max(0.0) / 1000.0).as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_history_is_reserved_on_the_first_send_only() {
        let mut est = RttEstimator::new();
        assert_eq!(
            est.send_times.capacity(),
            0,
            "an idle estimator holds nothing"
        );
        est.on_send(1, 10);
        let cap = est.send_times.capacity();
        assert!(cap >= MAX_SEND_TIMES);
        for c in 2..100 {
            est.on_send(c, 10 + c);
        }
        assert_eq!(est.send_times.capacity(), cap, "no regrowth while sending");
    }

    /// The minimum of the previous window, and where the current window began,
    /// come across too.
    #[test]
    fn carried_estimate_keeps_its_minimum_windows() {
        let mut old = RttEstimator::new();
        old.on_send(1, 19_950);
        old.on_feedback(1, 20_000); // window starts at 20 s, minimum 50
        old.on_send(2, 30_900);
        old.on_feedback(2, 31_000); // next window from 31 s: 100, 50 before it
        assert_eq!(old.min_ms(), Some(50));

        let mut new = old.for_new_counters();
        assert_eq!(new.min_ms(), Some(50), "the previous window's minimum");
        new.on_send(1, 32_000);
        new.on_feedback(1, 32_080);
        assert_eq!(
            new.min_ms(),
            Some(50),
            "still inside the window begun at 31 s"
        );
    }

    /// A rekeyed session numbers its packets from the start again. What is
    /// carried over must keep the path's estimate but sample the new counters.
    #[test]
    fn carried_estimate_samples_a_new_counter_space() {
        let mut old = RttEstimator::new();
        for c in 1..=500u64 {
            old.on_send(10_000 + c, c);
        }
        old.on_feedback(10_400, 450);
        let before = old.srtt_ms().unwrap();
        assert_eq!(before, 50);

        let mut new = old.for_new_counters();
        assert_eq!(new.srtt_ms(), Some(before), "the estimate comes across");
        assert_eq!(new.min_ms(), old.min_ms(), "so do the minimums");
        new.on_send(1, 1_000);
        new.on_feedback(1, 1_090);
        assert!(
            new.srtt_ms().unwrap() > before,
            "a sample from the new counters is taken"
        );
    }

    /// A report from a peer that has received nothing names counter 0.
    #[test]
    fn a_report_naming_counter_zero_is_not_a_sample() {
        let mut r = RttEstimator::new();
        r.on_send(0, 100);
        r.on_feedback(0, 101);
        assert_eq!(r.min_ms(), None);
        assert_eq!(r.srtt_ms(), None);
        r.on_send(1, 102);
        r.on_feedback(1, 302);
        assert_eq!(r.min_ms(), Some(200));
    }

    #[test]
    fn no_samples_means_no_estimate() {
        let mut r = RttEstimator::new();
        assert_eq!(r.srtt_ms(), None);
        assert_eq!(r.upper_ms(), None);
        r.on_feedback(5, 100);
        assert_eq!(r.srtt_ms(), None, "unknown counter is not a sample");
    }

    #[test]
    fn steady_path_converges_on_its_round_trip() {
        let mut r = RttEstimator::new();
        for i in 0..200u64 {
            r.on_send(i, i * 10);
            if i >= 5 {
                r.on_feedback(i - 5, i * 10);
            }
        }
        assert_eq!(r.srtt_ms(), Some(50));
        assert!(r.upper_ms().unwrap() <= 52, "{:?}", r.upper_ms());
    }

    #[test]
    fn counters_between_recorded_milliseconds_use_their_own_millisecond() {
        let mut r = RttEstimator::new();
        for c in 0..100 {
            r.on_send(c, 10);
        }
        r.on_send(100, 20);
        r.on_feedback(57, 60);
        assert_eq!(r.srtt_ms(), Some(50), "counter 57 left at 10 ms");
    }

    /// One send/feedback pair with the given round trip.
    fn sample(r: &mut RttEstimator, counter: u64, sent_ms: u64, rtt_ms: u64) {
        r.on_send(counter, sent_ms);
        r.on_feedback(counter, sent_ms + rtt_ms);
    }

    #[test]
    fn headroom_is_lost_when_a_queue_builds_and_returns_when_it_drains() {
        let mut r = RttEstimator::new();
        assert!(!r.has_headroom(), "unknown path");
        let mut c = 0;
        let mut run = |r: &mut RttEstimator, rtt: u64, n: u64| {
            for _ in 0..n {
                c += 1;
                sample(r, c, c * 10, rtt);
            }
        };
        run(&mut r, 100, 50);
        assert!(r.has_headroom());
        run(&mut r, 125, 100);
        assert!(r.has_headroom(), "within slack");
        run(&mut r, 160, 100);
        assert!(!r.has_headroom());
        run(&mut r, 100, 100);
        assert!(r.has_headroom());
    }

    #[test]
    fn minimum_forgets_a_path_that_changed() {
        let mut r = RttEstimator::new();
        sample(&mut r, 1, 0, 20);
        assert_eq!(r.min_ms(), Some(20));
        sample(&mut r, 2, 10_000, 80);
        assert_eq!(r.min_ms(), Some(20), "previous window still counts");
        sample(&mut r, 3, 20_100, 80);
        assert_eq!(r.min_ms(), Some(80));
    }

    /// RFC 6298: first sample seeds srtt and rttvar = sample / 2, then gains of
    /// 1/8 and 1/4.
    #[test]
    fn estimate_follows_rfc_6298() {
        let mut r = RttEstimator::new();
        r.on_send(1, 0);
        r.on_feedback(1, 50);
        assert_eq!((r.srtt_ms(), r.upper_ms()), (Some(50), Some(150)));
        // Counter 2 left in the same millisecond, so its record must survive.
        r.on_feedback(2, 60);
        // srtt 51.25; rttvar 0.75 * 25 + 0.25 * 10 = 21.25; 51.25 + 85 = 136.25
        assert_eq!((r.srtt_ms(), r.upper_ms()), (Some(52), Some(137)));
    }

    #[test]
    fn one_send_time_per_millisecond_in_counter_order() {
        let mut r = RttEstimator::new();
        r.on_send(10, 5);
        r.on_send(11, 5); // same millisecond
        r.on_send(9, 6); // counter out of order
        assert_eq!(r.send_times, [(10, 5)]);
        r.on_send(11, 6);
        assert_eq!(r.send_times, [(10, 5), (11, 6)]);
    }

    /// A queue that never drains does not become the path's own round trip:
    /// not within minutes, nor across a rekey. A longer route does in the end.
    #[test]
    fn a_queue_that_stays_is_not_taken_for_the_path() {
        let mut r = RttEstimator::new();
        let (mut c, mut now) = (0, 0);
        let mut until = |r: &mut RttEstimator, rtt: u64, end: u64| {
            while now < end {
                c += 1;
                sample(r, c, now, rtt);
                now += rtt;
            }
        };
        until(&mut r, 200, 5_000);
        until(&mut r, 400, FLOOR_WINDOW_MS - 1_000);
        assert_eq!(r.min_ms(), Some(400), "the short minimum has moved");
        assert!(!r.has_headroom());
        until(&mut r, 400, FLOOR_WINDOW_MS + 5_000);
        assert!(!r.has_headroom(), "the floor lies in the window before");
        // A rekey keeps both windows and when the newer one began.
        let mut r = r.for_new_counters();
        until(&mut r, 400, 2 * FLOOR_WINDOW_MS - 1_000);
        assert!(!r.has_headroom());
        until(&mut r, 400, 2 * FLOOR_WINDOW_MS + 2_000);
        assert!(r.has_headroom(), "a longer route");
    }

    #[test]
    fn queue_rising_keeps_the_floor_through_a_sustained_shallow_queue() {
        let mut r = RttEstimator::new();
        sample(&mut r, 1, 0, 100);
        sample(&mut r, 2, MIN_WINDOW_MS, 105);
        sample(&mut r, 3, 2 * MIN_WINDOW_MS, 105);
        assert_eq!(r.min_ms(), Some(105));
        assert!(r.queue_rising());
        assert!(!r.queue_standing());

        let mut r = r.for_new_counters();
        sample(&mut r, 1, FLOOR_WINDOW_MS, 105);
        assert!(r.queue_rising());
        sample(&mut r, 2, 2 * FLOOR_WINDOW_MS, 105);
        assert!(!r.queue_rising(), "the old path floor has aged out");
    }

    #[test]
    fn queue_rising_measures_delay_above_a_known_floor() {
        let mut r = RttEstimator::new();
        assert!(!r.queue_rising());
        sample(&mut r, 1, 1, 100);
        sample(&mut r, 2, 201, 104);
        assert!(!r.queue_rising());
        sample(&mut r, 3, 401, 105);
        assert!(r.queue_rising());
        assert!(!r.queue_standing());
        sample(&mut r, 4, 601, 100);
        assert!(!r.queue_rising());
        sample(&mut r, 5, 801, 145);
        sample(&mut r, 6, 1_001, 100);
        assert!(r.queue_rising(), "smoothed delay remains over the floor");
    }

    /// A queue stands as soon as one round trip is well over the floor, and
    /// until the smoothed one is back. A new session of the path knows as much.
    #[test]
    fn a_standing_queue_shows_in_the_newest_or_the_smoothed_round_trip() {
        let mut r = RttEstimator::new();
        assert!(!r.queue_standing(), "unknown path");
        for i in 0..20 {
            sample(&mut r, 1 + i, i * 200, 200);
        }
        assert!(!r.queue_standing());
        sample(&mut r, 30, 6_000, 250);
        assert!(!r.queue_standing(), "within the allowance");
        sample(&mut r, 31, 7_000, 251);
        assert!(r.queue_standing(), "the newest alone");
        assert!(r.has_headroom());
        let next = r.for_new_counters();
        assert!(next.queue_standing());
        for i in 0..40 {
            sample(&mut r, 40 + i, 8_000 + i * 400, 400);
        }
        sample(&mut r, 90, 30_000, 200);
        assert!(r.queue_standing(), "the smoothed one alone");
        for i in 0..40 {
            sample(&mut r, 100 + i, 31_000 + i * 200, 200);
        }
        assert!(!r.queue_standing());
    }

    /// The queueing allowance is a quarter of a long path's round trip.
    #[test]
    fn headroom_allowance_scales_with_the_path() {
        for (rtt, headroom) in [(240, true), (270, false)] {
            let mut r = RttEstimator::new();
            sample(&mut r, 1, 0, 200);
            for i in 0..200 {
                sample(&mut r, 2 + i, 1 + i, rtt);
            }
            assert_eq!(r.min_ms(), Some(200));
            assert_eq!(r.has_headroom(), headroom, "{rtt} ms over a 200 ms path");
        }
    }

    #[test]
    fn repeated_high_counter_is_not_resampled() {
        let mut r = RttEstimator::new();
        r.on_send(1, 0);
        r.on_feedback(1, 50);
        r.on_feedback(1, 900);
        assert_eq!(r.srtt_ms(), Some(50));
    }

    #[test]
    fn stale_sample_is_rejected_at_the_limit() {
        let mut r = RttEstimator::new();
        r.on_send(1, 0);
        r.on_feedback(1, MAX_SAMPLE_MS + 1);
        assert_eq!(r.srtt_ms(), None);
        r.on_send(2, 10_000);
        r.on_feedback(2, 10_000 + MAX_SAMPLE_MS);
        assert_eq!(r.srtt_ms(), Some(MAX_SAMPLE_MS));
    }

    #[test]
    fn send_times_are_bounded_and_reset_clears() {
        let mut r = RttEstimator::new();
        for i in 0..100_000u64 {
            r.on_send(i, i);
        }
        assert_eq!(r.send_times.len(), MAX_SEND_TIMES);
        r.on_feedback(99_999, 100_049);
        assert_eq!(r.srtt_ms(), Some(50));
        r.reset();
        assert_eq!(r.srtt_ms(), None);
        assert!(r.send_times.is_empty());
    }
}
