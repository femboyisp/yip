//! The receiver's tally of one test, and the BER confidence bounds (#557).

use yip_proto::bert::{BertErrorHistogram, BertNicDelta, BertParams, BertReport};

use super::prbs::BitErrors;

/// z for a one-sided 95% bound.
const Z_95: f64 = 1.644_853_626_951_472_2;

/// Error counts up to this use the exact Poisson bounds; above it the
/// Wilson-Hilferty approximation, which is within 0.1% there.
const EXACT_MAX: u64 = 200;

/// `P(X <= x)` for `X ~ Poisson(lambda)`.
fn poisson_cdf(x: u64, lambda: f64) -> f64 {
    let mut term = (-lambda).exp();
    let mut sum = term;
    for k in 1..=x {
        term *= lambda / k as f64;
        sum += term;
    }
    sum.min(1.0)
}

/// The `lambda` in `[0, hi]` where the decreasing `f` crosses `target`.
fn solve_decreasing(f: impl Fn(f64) -> f64, target: f64, hi: f64) -> f64 {
    let (mut lo, mut hi) = (0.0f64, hi);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if f(mid) > target {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    0.5 * (lo + hi)
}

/// One-sided 95% upper bound on the mean of a Poisson count after seeing
/// `x`: `P(X <= x; lambda) = 0.05`. For `x = 0` it is `-ln 0.05 ≈ 3.00`.
pub fn poisson_upper_95(x: u64) -> f64 {
    if x <= EXACT_MAX {
        let hi = x as f64 + 20.0 * ((x + 1) as f64).sqrt() + 20.0;
        solve_decreasing(|l| poisson_cdf(x, l), 0.05, hi)
    } else {
        let n = (x + 1) as f64;
        n * (1.0 - 1.0 / (9.0 * n) + Z_95 / (3.0 * n.sqrt())).powi(3)
    }
}

/// One-sided 95% lower bound: `P(X >= x; lambda) = 0.05`; 0 for `x = 0`.
pub fn poisson_lower_95(x: u64) -> f64 {
    if x == 0 {
        0.0
    } else if x <= EXACT_MAX {
        // P(X >= x) = 1 - P(X <= x - 1), increasing in lambda.
        let hi = x as f64 + 20.0 * (x as f64).sqrt() + 20.0;
        solve_decreasing(|l| poisson_cdf(x - 1, l), 0.95, hi)
    } else {
        let n = x as f64;
        n * (1.0 - 1.0 / (9.0 * n) - Z_95 / (3.0 * n.sqrt())).powi(3)
    }
}

/// `(ber, lower_95, upper_95)` for `errors` in `bits` bits, treating errors
/// as a Poisson count. Bursts make errors cluster, so the bounds are then
/// optimistic; the burst figures in the report show when that applies.
pub fn ber_bounds(errors: u64, bits: u64) -> (f64, f64, f64) {
    if bits == 0 {
        return (0.0, 0.0, 1.0);
    }
    let n = bits as f64;
    (
        errors as f64 / n,
        poisson_lower_95(errors) / n,
        (poisson_upper_95(errors) / n).min(1.0),
    )
}

/// Test packets per second for `params`: the payload bit rate over the
/// payload's bits. Not rounded up, so the rate cap holds;
/// [`super::BertPolicy::clamp`] refuses tests below one packet a second.
pub fn packets_per_sec(params: &BertParams) -> f64 {
    let bits = f64::from(params.payload_len.max(1)) * 8.0;
    f64::from(params.rate_kbps) * 1000.0 / bits
}

/// How many packets the sender sends in `params.duration_ms`.
pub fn packets_total(params: &BertParams) -> u64 {
    let n = packets_per_sec(params) * params.duration_ms as f64 / 1000.0;
    (n.floor() as u64).max(1)
}

/// A growable bitset over seqs.
#[derive(Default, Clone)]
struct SeqSet(Vec<u64>);

impl SeqSet {
    fn with_capacity(n: u64) -> Self {
        Self(vec![0; n.div_ceil(64) as usize])
    }
    /// Set `seq`; false if it was set.
    fn insert(&mut self, seq: u64) -> bool {
        let (w, b) = ((seq / 64) as usize, seq % 64);
        let had = self.0[w] >> b & 1 == 1;
        self.0[w] |= 1 << b;
        !had
    }
    fn contains(&self, seq: u64) -> bool {
        self.0
            .get((seq / 64) as usize)
            .is_some_and(|w| w >> (seq % 64) & 1 == 1)
    }
}

/// Everything the receiver counts during one test.
pub struct Tally {
    params: BertParams,
    /// Seqs at or past this are refused (the most the sender can send).
    max_packets: u64,
    received: SeqSet,
    errored: SeqSet,
    highest: Option<u64>,
    packets_received: u64,
    packets_errored: u64,
    header_errored: u64,
    duplicate: u64,
    reordered: u64,
    bits_tested: u64,
    bit_errors: u64,
    hist: BertErrorHistogram,
    bursts: u64,
    max_burst: u64,
}

impl Tally {
    pub fn new(params: BertParams) -> Self {
        let max_packets = packets_total(&params);
        Self {
            params,
            max_packets,
            received: SeqSet::with_capacity(max_packets),
            errored: SeqSet::with_capacity(max_packets),
            highest: None,
            packets_received: 0,
            packets_errored: 0,
            header_errored: 0,
            duplicate: 0,
            reordered: 0,
            bits_tested: 0,
            bit_errors: 0,
            hist: BertErrorHistogram::default(),
            bursts: 0,
            max_burst: 0,
        }
    }

    /// Whether `seq` can belong to this test. A seq beyond what the sender
    /// can send came from a damaged header that still passed its CRC (or a
    /// misbehaving sender): the caller counts it as a header error.
    pub fn accepts(&self, seq: u64) -> bool {
        seq < self.max_packets
    }

    /// Whether `seq` was already counted (a duplicate is not re-checked).
    pub fn seen(&self, seq: u64) -> bool {
        self.received.contains(seq)
    }

    /// A packet whose header is unreadable.
    pub fn header_error(&mut self) {
        self.header_errored += 1;
    }

    /// Packet `seq`, with `payload_bits` checked and `errs` found.
    pub fn packet(&mut self, seq: u64, payload_bits: u64, errs: BitErrors) {
        if !self.accepts(seq) {
            self.header_errored += 1;
            return;
        }
        if !self.received.insert(seq) {
            self.duplicate += 1;
            return;
        }
        if self.highest.is_some_and(|h| seq < h) {
            self.reordered += 1;
        }
        self.highest = Some(self.highest.map_or(seq, |h| h.max(seq)));
        self.packets_received += 1;
        self.bits_tested += payload_bits;
        if errs.errors == 0 {
            return;
        }
        self.errored.insert(seq);
        self.packets_errored += 1;
        self.bit_errors += errs.errors;
        self.bursts += errs.bursts;
        self.max_burst = self.max_burst.max(errs.max_burst);
        match errs.errors {
            1 => self.hist.one += 1,
            2..=7 => self.hist.two_to_seven += 1,
            8..=63 => self.hist.eight_to_63 += 1,
            _ => self.hist.sixty_four_plus += 1,
        }
    }

    /// Every test packet that arrived: distinct, duplicate or with an
    /// unreadable header (on a badly damaged link most may be the last).
    pub fn packets_heard(&self) -> u64 {
        self.packets_received + self.duplicate + self.header_errored
    }

    /// The report, given the sender's count (if it arrived) and the NIC
    /// counter changes.
    pub fn report(&self, sent: Option<u64>, nic: Vec<BertNicDelta>) -> BertReport {
        // Without the sender's count, assume it sent up to the highest seq.
        let sent_n = sent
            .map(|s| s.min(self.max_packets))
            .unwrap_or_else(|| self.highest.map_or(0, |h| h + 1));
        let lost = sent_n
            .saturating_sub(self.packets_received)
            .saturating_sub(self.header_errored);
        // G.826-style seconds over the sender's schedule: a packet is an
        // errored block if it was lost (or its header was unreadable, which
        // looks the same per seq) or carried bit errors.
        let pps = packets_per_sec(&self.params).max(f64::MIN_POSITIVE);
        let second_of = |seq: u64| (seq as f64 / pps).floor() as u64;
        let mut seconds = 0u64;
        let (mut es, mut ses) = (0u64, 0u64);
        let mut seq = 0u64;
        while seq < sent_n {
            let sec = second_of(seq);
            let (mut blocks, mut bad) = (0u64, 0u64);
            while seq < sent_n && second_of(seq) == sec {
                blocks += 1;
                if !self.received.contains(seq) || self.errored.contains(seq) {
                    bad += 1;
                }
                seq += 1;
            }
            seconds += 1;
            if bad > 0 {
                es += 1;
            }
            // SES: at least 30% errored blocks (G.826 Annex B threshold).
            if bad * 10 >= blocks * 3 && bad > 0 {
                ses += 1;
            }
        }
        let (ber, lo, hi) = ber_bounds(self.bit_errors, self.bits_tested);
        BertReport {
            params: self.params,
            packets_sent: sent,
            packets_received: self.packets_received,
            packets_lost: lost,
            packets_errored: self.packets_errored,
            packets_header_errored: self.header_errored,
            packets_duplicate: self.duplicate,
            packets_reordered: self.reordered,
            bits_tested: self.bits_tested,
            bit_errors: self.bit_errors,
            ber,
            ber_lower_95: lo,
            ber_upper_95: hi,
            errors_per_packet: self.hist,
            seconds,
            errored_seconds: es,
            severely_errored_seconds: ses,
            bursts: self.bursts,
            max_burst_bits: self.max_burst,
            nic,
            nic_counters_read: false,
            sender_elapsed_ms: None,
            packets_send_errors: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_proto::bert::{BertPattern, BertTransport};

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol * b.abs().max(1e-12)
    }

    /// Textbook one-sided 95% Poisson limits (Garwood's exact intervals,
    /// as tabulated e.g. in Gehrels 1986, ApJ 303, Table 1/2 at CL 0.95).
    #[test]
    fn poisson_bounds_match_the_tables() {
        assert!(close(poisson_upper_95(0), -(0.05f64.ln()), 1e-6));
        for (x, up, lo) in [
            (1u64, 4.744, 0.0513),
            (2, 6.296, 0.355),
            (5, 10.513, 1.970),
            (10, 16.962, 5.425),
        ] {
            assert!(close(poisson_upper_95(x), up, 1e-3), "upper {x}");
            assert!(close(poisson_lower_95(x), lo, 2e-3), "lower {x}");
        }
        assert_eq!(poisson_lower_95(0), 0.0);
    }

    /// The approximation above the exact range joins it smoothly.
    #[test]
    fn large_counts_use_a_matching_approximation() {
        let n = EXACT_MAX;
        assert!(close(
            poisson_upper_95(n),
            poisson_upper_95(n + 1) - 1.0,
            0.01
        ));
        assert!(close(
            poisson_lower_95(n),
            poisson_lower_95(n + 1) - 1.0,
            0.01
        ));
        // Normal limit: x ± z sqrt(x) to within a few counts.
        let x = 1_000_000u64;
        let s = (x as f64).sqrt();
        assert!(close(poisson_upper_95(x), x as f64 + Z_95 * s, 1e-4));
        assert!(close(poisson_lower_95(x), x as f64 - Z_95 * s, 1e-4));
    }

    #[test]
    fn ber_with_no_errors_is_bounded_by_three_over_n() {
        let (ber, lo, hi) = ber_bounds(0, 1_000_000);
        assert_eq!((ber, lo), (0.0, 0.0));
        assert!(close(hi, 2.9957e-6, 1e-3), "{hi}");
        let (ber, lo, hi) = ber_bounds(10, 1_000_000);
        assert_eq!(ber, 1e-5);
        assert!(lo < ber && ber < hi);
        assert_eq!(ber_bounds(0, 0), (0.0, 0.0, 1.0));
    }

    fn params(rate_kbps: u32, duration_ms: u64, payload_len: u16) -> BertParams {
        BertParams {
            pattern: BertPattern::Prbs31,
            transport: BertTransport::ZeroChecksum,
            rate_kbps,
            duration_ms,
            payload_len,
        }
    }

    fn errs(errors: u64) -> BitErrors {
        BitErrors {
            errors,
            bursts: u64::from(errors > 0),
            max_burst: errors,
        }
    }

    #[test]
    fn packet_schedule_follows_rate_and_duration() {
        // 1000 bytes = 8000 bits; 800 kbit/s = 100 packets/s.
        let p = params(800, 2500, 1000);
        assert_eq!(packets_per_sec(&p), 100.0);
        assert_eq!(packets_total(&p), 250);
        assert_eq!(packets_total(&params(1, 1, 1000)), 1);
    }

    #[test]
    fn histogram_buckets_errors_per_packet() {
        let mut t = Tally::new(params(800, 10_000, 1000));
        for (seq, n) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 7),
            (4, 8),
            (5, 63),
            (6, 64),
            (7, 5000),
        ] {
            t.packet(seq, 8000, errs(n));
        }
        let r = t.report(Some(8), vec![]);
        assert_eq!(
            r.errors_per_packet,
            BertErrorHistogram {
                one: 1,
                two_to_seven: 2,
                eight_to_63: 2,
                sixty_four_plus: 2,
            }
        );
        assert_eq!(r.packets_errored, 7);
        assert_eq!(r.bit_errors, 1 + 2 + 7 + 8 + 63 + 64 + 5000);
        assert_eq!(r.bits_tested, 8 * 8000);
        assert_eq!(r.max_burst_bits, 5000);
        assert_eq!(r.bursts, 7);
    }

    /// Lost packets are not bit errors: they cost no bits tested and no
    /// errors, and are counted apart from errored and header-errored ones.
    #[test]
    fn lost_and_errored_packets_are_kept_apart() {
        let mut t = Tally::new(params(800, 10_000, 1000));
        // 10 sent: 0..=4 clean, 5 errored, 6 header-errored, 7..=9 lost.
        for seq in 0..5 {
            t.packet(seq, 8000, errs(0));
        }
        t.packet(5, 8000, errs(3));
        t.header_error();
        let r = t.report(Some(10), vec![]);
        assert_eq!(r.packets_received, 6);
        assert_eq!(r.packets_errored, 1);
        assert_eq!(r.packets_header_errored, 1);
        assert_eq!(r.packets_lost, 3);
        assert_eq!(r.bits_tested, 6 * 8000);
        assert_eq!(r.bit_errors, 3);

        // Pure loss: no bit errors at all, whatever is lost.
        let mut t = Tally::new(params(800, 10_000, 1000));
        for seq in (0..100).filter(|s| s % 4 != 0) {
            t.packet(seq, 8000, errs(0));
        }
        let r = t.report(Some(100), vec![]);
        assert_eq!(
            (r.packets_lost, r.bit_errors, r.packets_errored),
            (25, 0, 0)
        );
        assert_eq!(r.ber, 0.0);
    }

    #[test]
    fn duplicates_and_reordering_are_counted_once() {
        let mut t = Tally::new(params(800, 10_000, 1000));
        t.packet(0, 8000, errs(0));
        t.packet(2, 8000, errs(0));
        t.packet(1, 8000, errs(1));
        t.packet(2, 8000, errs(9));
        let r = t.report(Some(3), vec![]);
        assert_eq!((r.packets_received, r.packets_duplicate), (3, 1));
        assert_eq!(r.packets_reordered, 1);
        assert_eq!(r.bit_errors, 1, "the duplicate is not re-counted");
        // A seq the sender cannot have sent is a header error.
        t.packet(1_000_000, 8000, errs(0));
        assert_eq!(t.report(Some(3), vec![]).packets_header_errored, 1);
        // Progress counts every arrival, damaged and duplicate ones too, so
        // a badly damaged link does not look like a dead one.
        t.header_error();
        assert_eq!(t.packets_heard(), 3 + 1 + 2);
    }

    #[test]
    fn without_the_senders_count_loss_is_from_the_highest_seq() {
        let mut t = Tally::new(params(800, 10_000, 1000));
        t.packet(0, 8000, errs(0));
        t.packet(9, 8000, errs(0));
        let r = t.report(None, vec![]);
        assert_eq!((r.packets_sent, r.packets_lost), (None, 8));
    }

    /// 100 packets/s over 4 s: second 0 clean, second 1 one lost packet
    /// (ES), second 2 thirty errored (SES), second 3 twenty-nine (ES only).
    #[test]
    fn errored_and_severely_errored_seconds() {
        let mut t = Tally::new(params(800, 4000, 1000));
        for seq in 0..400u64 {
            let sec = seq / 100;
            let i = seq % 100;
            let lost = sec == 1 && i == 50;
            if lost {
                continue;
            }
            let bad = (sec == 2 && i < 30) || (sec == 3 && i < 29);
            t.packet(seq, 8000, errs(u64::from(bad)));
        }
        let r = t.report(Some(400), vec![]);
        assert_eq!(r.seconds, 4);
        assert_eq!(r.errored_seconds, 3);
        assert_eq!(r.severely_errored_seconds, 1);
    }

    #[test]
    fn wilson_hilferty_bounds_and_tally_accessors() {
        // x > EXACT_MAX exercises the Wilson-Hilferty approximation (lines 46-47, 61).
        // Exact values at x = 250: up = 277.615..., lo = 224.574...
        // Tight tolerance (< 0.05) catches flipping -1/(9n) to +1/(9n) (+/-0.222) and (x+1) to (x-1)/(x*1).
        let up = poisson_upper_95(250);
        let lo = poisson_lower_95(250);
        assert!((up - 277.615).abs() < 0.05, "up={up}");
        assert!((lo - 224.574).abs() < 0.05, "lo={lo}");

        let mut t = Tally::new(params(800, 1000, 1000));
        assert!(t.accepts(t.max_packets - 1));
        assert!(!t.accepts(t.max_packets));
        assert!(!t.seen(0));
        assert_eq!(t.packets_heard(), 0);
        t.packet(0, 8000, errs(0));
        assert!(t.seen(0));
        assert_eq!(t.packets_heard(), 1);
        t.packet(1, 8000, errs(0));
        assert!(t.seen(1));
        assert_eq!(t.packets_heard(), 2);
        // Duplicate seq 1 must be detected as already seen (kills Tally::seen -> false).
        t.packet(1, 8000, errs(1));
        assert_eq!(t.packets_received, 2);
        assert_eq!(t.packets_heard(), 3);
        let r = t.report(Some(2), vec![]);
        assert_eq!(r.packets_duplicate, 1);
    }
}
