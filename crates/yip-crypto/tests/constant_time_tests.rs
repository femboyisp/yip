//! Statistical constant-time verification using Welch's two-sample t-test (modeled on dudect).
//!
//! Evaluates timing distributions of cryptographic comparisons against fixed vs. randomized inputs.
//! Formally asserts:
//! 1. `subtle::ConstantTimeEq::ct_eq` exhibits no statistically significant timing leakage:
//!    every statistic in [`LeakStats`] stays under [`T_GATE`] (4.5).
//! 2. A deliberate early-exit variable-time comparator fails the t-test (|t| >= 15.0) when the
//!    inputs differ in the first byte, and a comparator whose leak only the LAST byte decides
//!    fails the positive tests' gate (some statistic >= 4.5). That leak is one matched byte's
//!    extra work in [`counting_variable_time_cmp`]: [`MATCH_STEPS`] (16) dependent `black_box`
//!    additions per comparison, 800 per timed sample of [`INNER_REPS`] (50) comparisons, against
//!    a first-byte leak of 15 whole byte compares. So the harness is shown to detect a leak of
//!    16 dependent operations (at least 16 cycles) per call, not only a gross one.
//!
//! All tests go through the same [`measure`] harness, so the negative controls prove the power
//! of exactly the measurement the positive tests rely on.
//!
//! Raw timings are heavy-tailed: a sample that is preempted or interrupted takes tens of
//! microseconds instead of a few. Those rare spikes dominate the variance in Welch's t, so
//! without cropping |t| measures how noisy the machine was rather than how large the leak is.
//! Like dudect, the harness drops samples above a percentile of the pooled timings before
//! computing t. The cutoff is computed over both classes together and applied to both, so it
//! cannot create a difference between classes that have the same distribution.
//!
//! A single crop can also hide a leak: one that only shows in the slow tail is cropped away
//! with the noise. So the positive tests gate on t uncropped AND at several crops (50th, 90th,
//! 99th percentiles), and on a two-proportion test of how many samples each class lost to each
//! crop: a class that is slower in the tail loses more samples than the other.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;
use subtle::ConstantTimeEq;

/// Online mean and variance tracker using Welford's algorithm.
#[derive(Default, Clone, Debug)]
pub struct Welford {
    count: usize,
    mean: f64,
    m2: f64,
}

impl Welford {
    /// Create a new, empty Welford accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest a single timing measurement sample.
    pub fn update(&mut self, x: f64) {
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    /// Total number of ingested samples.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Sample mean of the ingested distribution.
    pub fn mean(&self) -> f64 {
        self.mean
    }

    /// Sample variance (unbiased with N - 1 denominator).
    pub fn sample_variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / ((self.count - 1) as f64)
        }
    }
}

/// Compute Welch's two-sample t-statistic between two independent sample distributions.
///
/// Formula:
/// t = (mean_0 - mean_1) / sqrt(s_0^2 / N_0 + s_1^2 / N_1)
pub fn welch_t(c0: &Welford, c1: &Welford) -> f64 {
    let s0 = c0.sample_variance();
    let s1 = c1.sample_variance();
    let n0 = c0.count() as f64;
    let n1 = c1.count() as f64;
    if c0.count() < 2 || c1.count() < 2 {
        // Too few samples for a variance: no verdict, and NaN fails every gate.
        return f64::NAN;
    }
    let diff = c0.mean() - c1.mean();
    let denom = (s0 / n0 + s1 / n1).sqrt();
    if denom == 0.0 {
        // Both classes are constant. Equal means are no evidence of a leak;
        // different means are a perfectly separated (infinite) one, not a pass.
        if diff == 0.0 {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        diff / denom
    }
}

/// Lightweight deterministic 64-bit Xorshift PRNG for uniform trial randomization.
struct FastPrng(u64);

impl FastPrng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x5465_7374_5365_6564
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let val = self.next_u64().to_le_bytes();
            let len = chunk.len().min(8);
            chunk.copy_from_slice(&val[..len]);
        }
    }
}

/// Deliberate early-exit variable-time comparator serving as the mandatory negative control.
///
/// Each byte goes through `black_box` so that, with optimizations on, LLVM cannot merge the
/// unrolled byte comparisons into a branch-free 16-byte compare and remove the leak.
#[inline(never)]
fn variable_time_cmp(a: &[u8; 16], b: &[u8; 16]) -> bool {
    for i in 0..16 {
        if black_box(a[i]) != black_box(b[i]) {
            return false;
        }
    }
    true
}

/// Early-exit comparator for the last-byte negative control: like [`variable_time_cmp`], but
/// each matched byte also costs a short chain of dependent steps.
///
/// With inputs that differ only in the last byte, [`variable_time_cmp`] does all 16 loads and
/// compares in both classes: the early return skips no work, so there is nothing to detect
/// (measured |t| about 0.04). Here the equal class does one matched byte's work more than the
/// last-byte class ([`MATCH_STEPS`] dependent adds, roughly as many cycles), so this control is
/// a small leak that only the last byte decides. Fewer steps were measured too marginal on a
/// frequency-scaling laptop CPU: min cropped |t| 0.9 over 60 runs with 1 step, 2.4 with 3.
#[inline(never)]
fn counting_variable_time_cmp(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut matched = 0u32;
    for i in 0..16 {
        if black_box(a[i]) != black_box(b[i]) {
            black_box(matched);
            return false;
        }
        for _ in 0..MATCH_STEPS {
            matched = black_box(matched.wrapping_add(1));
        }
    }
    black_box(matched);
    true
}

/// Dependent steps per matched byte in [`counting_variable_time_cmp`].
const MATCH_STEPS: u32 = 16;

const NUM_TRIALS: usize = 50_000;

/// Comparisons per timed sample, to lift each sample well above timer resolution.
const INNER_REPS: usize = 50;

/// Every statistic a positive test gates on must stay strictly under this |t| (or |z|).
const T_GATE: f64 = 4.5;

/// The crop the negative controls are measured at: samples above this percentile of the pooled
/// (both classes) timings are dropped as scheduler and interrupt noise before computing t.
const CONTROL_CROP: f64 = 0.90;

/// The crops the positive tests are checked at, in addition to no crop at all.
const GATE_CROPS: [f64; 3] = [0.50, 0.90, 0.99];

/// Timing tests in one binary run on parallel threads by default; each one's busy loop is noise
/// for the others. They take this lock so only one measures at a time.
static MEASURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One run's raw measurements: per trial, whether it was class 1 and how long it took.
struct Sample {
    is_class1: Vec<bool>,
    durations: Vec<f64>,
}

impl Sample {
    /// The pooled timing at percentile `p`; samples strictly above it are cropped.
    fn cutoff(&self, p: f64) -> f64 {
        let mut sorted = self.durations.clone();
        sorted.sort_by(f64::total_cmp);
        let idx = ((sorted.len() as f64) * p) as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    /// Welch's t between the classes, over samples at or below `cutoff` (`None`: all samples).
    fn t(&self, cutoff: Option<f64>) -> f64 {
        let mut w0 = Welford::new();
        let mut w1 = Welford::new();
        for (&c1, &dur) in self.is_class1.iter().zip(&self.durations) {
            if cutoff.is_some_and(|c| dur > c) {
                continue;
            }
            if c1 {
                w1.update(dur);
            } else {
                w0.update(dur);
            }
        }
        welch_t(&w0, &w1)
    }

    /// Two-proportion z-test on the share of each class that a crop at `cutoff` drops. Without
    /// a leak both classes lose the same share; a class that is slower in the tail loses more.
    fn crop_loss_z(&self, cutoff: f64) -> f64 {
        let (mut n0, mut n1, mut d0, mut d1) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
        for (&c1, &dur) in self.is_class1.iter().zip(&self.durations) {
            let dropped = if dur > cutoff { 1.0 } else { 0.0 };
            if c1 {
                n1 += 1.0;
                d1 += dropped;
            } else {
                n0 += 1.0;
                d0 += dropped;
            }
        }
        if n0 == 0.0 || n1 == 0.0 {
            return f64::NAN;
        }
        let (p0, p1) = (d0 / n0, d1 / n1);
        let pooled = (d0 + d1) / (n0 + n1);
        let denom = (pooled * (1.0 - pooled) * (1.0 / n0 + 1.0 / n1)).sqrt();
        if denom == 0.0 {
            // Nothing (or everything) dropped in both classes: identical shares.
            0.0
        } else {
            (p0 - p1) / denom
        }
    }

    /// Every statistic the positive tests gate on.
    fn leak_stats(&self) -> LeakStats {
        let mut named = vec![("t uncropped".to_string(), self.t(None))];
        for p in GATE_CROPS {
            let cutoff = self.cutoff(p);
            let pct = (p * 100.0).round();
            named.push((format!("t crop p{pct}"), self.t(Some(cutoff))));
            named.push((format!("crop-loss z p{pct}"), self.crop_loss_z(cutoff)));
        }
        LeakStats(named)
    }
}

/// Named statistics of one run; a positive test requires every one under [`T_GATE`].
struct LeakStats(Vec<(String, f64)>);

impl LeakStats {
    /// Every statistic, signed, as `name=value` pairs.
    fn report(&self) -> String {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|(name, v)| format!("{name}={v:.3}"))
            .collect();
        parts.join(" ")
    }

    /// Panic naming every statistic at or over the gate. Each is checked on its own, so a NaN
    /// (an empty class) fails rather than being skipped as a max/min fold would.
    fn assert_under_gate(&self, what: &str) {
        let report = self.report();
        println!("[ct] {what}: {report}");
        let failed: Vec<&str> = self
            .0
            .iter()
            .filter(|(_, v)| v.is_nan() || v.abs() >= T_GATE)
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(
            failed.is_empty(),
            "{what} leaked timing: {failed:?} not under |t| < {T_GATE} ({report})"
        );
    }
}

/// Time `cmp(secret, input)` with `input` either equal to `secret` (class 0) or
/// `other(prng, &secret)` (class 1), interleaved at random, and return the raw sample.
fn measure<const N: usize, R>(
    seed: u64,
    secret: [u8; N],
    other: impl Fn(&mut FastPrng, &[u8; N]) -> [u8; N],
    cmp: impl Fn(&[u8; N], &[u8; N]) -> R,
) -> Sample {
    let _guard = MEASURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut prng = FastPrng::new(seed);
    let mut is_class1 = Vec::with_capacity(NUM_TRIALS);
    let mut inputs = Vec::with_capacity(NUM_TRIALS);

    // Pre-populate input buffer symmetrically to avoid cache locality asymmetry between classes.
    for _ in 0..NUM_TRIALS {
        let c1 = prng.next_bool();
        is_class1.push(c1);
        inputs.push(if c1 {
            other(&mut prng, &secret)
        } else {
            secret
        });
    }

    let mut durations = Vec::with_capacity(NUM_TRIALS);
    for input in &inputs {
        let t0 = Instant::now();
        for _ in 0..INNER_REPS {
            black_box(cmp(black_box(&secret), black_box(input)));
        }
        durations.push(t0.elapsed().as_nanos() as f64);
    }

    Sample {
        is_class1,
        durations,
    }
}

/// Class 1 input: uniformly random bytes.
fn random_input<const N: usize>(prng: &mut FastPrng, _secret: &[u8; N]) -> [u8; N] {
    let mut rnd = [0u8; N];
    prng.fill_bytes(&mut rnd);
    rnd
}

/// Class 1 input: the secret with only its last byte changed (to any other value).
fn last_byte_differs<const N: usize>(prng: &mut FastPrng, secret: &[u8; N]) -> [u8; N] {
    let mut input = *secret;
    let delta = 1 + (prng.next_u64() % 255) as u8;
    input[N - 1] = input[N - 1].wrapping_add(delta);
    input
}

/// A sample with interleaved classes: `class0[i]` and `class1[i]` alternate.
fn hand_built_sample(class0: &[f64], class1: &[f64]) -> Sample {
    let mut is_class1 = Vec::new();
    let mut durations = Vec::new();
    for (&a, &b) in class0.iter().zip(class1) {
        is_class1.extend([false, true]);
        durations.extend([a, b]);
    }
    Sample {
        is_class1,
        durations,
    }
}

#[test]
fn cutoff_is_the_pooled_percentile_clamped_to_the_maximum() {
    let values: Vec<f64> = (1..=100).map(f64::from).collect();
    let s = hand_built_sample(&values, &values);
    // 200 pooled samples, each value twice: index 100 holds 51, index 180 holds 91.
    assert_eq!(s.cutoff(0.50), 51.0);
    assert_eq!(s.cutoff(0.90), 91.0);
    // p = 1.0 would index one past the end: clamped to the largest sample.
    assert_eq!(s.cutoff(1.0), 100.0);
}

#[test]
fn crop_loss_z_is_zero_for_identical_classes() {
    let values: Vec<f64> = (1..=1000).map(f64::from).collect();
    let s = hand_built_sample(&values, &values);
    for p in GATE_CROPS {
        assert_eq!(s.crop_loss_z(s.cutoff(p)), 0.0, "crop p{p}");
    }
    assert_eq!(s.t(None), 0.0);
}

#[test]
fn crop_loss_z_catches_a_leak_only_in_the_tail() {
    // Same body; class 1 is slower in its slowest 10% only. The p90 crop drops exactly that
    // tail, so the cropped t sees two identical bodies, while the crop-loss test sees class 1
    // lose 10% of its samples and class 0 none.
    let class0 = vec![10.0; 1000];
    let mut class1 = vec![10.0; 900];
    class1.extend(vec![20.0; 100]);
    let s = hand_built_sample(&class0, &class1);
    let cutoff = s.cutoff(CONTROL_CROP);
    assert_eq!(cutoff, 10.0);
    assert_eq!(s.t(Some(cutoff)), 0.0, "the crop hides the tail");
    let z = s.crop_loss_z(cutoff);
    assert!(z.abs() >= T_GATE, "crop-loss z {z} must reach the gate");
    // And the gate the positive tests use rejects it.
    assert!(s.leak_stats().0.iter().any(|(_, v)| v.abs() >= T_GATE));
}

#[test]
fn welch_t_flags_constant_classes_with_different_means() {
    let mut a = Welford::new();
    let mut b = Welford::new();
    for _ in 0..10 {
        a.update(5.0);
        b.update(7.0);
    }
    assert_eq!(welch_t(&a, &b).abs(), f64::INFINITY);
    assert_eq!(welch_t(&a, &a.clone()), 0.0);
    assert!(welch_t(&Welford::new(), &b).is_nan());
}

#[test]
fn test_negative_control_variable_time_rejected() {
    // Early-exit comparison on identical inputs vs random inputs (differing at index 0 in 99.6%
    // of trials) must be rejected by the statistical test.
    let s = measure(
        0xFEED_FACE_CAFE_BEEF,
        [0x5Au8; 16],
        random_input,
        variable_time_cmp,
    );
    let t = s.t(Some(s.cutoff(CONTROL_CROP)));
    println!("[ct] negative control (first byte): t crop p90={t:.3}");
    assert!(
        t.abs() >= 15.0,
        "negative control early-exit comparator failed rejection gate: |t| = {t:.4} (expected >= 15.0)"
    );
}

#[test]
fn test_negative_control_last_byte_rejected() {
    // Inputs that differ ONLY in the last byte, against a comparator whose equal class does more
    // work than the last-byte class (see `counting_variable_time_cmp`). The gate the positive
    // tests use must reject this leak: at least one of its statistics must reach the gate.
    //
    // A single crop is not enough here. When the clock shifts during a run the timings are
    // bimodal, and a crop can drop the slow (equal) class's samples unevenly, shrinking the
    // cropped t or even flipping its sign (measured in debug builds: t = -24). The crop-loss
    // test and the uncropped t catch exactly those runs.
    let s = measure(
        0x1A57_B17E_0000_0001,
        [0x5Au8; 16],
        last_byte_differs,
        counting_variable_time_cmp,
    );
    let stats = s.leak_stats();
    let report = stats.report();
    println!("[ct] negative control (last byte): {report}");
    assert!(
        stats.0.iter().any(|(_, v)| v.abs() >= T_GATE),
        "last-byte negative control not rejected: no statistic reached {T_GATE} ({report})"
    );
}

#[test]
fn test_constant_time_authentication_tags_16_bytes() {
    let s = measure(0x0123_4567_89AB_CDEF, [0x37u8; 16], random_input, |a, b| {
        a.as_slice().ct_eq(b.as_slice())
    });
    // Subtle constant-time equality over 16-byte authentication tags.
    s.leak_stats()
        .assert_under_gate("16-byte authentication tag ct_eq");
}

#[test]
fn test_constant_time_shared_secrets_32_bytes() {
    let s = measure(0xCAFE_D00D_1234_5678, [0xA5u8; 32], random_input, |a, b| {
        a.as_slice().ct_eq(b.as_slice())
    });
    // Subtle constant-time equality over 32-byte shared secrets.
    s.leak_stats()
        .assert_under_gate("32-byte shared secret ct_eq");
}
