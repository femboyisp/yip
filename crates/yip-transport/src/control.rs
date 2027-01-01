//! Adaptive redundancy controller: nudges a class's repair ratio toward the
//! level that keeps post-FEC residual loss under target, AIMD-style.

use crate::FlowParams;

/// Sustained ceiling on whole-packet duplicates per second for a non-ARQ flow
/// class without a parity floor (bulk-sized UDP).
///
/// A one-symbol object can only be protected by sending it twice. That is cheap
/// insurance for a modest UDP stream, but doubling a line-rate stream that has
/// no congestion control turns loss into more loss.
const MAX_DUPLICATES_PER_SEC: f64 = 5_000.0;

/// The same for an ARQ class on a long path with headroom, where TCP backs off
/// if the duplicates are too much. Bounds CPU cost, not link load.
const MAX_PROACTIVE_PER_SEC: f64 = 40_000.0;

/// Burst allowance for either ceiling in milliseconds.
const DUPLICATE_BURST_MS: u32 = 10;

/// Long-run loss at which an ARQ class on a long path protects every object...
const PROACTIVE_MIN_LOSS: f64 = 0.0025;

/// ...and at which it does so twice over: at 10% loss one duplicate still leaves
/// 1% of packets waiting out a repair, whereas at 2-5% loss one duplicate is
/// enough without tripling the wire rate.
const PROACTIVE_DOUBLE_LOSS: f64 = 0.04;

/// Packets over which the raw loss estimate is averaged. Beyond it, history is
/// scaled back to fit, so the estimate forgets in proportion to traffic, not time.
const RAW_LOSS_WINDOW: f64 = 2_000.0;

/// Loss assumed before any is measured, as `(lost, sent)` packets: 1%, with
/// enough weight to protect a connection's first round trips on a long path and
/// little enough that a clean link disproves it in a few hundred packets.
const RAW_LOSS_PRIOR: (f64, f64) = (4.0, 400.0);

/// While protecting proactively, one object in this many goes out bare. Loss is
/// reported after recovery, so bare packets are the only view of the raw rate.
const PROBE_INTERVAL: u32 = 128;

/// The same at [`PROACTIVE_DOUBLE_LOSS`], where a bare object is so likely to be
/// lost that probing as often would leak more loss than protection lets through.
const PROBE_INTERVAL_HIGH_LOSS: u32 = 1_024;

/// While protecting proactively, an object goes out bare at least this often
/// whatever the packet rate (#522). At a few hundred packets a second, one in
/// [`PROBE_INTERVAL_HIGH_LOSS`] is a probe every few seconds: the estimate,
/// and the copies it switches on, then outlive the loss by minutes.
const PROBE_MAX_GAP_MS: u64 = 20;

/// Objects since the last probe before [`PROBE_MAX_GAP_MS`] can trigger one,
/// so a flow of a few dozen packets a second (interactive TCP) still has
/// nearly all of them protected.
const PROBE_MIN_OBJECTS: u32 = 8;

/// Half-life of the raw loss history in time (#522). Without it the estimate
/// forgets only as bare packets displace it, and bare packets are scarce while
/// copies are on. Scaling the history down keeps the estimate and lets newer
/// probes move it sooner.
const RAW_LOSS_HALF_LIFE_MS: u64 = 1_000;

/// Packets of history the time decay keeps at least, so a single probe cannot
/// swing the estimate far. It can still swing it some: at a few hundred
/// packets a second, one lost probe against this weight reads as 2% loss and
/// can turn copies on for about 10 s until clean probes outweigh it. Telling 0.25% loss from none takes a few hundred
/// probes whatever this is; with it, copies stop about 10-15 s after the loss
/// does, against a minute or more before.
const RAW_LOSS_MIN_WEIGHT: f64 = 50.0;

/// Under a standing queue the loss has to fall below this before the raw-loss
/// estimate follows it: well under [`PROACTIVE_DOUBLE_LOSS`], since the few bare
/// packets it rests on then often show 5% as less than 4%.
const LOSS_ENDED: f64 = PROACTIVE_DOUBLE_LOSS / 2.0;

/// Tracks and adjusts the proactive repair ratio for one flow class.
#[derive(Debug, Clone)]
pub struct AdaptiveController {
    ratio: f32,
    min_ratio: f32,
    /// Highest ratio the controller may reach; 0.0 turns FEC off for the
    /// class, adaptive raises and up-front copies included (#560).
    max_ratio: f32,
    target_residual: f32,
    ewma_loss: f32,
    prev_loss: f32,
    loss_velocity: f32,
    initialized: bool,
    arq: bool,
    /// `(lost, sent)` over recent packets sent without parity.
    raw_loss: (f64, f64),
    /// Objects since the last bare probe.
    since_probe: u32,
    /// When the last bare probe went out.
    last_probe_ms: u64,
    /// When the raw loss history was last decayed; `None` until first used,
    /// so a controller made on a host long up does not decay its prior away.
    raw_loss_decayed_ms: Option<u64>,
    /// Fractional repair symbols earned but not yet emitted (ARQ classes).
    parity_credit: f64,
    /// Paces duplicates of small objects.
    duplicates: TokenBucket,
    /// Whether an ARQ class should protect objects up front rather than wait for
    /// repair; see [`AdaptiveController::set_proactive`].
    proactive: bool,
    /// Whether a repair takes so long that protecting every object up front is
    /// worth whatever it costs; see [`AdaptiveController::set_too_long_to_repair`].
    too_long_to_repair: bool,
    /// See [`Self::set_queue_standing`].
    queue_standing: bool,
    /// Like `raw_loss`, over the packets reported since the queue built up.
    queued_loss: (f64, f64),
}

/// A millisecond-granular token bucket.
#[derive(Debug, Clone)]
struct TokenBucket {
    per_ms: f64,
    burst: f64,
    tokens: f64,
    refilled_ms: u64,
}

impl TokenBucket {
    fn new(per_sec: f64) -> Self {
        let burst = per_sec * f64::from(DUPLICATE_BURST_MS) / 1_000.0;
        Self {
            per_ms: per_sec / 1000.0,
            burst,
            tokens: burst,
            refilled_ms: 0,
        }
    }

    fn take(&mut self, n: u32, now_ms: u64) -> bool {
        let elapsed = u32::try_from(now_ms.saturating_sub(self.refilled_ms)).unwrap_or(u32::MAX);
        self.refilled_ms = self.refilled_ms.max(now_ms);
        self.tokens = (self.tokens + f64::from(elapsed) * self.per_ms).min(self.burst);
        let want = f64::from(n);
        if self.tokens < want {
            return false;
        }
        self.tokens -= want;
        true
    }
}

impl AdaptiveController {
    /// Start from a class's initial repair ratio, using the class's `arq` flag
    /// to determine the floor: ARQ-eligible classes may decay to zero (bypass FEC
    /// encode entirely on a clean link); non-ARQ classes keep a proactive floor.
    pub fn new_for(params: FlowParams) -> Self {
        Self {
            ratio: params.initial_repair_ratio,
            max_ratio: 1.0,
            min_ratio: if params.arq {
                0.0
            } else {
                params.initial_repair_ratio
            },
            target_residual: 0.001, // aim for <0.1% post-FEC loss
            ewma_loss: 0.0,
            prev_loss: 0.0,
            loss_velocity: 0.0,
            initialized: false,
            arq: params.arq,
            raw_loss: RAW_LOSS_PRIOR,
            since_probe: 0,
            last_probe_ms: 0,
            raw_loss_decayed_ms: None,
            parity_credit: 0.0,
            duplicates: TokenBucket::new(if params.arq {
                MAX_PROACTIVE_PER_SEC
            } else {
                MAX_DUPLICATES_PER_SEC
            }),
            proactive: false,
            too_long_to_repair: false,
            queue_standing: false,
            queued_loss: (0.0, 0.0),
        }
    }

    /// Start from a class's initial repair ratio.
    ///
    /// Delegates to [`Self::new_for`], so it has the same class-aware behavior. Kept
    /// for API compatibility.
    pub fn new(params: FlowParams) -> Self {
        Self::new_for(params)
    }

    /// Whether the path state allows proactive protection (long path with
    /// headroom); copies go out when the raw loss is high enough too.
    #[must_use]
    pub fn is_proactive(&self) -> bool {
        if self.max_ratio <= f32::EPSILON {
            return false;
        }
        let forced = self.too_long_to_repair && self.raw_loss() >= PROACTIVE_DOUBLE_LOSS;
        (self.proactive || forced) && self.raw_loss() >= PROACTIVE_MIN_LOSS
    }

    /// The current repair ratio (repair symbols per source symbol).
    pub fn ratio(&self) -> f32 {
        self.ratio
    }

    /// Dynamically override the current repair ratio.
    pub fn set_ratio(&mut self, ratio: f32) {
        self.ratio = ratio.clamp(0.0, self.max_ratio);
    }

    /// Cap the ratio at `max_ratio` (0.0: no parity and no up-front copies,
    /// whatever the loss). Lowers the current ratio and floor to fit.
    pub fn set_max_ratio(&mut self, max_ratio: f32) {
        self.max_ratio = max_ratio.clamp(0.0, 1.0);
        self.ratio = self.ratio.min(self.max_ratio);
        self.min_ratio = self.min_ratio.min(self.max_ratio);
    }

    /// The ratio's cap ([`Self::set_max_ratio`]).
    pub fn max_ratio(&self) -> f32 {
        self.max_ratio
    }

    /// Dynamically set the minimum ratio floor.
    pub fn set_min_ratio(&mut self, min_ratio: f32) {
        self.min_ratio = min_ratio.clamp(0.0, self.max_ratio);
    }

    /// Set whether an ARQ class should protect each object up front once loss is
    /// seen. Worth its overhead only where a repair takes long enough to read as
    /// path delay to the inner TCP sender, and the path can absorb the load.
    /// No effect on other classes.
    pub fn set_proactive(&mut self, proactive: bool) {
        self.proactive = proactive;
    }

    /// Set whether a repair takes so long that the inner sender reads its wait as
    /// path delay: on such a path the slow start of a CUBIC stream ends at the
    /// first one. Under heavy loss an ARQ class then protects every object
    /// whether or not the path looks loaded and at any rate. Lighter loss is left
    /// to [`Self::set_proactive`]: copies on a capped link would take the room
    /// of new data.
    pub fn set_too_long_to_repair(&mut self, too_long: bool) {
        self.too_long_to_repair = too_long;
    }

    /// Set whether the path shows a standing queue. A full queue drops packets
    /// too, and answering those with copies keeps it full (#522). While it
    /// stands, what is lost cannot raise the raw-loss estimate, and lowers it
    /// only below [`LOSS_ENDED`]; heavy loss gets one copy per packet, not two.
    pub fn set_queue_standing(&mut self, standing: bool) {
        if standing && !self.queue_standing {
            self.queued_loss = (0.0, 0.0);
        }
        self.queue_standing = standing;
    }

    pub(crate) fn queue_standing(&self) -> bool {
        self.queue_standing
    }

    /// The current minimum ratio floor.
    pub fn min_ratio(&self) -> f32 {
        self.min_ratio
    }

    /// Returns the smoothed Exponentially Weighted Moving Average (EWMA) loss fraction.
    pub fn ewma_loss(&self) -> f32 {
        self.ewma_loss
    }

    /// Returns the smoothed loss rate of change (velocity) across recent windows.
    pub fn loss_velocity(&self) -> f32 {
        self.loss_velocity
    }

    /// Returns whether the controller has observed at least one feedback window.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Reset loss tracking state (e.g. upon connection migration or roaming).
    pub fn reset(&mut self) {
        self.ewma_loss = 0.0;
        self.prev_loss = 0.0;
        self.loss_velocity = 0.0;
        self.initialized = false;
        self.raw_loss = RAW_LOSS_PRIOR;
        self.raw_loss_decayed_ms = None;
    }

    /// Update from an observed loss fraction (0.0..=1.0).
    ///
    /// Derives loss velocity and updates EWMA loss rate. Dynamically scales Cauchy
    /// Reed-Solomon parity ratios across tiered loss-gradient brackets:
    /// - Clean (< 0.1%): decay toward floor (down to 0.0 for ARQ-eligible flows).
    /// - Low loss (< 1%): 5% parity ratio (K=20, R=1).
    /// - Moderate loss (1% - 4%): 10% parity ratio (K=10, R=1).
    /// - High loss (5% - 9%): 20% parity ratio (K=10, R=2).
    /// - Severe loss (>= 10%): 30% parity ratio (K=10, R=3 or K=8, R=2).
    ///
    /// Applies a velocity boost when a sharp loss surge is detected.
    pub fn observe_loss(&mut self, loss_fraction: f32) {
        let loss = loss_fraction.clamp(0.0, 1.0);
        let velocity = if self.initialized {
            loss - self.prev_loss
        } else {
            0.0
        };
        self.prev_loss = loss;

        if !self.initialized {
            self.ewma_loss = loss;
            self.loss_velocity = 0.0;
            self.initialized = true;
        } else {
            self.loss_velocity = 0.5 * self.loss_velocity + 0.5 * velocity;
            self.ewma_loss = 0.25 * loss + 0.75 * self.ewma_loss;
        }

        let effective_loss = loss.max(self.ewma_loss);

        if effective_loss <= self.target_residual {
            // clean: decay 10% toward the floor; snap to the floor once the
            // value is negligibly small so ARQ-class controllers reach exactly 0.0
            let decayed = (self.ratio * 0.9).max(self.min_ratio);
            self.ratio = if decayed <= f32::EPSILON {
                self.min_ratio
            } else {
                decayed
            };
        } else {
            let mut target: f32 = if effective_loss >= 0.50 {
                0.50
            } else if effective_loss >= 0.10 {
                0.30
            } else if effective_loss >= 0.05 {
                0.20
            } else if effective_loss >= 0.01 {
                0.10
            } else {
                0.05
            };

            // Velocity boost on sharp loss surges into high/severe loss tiers
            if self.loss_velocity > 0.03 && loss >= 0.05 {
                target = (target + 0.05).min(1.0);
            }

            self.ratio = (self.ratio * 0.95)
                .max(target)
                .max(self.min_ratio)
                .min(self.max_ratio);
        }
    }

    /// Fold in `lost` of `sent` packets that carried no parity.
    ///
    /// [`Self::observe_loss`] sees loss left over after recovery, which falls as
    /// parity rises; steering parity by it alone makes it hunt. Packets sent bare
    /// show what the link itself is doing.
    pub fn observe_unprotected(&mut self, lost: u32, sent: u32) {
        if sent == 0 {
            return;
        }
        let seen = if self.queue_standing {
            &mut self.queued_loss
        } else {
            &mut self.raw_loss
        };
        seen.0 += f64::from(lost.min(sent));
        seen.1 += f64::from(sent);
        let scale = (RAW_LOSS_WINDOW / seen.1).min(1.0);
        seen.0 *= scale;
        seen.1 *= scale;
    }

    /// Estimated loss rate of the link before any recovery. While a queue
    /// stands, no more than it was before (see [`Self::set_queue_standing`]).
    pub fn raw_loss(&self) -> f64 {
        let raw = self.raw_loss.0 / self.raw_loss.1;
        if self.queue_standing && self.queued_loss.1 >= RAW_LOSS_MIN_WEIGHT {
            let queued = self.queued_loss.0 / self.queued_loss.1;
            if queued < LOSS_ENDED {
                return raw.min(queued);
            }
        }
        raw
    }

    /// Halve the weight of the raw loss history every
    /// [`RAW_LOSS_HALF_LIFE_MS`], down to [`RAW_LOSS_MIN_WEIGHT`] packets. The
    /// estimate itself is unchanged; newer evidence counts for more.
    fn decay_raw_loss(&mut self, now_ms: u64) {
        let Some(since) = self.raw_loss_decayed_ms else {
            self.raw_loss_decayed_ms = Some(now_ms);
            return;
        };
        let elapsed = now_ms.saturating_sub(since);
        if elapsed < RAW_LOSS_HALF_LIFE_MS / 8 {
            return;
        }
        self.raw_loss_decayed_ms = Some(now_ms);
        let elapsed_ms = u32::try_from(elapsed.min(64 * RAW_LOSS_HALF_LIFE_MS)).unwrap_or(u32::MAX);
        let factor = 0.5f64.powf(f64::from(elapsed_ms) / RAW_LOSS_HALF_LIFE_MS as f64);
        for seen in [&mut self.raw_loss, &mut self.queued_loss] {
            if seen.1 == 0.0 {
                continue;
            }
            let weight = (seen.1 * factor).max(RAW_LOSS_MIN_WEIGHT.min(seen.1));
            seen.0 *= weight / seen.1;
            seen.1 = weight;
        }
    }

    /// How many repair symbols to emit for an object with `source_symbols` source symbols.
    ///
    /// Returns `0` when `ratio` has decayed to zero (clean link) or when a singleton
    /// packet (`source_symbols = 1`) on a non-ARQ zero-floor flow class (`Default`) would incur
    /// 100% duplication overhead under non-severe loss.
    ///
    /// Returns at least `1` whenever `ratio > 0` for ARQ flows (`Bulk`), multi-symbol
    /// objects, or proactive-floor classes (`Realtime`, `Ack`).
    pub fn repair_count(&self, source_symbols: u32) -> u32 {
        if self.ratio <= f32::EPSILON || source_symbols == 0 {
            return 0;
        }
        if source_symbols == 1 && !self.arq && self.min_ratio <= f32::EPSILON {
            // For non-ARQ zero-floor flows (e.g. Default UDP streams) with a single-symbol object (K=1),
            // emitting 1 repair symbol represents a 100% wire packet doubling. Because UDP has no
            // congestion control back-off, doubling packet rate on high-rate streams causes socket
            // buffer exhaustion and severe loss.
            // Avoid 100% duplication overhead unless loss is severe (ratio >= 0.50).
            if self.ratio >= 0.50 {
                1
            } else {
                0
            }
        } else {
            let raw = (f64::from(source_symbols) * f64::from(self.ratio) - 1e-6).ceil();
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded non-negative ceil value clamped into u32 via try_from"
            )]
            let n = u32::try_from(raw as i64).unwrap_or(u32::MAX);
            n.max(1)
        }
    }

    /// Repair symbols to emit for the next object, spending parity in proportion
    /// to [`Self::ratio`] across objects rather than rounding each one up.
    ///
    /// Most tunnelled packets are one- or two-symbol objects, where rounding a
    /// 5% ratio up to one symbol costs 50-100% of the wire. Three cases:
    ///
    /// - ARQ classes accumulate fractional credit, so a 5% ratio costs 5%, and
    ///   spend no more than the raw loss rate. An object sent without
    ///   parity is still recoverable by retransmission. The exception is
    ///   [`Self::set_proactive`].
    /// - A non-ARQ class with a floor (`Realtime`, `Ack`, or an operator-set
    ///   floor) has no fallback, so every object keeps its parity.
    /// - A non-ARQ class without one (`Default`) protects one-symbol objects once
    ///   loss is seen, up to `MAX_DUPLICATES_PER_SEC`.
    pub fn next_repair_count(&mut self, source_symbols: u32, now_ms: u64) -> u32 {
        if source_symbols == 0 || self.max_ratio <= f32::EPSILON {
            return 0;
        }
        if self.arq {
            self.decay_raw_loss(now_ms);
            // Where a repair is too slow, heavy loss is protected however loaded
            // the path looks: a CUBIC stream there would not leave slow start.
            let forced = self.too_long_to_repair && self.raw_loss() >= PROACTIVE_DOUBLE_LOSS;
            // Set when proactive protection wanted copies the duplicate
            // budget could not pay for: such an object still gets its share
            // of proportional parity below (min(ratio, raw loss) of a copy).
            // With protection off a one-symbol object gets none; this is a
            // fallback for refused copies only, and on a capped link its
            // wire cost grows with throughput.
            let mut refused = false;
            if (self.proactive || forced) && self.raw_loss() >= PROACTIVE_MIN_LOSS {
                let (want, probe_interval) = if self.raw_loss() >= PROACTIVE_DOUBLE_LOSS {
                    let want = 2 - u32::from(self.queue_standing);
                    (want, PROBE_INTERVAL_HIGH_LOSS)
                } else {
                    (1, PROBE_INTERVAL)
                };
                self.since_probe += 1;
                // The clock only adds probes to a flow that sends enough
                // objects between them, and never where repair is too slow
                // for anything but copies.
                let timed = !forced
                    && self.since_probe >= PROBE_MIN_OBJECTS
                    && now_ms.saturating_sub(self.last_probe_ms) >= PROBE_MAX_GAP_MS;
                if self.since_probe >= probe_interval || timed {
                    self.since_probe = 0;
                    self.last_probe_ms = now_ms;
                    return 0;
                }
                if forced || self.duplicates.take(want, now_ms) {
                    return want.max(self.repair_count(source_symbols));
                }
                refused = true;
            }
            // A one-symbol object's only repair is a copy of it. Copying a
            // fraction f of packets spares f * loss of them a retransmission,
            // at f of the wire: 1/loss copies per loss avoided (20 at 5%,
            // 100 at 1%), where a retransmission costs one (#522). Unless an
            // operator set a floor, they wait for ARQ.
            if self.ratio <= f32::EPSILON {
                self.parity_credit = 0.0;
                return 0;
            }
            // Leaves the credit alone: multi-symbol objects between them
            // keep earning their parity. TCP sends whole flights within a few
            // ms, more than the duplicate budget holds, so most of a flight
            // under proactive protection is refused copies; those fall back
            // to proportional ones rather than to none (#522).
            if source_symbols == 1 && self.min_ratio <= f32::EPSILON && !refused {
                return 0;
            }
            let ratio = if self.initialized {
                f64::from(self.ratio).min(self.raw_loss().max(f64::from(self.min_ratio)))
            } else {
                f64::from(self.ratio)
            };
            self.parity_credit += f64::from(source_symbols) * ratio;
            let mut n = 0;
            // 1e-6 absorbs f32->f64 rounding (0.2f32 * 5 summing to 0.99999...).
            while self.parity_credit >= 1.0 - 1e-6 {
                self.parity_credit -= 1.0;
                n += 1;
            }
            return n;
        }
        let guaranteed = self.repair_count(source_symbols);
        if guaranteed > 0 || self.ratio <= f32::EPSILON {
            return guaranteed;
        }
        u32::from(self.duplicates.take(1, now_ms))
    }
}

/// Only the estimated rate and its original decay deadline belong to the
/// path. Window contents, retry credit and partial repairs are per epoch.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SlidingRate {
    rate: f64,
    decay_ms: u64,
}

impl SlidingRate {
    const DECAY_MS: u64 = 250;
    const STEP: f64 = 1.0 / 16.0;

    /// Returns true when any unspent credit has also expired.
    fn decay(&mut self, now_ms: u64) -> bool {
        if self.rate > 0.0 && now_ms >= self.decay_ms {
            let elapsed = (now_ms - self.decay_ms) / Self::DECAY_MS;
            let steps = u32::try_from(elapsed.min(4)).unwrap_or(4) + 1;
            self.rate = (self.rate - f64::from(steps) * Self::STEP).max(0.0);
            self.decay_ms = now_ms.saturating_add(Self::DECAY_MS);
            return self.rate == 0.0;
        }
        false
    }

    pub(crate) fn observe(&mut self, loss: f32, now_ms: u64, queued: bool) -> bool {
        let expired = self.decay(now_ms);
        if !queued && loss >= 0.001 {
            // One spare row per window, plus headroom for lost repairs.
            // NACKs reflect residual loss. Keep working protection briefly,
            // then probe downward one row at a time.
            let requested = (Self::STEP + 1.5 * f64::from(loss)).min(5.0 * Self::STEP);
            self.rate = self.rate.max(requested);
            self.decay_ms = now_ms.saturating_add(Self::DECAY_MS);
        }
        expired
    }
}

/// Shared rate budget for one-symbol Default packets in a negotiated
/// hybrid session. A faster stream exhausts the ordinary duplicate budget.
/// At that point charge coded windows and selective repeats in bytes.
#[derive(Debug, Clone)]
pub(crate) struct SlidingCredit {
    pace: TokenBucket,
    startup_left: u8,
    fast_until_ms: u64,
    warm_until_ms: u64,
    pub(crate) estimate: SlidingRate,
    bytes: f64,
    // Short copies cannot cover a longer symbol. Save enough credit to
    // pay for the next long target while it remains in the window.
    reserve_len: u16,
    shorter: usize,
    retry_bytes: u32,
    queued: bool,
    pub(crate) fast: bool,
    pub(crate) member: bool,
    pub(crate) retain: bool,
}

impl Default for SlidingCredit {
    fn default() -> Self {
        Self {
            pace: TokenBucket::new(MAX_DUPLICATES_PER_SEC),
            startup_left: 50,
            fast_until_ms: 0,
            warm_until_ms: 0,
            estimate: SlidingRate::default(),
            bytes: 0.0,
            reserve_len: 0,
            shorter: 0,
            retry_bytes: 0,
            queued: false,
            fast: false,
            member: false,
            retain: false,
        }
    }
}

impl SlidingCredit {
    pub(crate) fn for_path(bulk: &AdaptiveController, estimate: SlidingRate) -> Self {
        Self {
            queued: bulk.queue_standing,
            estimate,
            ..Self::default()
        }
    }

    const FAST_MS: u64 = 100;
    // One eighth of the eligible source bytes with a 32 KiB burst. The
    // session's existing total retransmit budget is still enforced.
    const RETRY_COST: u32 = 8;
    const MAX_RETRY_CREDIT: u32 = 32 * 1024 * Self::RETRY_COST;

    pub(crate) fn set_queue_standing(&mut self, standing: bool) {
        self.queued = standing;
        if standing {
            // Feedback can both detect and clear a queue between two
            // sends. Invalidate old credit even if no plan runs between.
            self.clear_repair_credit();
            self.retry_bytes = 0;
        }
    }

    fn clear_repair_credit(&mut self) {
        self.bytes = 0.0;
        self.reserve_len = 0;
    }

    pub(crate) fn observe(&mut self, loss: f32, now_ms: u64) {
        if self.estimate.observe(loss, now_ms, self.queued) {
            self.clear_repair_credit();
        }
    }

    #[expect(clippy::expect_used, reason = "a single symbol fits u16")]
    pub(crate) fn plan(&mut self, ordinary: u32, len: usize, now_ms: u64) -> u32 {
        if self.estimate.decay(now_ms) {
            self.clear_repair_credit();
        }
        let last_ms = self.pace.refilled_ms;
        let low_rate = self.pace.take(1, now_ms);
        if now_ms >= self.fast_until_ms {
            self.retry_bytes = 0;
            self.clear_repair_credit();
            if low_rate {
                // Cover the first 50 tokens even on a slow start. After
                // an idle gap, watch one burst interval for a fresh drain.
                // Skip the first packet from a full bucket so isolated
                // packets stay cheap. Refills cannot extend the interval.
                let burst_ms = u64::from(DUPLICATE_BURST_MS);
                if self.warm_until_ms == 0 || now_ms.saturating_sub(last_ms) >= burst_ms {
                    self.warm_until_ms = now_ms.saturating_add(burst_ms);
                }
                let draining =
                    now_ms < self.warm_until_ms && self.pace.tokens + 1.0 < self.pace.burst;
                // An ordinary copy may be coded with other packets or lost.
                // Its source can still need a retry once fast traffic pays.
                self.retain = self.startup_left > 0 || draining;
                self.startup_left = self.startup_left.saturating_sub(1);
                return ordinary;
            }
            self.startup_left = 0;
            // Only the transition to a fast flow needs cover before the
            // first loss report. Sustained clean traffic stops making
            // copies once this first Default deadline has passed.
            self.warm_until_ms = now_ms.saturating_add(Self::FAST_MS);
        }
        if !low_rate {
            self.fast_until_ms = now_ms.saturating_add(Self::FAST_MS);
        }
        if self.queued {
            self.clear_repair_credit();
            self.retry_bytes = 0;
            // Feedback may clear a standing queue while these sources
            // are still timely. Keep startup packets in spare
            // history. Only fresh unqueued traffic can pay for a retry.
            self.retain = now_ms < self.warm_until_ms;
            return if low_rate { ordinary } else { 0 };
        }
        self.fast = true;
        self.member = self.estimate.rate > 0.0;
        self.retain = self.member || now_ms < self.warm_until_ms;
        if !self.retain {
            self.retry_bytes = 0;
            return 0;
        }
        let cost = u16::try_from(len).expect("a single symbol fits in u16");
        self.retry_bytes = (self.retry_bytes + u32::from(cost)).min(Self::MAX_RETRY_CREDIT);
        if !self.member {
            return 0;
        }
        self.plan_repair(cost)
    }

    fn plan_repair(&mut self, cost: u16) -> u32 {
        self.bytes += f64::from(cost) * self.estimate.rate;
        // A short repair can spend the surplus only. If the stream
        // changes size, release the reservation within one window.
        self.shorter += 1;
        if cost >= self.reserve_len || self.shorter == crate::rlnc_window::MAX_WINDOW {
            self.shorter = 0;
            self.reserve_len = cost;
        }
        let reserve = if cost < self.reserve_len {
            f64::from(self.reserve_len)
        } else {
            0.0
        };
        if self.bytes < f64::from(cost) + reserve {
            return 0;
        }
        self.bytes -= f64::from(cost);
        if cost == self.reserve_len {
            self.reserve_len = 0;
        }
        1
    }

    pub(crate) fn can_retry(&self, len: u16, now_ms: u64) -> bool {
        !self.queued
            && now_ms < self.fast_until_ms
            && len > 0
            && self.retry_bytes >= u32::from(len) * Self::RETRY_COST
    }

    pub(crate) fn take_retry(&mut self, len: u16, now_ms: u64) -> bool {
        if !self.can_retry(len, now_ms) {
            return false;
        }
        self.retry_bytes -= u32::from(len) * Self::RETRY_COST;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FlowClass;

    #[test]
    fn ratio_rises_under_loss_and_decays_when_clean() {
        let mut c = AdaptiveController::new(FlowClass::Default.params());
        let start = c.ratio();
        for _ in 0..10 {
            c.observe_loss(0.20);
        } // heavy loss
        assert!(c.ratio() > start, "repair ratio increases under loss");
        let high = c.ratio();
        for _ in 0..50 {
            c.observe_loss(0.0);
        } // clean link
        assert!(
            c.ratio() < high,
            "repair ratio decays toward minimum when clean"
        );
    }

    #[test]
    fn a_zero_ceiling_sends_no_parity_or_copies_under_any_loss() {
        // #560: FEC `off` used to be a floor of 0, which loss raised again.
        for class in [FlowClass::Default, FlowClass::Bulk, FlowClass::Realtime] {
            let mut c = AdaptiveController::new(class.params());
            c.set_max_ratio(0.0);
            c.set_proactive(true);
            c.set_too_long_to_repair(true);
            for _ in 0..20 {
                c.observe_loss(0.30);
                c.observe_unprotected(30, 100);
            }
            assert_eq!(c.ratio(), 0.0, "{class:?}");
            for now in 0..100 {
                assert_eq!(c.next_repair_count(1, now), 0, "{class:?}");
                assert_eq!(c.next_repair_count(8, now), 0, "{class:?}");
            }
        }
    }

    #[test]
    fn repair_count_scales_with_source_symbols() {
        let c = AdaptiveController::new(FlowClass::Bulk.params());
        // at the initial 5% ratio, 100 source symbols -> at least a few repair
        assert!(c.repair_count(100) >= 1);
        assert!(c.repair_count(0) == 0 || c.repair_count(0) >= 1); // never panics on zero
    }

    fn emitted(c: &mut AdaptiveController, k: u32, objects: u32) -> u32 {
        (0..objects).map(|_| c.next_repair_count(k, 0)).sum()
    }

    #[test]
    fn arq_parity_is_proportional_for_small_objects() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        for (ratio, k, want) in [
            (0.05, 2, 100),
            (0.05, 3, 150),
            (0.10, 2, 200),
            (0.30, 2, 600),
        ] {
            c.set_ratio(ratio);
            let got = emitted(&mut c, k, 1000);
            assert!(
                got.abs_diff(want) <= 1,
                "ratio {ratio} k {k}: want ~{want} repair symbols per 1000 objects, got {got}"
            );
        }
    }

    #[test]
    fn arq_parity_is_spread_evenly_not_bunched() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_ratio(0.10);
        let seq: Vec<u32> = (0..10).map(|_| c.next_repair_count(2, 0)).collect();
        assert_eq!(seq, [0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn arq_parity_credit_is_dropped_once_the_link_is_clean() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_ratio(0.4);
        assert_eq!(c.next_repair_count(2, 0), 0);
        c.set_ratio(0.0);
        assert_eq!(c.next_repair_count(2, 0), 0);
        c.set_ratio(0.1);
        assert_eq!(
            c.next_repair_count(2, 0),
            0,
            "credit must not survive a clean spell"
        );
    }

    /// A report covering a handful of packets turns one loss into a 25% spike.
    /// That must not buy a burst of parity for a link losing 1%.
    #[test]
    fn arq_parity_tracks_raw_loss_not_spikes() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        let mut sent = 0;
        for i in 0..2_000u32 {
            let lost = u32::from(i % 25 == 0);
            c.observe_loss(if lost == 1 { 0.25 } else { 0.0 });
            c.observe_unprotected(lost, 4); // 1% on average
            if i >= 200 {
                sent += emitted(&mut c, 2, 100);
            }
        }
        let pct = f64::from(sent) / (1_800.0 * 100.0 * 2.0) * 100.0;
        assert!(pct < 2.0, "1% loss must not cost {pct:.1}% parity");
    }

    #[test]
    fn is_proactive_needs_the_path_state_and_enough_raw_loss() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_unprotected(10, 1_000); // 1% raw, above PROACTIVE_MIN_LOSS
        assert!(!c.is_proactive(), "path state does not allow it");
        c.set_proactive(true);
        assert!(c.is_proactive());
        // Exactly at the threshold still counts.
        let mut at = AdaptiveController::new_for(FlowClass::Bulk.params());
        at.set_proactive(true);
        at.raw_loss = (PROACTIVE_MIN_LOSS * 1_000.0, 1_000.0);
        assert!(at.is_proactive(), "at the threshold");
        at.raw_loss = (PROACTIVE_MIN_LOSS * 1_000.0 - 0.01, 1_000.0);
        assert!(!at.is_proactive(), "just under it");
        // A path too long to repair forces copies at heavy loss, and says so.
        let mut f = AdaptiveController::new_for(FlowClass::Bulk.params());
        f.set_too_long_to_repair(true);
        f.raw_loss = (PROACTIVE_DOUBLE_LOSS * 1_000.0, 1_000.0);
        assert!(f.is_proactive(), "forced copies");
        f.raw_loss = (PROACTIVE_DOUBLE_LOSS * 1_000.0 - 0.01, 1_000.0);
        assert!(!f.is_proactive(), "not forced under PROACTIVE_DOUBLE_LOSS");
    }

    #[test]
    fn raw_loss_starts_at_the_prior_converges_and_forgets() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        assert!((c.raw_loss() - 0.01).abs() < 1e-9);
        c.observe_unprotected(0, 0);
        assert!((c.raw_loss() - 0.01).abs() < 1e-9, "no evidence, no change");
        for _ in 0..100 {
            c.observe_unprotected(10, 100);
        }
        assert!((c.raw_loss() - 0.10).abs() < 0.005, "{}", c.raw_loss());
        for _ in 0..100 {
            c.observe_unprotected(0, 100);
        }
        assert!(c.raw_loss() < 0.001, "{}", c.raw_loss());
        c.observe_unprotected(900, 100);
        assert!(c.raw_loss() <= 1.0, "lost is capped at sent");
    }

    #[test]
    fn arq_parity_honours_an_operator_floor_on_a_clean_link() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_ratio(0.30);
        c.set_min_ratio(0.30);
        for _ in 0..200 {
            c.observe_loss(0.0);
        }
        assert!(emitted(&mut c, 1, 1000).abs_diff(300) <= 1);
    }

    /// The window holds exactly its size in packets: the prior is forgotten in
    /// proportion to what displaces it.
    #[test]
    fn raw_loss_window_is_a_fixed_number_of_packets() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_unprotected(0, 1_600); // fills the 2000-packet window exactly
        assert!((c.raw_loss() - 4.0 / 2_000.0).abs() < 1e-9);
        c.observe_unprotected(0, 2_000); // history is now half of 4000
        assert!((c.raw_loss() - 4.0 / 4_000.0).abs() < 1e-9);
        c.observe_unprotected(100, 1_000); // (2 + 100) of 3000
        assert!((c.raw_loss() - 102.0 / 3_000.0).abs() < 1e-9);
    }

    /// A controller made, or reset, long after the clock's origin keeps its
    /// prior: the decay counts from its first use, not from time zero.
    #[test]
    fn raw_loss_decay_counts_from_first_use() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        let up = 50 * RAW_LOSS_HALF_LIFE_MS;
        c.next_repair_count(1, up);
        assert!(
            (c.raw_loss.1 - RAW_LOSS_PRIOR.1).abs() < 1e-9,
            "{:?}",
            c.raw_loss
        );
        c.next_repair_count(1, up + RAW_LOSS_HALF_LIFE_MS);
        assert!(
            (c.raw_loss.1 - RAW_LOSS_PRIOR.1 / 2.0).abs() < 1e-6,
            "{:?}",
            c.raw_loss
        );
        c.reset();
        c.next_repair_count(1, up + 30 * RAW_LOSS_HALF_LIFE_MS);
        assert!(
            (c.raw_loss.1 - RAW_LOSS_PRIOR.1).abs() < 1e-9,
            "{:?}",
            c.raw_loss
        );
    }

    #[test]
    fn reset_forgets_raw_loss() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_unprotected(1_000, 1_000);
        c.reset();
        assert!((c.raw_loss() - 0.01).abs() < 1e-9);
    }

    /// A flight larger than the duplicate budget: the copies the budget
    /// refuses fall back to proportional ones (with protection off they get none).
    #[test]
    fn refused_proactive_copies_fall_back_to_proportional_ones() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_proactive(true);
        c.observe_loss(0.0);
        for _ in 0..100 {
            c.observe_unprotected(100, 1_000); // 10% raw loss: two copies each
        }
        c.set_ratio(0.2);
        assert!(c.is_proactive());
        // 4,000 one-symbol objects within one millisecond: the budget pays
        // for its burst (400 copies, 200 objects) and refuses the rest.
        let counts: Vec<u32> = (0..4_000).map(|_| c.next_repair_count(1, 1_000)).collect();
        let doubled = counts.iter().filter(|&&n| n == 2).count();
        assert!(
            (190..=200).contains(&doubled),
            "{doubled} objects got both copies"
        );
        let single = counts.iter().filter(|&&n| n == 1).count();
        // The other ~3,800 get min(ratio, raw loss) = 10% of a copy each.
        assert!(
            (330..=430).contains(&single),
            "{single} proportional copies"
        );
        assert!(counts.iter().all(|&n| n <= 2));

        // Without proactive protection, one-symbol objects still wait for ARQ.
        c.set_proactive(false);
        assert_eq!(emitted(&mut c, 1, 1_000), 0);
    }

    #[test]
    fn proactive_arq_protects_objects_once_lossy() {
        let lossy = |per_mille: u32| {
            let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
            c.set_proactive(true);
            c.observe_loss(0.0);
            for _ in 0..100 {
                c.observe_unprotected(per_mille, 1_000);
            }
            c.set_ratio(0.0); // residual loss is nil: raw loss alone decides
            c
        };
        let objects = 2 * PROBE_INTERVAL;
        assert_eq!(emitted(&mut lossy(0), 1, objects), 0, "clean link");
        assert_eq!(emitted(&mut lossy(2), 1, objects), 0, "below the threshold");
        assert_eq!(
            emitted(&mut lossy(10), 1, objects),
            objects - 2,
            "two probes"
        );
        assert_eq!(emitted(&mut lossy(39), 1, objects), objects - 2);
        assert_eq!(
            emitted(&mut lossy(50), 1, 150),
            300,
            "twice over, rarely probed"
        );

        let mut c = lossy(10);
        assert!(
            emitted(&mut c, 1, 10_000) < 600,
            "past the ceiling, parity is proportional again"
        );
        c.set_proactive(false);
        assert_eq!(emitted(&mut lossy(0), 1, 100), 0);
        c.set_ratio(0.1);
        assert!(
            c.next_repair_count(1, 10_000) + c.next_repair_count(1, 10_000) <= 1,
            "off: proportional"
        );
    }

    /// Where a repair is always too slow, heavy loss is protected past the rate
    /// ceiling and whether or not proactive is set.
    #[test]
    fn a_path_too_long_to_repair_protects_every_object_under_heavy_loss() {
        let at = |per_mille: u32, too_long: bool| {
            let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
            c.set_too_long_to_repair(too_long);
            for _ in 0..100 {
                c.observe_unprotected(per_mille, 1_000);
            }
            c.set_ratio(0.0);
            c
        };
        let objects = 20_000;
        assert_eq!(
            emitted(&mut at(50, true), 1, objects),
            2 * (objects - objects / PROBE_INTERVAL_HIGH_LOSS),
            "twice over, past the rate ceiling"
        );
        assert_eq!(
            emitted(&mut at(20, true), 1, 1_000),
            0,
            "lighter loss: not forced"
        );
        assert_eq!(emitted(&mut at(0, true), 1, 1_000), 0, "a clean link");
        assert!(
            emitted(&mut at(50, false), 1, objects) < 1_000,
            "off: the ceiling"
        );
    }

    /// #522: a queue's own drops do not count as the path's loss, and heavy loss
    /// of the path's own gets one copy while a queue stands.
    #[test]
    fn a_standing_queue_does_not_raise_the_raw_loss() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_too_long_to_repair(true);
        c.set_ratio(0.0);
        let clean = c.raw_loss();
        c.set_queue_standing(true);
        c.observe_unprotected(200, 1_000);
        assert_eq!(c.raw_loss(), clean, "20% lost at the queue");
        assert_eq!(emitted(&mut c, 1, 1_000), 0);
        c.set_queue_standing(false);
        assert_eq!(c.raw_loss(), clean, "nor once it has drained");

        c.observe_unprotected(200, 1_000);
        let lossy = c.raw_loss();
        assert!(lossy > 0.1);
        let probes = |n: u32| n / PROBE_INTERVAL_HIGH_LOSS;
        assert_eq!(emitted(&mut c, 1, 20_480), 2 * (20_480 - probes(20_480)));
        c.set_queue_standing(true);
        assert_eq!(emitted(&mut c, 1, 20_480), 20_480 - probes(20_480));
        c.observe_unprotected(300, 1_000);
        assert_eq!(c.raw_loss(), lossy, "lossier still: no higher");
        // A new queue each: 2% may be chance, less is a path that got better.
        for (lost, seen) in [(20, lossy), (10, 0.01)] {
            c.set_queue_standing(false);
            c.set_queue_standing(true);
            c.observe_unprotected(lost, 1_000);
            assert!((c.raw_loss() - seen).abs() < 1e-9, "{lost} of 1,000");
        }
    }

    /// Loss that ends while a queue stands is noticed all the same, on at least
    /// as many packets as the estimate ever rests on, and per queue.
    #[test]
    fn loss_that_ends_under_a_standing_queue_ends_the_copies() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_too_long_to_repair(true);
        c.set_ratio(0.0);
        c.observe_unprotected(200, 1_000);
        let lossy = c.raw_loss();
        c.set_queue_standing(true);
        c.observe_unprotected(0, 49);
        assert_eq!(c.raw_loss(), lossy, "too few to tell");
        c.observe_unprotected(0, 0);
        c.observe_unprotected(0, 1);
        assert_eq!(c.raw_loss(), 0.0);
        assert_eq!(emitted(&mut c, 1, 1_000), 0);
        // Still standing: goes on. A new queue starts afresh.
        c.set_queue_standing(true);
        assert_eq!(c.raw_loss(), 0.0);
        c.set_queue_standing(false);
        assert_eq!(c.raw_loss(), lossy, "the path's own estimate stayed");
        c.set_queue_standing(true);
        assert_eq!(c.raw_loss(), lossy);
    }

    /// Both histories fade alike, and neither below the least weight.
    #[test]
    fn the_queued_history_fades_too() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_unprotected(200, 1_000);
        c.set_queue_standing(true);
        c.observe_unprotected(0, 1_000);
        c.decay_raw_loss(0);
        c.decay_raw_loss(RAW_LOSS_HALF_LIFE_MS);
        assert!((c.queued_loss.1 - 500.0).abs() < 1.0, "{:?}", c.queued_loss);
        for t in 2..30 {
            c.decay_raw_loss(t * RAW_LOSS_HALF_LIFE_MS);
        }
        assert_eq!(c.queued_loss.1, RAW_LOSS_MIN_WEIGHT);
        // One that rests on less keeps what it has.
        c.set_queue_standing(false);
        c.set_queue_standing(true);
        c.decay_raw_loss(30 * RAW_LOSS_HALF_LIFE_MS);
        c.observe_unprotected(1, 10);
        c.decay_raw_loss(31 * RAW_LOSS_HALF_LIFE_MS);
        assert_eq!(c.queued_loss, (1.0, 10.0));
        assert_eq!(c.raw_loss.1, RAW_LOSS_MIN_WEIGHT);
        assert!(c.raw_loss.0 / c.raw_loss.1 > 0.1, "the rate itself stays");
    }

    /// Protection that works must not talk itself out of existence: residual
    /// loss near zero says nothing about the raw rate.
    #[test]
    fn proactive_protection_is_stable_under_its_own_success() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_proactive(true);
        for _ in 0..50 {
            c.observe_unprotected(20, 1_000);
        }
        for ms in 0..2_000 {
            c.observe_loss(0.0); // everything recovered
            let sent: u32 = emitted_at(&mut c, 1, 10, ms);
            assert!(sent >= 8, "protection lapsed at {ms} ms: {sent}/10");
        }
    }

    fn emitted_at(c: &mut AdaptiveController, k: u32, objects: u32, ms: u64) -> u32 {
        (0..objects).map(|_| c.next_repair_count(k, ms)).sum()
    }

    #[test]
    fn floor_classes_protect_every_object() {
        for class in [FlowClass::Realtime, FlowClass::Ack] {
            let mut c = AdaptiveController::new_for(class.params());
            assert_eq!(emitted(&mut c, 1, 1000), 1000, "{class:?}");
        }
    }

    #[test]
    fn lossy_udp_is_duplicated_only_up_to_the_rate_ceiling() {
        let mut c = AdaptiveController::new_for(FlowClass::Default.params());
        assert_eq!(c.next_repair_count(1, 0), 0, "clean link: no duplication");
        c.observe_loss(0.05);
        assert_eq!(
            emitted(&mut c, 1, 1000),
            50,
            "one burst at a single instant"
        );
        // 10 packets/ms offered against a 5/ms ceiling.
        let mut got = 0;
        for ms in 1..=100 {
            for _ in 0..10 {
                got += c.next_repair_count(1, ms);
            }
        }
        assert_eq!(got, 500);
        // 4 packets/ms is under it: all protected.
        got = 0;
        for ms in 101..=200 {
            for _ in 0..4 {
                got += c.next_repair_count(1, ms);
            }
        }
        assert_eq!(got, 400);
    }

    #[test]
    fn arq_class_decays_to_zero_when_clean() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params()); // arq=true
        for _ in 0..200 {
            c.observe_loss(0.0);
        }
        assert_eq!(c.ratio(), 0.0, "bulk earns zero repair on a clean link");
        assert_eq!(
            c.repair_count(1),
            0,
            "zero ratio -> zero repair -> bypass fires"
        );
        assert_eq!(c.repair_count(10), 0);
    }

    #[test]
    fn non_arq_class_keeps_floor() {
        let mut c = AdaptiveController::new_for(FlowClass::Realtime.params()); // arq=false
        for _ in 0..200 {
            c.observe_loss(0.0);
        }
        assert!(c.ratio() >= FlowClass::Realtime.params().initial_repair_ratio - 1e-6);
        assert!(c.repair_count(1) >= 1, "realtime keeps proactive repair");
    }

    #[test]
    fn observe_loss_threshold_boundary_and_gradient_tiers() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params()); // starts at 0.05, arq=true
        assert!(!c.is_initialized());
        assert_eq!(c.ewma_loss(), 0.0);
        assert_eq!(c.loss_velocity(), 0.0);

        // Low loss (< 1%): targets 0.05
        c.observe_loss(0.005);
        assert!(c.is_initialized());
        assert_eq!(c.ratio(), 0.05);
        assert_eq!(c.repair_count(20), 1);

        // Moderate loss (1% - 4%): targets 0.10
        c.observe_loss(0.02);
        assert_eq!(c.ratio(), 0.10);
        assert_eq!(c.repair_count(10), 1);

        // High loss (5% - 9%): targets 0.20 (K=10 -> R=2)
        c.observe_loss(0.07);
        assert!(c.ratio() >= 0.20);
        assert_eq!(c.repair_count(10), 2);
        assert_eq!(
            c.repair_count(1),
            1,
            "bulk ARQ class receives K=1 repair under loss to preserve TCP CWND"
        );

        // Severe loss (>= 10%): targets >= 0.30
        c.observe_loss(0.12);
        assert!(c.ratio() >= 0.30);
        // Sudden surge from 0.07 to 0.12 triggers velocity boost (ratio 0.35 -> 4 repair)
        assert_eq!(c.repair_count(10), 4);
        // Sustained 12% loss gradually settles velocity boost toward target 0.30
        for _ in 0..10 {
            c.observe_loss(0.12);
        }
        assert!((c.ratio() - 0.30).abs() < 1e-4);
        assert_eq!(c.repair_count(10), 3);
    }

    #[test]
    fn fast_adaptation_within_two_rtts_under_severe_loss() {
        let mut c = AdaptiveController::new(FlowClass::Default.params()); // starts at 0.0
        assert_eq!(c.repair_count(10), 0);

        // Interval 1: 10% loss observed
        c.observe_loss(0.10);
        assert!(c.ratio() >= 0.30);
        assert_eq!(c.repair_count(10), 3);

        // Interval 2: sustained 10% loss
        c.observe_loss(0.10);
        assert!(c.ratio() >= 0.30);
        assert_eq!(c.repair_count(10), 3);
    }

    #[test]
    fn test_k1_zero_overhead_under_moderate_loss() {
        let mut c = AdaptiveController::new_for(FlowClass::Default.params());
        // Clean setup starts with ratio 0.0 and min_ratio 0.0
        assert_eq!(c.ratio(), 0.0);
        assert_eq!(
            c.repair_count(1),
            0,
            "K=1 emits 0 repair on clean link (no duplication)"
        );
        assert_eq!(
            c.repair_count(10),
            0,
            "multi-symbol emits 0 repair on clean link"
        );

        // Under 5% loss (ratio 0.20): K=1 must NOT duplicate (R=0) to prevent packet rate explosion
        c.observe_loss(0.05);
        assert_eq!(
            c.repair_count(1),
            0,
            "K=1 must not double packets under 5% loss"
        );
        assert!(
            c.repair_count(10) >= 1,
            "multi-symbol packets get Cauchy FEC"
        );

        // Under 10% loss (ratio 0.30): K=1 must NOT duplicate (R=0)
        c.observe_loss(0.10);
        assert_eq!(
            c.repair_count(1),
            0,
            "K=1 must not double packets under 10% loss"
        );
        assert_eq!(c.repair_count(10), 3);

        // Under severe >=50% loss: K=1 emits 1 repair packet (packet replication fallback)
        c.observe_loss(0.52);
        assert!(c.ratio() >= 0.50);
        assert_eq!(
            c.repair_count(1),
            1,
            "K=1 duplicates under severe >=50% loss"
        );

        // Link returns to clean: decays back to zero repair
        for _ in 0..200 {
            c.observe_loss(0.0);
        }
        assert_eq!(c.ratio(), 0.0);
        assert_eq!(c.repair_count(1), 0);
    }

    #[test]
    fn sudden_loss_surge_triggers_velocity_boost() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_loss(0.0); // Baseline clean
        assert_eq!(c.loss_velocity(), 0.0);

        // Surge: 0% -> 12% loss in one observation
        c.observe_loss(0.12);
        assert!(c.loss_velocity() > 0.03, "velocity reflects sudden surge");
        assert!(c.ewma_loss() > 0.0, "ewma reflects surge");
        // Target 0.30 + 0.05 boost = 0.35
        assert!(c.ratio() >= 0.35, "surge triggers velocity boost");
    }

    #[test]
    fn test_ewma_and_decay_boundaries() {
        let mut c = AdaptiveController::new(FlowClass::Default.params());
        c.observe_loss(0.04);
        assert!((c.ewma_loss() - 0.04).abs() < 1e-5);
        c.observe_loss(0.08);
        // ewma = 0.25 * 0.08 + 0.75 * 0.04 = 0.02 + 0.03 = 0.05
        assert!(
            (c.ewma_loss() - 0.05).abs() < 1e-5,
            "ewma must add terms, got {}",
            c.ewma_loss()
        );

        // Test smooth decay when target < ratio
        c.set_ratio(0.35);
        c.observe_loss(0.06); // Target is 0.20 < 0.35
        let expected = 0.35 * 0.95;
        assert!(
            (c.ratio() - expected).abs() < 1e-4,
            "must decay toward target, got {}",
            c.ratio()
        );

        // Test exact velocity boundary (0.03 does not boost, > 0.03 does)
        let mut c2 = AdaptiveController::new(FlowClass::Default.params());
        c2.observe_loss(0.0);
        c2.observe_loss(0.06); // velocity = 0.06, velocity_loss = 0.03 (not > 0.03)
        assert_eq!(c2.loss_velocity(), 0.03);
        assert_eq!(
            c2.ratio(),
            0.20,
            "velocity exactly 0.03 must not trigger boost"
        );

        // Now next observation pushes velocity > 0.03
        c2.observe_loss(0.14); // velocity = 0.08 -> loss_velocity = 0.5 * 0.03 + 0.5 * 0.08 = 0.055 > 0.03
        assert!(c2.loss_velocity() > 0.03);
        assert!(c2.ratio() >= 0.35, "loss_velocity > 0.03 triggers boost");

        // Test boundary at 0.05: velocity > 0.03 but loss < 0.05 must NOT boost
        let mut c3 = AdaptiveController::new(FlowClass::Default.params());
        c3.observe_loss(0.0);
        c3.observe_loss(0.049); // velocity = 0.049, loss_velocity = 0.0245
        c3.observe_loss(0.119); // velocity = 0.07, loss_velocity > 0.03
                                // Next: velocity is high, but loss is 0.04 (< 0.05)
        let mut c4 = AdaptiveController::new_for(FlowClass::Bulk.params());
        c4.observe_loss(0.0);
        c4.observe_loss(0.04); // loss = 0.04 (< 0.05)
        assert_eq!(c4.ratio(), 0.10, "loss < 0.05 must not trigger boost");
    }

    #[test]
    fn test_reset_restores_initial_loss_tracking() {
        let mut c = AdaptiveController::new(FlowClass::Default.params());
        c.observe_loss(0.15);
        assert!(c.is_initialized());
        assert!(c.ewma_loss() > 0.0);

        c.reset();
        assert!(!c.is_initialized());
        assert_eq!(c.ewma_loss(), 0.0);
        assert_eq!(c.loss_velocity(), 0.0);
    }

    /// A single decay step from a non-negligible ratio must decay smoothly
    /// (ratio * 0.9), not snap straight to the floor. Kills the `<=` -> `>`
    /// mutant (line 57): that mutant inverts the snap condition so ANY decay
    /// step where `decayed > EPSILON` (i.e. almost always) snaps to the floor
    /// immediately instead of decaying gradually.
    #[test]
    fn single_decay_step_does_not_snap_to_floor_early() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params()); // ratio=0.05, arq=true, floor=0.0
        c.observe_loss(0.0); // one clean-link decay step
        let expected = 0.05 * 0.9; // 0.045, far above f32::EPSILON
        assert!(
            (c.ratio() - expected).abs() < 1e-6,
            "one decay step must land at ratio*0.9 ({expected}), got {}; \
             the buggy mutant snaps straight to the floor (0.0) instead",
            c.ratio()
        );
    }

    #[test]
    fn snaps_up_on_loss_even_from_zero() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        for _ in 0..200 {
            c.observe_loss(0.0);
        }
        assert_eq!(c.ratio(), 0.0);
        c.observe_loss(0.10);
        assert!(c.ratio() >= 0.10, "any loss re-arms FEC immediately");
        assert!(c.repair_count(10) >= 1);
    }

    #[test]
    fn test_set_ratio_and_set_min_ratio() {
        let mut c = AdaptiveController::new(FlowClass::Default.params());
        c.set_ratio(0.35);
        assert!((c.ratio() - 0.35).abs() < 1e-6);
        c.set_ratio(1.5);
        assert_eq!(c.ratio(), 1.0);
        c.set_ratio(-0.5);
        assert_eq!(c.ratio(), 0.0);

        c.set_min_ratio(0.25);
        assert_eq!(c.min_ratio(), 0.25);
        c.set_min_ratio(2.0);
        assert_eq!(c.min_ratio(), 1.0);
        c.set_min_ratio(-1.0);
        assert_eq!(c.min_ratio(), 0.0);
    }

    /// #522: a one-symbol object's repair is a copy, worth sending only to
    /// protect every object (proactive) or when an operator asks for parity.
    #[test]
    fn one_symbol_objects_get_no_proportional_parity_without_a_floor() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        for _ in 0..10 {
            c.observe_loss(0.10);
        }
        c.observe_unprotected(100, 1_000);
        assert!(c.ratio() >= 0.30);
        assert_eq!(emitted(&mut c, 1, 1_000), 0, "copies of one packet in ten");
        assert!(
            emitted(&mut c, 2, 1_000) > 0,
            "multi-symbol objects keep parity"
        );
        c.set_min_ratio(0.10);
        let floor = emitted(&mut c, 1, 1_000);
        assert!(
            floor.abs_diff(100) <= 1,
            "an operator floor still applies: {floor}"
        );
    }

    /// #522: while copies are on, an object goes out bare at least every
    /// `PROBE_MAX_GAP_MS`, however few objects are sent.
    #[test]
    fn proactive_probes_at_least_every_gap_at_low_rates() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_proactive(true);
        c.observe_unprotected(20, 1_000);
        // One object a millisecond: far fewer than PROBE_INTERVAL per gap,
        // so the clock sets the pace, one probe every PROBE_MAX_GAP_MS.
        let bare: u32 = (1..=200u64)
            .map(|i| u32::from(c.next_repair_count(1, i) == 0))
            .sum();
        assert_eq!(u64::from(bare), 200 / PROBE_MAX_GAP_MS, "one probe per gap");
        // One every 50 ms (interactive TCP): a probe only every
        // PROBE_MIN_OBJECTS objects, so most stay protected.
        let mut slow = AdaptiveController::new_for(FlowClass::Bulk.params());
        slow.set_proactive(true);
        slow.observe_unprotected(20, 1_000);
        let bare_slow: u32 = (1..=96u64)
            .map(|i| u32::from(slow.next_repair_count(1, i * 50) == 0))
            .sum();
        assert_eq!(bare_slow, 96 / PROBE_MIN_OBJECTS);
        // Where repair is too slow, copies are forced and the clock adds no
        // probes: only the count does.
        let mut forced = AdaptiveController::new_for(FlowClass::Bulk.params());
        forced.set_too_long_to_repair(true);
        forced.observe_unprotected(100, 1_000);
        let bare_forced: u32 = (1..=96u64)
            .map(|i| u32::from(forced.next_repair_count(1, i * 50) == 0))
            .sum();
        assert_eq!(bare_forced, 0, "a long, lossy path keeps every copy");
        // At a high rate the count still rules.
        let mut f = AdaptiveController::new_for(FlowClass::Bulk.params());
        f.set_proactive(true);
        f.observe_unprotected(20, 1_000);
        f.last_probe_ms = 5;
        let bare_fast: u32 = (0..3 * PROBE_INTERVAL)
            .map(|_| u32::from(f.next_repair_count(1, 5) == 0))
            .sum();
        assert_eq!(bare_fast, 3);
    }

    /// #522: the raw loss history loses weight with time, so fresh probes
    /// move the estimate sooner, but the estimate itself holds.
    #[test]
    fn raw_loss_history_halves_with_time_and_keeps_the_estimate() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.observe_unprotected(200, 2_000); // ~10% over a full window
        let est = c.raw_loss();
        let weight = c.raw_loss.1;
        c.decay_raw_loss(0); // first use: starts the count
        assert!((c.raw_loss.1 - weight).abs() < 1e-9);
        c.decay_raw_loss(RAW_LOSS_HALF_LIFE_MS / 8 - 1);
        assert!((c.raw_loss.1 - weight).abs() < 1e-9, "too soon to decay");
        let mut edge = c.clone();
        edge.decay_raw_loss(RAW_LOSS_HALF_LIFE_MS / 8);
        assert!(edge.raw_loss.1 < weight, "decays once an eighth has passed");
        c.decay_raw_loss(RAW_LOSS_HALF_LIFE_MS);
        assert!(
            (c.raw_loss.1 - weight / 2.0).abs() < 1e-6,
            "{}",
            c.raw_loss.1
        );
        assert!((c.raw_loss() - est).abs() < 1e-12, "the estimate is kept");
        // Long after, the history keeps its minimum weight.
        c.decay_raw_loss(1_000 * RAW_LOSS_HALF_LIFE_MS);
        assert!((c.raw_loss.1 - RAW_LOSS_MIN_WEIGHT).abs() < 1e-9);
        assert!((c.raw_loss() - est).abs() < 1e-12);
        // A clean run of probes now pulls the estimate down within a few
        // times the minimum weight, not RAW_LOSS_WINDOW.
        c.observe_unprotected(0, 450);
        assert!(c.raw_loss() < est / 9.0, "{}", c.raw_loss());
        // A history already under the minimum is left alone.
        let mut small = AdaptiveController::new_for(FlowClass::Bulk.params());
        small.raw_loss = (1.0, 50.0);
        small.decay_raw_loss(0);
        small.decay_raw_loss(10 * RAW_LOSS_HALF_LIFE_MS);
        assert!((small.raw_loss.1 - 50.0).abs() < 1e-9);
    }

    /// Clean after loss: with time decay and probes on a clock, copies stop
    /// within seconds even at a few hundred packets a second.
    #[test]
    fn copies_stop_soon_after_the_loss_does_at_low_rates() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_proactive(true);
        c.observe_unprotected(160, 2_000); // 8%: two copies each
        c.observe_loss(0.0);
        assert!(c.is_proactive());
        // 300 packets/s; every probe arrives, feedback every 30 ms.
        let mut ms = 0;
        let mut bare = 0;
        while c.is_proactive() && ms < 30_000 {
            ms += 3;
            if c.next_repair_count(1, ms) == 0 {
                bare += 1;
            }
            if ms % 30 == 0 {
                c.observe_unprotected(0, bare);
                bare = 0;
            }
        }
        assert!(!c.is_proactive(), "still copying after {ms} ms");
        assert!(ms < 20_000, "copies outlived the loss by {ms} ms");
    }

    /// One-symbol objects between multi-symbol ones (L2 frames, QUIC's pinned
    /// symbol) must not wipe the parity credit the multi-symbol ones earn.
    #[test]
    fn one_symbol_objects_leave_the_parity_credit_alone() {
        let mut c = AdaptiveController::new_for(FlowClass::Bulk.params());
        c.set_ratio(0.10);
        let mut parity = 0;
        for _ in 0..50 {
            assert_eq!(c.next_repair_count(1, 0), 0);
            parity += c.next_repair_count(2, 0);
        }
        assert_eq!(parity, 10, "2 symbols x 10% x 50 objects");
        c.set_ratio(0.0);
        assert_eq!(c.next_repair_count(2, 0), 0);
        c.set_ratio(0.10);
        let after: u32 = (0..4).map(|_| c.next_repair_count(2, 0)).sum();
        assert_eq!(after, 0, "a clean spell still drops the credit");
    }

    #[test]
    fn sliding_decay_preserves_partial_repairs_only_while_active() {
        let mut credit = SlidingCredit::default();
        credit.observe(0.0, 10);
        assert_eq!(credit.estimate.decay_ms, 0);
        credit.observe(0.125, 100);
        for _ in 0..53 {
            credit.plan(0, 1_000, 100);
        }
        assert_eq!(credit.bytes, 750.0);
        credit.observe(0.0, 350);
        assert_eq!(credit.estimate.rate, 0.1875);
        assert_eq!(credit.bytes, 750.0);
        credit.observe(0.0, 1_100);
        assert_eq!(credit.estimate.rate, 0.0);
        assert_eq!(credit.bytes, 0.0);
        // Clean traffic must not keep rescheduling an inactive timer.
        let stopped = credit.estimate.decay_ms;
        credit.observe(0.0, 2_000);
        assert_eq!(credit.estimate.decay_ms, stopped);
    }

    #[test]
    fn sliding_initial_tokens_are_retained_once_even_on_a_slow_start() {
        let mut credit = SlidingCredit::default();
        for i in 0..=50 {
            // Each packet is a full burst interval after the previous one.
            let now = 100 + i * u64::from(DUPLICATE_BURST_MS);
            assert_eq!(credit.plan(0, 500, now), 0);
            assert_eq!(credit.retain, i < 50);
            assert!(!credit.can_retry(1, now));
        }
    }

    #[test]
    fn sliding_repair_rate_tracks_loss_between_threshold_and_cap() {
        // Count actual repairs in two windows of equally sized sources.
        // Above the threshold each window needs one spare row plus
        // headroom for one and a half times the reported losses.
        for (loss, expected) in [(0.0009, 0), (0.001, 2), (0.0625, 5), (0.125, 8), (0.25, 10)] {
            let mut credit = SlidingCredit::default();
            credit.observe(loss, 100);
            for _ in 0..50 {
                credit.plan(0, 1_000, 100);
            }
            let repairs: u32 = (0..32).map(|_| credit.plan(0, 1_000, 100)).sum();
            assert_eq!(repairs, expected, "loss {loss}");
        }
    }

    #[test]
    fn sliding_queue_respects_the_ordinary_copy_and_discards_fractional_credit() {
        let mut credit = SlidingCredit::default();
        credit.observe(0.125, 100);
        // Three eligible packets pay for three quarters of one repair.
        for _ in 0..53 {
            assert_eq!(credit.plan(0, 1_000, 100), 0);
        }
        credit.set_queue_standing(false);
        assert_eq!(credit.plan(0, 1_000, 100), 1);
        for _ in 0..3 {
            assert_eq!(credit.plan(0, 1_000, 100), 0);
        }
        credit.set_queue_standing(true);
        credit.observe(0.5, 100);
        credit.set_queue_standing(false);
        // No queued loss increase, no carry across the queue interval.
        for i in 1..=16 {
            assert_eq!(credit.plan(0, 1_000, 100), u32::from(i % 4 == 0));
        }
        credit.set_queue_standing(true);
        // The bucket is empty. After a refill, only an ordinary copy
        // already owed is permitted to go out.
        assert_eq!(credit.plan(1, 1_000, 100), 0);
        assert_eq!(credit.plan(0, 1_000, 101), 0);
        assert_eq!(credit.plan(1, 1_000, 101), 1);
        assert_eq!(credit.plan(2, 1_000, 101), 2);
        assert!(credit.retain && !credit.can_retry(1, 101));
    }

    #[test]
    fn sliding_mixed_lengths_protect_long_targets_within_the_byte_budget() {
        let mut credit = SlidingCredit::default();
        credit.observe(0.125, 100);
        for _ in 0..50 {
            assert_eq!(credit.plan(0, 1_200, 100), 0);
        }
        let mut large = 0;
        let mut small = 0;
        let mut spent = 0;
        for i in 1..=32 {
            let long = credit.plan(0, 1_200, 100);
            large += long;
            spent += 1_200 * long;
            assert!(spent <= 400 * i - 100);
            let short = credit.plan(0, 400, 100);
            small += short;
            spent += 400 * short;
            assert!(spent <= 400 * i);
        }
        assert_eq!((large, small), (8, 8));
    }

    #[test]
    fn sliding_reservation_expires_after_one_window_or_on_queue_backoff() {
        for queue in [false, true] {
            let mut credit = SlidingCredit::default();
            credit.observe(0.125, 100);
            for _ in 0..51 {
                assert_eq!(credit.plan(0, 1_200, 100), 0);
            }
            if queue {
                credit.set_queue_standing(true);
                credit.set_queue_standing(false);
            }
            let first_repair = if queue {
                4
            } else {
                crate::rlnc_window::MAX_WINDOW
            };
            for _ in 1..first_repair {
                assert_eq!(credit.plan(0, 100, 100), 0);
            }
            assert_eq!(credit.plan(0, 100, 100), 1);
        }
    }

    #[test]
    fn sliding_default_rate_and_retries_are_bounded() {
        let mut credit = SlidingCredit::default();
        credit.observe(0.5, 100);
        for _ in 0..50 {
            assert_eq!(credit.plan(1, 1_000, 100), 1);
            assert!(credit.retain && !credit.can_retry(1, 100));
        }
        let mut original = 0;
        let mut repairs = 0;
        for len in [1_000u16, 256, 512, 1_448, 448]
            .into_iter()
            .cycle()
            .take(200)
        {
            original += u32::from(len);
            let n = credit.plan(1, usize::from(len), 100);
            assert!(credit.member && credit.retain && n <= 1);
            repairs += n * u32::from(len);
            assert!(repairs * 16 <= original * 5);
        }
        assert!(original * 5 - repairs * 16 < 16 * 1_448);
        for _ in 0..original / 8 / 1_000 {
            assert!(credit.take_retry(1_000, 102));
        }
        assert!(!credit.take_retry(1_000, 102));
        credit.queued = true;
        assert_eq!(credit.plan(1, 1_000, 100), 0);
        assert!(!credit.take_retry(1, 103));
        credit.queued = false;
        assert!(!credit.take_retry(1, 103));
        credit.plan(1, 1_000, 104);
        assert!(!credit.take_retry(1, 200));
    }

    #[test]
    fn sliding_default_credit_cools_without_a_feedback_clock() {
        let mut credit = SlidingCredit::default();
        credit.observe(0.5, 100);
        credit.observe(0.0, 349);
        assert_eq!(credit.estimate.rate, 0.3125);
        credit.observe(0.0, 350);
        assert_eq!(credit.estimate.rate, 0.25);
        credit.observe(0.0, 1_349);
        assert_eq!(credit.estimate.rate, 0.0625);
        credit.observe(0.0, 1_599);
        assert_eq!(credit.estimate.rate, 0.0);
        credit.observe(0.1, 8_000);
        credit.observe(0.01, 8_001);
        assert!(credit.estimate.rate > 0.2);
        credit.observe(0.0, u64::MAX);
        assert_eq!(credit.estimate.rate, 0.0);
    }

    #[test]
    fn sliding_startup_refills_are_bounded_and_earn_no_credit() {
        let mut credit = SlidingCredit::default();
        for now in 100..=110 {
            for _ in 0..if now == 100 { 50 } else { 5 } {
                assert_eq!(credit.plan(0, 1_000, now), 0);
                assert_eq!(credit.retain, now < 110);
                assert!(!credit.member && !credit.fast);
                assert!(!credit.can_retry(1, now));
            }
        }
        for now in [111, 1_000, 2_000] {
            assert_eq!(credit.plan(0, 1_000, now), 0);
            assert!(!credit.retain && !credit.can_retry(1, now));
        }
    }

    #[test]
    fn sliding_rearms_at_one_full_burst_interval() {
        let mut credit = SlidingCredit::default();
        for _ in 0..50 {
            credit.plan(0, 1_000, 100);
        }
        credit.plan(0, 1_000, 110);
        assert!(!credit.retain);
        credit.plan(0, 1_000, 110);
        assert!(credit.retain);
        assert!(!credit.can_retry(1, 110));
    }

    #[test]
    fn sliding_rearms_only_for_a_draining_bucket_after_idle() {
        let mut credit = SlidingCredit::default();
        for _ in 0..64 {
            credit.plan(0, 1_000, 100);
        }
        assert!(credit.can_retry(1_000, 100));
        for now in [200, 220, 240, 260] {
            assert_eq!(credit.plan(0, 1_000, now), 0);
            assert!(!credit.retain && !credit.can_retry(1, now));
        }
        // A new burst under a queue can keep startup packets, but
        // cannot spend pre-idle credit or earn any while queued.
        credit.set_queue_standing(true);
        assert_eq!(credit.plan(1, 1_000, 260), 1);
        assert!(credit.retain && !credit.can_retry(1, 260));
        for _ in 2..64 {
            assert_eq!(credit.plan(0, 1_000, 260), 0);
            assert!(credit.retain && !credit.member);
        }
        credit.set_queue_standing(false);
        assert!(!credit.can_retry(1, 261));
        for _ in 0..8 {
            assert_eq!(credit.plan(0, 1_000, 261), 0);
        }
        assert!(credit.take_retry(1_000, 261));
        assert!(!credit.can_retry(1, 261));
    }

    #[test]
    fn sliding_queue_between_sends_discards_old_credit() {
        let mut credit = SlidingCredit::default();
        for _ in 0..64 {
            credit.plan(0, 1_000, 100);
        }
        assert!(credit.can_retry(1_000, 101));
        credit.set_queue_standing(true);
        credit.set_queue_standing(false);
        assert!(!credit.can_retry(1, 102));
        for _ in 0..8 {
            credit.plan(0, 1_000, 103);
        }
        assert!(credit.take_retry(1_000, 104));
        assert!(!credit.can_retry(1, 104));
    }

    #[test]
    fn sliding_queued_startup_keeps_sources_without_earning_credit() {
        let mut credit = SlidingCredit {
            queued: true,
            ..SlidingCredit::default()
        };
        for now in [100, 110, 199, 200] {
            // The copy is still sent. Only a fast flow after the queue
            // clears can pay for another attempt within the deadline.
            assert_eq!(credit.plan(1, 1_000, now), 1);
            assert_eq!(credit.retain, now < 200);
            assert!(!credit.can_retry(1, now));
            for _ in 0..64 {
                assert_eq!(credit.plan(0, 1_000, now), 0);
                assert_eq!(credit.retain, now < 200);
                assert!(!credit.fast && !credit.member);
                assert!(!credit.take_retry(1, now));
            }
        }
        credit.queued = false;
        assert!(!credit.can_retry(1, 200));
    }

    #[test]
    fn sliding_default_clean_rate_does_not_keep_rearming_retry_memory() {
        let mut credit = SlidingCredit::default();
        for now in 10..=260 {
            for _ in 0..32 {
                assert_eq!(credit.plan(0, 1_000, now), 0);
            }
            if now == 11 || now == 110 {
                assert!(credit.retain);
            }
            if now >= 111 {
                assert!(credit.fast && !credit.retain && !credit.member);
                assert!(!credit.can_retry(1, now));
            }
        }
        credit.observe(0.1, 261);
        for _ in 0..8 {
            credit.plan(0, 1_000, 261);
            assert!(credit.retain && credit.member);
        }
        assert!(credit.take_retry(1_000, 261));
        assert!(!credit.take_retry(1, 261));
        for now in 262..=1_600 {
            for _ in 0..8 {
                credit.plan(0, 1_000, now);
            }
        }
        assert!(!credit.retain && !credit.member);
        assert!(!credit.take_retry(1, 1_600));
    }

    #[test]
    fn sliding_default_byte_burst_and_retry_failures_do_not_overdraw() {
        let mut credit = SlidingCredit::default();
        for _ in 0..4_096 {
            credit.plan(0, 1024, 100);
        }
        for _ in 0..32 {
            assert!(credit.can_retry(1024, 100));
            assert!(credit.take_retry(1024, 100));
        }
        assert!(!credit.take_retry(1, 100));
        for _ in 0..8 {
            credit.plan(0, 1024, 100);
        }
        for len in [0, 1025, u16::MAX] {
            assert!(!credit.take_retry(len, 100));
        }
        assert!(credit.take_retry(1024, 100));
        assert!(!credit.take_retry(1, 100));
    }

    #[test]
    fn queue_standing_getter_and_sliding_credit_for_path_preserve_state() {
        let mut bulk = AdaptiveController::new(FlowClass::Bulk.params());
        assert!(!bulk.queue_standing());
        bulk.set_queue_standing(true);
        assert!(bulk.queue_standing());
        bulk.set_queue_standing(false);
        assert!(!bulk.queue_standing());

        let estimate = SlidingRate {
            rate: 0.25,
            decay_ms: 500,
        };
        let credit = SlidingCredit::for_path(&bulk, estimate);
        assert_eq!(credit.estimate.rate, 0.25);
        assert_eq!(credit.estimate.decay_ms, 500);
    }
}
