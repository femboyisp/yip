//! Sliding-window RLC and RLNC over one-symbol objects (#570).
//!
//! Almost every yip object is one symbol: a full 1400-byte inner packet seals
//! to 1416 bytes, under the 1436-byte symbol of a converged 1500-byte path.
//! Reed-Solomon over one source symbol can only make copies, so a copy
//! protects the one packet it copies. Both sliding codecs code *across* objects:
//! a repair symbol is a random linear combination, over GF(2^8), of up to
//! [`MAX_WINDOW`] recent one-symbol ciphertexts of the same sender shard, and
//! recovers any one of them that is lost (any `n` of them with `n` repairs,
//! bar a singular draw).
//!
//! # Wire
//!
//! A repair is an ordinary data frame. Its fields mean:
//!
//! - `counter`: the wire counter of the newest member, so counter steering
//!   sends the repair to the shard that holds its members. The repair takes
//!   no counter of its own: a lost repair is not a gap in the peer's sequence.
//! - RLNC-v1 `payload_id`: `[CODEC_RLNC_V1, mask]`, `mask` 24 bits. Bit `j` set means
//!   the counter `newest - (j + 1) * stride` is a member.
//! - RLNC-v1 `object_id`: `(stride - 1) << 12 | seed`, the stride of the sender's
//!   counters (1..=16) and a 12-bit seed telling apart repairs over the same
//!   members.
//! - RLC-v1 `payload_id`: `[CODEC_RLC_V1, stride, 0xf0, count]`. Consecutive
//!   symbols use RFC 8681's dense GF(256) coefficients (DT=15). `object_id`
//!   is the 16-bit repair key. The first counter is implied by the newest
//!   counter, stride and count, so yip needs no separate FECFRAME source IDs.
//! - `object_size`: the members' coded [`source_meta`] (length, key phase,
//!   class), combined with the same coefficients as their bytes.
//!   For RLC the last three bytes are the coded Flow ID and length of the
//!   RFC 8681 source prefix. The Flow ID packs the phase and class.
//! - the symbol: the members' ciphertexts, zero-padded to the longest, coded.
//!
//! The coefficients are drawn from the header ([`RepairHeader::coefficients`]),
//! never sent, and never zero, so one repair always recovers one loss.
//!
//! Coding is over ciphertext: a recovered packet still has to open under the
//! session's AEAD, and the replay window still applies to it.
//!
//! # Bounds
//!
//! A repair names at most [`MAX_WINDOW`] members within [`MASK_SLOTS`] stride
//! steps. The [`WindowDecoder`] keeps at most [`MAX_UNKNOWNS`] unknown members
//! (its columns) and as many equations (its rows, kept in reduced row echelon
//! form), each at most [`META_LEN`] + [`MAX_CODED_LEN`] bytes, for at most
//! [`ROW_TTL_MS`]. Each pending row also tracks one coefficient per input
//! equation. One repair or one late source costs at most
//! `MAX_WINDOW + 2 * MAX_UNKNOWNS` symbol operations plus expiry and
//! eviction. Each discarded input takes at most one pass over the other
//! pending rows, at most 496 row additions in total for a full 32-row
//! window. No extra copies of symbols are retained to rebuild the decoder.
//! Pending equations and undrained recoveries share the same slot limit.
#![forbid(unsafe_code)]

use crate::gf256;
use crate::rlnc::{scale_row, splitmix32};
use crate::rs::mul_add_row;
use std::collections::VecDeque;

/// Codec tag for consecutive RLC windows in `payload_id[0]`.
pub const CODEC_RLC_V1: u8 = 0x02;
/// Codec tag for masked RLNC windows in `payload_id[0]`.
pub const CODEC_RLNC_V1: u8 = 0x03;

/// Most members one repair covers.
pub const MAX_WINDOW: usize = 16;

/// Stride steps below the newest member that the mask can name.
pub const MASK_SLOTS: u64 = 24;

/// Largest sender stride a repair can say.
pub const MAX_STRIDE: u64 = 16;

/// Longest coded symbol: members longer than this are not coded.
pub const MAX_CODED_LEN: usize = 2048;

/// Unknown members the decoder tracks at once.
pub const MAX_UNKNOWNS: usize = 32;

/// How long an equation waits for the members it lacks.
pub const ROW_TTL_MS: u64 = 1_000;

/// Coded member metadata: `[len_hi, len_lo, phase | class << 1, 0]`.
pub const META_LEN: usize = 4;

/// RLNC-v1 packs its seed in the low 12 bits of the object ID.
pub const SEED_MASK: u16 = 0x0fff;

const MASK_BITS: u32 = 0x00ff_ffff;

/// Metadata of one member, coded with its bytes: its ciphertext length, the
/// key phase of its counter, and its flow class index (0..=3).
#[must_use]
pub fn source_meta(len: usize, phase: bool, class: u8) -> [u8; META_LEN] {
    let len = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
    [len[0], len[1], u8::from(phase) | ((class & 0x03) << 1), 0]
}

/// Read back [`source_meta`]: `(len, phase, class)`, or `None` for bytes no
/// member could have had (a decode that went wrong).
#[must_use]
pub fn parse_meta(meta: [u8; META_LEN]) -> Option<(usize, bool, u8)> {
    let len = usize::from(u16::from_be_bytes([meta[0], meta[1]]));
    if len == 0 || len > MAX_CODED_LEN || meta[2] & !0x07 != 0 || meta[3] != 0 {
        return None;
    }
    Some((len, meta[2] & 1 == 1, (meta[2] >> 1) & 0x03))
}

/// Which members a repair covers and how they are combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairHeader {
    /// Plain counter of the newest member.
    newest: u64,
    /// Bit `j`: the counter `newest - (j + 1) * stride` is a member.
    mask: u32,
    /// Distance between two of the sender shard's counters (1..=16).
    stride: u8,
    /// RLNC seed or RLC repair key.
    seed: u16,
    rlc: bool,
}

impl RepairHeader {
    /// Plain counter of the newest member.
    #[must_use]
    pub fn newest(&self) -> u64 {
        self.newest
    }

    /// Bit `j`: the counter `newest - (j + 1) * stride` is a member.
    #[must_use]
    pub fn mask(&self) -> u32 {
        self.mask
    }

    /// Distance between two of the sender shard's counters (1..=16).
    #[must_use]
    pub fn stride(&self) -> u8 {
        self.stride
    }

    /// The 12-bit RLNC seed or 16-bit RLC repair key.
    #[must_use]
    pub fn seed(&self) -> u16 {
        self.seed
    }

    /// An RLNC header, or `None` if the wire cannot carry these fields:
    /// a stride outside `1..=16`, a mask past 24 bits or naming more than
    /// [`MAX_WINDOW`] members, a member below counter 0, or a seed past 12
    /// bits.
    #[must_use]
    pub fn new(newest: u64, mask: u32, stride: u64, seed: u16) -> Option<Self> {
        if seed & !SEED_MASK != 0 {
            return None;
        }
        Self::checked(newest, mask, stride, seed, false)
    }

    fn checked(newest: u64, mask: u32, stride: u64, seed: u16, rlc: bool) -> Option<Self> {
        if !(1..=MAX_STRIDE).contains(&stride)
            || mask & !MASK_BITS != 0
            || usize::try_from(mask.count_ones()).ok()? >= MAX_WINDOW
        {
            return None;
        }
        if mask != 0 {
            let lowest = u64::from(32 - mask.leading_zeros());
            newest.checked_sub(lowest.checked_mul(stride)?)?;
        }
        Some(Self {
            newest,
            mask,
            stride: u8::try_from(stride).ok()?,
            seed,
            rlc,
        })
    }

    /// Select RLC only if every stride slot is present and there are
    /// at least two members. A mask with holes still needs RLNC.
    #[must_use]
    pub fn prefer_rlc(mut self) -> Self {
        self.rlc = self.mask != 0 && self.mask.trailing_ones() == self.mask.count_ones();
        self
    }

    /// Whether this repair uses the dense consecutive RLC format.
    #[must_use]
    pub fn is_rlc(&self) -> bool {
        self.rlc
    }

    /// The `(object_id, payload_id)` that carry this header.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a window holds at most MAX_WINDOW members"
    )]
    pub fn to_wire(&self) -> (u16, [u8; 4]) {
        if self.rlc {
            let n = u8::try_from(self.len()).expect("bounded window");
            return (self.seed, [CODEC_RLC_V1, self.stride, 0xf0, n]);
        }
        let object_id = (u16::from(self.stride - 1) << 12) | self.seed;
        let m = self.mask.to_be_bytes();
        (object_id, [CODEC_RLNC_V1, m[1], m[2], m[3]])
    }

    /// Parse a header from a frame's fields. `newest` is the frame's plain
    /// counter. `None` for any other codec or any field no sender writes.
    #[must_use]
    pub fn from_wire(newest: u64, object_id: u16, payload_id: [u8; 4]) -> Option<Self> {
        match payload_id {
            [CODEC_RLC_V1, stride, 0xf0, n] if (2..=MAX_WINDOW).contains(&usize::from(n)) => {
                let mask = (1_u32 << (n - 1)) - 1;
                Self::checked(newest, mask, u64::from(stride), object_id, true)
            }
            [CODEC_RLNC_V1, a, b, c] => {
                let mask = u32::from_be_bytes([0, a, b, c]);
                let stride = u64::from(object_id >> 12) + 1;
                Self::new(newest, mask, stride, object_id & SEED_MASK)
            }
            _ => None,
        }
    }

    /// How many members the repair covers (1..=[`MAX_WINDOW`]).
    #[must_use]
    #[expect(clippy::expect_used, reason = "the mask has at most 24 bits")]
    pub fn len(&self) -> usize {
        usize::try_from(self.mask.count_ones()).expect("mask has at most 24 bits") + 1
    }

    /// Always false: a repair covers at least its newest member.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The members' plain counters, oldest first, into `out`; returns how
    /// many there are.
    pub fn members(&self, out: &mut [u64; MAX_WINDOW]) -> usize {
        let stride = u64::from(self.stride);
        let mut n = 0;
        for j in (0..MASK_SLOTS).rev() {
            if self.mask & (1 << j) != 0 {
                // `new` checked the lowest member does not underflow.
                out[n] = self.newest - (j + 1) * stride;
                n += 1;
            }
        }
        out[n] = self.newest;
        n + 1
    }

    /// The members' coefficients, oldest first, all nonzero. RLC uses
    /// the repair key alone. RLNC mixes the seed with the whole window.
    #[must_use]
    #[expect(clippy::expect_used, reason = "a remainder of 255 fits u8")]
    pub fn coefficients(&self) -> [u8; MAX_WINDOW] {
        if self.rlc {
            return crate::rlc::coefficients(self.seed, self.len());
        }
        let [a, b, c, d, e, f, g, h] = self.newest.to_le_bytes();
        let mut s = u32::from_le_bytes([a, b, c, d])
            ^ u32::from_le_bytes([e, f, g, h]).rotate_left(16)
            ^ self.mask.rotate_left(7)
            ^ (u32::from(self.seed) << 20)
            ^ (u32::from(self.stride) << 27)
            ^ 0x2545_f491;
        let mut c = [0u8; MAX_WINDOW];
        for coeff in c.iter_mut().take(self.len()) {
            // 1..=255: never zero.
            *coeff = u8::try_from(splitmix32(&mut s) % 255).expect("remainder fits u8") + 1;
        }
        c
    }
}

/// A Realtime repair ends at the target. A 20 ms voice stream rarely has
/// another packet ready when the copy timer fires, so look back up to seven
/// strides instead of delaying the original or waiting for future packets.
/// The resulting mask plus the target names at most eight members.
pub fn realtime_mask(target: u64, stride: u64, mut is_member: impl FnMut(u64) -> bool) -> u32 {
    let mut mask = 0;
    let mut counter = target;
    for bit in 0..7 {
        let Some(previous) = counter.checked_sub(stride) else {
            break;
        };
        counter = previous;
        mask |= u32::from(is_member(previous)) << bit;
    }
    mask
}

/// The members a repair for `target` covers: `target` and the counters after
/// it, one stride apart, that `is_member` accepts, at most [`MAX_WINDOW`] in
/// all and at most [`MASK_SLOTS`] strides from the first. Returns the header
/// fields `(newest, mask)` and the members, oldest first, in `out`, with
/// their count. `target` itself is not checked: the caller has it.
/// Stop at `send_counter`, the next unreserved counter. This avoids up to
/// 24 empty lookups on a sparse stream without changing the coded window.
pub fn plan_window(
    target: u64,
    stride: u64,
    send_counter: u64,
    out: &mut [u64; MAX_WINDOW],
    mut is_member: impl FnMut(u64) -> bool,
) -> (u64, u32, usize) {
    let stride = stride.max(1);
    out[0] = target;
    let mut n = 1;
    for k in 1..=MASK_SLOTS {
        if n == MAX_WINDOW {
            break;
        }
        let Some(c) = k.checked_mul(stride).and_then(|d| target.checked_add(d)) else {
            break;
        };
        if c >= send_counter {
            break;
        }
        if is_member(c) {
            out[n] = c;
            n += 1;
        }
    }
    let newest = out[n - 1];
    let mut mask = 0u32;
    for &m in &out[..n - 1] {
        let j = (newest - m) / stride - 1;
        mask |= 1 << j;
    }
    (newest, mask, n)
}

/// Code the members `sources` (`(ciphertext, meta)`, oldest first, as many
/// as `header` names) into `out`, returning the coded metadata. `None` if the
/// count does not match the header, a member is empty, or one is longer than
/// [`MAX_CODED_LEN`].
pub fn encode_repair(
    header: &RepairHeader,
    sources: &[(&[u8], [u8; META_LEN])],
    out: &mut Vec<u8>,
) -> Option<[u8; META_LEN]> {
    if sources.len() != header.len()
        || sources
            .iter()
            .any(|(d, _)| d.is_empty() || d.len() > MAX_CODED_LEN)
    {
        return None;
    }
    let len = sources.iter().map(|(d, _)| d.len()).max()?;
    out.clear();
    out.resize(len, 0);
    let mut meta = [0u8; META_LEN];
    let coeffs = header.coefficients();
    for (&c, (data, m)) in coeffs.iter().zip(sources) {
        mul_add_row(c, data, &mut out[..data.len()]);
        mul_add_row(c, m, &mut meta);
    }
    // Byte permutation commutes with the GF(256) sum. Put the three
    // coded ADUI prefix bytes directly before the coded ciphertext.
    if header.rlc {
        let [hi, lo, flow, reserved] = meta;
        meta = [reserved, flow, hi, lo];
    }
    Some(meta)
}

/// What the receiver holds of one member of a repair.
#[derive(Debug, Clone, Copy)]
pub enum Member<'a> {
    /// Received: its ciphertext and [`source_meta`].
    Known {
        /// The member's metadata, as the sender coded it.
        meta: [u8; META_LEN],
        /// The member's ciphertext.
        data: &'a [u8],
    },
    /// Not received (yet): one of the unknowns.
    Missing,
    /// Delivered, but not kept: the repair cannot be used.
    Unusable,
}

/// What a repair did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// Every member was already there.
    Redundant,
    /// A member was unavailable, the repair did not fit the kept members,
    /// or pending equations and undrained recoveries filled the window.
    Unusable,
    /// Field values no sender writes; dropped.
    Malformed,
    /// Kept, waiting for more repairs or late members.
    Pending,
    /// This many members were recovered; see [`WindowDecoder::pop_recovered`].
    Recovered(usize),
}

/// A member the decoder recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// True when solving this member consumed an RLC repair. A solution
    /// can use both codecs, but is counted only once.
    pub is_rlc: bool,
    /// Its plain counter.
    pub counter: u64,
    /// Its key phase.
    pub phase: bool,
    /// Its flow class index (0..=3).
    pub class: u8,
    /// Its ciphertext.
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Row {
    /// Coefficient per column.
    coeffs: [u8; MAX_UNKNOWNS],
    /// Coefficient of each original repair in the reduced row. Slots index
    /// `WindowDecoder::inputs`, independently of the pivot order.
    inputs: [u8; MAX_UNKNOWNS],
    /// `meta || data`.
    sym: Vec<u8>,
    /// The column this row is solved for (its leading 1).
    pivot: usize,
}

#[derive(Debug, Clone, Copy)]
struct Input {
    born_ms: u64,
    is_rlc: bool,
}

impl Row {
    /// `self += c * other`.
    fn axpy(&mut self, c: u8, other: &Self) {
        if c == 0 {
            return;
        }
        for (a, &b) in self.coeffs.iter_mut().zip(&other.coeffs) {
            *a ^= gf256::mul(c, b);
        }
        mul_add_row(c, &other.inputs, &mut self.inputs);
        // Grow to the longer symbol (no-op when already as long).
        self.sym.resize(self.sym.len().max(other.sym.len()), 0);
        mul_add_row(c, &other.sym, &mut self.sym[..other.sym.len()]);
    }

    fn nonzero(&self) -> usize {
        self.coeffs.iter().filter(|&&c| c != 0).count()
    }
}

/// Receiver side of RLNC-v1: gathers repairs as equations over the members
/// still missing, in reduced row echelon form, and gives back each member as
/// soon as it is determined. Bounded as the module docs say.
#[derive(Debug, Clone, Default)]
pub struct WindowDecoder {
    /// The unknown member each column stands for.
    cols: [Option<u64>; MAX_UNKNOWNS],
    rows: Vec<Row>,
    inputs: Vec<Input>,
    recovered: VecDeque<Recovered>,
    /// Members recovered, all time.
    recovered_total: u64,
    /// Equations dropped unsolved (expired or evicted), all time.
    dropped_total: u64,
}

impl WindowDecoder {
    /// An empty decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cols: [None; MAX_UNKNOWNS],
            rows: Vec::new(),
            inputs: Vec::new(),
            recovered: VecDeque::new(),
            recovered_total: 0,
            dropped_total: 0,
        }
    }

    /// Members solved since this decoder started, before the caller opens
    /// them (`Transport::note_rlnc_recovered` counts those that open).
    #[must_use]
    pub fn recovered_total(&self) -> u64 {
        self.recovered_total
    }

    /// Equations dropped before they solved anything.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// Equations waiting.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.rows.len()
    }

    /// Whether `counter` is one of the unknowns: a late copy of it can
    /// complete an equation (see [`Self::on_source`]).
    #[must_use]
    pub fn is_waiting_on(&self, counter: u64) -> bool {
        !self.rows.is_empty() && self.cols.contains(&Some(counter))
    }

    /// The next recovered member, oldest recovery first. Drain the queue
    /// after each recovery to leave the full window available for repairs.
    pub fn pop_recovered(&mut self) -> Option<Recovered> {
        self.recovered.pop_front()
    }

    /// Take one repair. `member` says what the receiver holds of each member
    /// counter. The repair's coded metadata is `coded_meta` and its symbol
    /// `coded`.
    pub fn on_repair<'a>(
        &mut self,
        header: &RepairHeader,
        coded_meta: [u8; META_LEN],
        coded: &[u8],
        now_ms: u64,
        mut member: impl FnMut(u64) -> Member<'a>,
    ) -> RepairOutcome {
        if coded.is_empty() || coded.len() > MAX_CODED_LEN {
            return RepairOutcome::Malformed;
        }
        // Restore the shared row layout before subtracting known
        // members or combining an RLC equation with an RLNC equation.
        let coded_meta = if header.rlc {
            let [reserved, flow, hi, lo] = coded_meta;
            if reserved != 0 {
                return RepairOutcome::Malformed;
            }
            [hi, lo, flow, reserved]
        } else {
            coded_meta
        };
        self.expire(now_ms);
        // Each pending equation can become one recovered member. Reserve
        // that space up front so even a caller that never drains the queue
        // cannot accumulate unbounded output or lose a previous recovery.
        if self.rows.len() + self.recovered.len() >= MAX_UNKNOWNS {
            return RepairOutcome::Unusable;
        }
        let mut counters = [0u64; MAX_WINDOW];
        let n = header.members(&mut counters);
        let coeffs = header.coefficients();
        let mut sym = Vec::with_capacity(META_LEN + coded.len());
        sym.extend_from_slice(&coded_meta);
        sym.extend_from_slice(coded);
        let mut unknown = [(0u64, 0u8); MAX_WINDOW];
        let mut u = 0;
        for (&c, &counter) in coeffs.iter().zip(&counters[..n]) {
            match member(counter) {
                Member::Known { meta, data } => {
                    // The sender pads every member to the longest.
                    if data.is_empty() || data.len() > coded.len() {
                        return RepairOutcome::Unusable;
                    }
                    mul_add_row(c, &meta, &mut sym[..META_LEN]);
                    mul_add_row(c, data, &mut sym[META_LEN..META_LEN + data.len()]);
                }
                Member::Missing => {
                    unknown[u] = (counter, c);
                    u += 1;
                }
                Member::Unusable => return RepairOutcome::Unusable,
            }
        }
        if u == 0 {
            return RepairOutcome::Redundant;
        }
        let mut row = Row {
            coeffs: [0; MAX_UNKNOWNS],
            inputs: [0; MAX_UNKNOWNS],
            sym,
            pivot: 0,
        };
        for &(counter, c) in &unknown[..u] {
            let col = self.column_for(counter, &unknown[..u]);
            row.coeffs[col] = c;
        }
        // The admission check reserved a slot for this repair.
        row.inputs[self.inputs.len()] = 1;
        if self.insert(row) {
            self.inputs.push(Input {
                born_ms: now_ms,
                is_rlc: header.rlc,
            });
        }
        match self.collect_solved() {
            0 => RepairOutcome::Pending,
            k => RepairOutcome::Recovered(k),
        }
    }

    /// A member arrived after a repair counted it unknown: substitute it.
    /// Returns how many members that recovered. `meta` and `data` as in
    /// [`Member::Known`].
    pub fn on_source(&mut self, counter: u64, meta: [u8; META_LEN], data: &[u8]) -> usize {
        let Some(col) = self.cols.iter().position(|&c| c == Some(counter)) else {
            return 0;
        };
        if data.is_empty() || data.len() > MAX_CODED_LEN {
            return 0;
        }
        let mut known = Vec::with_capacity(META_LEN + data.len());
        known.extend_from_slice(&meta);
        known.extend_from_slice(data);
        for row in &mut self.rows {
            let a = row.coeffs[col];
            if a == 0 {
                continue;
            }
            row.coeffs[col] = 0;
            row.sym.resize(row.sym.len().max(known.len()), 0);
            mul_add_row(a, &known, &mut row.sym[..known.len()]);
        }
        // Only one row has this pivot (its leading 1, so it held the member).
        let reinsert = self.rows.iter().position(|r| r.pivot == col);
        self.cols[col] = None;
        if let Some(i) = reinsert {
            let row = self.rows.swap_remove(i);
            // It had at least one free variable and all other pivot
            // coefficients were zero, so it always finds a new pivot.
            let independent = self.insert(row);
            debug_assert!(independent);
        }
        self.collect_solved()
    }

    /// The column standing for `counter`, allocated if new. When all are
    /// taken, the oldest unknown not in `keep` goes, with its equations.
    #[expect(
        clippy::expect_used,
        reason = "keep holds fewer counters than there are columns"
    )]
    fn column_for(&mut self, counter: u64, keep: &[(u64, u8)]) -> usize {
        if let Some(col) = self.cols.iter().position(|&c| c == Some(counter)) {
            return col;
        }
        if let Some(col) = self.cols.iter().position(Option::is_none) {
            self.cols[col] = Some(counter);
            return col;
        }
        let (col, _) = self
            .cols
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.map(|c| (i, c)))
            .filter(|(_, c)| !keep.iter().any(|(k, _)| k == c))
            .min_by_key(|&(_, c)| c)
            .expect("keep is at most MAX_WINDOW < MAX_UNKNOWNS columns");
        let before = self.rows.len();
        while let Some(i) = self.rows.iter().position(|r| r.coeffs[col] != 0) {
            let input = self.oldest_contributor(i);
            self.remove_row(i, input, false);
        }
        self.dropped_total +=
            u64::try_from(before - self.rows.len()).expect("bounded by MAX_UNKNOWNS");
        // Columns this drop left unused stay taken until the next repair:
        // freeing them now could free one just given to this row.
        self.cols[col] = Some(counter);
        col
    }

    /// Reduce `row` by the rows held, then, if it is independent of them,
    /// normalize it and clear its pivot from every other row.
    fn insert(&mut self, mut row: Row) -> bool {
        for r in &self.rows {
            let c = row.coeffs[r.pivot];
            row.axpy(c, r);
        }
        let Some(pivot) = row.coeffs.iter().position(|&c| c != 0) else {
            // Dependent: nothing new. Do not extend any repair's lifetime.
            return false;
        };
        let inv = gf256::inv(row.coeffs[pivot]);
        for c in &mut row.coeffs {
            *c = gf256::mul(*c, inv);
        }
        scale_row(inv, &mut row.inputs);
        scale_row(inv, &mut row.sym);
        row.pivot = pivot;
        for r in &mut self.rows {
            let c = r.coeffs[pivot];
            r.axpy(c, &row);
        }
        self.rows.push(row);
        true
    }

    /// Hand out every row left with only its pivot: that member is solved.
    fn collect_solved(&mut self) -> usize {
        let mut solved = 0;
        while let Some(i) = self.rows.iter().position(|r| r.nonzero() == 1) {
            let input = self.oldest_contributor(i);
            let is_rlc = self.inputs[input].is_rlc;
            let row = self.remove_row(i, input, true);
            let counter = self.cols[row.pivot].take();
            let meta = [row.sym[0], row.sym[1], row.sym[2], row.sym[3]];
            if let (Some(counter), Some((len, phase, class))) = (counter, parse_meta(meta)) {
                if META_LEN + len <= row.sym.len() {
                    let mut data = row.sym;
                    data.truncate(META_LEN + len);
                    data.drain(..META_LEN);
                    self.recovered.push_back(Recovered {
                        is_rlc,
                        counter,
                        phase,
                        class,
                        data,
                    });
                    self.recovered_total += 1;
                    solved += 1;
                }
            }
            // Rows are in reduced echelon form: no other row holds this
            // column, so freeing it loses nothing.
        }
        self.free_unused_columns();
        solved
    }

    /// Consume the oldest contributing repair first so newer ones retain
    /// their full lifetime even when a partial solution reduces the rank.
    #[expect(clippy::expect_used, reason = "an independent row has an input")]
    fn oldest_contributor(&self, i: usize) -> usize {
        self.inputs
            .iter()
            .enumerate()
            .filter(|(j, _)| self.rows[i].inputs[*j] != 0)
            .min_by_key(|(_, input)| input.born_ms)
            .map(|(j, _)| j)
            .expect("an independent row has an input")
    }

    /// Remove one repair by eliminating its contribution from the other
    /// rows. Their pivots stay intact because row i has zeros there. For a
    /// solved pivot the value is now known, so its contribution cancels
    /// immediately on substitution. Only the input coefficients change.
    fn remove_row(&mut self, i: usize, input: usize, solved: bool) -> Row {
        let removed = self.rows.swap_remove(i);
        self.inputs.swap_remove(input);
        let last = self.inputs.len();
        let inv = gf256::inv(removed.inputs[input]);
        for row in &mut self.rows {
            let c = gf256::mul(row.inputs[input], inv);
            if solved {
                mul_add_row(c, &removed.inputs, &mut row.inputs);
            } else {
                row.axpy(c, &removed);
            }
            // The input slot vacated by swap_remove is now zero.
            row.inputs.swap(input, last);
        }
        removed
    }

    /// Drop equations older than [`ROW_TTL_MS`], including during periods
    /// without incoming repairs. Release their unused columns immediately.
    #[expect(
        clippy::expect_used,
        reason = "every pending input contributes to a row"
    )]
    pub fn expire(&mut self, now_ms: u64) {
        let before = self.rows.len();
        let expired = |r: &Input| now_ms.saturating_sub(r.born_ms) > ROW_TTL_MS;
        if !self.inputs.iter().any(expired) {
            return;
        }
        if self.inputs.iter().all(expired) {
            self.rows.clear();
            self.inputs.clear();
        } else {
            while let Some(input) = self.inputs.iter().position(expired) {
                let i = self
                    .rows
                    .iter()
                    .position(|r| r.inputs[input] != 0)
                    .expect("every pending input contributes");
                self.remove_row(i, input, false);
            }
        }
        self.free_unused_columns();
        self.dropped_total +=
            u64::try_from(before - self.rows.len()).expect("bounded by MAX_UNKNOWNS");
    }

    /// Free every column no row refers to.
    fn free_unused_columns(&mut self) {
        for col in 0..MAX_UNKNOWNS {
            if self.cols[col].is_some() && self.rows.iter().all(|r| r.coeffs[col] == 0) {
                self.cols[col] = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ct(counter: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                counter.to_le_bytes()[0].wrapping_mul(31)
                    ^ i.to_le_bytes()[0].wrapping_mul(7)
                    ^ 0x5a
            })
            .collect()
    }

    #[test]
    fn header_round_trips_through_the_wire_fields() {
        let h = RepairHeader::new(1_000, 0b1011, 3, 0x0abc).unwrap();
        let (oid, pid) = h.to_wire();
        assert_eq!(pid[0], CODEC_RLNC_V1);
        assert_eq!(RepairHeader::from_wire(1_000, oid, pid), Some(h));
        let mut m = [0; MAX_WINDOW];
        assert_eq!(h.members(&mut m), 4);
        assert_eq!(&m[..4], &[1_000 - 12, 1_000 - 6, 1_000 - 3, 1_000]);
    }

    #[test]
    fn header_refuses_what_the_wire_cannot_say() {
        assert!(RepairHeader::new(100, 0, 0, 0).is_none(), "stride 0");
        assert!(RepairHeader::new(100, 0, 17, 0).is_none(), "stride 17");
        assert!(
            RepairHeader::new(100, 1 << 24, 1, 0).is_none(),
            "mask bit 24"
        );
        assert!(
            RepairHeader::new(100, 0, 1, 0x1000).is_none(),
            "seed bit 12"
        );
        assert!(RepairHeader::new(3, 1 << 3, 1, 0).is_none(), "below zero");
        assert!(RepairHeader::new(4, 1 << 3, 1, 0).is_some());
        // 16 bits set: 17 members.
        assert!(RepairHeader::new(100, 0xffff, 1, 0).is_none());
        assert!(RepairHeader::new(100, 0x7fff, 1, 0).is_some());
        assert!(
            RepairHeader::from_wire(100, 0, [0x01, 0, 0, 1]).is_none(),
            "RS-v1"
        );
    }

    #[test]
    fn coefficients_are_never_zero() {
        for newest in 0..2_000u64 {
            let h = RepairHeader::new(
                newest + 100,
                0x7fff,
                1,
                u16::try_from(newest & 0xfff).unwrap(),
            )
            .unwrap();
            assert!(h.coefficients().iter().all(|&c| c != 0));
        }
    }

    #[test]
    fn realtime_looks_back_at_most_seven_strides() {
        for (target, stride, expected) in [
            (0, 1, 0),
            (1, 1, 1),
            (4, 2, 3),
            (6, 1, 63),
            (7, 1, 127),
            (u64::MAX, 16, 127),
        ] {
            let mut seen = Vec::new();
            let mask = realtime_mask(target, stride, |c| {
                seen.push(c);
                true
            });
            assert_eq!(mask, expected);
            let h = RepairHeader::new(target, mask, stride, 0).unwrap();
            let mut members = [0; MAX_WINDOW];
            let n = h.members(&mut members);
            seen.reverse();
            seen.push(target);
            assert!(n <= 8);
            assert_eq!(&members[..n], seen);
        }
        assert_eq!(realtime_mask(32, 4, |c| c % 8 == 0), 0b010_1010);
    }

    #[test]
    fn plan_window_starts_at_the_target_and_fits_the_mask() {
        let mut out = [0; MAX_WINDOW];
        let (newest, mask, n) = plan_window(10, 2, u64::MAX, &mut out, |c| c % 4 == 2);
        assert_eq!(
            &out[..n],
            &[10, 14, 18, 22, 26, 30, 34, 38, 42, 46, 50, 54, 58]
        );
        let h = RepairHeader::new(newest, mask, 2, 0).unwrap();
        let mut m = [0; MAX_WINDOW];
        assert_eq!(h.members(&mut m), n);
        assert_eq!(m[..n], out[..n]);
        // Capped at MAX_WINDOW.
        let (_, _, n) = plan_window(0, 1, u64::MAX, &mut out, |_| true);
        assert_eq!(n, MAX_WINDOW);
        // Nothing else: just the target.
        let (newest, mask, n) = plan_window(7, 1, u64::MAX, &mut out, |_| false);
        assert_eq!((newest, mask, n), (7, 0, 1));
    }

    #[test]
    fn a_sparse_window_never_looks_up_unsent_counters() {
        let mut out = [0; MAX_WINDOW];
        let mut visited = Vec::new();
        let plan = plan_window(5, 4, 17, &mut out, |counter| {
            visited.push(counter);
            counter == 13
        });
        assert_eq!(visited, [9, 13]);
        assert_eq!(plan, (13, 0b10, 2));
        assert_eq!(out[..2], [5, 13]);
        let only = plan_window(13, 4, 17, &mut out, |_| unreachable!());
        assert_eq!(only, (13, 0, 1));
    }

    #[test]
    fn meta_round_trips_and_refuses_garbage() {
        for (len, phase, class) in [(1, false, 0), (1416, true, 1), (2048, false, 3)] {
            assert_eq!(
                parse_meta(source_meta(len, phase, class)),
                Some((len, phase, class))
            );
        }
        assert_eq!(parse_meta([0, 0, 0, 0]), None);
        assert_eq!(parse_meta([0, 1, 8, 0]), None);
        assert_eq!(parse_meta([0, 1, 0, 1]), None);
        assert_eq!(parse_meta([0x08, 0x01, 0, 0]), None, "past MAX_CODED_LEN");
    }

    /// One repair over mixed lengths recovers the one member lost.
    #[test]
    fn one_repair_recovers_one_loss_of_any_length() {
        let counters = [5u64, 6, 8, 9];
        let lens = [100usize, 1416, 7, 900];
        let cts: Vec<Vec<u8>> = counters.iter().zip(lens).map(|(&c, l)| ct(c, l)).collect();
        let (newest, mask, n) = plan_window(5, 1, u64::MAX, &mut [0; MAX_WINDOW], |c| {
            counters.contains(&c)
        });
        assert_eq!(n, 4);
        let h = RepairHeader::new(newest, mask, 1, 42).unwrap();
        let srcs: Vec<(&[u8], [u8; 4])> = cts
            .iter()
            .enumerate()
            .map(|(i, d)| (d.as_slice(), source_meta(d.len(), i == 2, 1)))
            .collect();
        let mut coded = Vec::new();
        let meta = encode_repair(&h, &srcs, &mut coded).unwrap();
        assert_eq!(coded.len(), 1416);
        for lost in 0..4 {
            let mut d = WindowDecoder::new();
            let out = d.on_repair(&h, meta, &coded, 0, |c| {
                let i = counters.iter().position(|&x| x == c).unwrap();
                if i == lost {
                    Member::Missing
                } else {
                    Member::Known {
                        meta: srcs[i].1,
                        data: srcs[i].0,
                    }
                }
            });
            assert_eq!(out, RepairOutcome::Recovered(1));
            let r = d.pop_recovered().unwrap();
            assert_eq!(r.counter, counters[lost]);
            assert_eq!(r.data, cts[lost]);
            assert_eq!(r.phase, lost == 2);
            assert_eq!(r.class, 1);
            assert_eq!(d.pending(), 0);
        }
    }

    #[test]
    fn a_repair_with_nothing_missing_or_a_member_not_kept_is_dropped() {
        let data = ct(1, 10);
        let h = RepairHeader::new(1, 0, 1, 0).unwrap();
        let meta = source_meta(10, false, 0);
        let mut coded = Vec::new();
        let cm = encode_repair(&h, &[(&data, meta)], &mut coded).unwrap();
        let mut d = WindowDecoder::new();
        let out = d.on_repair(&h, cm, &coded, 0, |_| Member::Known { meta, data: &data });
        assert_eq!(out, RepairOutcome::Redundant);
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Unusable),
            RepairOutcome::Unusable
        );
        assert_eq!(
            d.on_repair(&h, cm, &[], 0, |_| Member::Missing),
            RepairOutcome::Malformed
        );
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Known { meta, data: &[] }),
            RepairOutcome::Unusable
        );
        let long = ct(2, 11);
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Known { meta, data: &long }),
            RepairOutcome::Unusable,
            "a member longer than the repair is not one the sender coded"
        );
    }

    /// Two losses, the second repair arriving before a late member: the late
    /// member completes the equations.
    #[test]
    fn a_late_member_completes_a_pending_equation() {
        let counters: Vec<u64> = (10..14).collect();
        let cts: Vec<Vec<u8>> = counters
            .iter()
            .map(|&c| ct(c, 300 + usize::try_from(c).unwrap()))
            .collect();
        let metas: Vec<[u8; 4]> = cts.iter().map(|d| source_meta(d.len(), false, 2)).collect();
        let (newest, mask, _) = plan_window(10, 1, u64::MAX, &mut [0; MAX_WINDOW], |c| {
            counters.contains(&c)
        });
        let h = RepairHeader::new(newest, mask, 1, 1).unwrap();
        let srcs: Vec<(&[u8], [u8; 4])> = cts
            .iter()
            .zip(&metas)
            .map(|(d, m)| (d.as_slice(), *m))
            .collect();
        let mut coded = Vec::new();
        let cm = encode_repair(&h, &srcs, &mut coded).unwrap();
        let mut d = WindowDecoder::new();
        // 11 and 12 missing: one equation, two unknowns.
        let out = d.on_repair(&h, cm, &coded, 0, |c| match c {
            11 | 12 => Member::Missing,
            _ => {
                let i = usize::try_from(c - 10).unwrap();
                Member::Known {
                    meta: metas[i],
                    data: &cts[i],
                }
            }
        });
        assert_eq!(out, RepairOutcome::Pending);
        assert!(d.is_waiting_on(11) && d.is_waiting_on(12));
        // 11 arrives late: 12 follows.
        assert_eq!(d.on_source(11, metas[1], &cts[1]), 1);
        let r = d.pop_recovered().unwrap();
        assert_eq!((r.counter, r.data), (12, cts[2].clone()));
        assert!(!d.is_waiting_on(12));
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn expiry_preserves_newer_repairs_sharing_a_pivot() {
        let a = (10, ct(10, 500));
        let b = (11, ct(11, 1_000));
        let c = (12, ct(12, 700));
        let ab = RepairHeader::new(11, 1, 1, 0).unwrap();
        let ac = RepairHeader::new(12, 2, 1, 1).unwrap();
        for old in [ab, ab.prefer_rlc()] {
            let mut d = WindowDecoder::new();
            let (m, bytes) = code(&old, &[a.clone(), b.clone()]);
            assert_eq!(
                d.on_repair(&old, m, &bytes, 0, |_| Member::Missing),
                RepairOutcome::Pending
            );
            let (m, bytes) = code(&ac, &[a.clone(), c.clone()]);
            assert_eq!(
                d.on_repair(&ac, m, &bytes, 20, |_| Member::Missing),
                RepairOutcome::Pending
            );
            d.expire(ROW_TTL_MS);
            assert_eq!(d.pending(), 2);
            d.expire(ROW_TTL_MS + 1);
            assert_eq!(d.pending(), 1);
            assert_eq!(d.dropped_total(), 1);
            assert!(d.is_waiting_on(a.0) && d.is_waiting_on(c.0));
            assert!(!d.is_waiting_on(b.0));
            assert_eq!(d.on_source(a.0, source_meta(a.1.len(), false, 1), &a.1), 1);
            let recovered = d.pop_recovered().unwrap();
            assert_eq!(recovered.counter, c.0);
            assert_eq!(recovered.data, c.1);
            assert!(!recovered.is_rlc);
            assert_eq!(d.pending(), 0);
        }
    }

    #[test]
    fn expiring_a_chain_preserves_late_substitutions_and_input_slots() {
        // The first four repairs all share A. A arrives before the first
        // input expires. The oldest repair must be the only one discarded.
        let a = (10, ct(10, 500));
        let mut d = WindowDecoder::new();
        for offset in 1..=4 {
            let b = a.0 + 2 * offset - 1;
            let mask = (1 << (2 * offset - 1)) | 1;
            let h = RepairHeader::new(b + 1, mask, 1, 0).unwrap();
            let (m, bytes) = code(&h, &[a.clone(), (b, ct(b, 240)), (b + 1, ct(b + 1, 700))]);
            assert_eq!(
                d.on_repair(&h, m, &bytes, offset, |_| Member::Missing),
                RepairOutcome::Pending
            );
        }
        assert_eq!(d.on_source(a.0, source_meta(500, false, 1), &a.1), 0);
        d.expire(ROW_TTL_MS + 2);
        assert_eq!(d.dropped_total(), 1);
        assert!(!d.is_waiting_on(11) && !d.is_waiting_on(12));
        assert_eq!(d.on_source(13, source_meta(240, false, 1), &ct(13, 240)), 1);
        assert_eq!(d.pop_recovered().unwrap().data, ct(14, 700));
        d.expire(ROW_TTL_MS + 4);
        assert_eq!(d.dropped_total(), 2);
        assert!(!d.is_waiting_on(15) && !d.is_waiting_on(16));
        assert_eq!(d.on_source(17, source_meta(240, false, 1), &ct(17, 240)), 1);
        assert_eq!(d.pop_recovered().unwrap().data, ct(18, 700));
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn duplicate_repairs_do_not_renew_an_input() {
        let h = RepairHeader::new(2, 1, 1, 11).unwrap();
        let (m, bytes) = code(&h, &[(1, ct(1, 8)), (2, ct(2, 12))]);
        let mut d = WindowDecoder::new();
        for t in [0, ROW_TTL_MS] {
            assert_eq!(
                d.on_repair(&h, m, &bytes, t, |_| Member::Missing),
                RepairOutcome::Pending
            );
            assert_eq!(d.pending(), 1);
        }
        d.expire(ROW_TTL_MS + 1);
        assert_eq!(d.pending(), 0);
        assert_eq!(d.dropped_total(), 1);
    }

    #[test]
    fn overlapping_repairs_survive_column_pressure_and_expiry() {
        let mut d = WindowDecoder::new();
        // A chain of 31 overlapping pairs fills all 32 columns. Moving
        // the window two places should discard only the first two pairs.
        for t in 1..=33 {
            let h = RepairHeader::new(t, 1, 1, 9).unwrap();
            let (m, bytes) = code(&h, &[(t - 1, ct(t - 1, 80)), (t, ct(t, 80))]);
            assert_eq!(
                d.on_repair(&h, m, &bytes, t, |_| Member::Missing),
                RepairOutcome::Pending
            );
        }
        assert_eq!(d.pending(), MAX_UNKNOWNS - 1);
        assert_eq!(d.dropped_total(), 2);
        d.expire(ROW_TTL_MS + 30);
        assert_eq!(d.dropped_total(), 29);
        assert_eq!(d.pending(), 4);
        assert_eq!(d.on_source(29, source_meta(80, false, 1), &ct(29, 80)), 4);
        let mut got: Vec<_> = std::iter::from_fn(|| d.pop_recovered())
            .map(|r| (r.counter, r.data))
            .collect();
        got.sort();
        assert_eq!(got, (30..=33).map(|n| (n, ct(n, 80))).collect::<Vec<_>>());
    }

    #[test]
    fn equations_expire() {
        let data = ct(1, 10);
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let meta = source_meta(10, false, 0);
        let mut coded = Vec::new();
        let cm = encode_repair(&h, &[(&data, meta), (&data, meta)], &mut coded).unwrap();
        let mut d = WindowDecoder::new();
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        // Another repair long after: the first is gone.
        let h2 = RepairHeader::new(50, 0, 1, 0).unwrap();
        let cm2 = encode_repair(&h2, &[(&data, meta)], &mut coded).unwrap();
        assert_eq!(
            d.on_repair(&h2, cm2, &coded, ROW_TTL_MS + 1, |_| Member::Missing),
            RepairOutcome::Recovered(1)
        );
        assert_eq!(d.dropped_total(), 1);
        assert!(!d.is_waiting_on(1) && !d.is_waiting_on(2));
    }

    /// The decoder never holds more than `MAX_UNKNOWNS` unknowns, however
    /// many unsolvable repairs arrive.
    #[test]
    fn unknowns_stay_bounded() {
        let data = ct(1, 64);
        let meta = source_meta(64, false, 0);
        let mut d = WindowDecoder::new();
        let mut coded = Vec::new();
        for i in 0..200u64 {
            let newest = 100 + i * 2;
            let h = RepairHeader::new(newest, 1, 1, 0).unwrap();
            let cm = encode_repair(&h, &[(&data, meta), (&data, meta)], &mut coded).unwrap();
            let _ = d.on_repair(&h, cm, &coded, 0, |_| Member::Missing);
            assert!(d.cols.iter().flatten().count() <= MAX_UNKNOWNS);
            assert!(d.pending() <= MAX_UNKNOWNS);
        }
        assert!(d.dropped_total() > 0);
    }

    /// Code `members` (counter, ciphertext) under `h`, oldest first.
    fn code(h: &RepairHeader, members: &[(u64, Vec<u8>)]) -> ([u8; META_LEN], Vec<u8>) {
        let metas: Vec<[u8; META_LEN]> = members
            .iter()
            .map(|(_, d)| source_meta(d.len(), false, 1))
            .collect();
        let srcs: Vec<(&[u8], [u8; META_LEN])> = members
            .iter()
            .zip(&metas)
            .map(|((_, d), m)| (d.as_slice(), *m))
            .collect();
        let mut coded = Vec::new();
        let cm = encode_repair(h, &srcs, &mut coded).expect("codes");
        (cm, coded)
    }

    #[test]
    fn rlc_only_covers_consecutive_sources_with_no_holes() {
        for mask in [0, 0b10, 0b101, 0b110, 0x17fff ^ 1, 1 << 23] {
            let original = RepairHeader::new(1024, mask, 4, 0xabc).unwrap();
            assert_eq!(original.prefer_rlc(), original);
            assert!(!original.is_rlc());
        }
        for n in 2..=16_u8 {
            for stride in 1..=16_u8 {
                let newest = u64::from(n - 1) * u64::from(stride);
                let h = RepairHeader::new(newest, (1 << (n - 1)) - 1, u64::from(stride), 42)
                    .unwrap()
                    .prefer_rlc();
                let pid = [0x02, stride, 0xf0, n];
                assert!(h.is_rlc());
                assert_eq!(h.to_wire(), (42, pid));
                assert_eq!(RepairHeader::from_wire(newest, 42, pid), Some(h));
                assert!(RepairHeader::from_wire(newest - 1, 42, pid).is_none());
                let mut members = [0; MAX_WINDOW];
                assert_eq!(h.members(&mut members), usize::from(n));
                for i in 0..n {
                    assert_eq!(members[usize::from(i)], u64::from(i) * u64::from(stride));
                }
            }
        }
    }

    #[test]
    fn rlc_rejects_bad_density_count_stride_and_reserved_bits() {
        for byte in 0..=u8::MAX {
            let parse = |pid| RepairHeader::from_wire(255, 0, pid).is_some();
            assert_eq!(parse([2, 1, 0xf0, byte]), (2..=16).contains(&byte));
            assert_eq!(parse([2, byte, 0xf0, 2]), (1..=16).contains(&byte));
            assert_eq!(parse([2, 1, byte, 2]), byte == 0xf0);
        }
        let header = RepairHeader::from_wire(3, 0xffff, [2, 1, 0xf0, 2]).unwrap();
        assert_eq!(header.seed(), u16::MAX);
        assert_eq!(header.to_wire(), (u16::MAX, [2, 1, 0xf0, 2]));
        assert_eq!(header.coefficients()[..2], [52, 199]);
        let mut d = WindowDecoder::new();
        assert_eq!(
            d.on_repair(&header, [1, 0, 0, 0], &[1], 0, |_| Member::Missing),
            RepairOutcome::Malformed
        );
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn rlc_adui_parity_matches_independent_gf256_vector() {
        // RFC 8681 Appendix A starts key 1 with weights 37, 225, 177.
        // Multiply the three Flow ID || length || ciphertext rows with
        // polynomial 0x11d, padding the last two to the longest.
        let source: [(&[u8], [u8; 4]); 3] = [
            (&[0x10, 0x20, 0x55, 0x81], source_meta(4, true, 2)),
            (&[0xff, 0x30], source_meta(2, false, 1)),
            (&[7, 0xfe, 11], source_meta(3, true, 3)),
        ];
        let h = RepairHeader::from_wire(17, 1, [2, 3, 0xf0, 3]).unwrap();
        let mut data = Vec::new();
        let coded = encode_repair(&h, &source, &mut data).unwrap();
        assert_eq!(coded, [0, 94, 0, 133]);
        assert_eq!(data, [96, 226, 65, 82]);
        let mut d = WindowDecoder::new();
        let outcome = d.on_repair(&h, coded, &data, 0, |counter| match counter {
            11 => Member::Known {
                meta: source[0].1,
                data: source[0].0,
            },
            14 | 17 => Member::Missing,
            _ => panic!("wrong counter"),
        });
        assert_eq!(outcome, RepairOutcome::Pending);
        assert_eq!(d.on_source(14, source[1].1, source[1].0), 1);
        let r = d.pop_recovered().unwrap();
        assert!(r.is_rlc);
        assert_eq!((r.counter, r.phase, r.class), (17, true, 3));
        assert_eq!(r.data, source[2].0);
    }

    #[test]
    fn rlc_and_rlnc_equations_solve_together_and_count_each_pivot_once() {
        let sources = [(10, ct(10, 213)), (11, ct(11, 500))];
        let rlc = RepairHeader::new(11, 1, 1, 0).unwrap().prefer_rlc();
        let rlnc = RepairHeader::new(11, 1, 1, 1).unwrap();
        for (first, second) in [(rlc, rlnc), (rlnc, rlc)] {
            let mut d = WindowDecoder::new();
            let (cm, data) = code(&first, &sources);
            assert_eq!(
                d.on_repair(&first, cm, &data, 0, |_| Member::Missing),
                RepairOutcome::Pending
            );
            let (cm, data) = code(&second, &sources);
            assert_eq!(
                d.on_repair(&second, cm, &data, 1, |_| Member::Missing),
                RepairOutcome::Recovered(2)
            );
            let mut recovered = [d.pop_recovered().unwrap(), d.pop_recovered().unwrap()];
            recovered.sort_by_key(|r| r.counter);
            assert_eq!(recovered[0].is_rlc, first.is_rlc());
            assert_eq!(recovered[1].is_rlc, second.is_rlc());
            for (r, (counter, bytes)) in recovered.iter().zip(&sources) {
                assert_eq!(r.counter, *counter);
                assert_eq!(&r.data, bytes);
            }
            assert_eq!(d.recovered_total(), 2);
            assert_eq!(d.pending(), 0);
        }
    }

    #[test]
    fn getters_and_len_say_what_new_took() {
        let h = RepairHeader::new(1_000, 0b1011, 3, 0x0abc).unwrap();
        assert_eq!(
            (h.newest(), h.mask(), h.stride(), h.seed()),
            (1_000, 0b1011, 3, 0x0abc)
        );
        assert_eq!(h.len(), 4);
        assert!(!h.is_empty());
        let (oid, _) = h.to_wire();
        assert_eq!(oid, (2 << 12) | 0x0abc);
    }

    /// Sender and receiver must draw the same coefficients from a header:
    /// the derivation is part of the wire format, pinned here.
    #[test]
    fn coefficients_are_pinned_by_the_wire_format() {
        let cases: [(u64, u32, u64, u16, &[u8]); 3] = [
            (1_000, 0b1011, 3, 0x0abc, &[171, 51, 247, 110]),
            ((7 << 32) | 12_345, 0b111, 16, 0x0123, &[103, 220, 45, 111]),
            (5, 0, 1, 0, &[101]),
        ];
        for (newest, mask, stride, seed, want) in cases {
            let h = RepairHeader::new(newest, mask, stride, seed).unwrap();
            assert_eq!(&h.coefficients()[..h.len()], want, "{h:?}");
            assert!(h.coefficients()[h.len()..].iter().all(|&c| c == 0));
        }
    }

    #[test]
    fn encode_refuses_a_wrong_count_an_empty_member_or_one_too_long() {
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let m = source_meta(10, false, 0);
        let d = ct(1, 10);
        let mut out = Vec::new();
        assert!(
            encode_repair(&h, &[(&d, m)], &mut out).is_none(),
            "one of two"
        );
        assert!(
            encode_repair(&h, &[(&[], m), (&d, m)], &mut out).is_none(),
            "empty"
        );
        let max = ct(2, MAX_CODED_LEN);
        assert!(encode_repair(&h, &[(&max, m), (&d, m)], &mut out).is_some());
        assert_eq!(out.len(), MAX_CODED_LEN);
        let over = ct(2, MAX_CODED_LEN + 1);
        assert!(encode_repair(&h, &[(&over, m), (&d, m)], &mut out).is_none());
    }

    /// Equations over members of different lengths combine whichever is
    /// longer, in either order of arrival.
    #[test]
    fn equations_of_different_lengths_combine() {
        let x = (10u64, ct(10, 600));
        let y = (11u64, ct(11, 50));
        let z = (12u64, ct(12, 50));
        let long = RepairHeader::new(11, 1, 1, 0).unwrap(); // x, y
        let short = RepairHeader::new(12, 1, 1, 0).unwrap(); // y, z
        let (lm, lc) = code(&long, &[x.clone(), y.clone()]);
        let (sm, sc) = code(&short, &[y.clone(), z.clone()]);
        let zmeta = source_meta(z.1.len(), false, 1);

        // Long first, then the short one solves both.
        let mut d = WindowDecoder::new();
        assert_eq!(
            d.on_repair(&long, lm, &lc, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        assert_eq!(d.pending(), 1);
        let out = d.on_repair(&short, sm, &sc, 0, |c| match c {
            12 => Member::Known {
                meta: zmeta,
                data: &z.1,
            },
            _ => Member::Missing,
        });
        assert_eq!(out, RepairOutcome::Recovered(2));
        let mut got: Vec<(u64, Vec<u8>)> = std::iter::from_fn(|| d.pop_recovered())
            .map(|r| (r.counter, r.data))
            .collect();
        got.sort();
        assert_eq!(got, vec![x.clone(), y.clone()]);
        assert_eq!(d.recovered_total(), 2);
        assert_eq!(d.dropped_total(), 0);

        // Short first (y, z unknown), then the long one, then z late.
        let mut d = WindowDecoder::new();
        assert_eq!(
            d.on_repair(&short, sm, &sc, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        assert_eq!(
            d.on_repair(&long, lm, &lc, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        assert_eq!(d.pending(), 2);
        assert_eq!(d.on_source(12, zmeta, &z.1), 2);
        let mut got: Vec<(u64, Vec<u8>)> = std::iter::from_fn(|| d.pop_recovered())
            .map(|r| (r.counter, r.data))
            .collect();
        got.sort();
        assert_eq!(got, vec![x, y]);
        assert_eq!(d.recovered_total(), 2);
    }

    #[test]
    fn waiting_on_names_only_unknowns_of_pending_equations() {
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(1, ct(1, 20)), (2, ct(2, 20))]);
        let mut d = WindowDecoder::new();
        assert!(!d.is_waiting_on(1));
        let _ = d.on_repair(&h, cm, &coded, 0, |_| Member::Missing);
        assert!(d.is_waiting_on(1) && d.is_waiting_on(2));
        assert!(!d.is_waiting_on(3));
    }

    #[test]
    fn a_coded_symbol_may_be_max_coded_len_long_and_no_longer() {
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(1, ct(1, MAX_CODED_LEN)), (2, ct(2, 10))]);
        assert_eq!(coded.len(), MAX_CODED_LEN);
        let mut d = WindowDecoder::new();
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        let mut longer = coded.clone();
        longer.push(0);
        assert_eq!(
            d.on_repair(&h, cm, &longer, 0, |_| Member::Missing),
            RepairOutcome::Malformed
        );
        assert_eq!(d.pending(), 1);
    }

    #[test]
    fn undrained_recoveries_leave_space_for_pending_equations() {
        let mut d = WindowDecoder::new();
        let cap = u64::try_from(MAX_UNKNOWNS).unwrap();
        let h = RepairHeader::new(cap, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(cap - 1, ct(cap - 1, 12)), (cap, ct(cap, 20))]);
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        let single = |decoder: &mut WindowDecoder, counter| {
            let h = RepairHeader::new(counter, 0, 1, 0).unwrap();
            let (cm, coded) = code(&h, &[(counter, ct(counter, 32))]);
            decoder.on_repair(&h, cm, &coded, 0, |_| Member::Missing)
        };
        for n in 0..cap - 1 {
            assert_eq!(single(&mut d, n), RepairOutcome::Recovered(1));
        }
        assert_eq!(single(&mut d, cap + 1), RepairOutcome::Unusable);
        assert_eq!(
            d.on_source(cap - 1, source_meta(12, false, 1), &ct(cap - 1, 12)),
            1
        );
        assert_eq!(d.recovered_total(), cap);
        assert_eq!(single(&mut d, cap + 1), RepairOutcome::Unusable);
        assert_eq!(d.pop_recovered().unwrap().counter, 0);
        assert_eq!(single(&mut d, cap + 1), RepairOutcome::Recovered(1));
        for n in (1..cap - 1).chain([cap, cap + 1]) {
            assert_eq!(d.pop_recovered().unwrap().counter, n);
        }
        assert!(d.pop_recovered().is_none());
    }

    #[test]
    fn a_late_member_may_be_max_coded_len_long_and_no_longer() {
        let a = (1u64, ct(1, MAX_CODED_LEN));
        let b = (2u64, ct(2, 10));
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[a.clone(), b.clone()]);
        let meta = source_meta(a.1.len(), false, 1);
        let mut d = WindowDecoder::new();
        let _ = d.on_repair(&h, cm, &coded, 0, |_| Member::Missing);
        let mut over = a.1.clone();
        over.push(0);
        assert_eq!(d.on_source(1, meta, &[]), 0, "empty: ignored");
        assert_eq!(d.on_source(1, meta, &over), 0, "too long: ignored");
        assert!(d.is_waiting_on(1) && d.is_waiting_on(2));
        assert_eq!(d.on_source(1, meta, &a.1), 1);
        assert_eq!(d.pop_recovered().map(|r| (r.counter, r.data)), Some(b));
    }

    /// A late member longer than the equation it completes (a sender that
    /// coded it short) must not break the decoder.
    #[test]
    fn a_late_member_longer_than_its_equation_is_taken_in() {
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(1, ct(1, 40)), (2, ct(2, 50))]);
        let mut d = WindowDecoder::new();
        let _ = d.on_repair(&h, cm, &coded, 0, |_| Member::Missing);
        let long = ct(1, 300);
        let _ = d.on_source(1, source_meta(long.len(), false, 1), &long);
        assert!(!d.is_waiting_on(1));
    }

    /// With every column taken, a new unknown evicts the oldest one and
    /// exactly the equations that hold it.
    #[test]
    fn eviction_drops_the_oldest_unknown_and_only_its_equations() {
        let mut d = WindowDecoder::new();
        for base in [0u64, 100] {
            // 16 unknowns each: counters base+1 ..= base+16.
            let h = RepairHeader::new(base + 16, 0x7fff, 1, 0).unwrap();
            let members: Vec<(u64, Vec<u8>)> =
                (base + 1..=base + 16).map(|c| (c, ct(c, 30))).collect();
            let (cm, coded) = code(&h, &members);
            assert_eq!(
                d.on_repair(&h, cm, &coded, 0, |_| Member::Missing),
                RepairOutcome::Pending
            );
        }
        assert_eq!((d.pending(), d.dropped_total()), (2, 0));
        let h = RepairHeader::new(201, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(200, ct(200, 30)), (201, ct(201, 30))]);
        assert_eq!(
            d.on_repair(&h, cm, &coded, 0, |_| Member::Missing),
            RepairOutcome::Pending
        );
        assert_eq!(d.dropped_total(), 1, "only the equation over 1..=16");
        assert_eq!(d.pending(), 2);
        assert!(!d.is_waiting_on(1));
        assert!(d.is_waiting_on(101) && d.is_waiting_on(200) && d.is_waiting_on(201));
        // The equation over 101..=116 survived whole: its other members
        // arriving late give 101 back.
        let mut solved = 0;
        for c in 102..=116u64 {
            let data = ct(c, 30);
            solved += d.on_source(c, source_meta(data.len(), false, 1), &data);
        }
        assert_eq!(solved, 1);
        assert_eq!(
            d.pop_recovered().map(|r| (r.counter, r.data)),
            Some((101, ct(101, 30)))
        );
    }

    #[test]
    fn expiry_counts_each_equation_dropped_and_frees_its_unknowns() {
        let mut d = WindowDecoder::new();
        for (newest, t) in [(2u64, 0u64), (4, 0), (6, 600)] {
            let h = RepairHeader::new(newest, 1, 1, 0).unwrap();
            let (cm, coded) = code(
                &h,
                &[(newest - 1, ct(newest - 1, 20)), (newest, ct(newest, 20))],
            );
            let _ = d.on_repair(&h, cm, &coded, t, |_| Member::Missing);
        }
        assert_eq!(d.pending(), 3);
        // At 1100 the two from 0 are past ROW_TTL_MS, the one from 600 not.
        let h = RepairHeader::new(51, 1, 1, 0).unwrap();
        let (cm, coded) = code(&h, &[(50, ct(50, 20)), (51, ct(51, 20))]);
        let _ = d.on_repair(&h, cm, &coded, 1_100, |_| Member::Missing);
        assert_eq!(d.dropped_total(), 2);
        assert_eq!(d.pending(), 2);
        assert!(!d.is_waiting_on(1) && !d.is_waiting_on(3));
        assert!(d.is_waiting_on(5) && d.is_waiting_on(50));
    }
}
