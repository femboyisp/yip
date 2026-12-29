//! ITU-T O.150 PRBS generators with jump-ahead (#557).
//!
//! Each pattern is the maximal-length sequence of a two-tap Fibonacci LFSR,
//! `s[k] = s[k-n] ^ s[k-m]` for the polynomial `x^n + x^m + 1` (O.150: the
//! outputs of stages `m` and `n` are added modulo two and fed back to the
//! first stage). The register starts at all ones and the stream is the
//! feedback bits, most significant bit of each byte first, inverted for the
//! patterns O.150 marks inverted (2^15-1, 2^23-1, 2^31-1).
//!
//! The test stream is one continuous sequence cut into packets of the same
//! payload size, so packet `seq` holds bits `[seq * B, (seq + 1) * B)`. The
//! checker gets the register state at that point by raising the one-packet
//! transition matrix to `seq` over GF(2), from precomputed powers: a lost,
//! late or duplicated packet costs nothing and needs no resynchronisation,
//! and bit errors in one packet never disturb the next.

use yip_proto::bert::BertPattern;

/// `(n, m, inverted)` for `x^n + x^m + 1`.
const fn taps(p: BertPattern) -> (u32, u32, bool) {
    match p {
        BertPattern::Prbs7 => (7, 6, false),
        BertPattern::Prbs15 => (15, 14, true),
        BertPattern::Prbs23 => (23, 18, true),
        BertPattern::Prbs31 => (31, 28, true),
    }
}

/// The sequence's period in bits, `2^n - 1`.
pub const fn period(p: BertPattern) -> u64 {
    (1u64 << taps(p).0) - 1
}

/// A linear map on the register, as the images of its basis vectors:
/// `cols[j]` is the state that state `1 << j` becomes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Matrix {
    cols: [u32; 32],
    n: u32,
}

impl Matrix {
    fn identity(n: u32) -> Self {
        let mut cols = [0u32; 32];
        for (j, c) in cols.iter_mut().enumerate().take(n as usize) {
            *c = 1 << j;
        }
        Self { cols, n }
    }

    fn apply(&self, v: u32) -> u32 {
        let mut out = 0;
        let mut v = v;
        while v != 0 {
            let j = v.trailing_zeros();
            out ^= self.cols[j as usize];
            v &= v - 1;
        }
        out
    }

    /// `self ∘ other`: apply `other`, then `self`.
    fn compose(&self, other: &Self) -> Self {
        let mut cols = [0u32; 32];
        for (j, c) in cols.iter_mut().enumerate().take(self.n as usize) {
            *c = self.apply(other.cols[j]);
        }
        Self { cols, n: self.n }
    }
}

/// One LFSR register and its pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lfsr {
    /// Bit `i` is `s[k-1-i]`: the newest bit is bit 0.
    state: u32,
    n: u32,
    m: u32,
    mask: u32,
}

impl Lfsr {
    /// The register at the start of the stream (all ones).
    pub fn new(p: BertPattern) -> Self {
        let (n, m, _) = taps(p);
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        Self {
            state: mask,
            n,
            m,
            mask,
        }
    }

    /// The next bit of the (uninverted) sequence.
    #[inline]
    pub fn step(&mut self) -> u32 {
        let new = ((self.state >> (self.n - 1)) ^ (self.state >> (self.m - 1))) & 1;
        self.state = ((self.state << 1) | new) & self.mask;
        new
    }

    fn step_matrix(&self) -> Matrix {
        let mut cols = [0u32; 32];
        for (j, c) in cols.iter_mut().enumerate().take(self.n as usize) {
            let mut r = Self {
                state: 1 << j,
                ..*self
            };
            r.step();
            *c = r.state;
        }
        Matrix { cols, n: self.n }
    }
}

/// The test stream of one pattern and payload size: fills a packet's
/// payload, or compares one against it.
#[derive(Clone, Debug)]
pub struct PacketPattern {
    start: Lfsr,
    inverted: bool,
    payload_bits: u64,
    /// `pow[i]`: the transition over `2^i` packets.
    pow: Vec<Matrix>,
}

impl PacketPattern {
    /// The stream of `pattern` cut into payloads of `payload_bytes`.
    pub fn new(pattern: BertPattern, payload_bytes: usize) -> Self {
        Self::with_bits(pattern, payload_bytes as u64 * 8)
    }

    /// Packets of `payload_bits` bits ([`fill`](Self::fill) and
    /// [`compare`](Self::compare) still work in whole bytes).
    fn with_bits(pattern: BertPattern, payload_bits: u64) -> Self {
        let start = Lfsr::new(pattern);
        // One packet's transition: the step matrix to the power
        // `payload_bits`, by squaring.
        let mut packet = Matrix::identity(start.n);
        let mut sq = start.step_matrix();
        let mut e = payload_bits;
        while e != 0 {
            if e & 1 == 1 {
                packet = sq.compose(&packet);
            }
            sq = sq.compose(&sq);
            e >>= 1;
        }
        let mut pow = Vec::with_capacity(64);
        let mut m = packet;
        for _ in 0..64 {
            pow.push(m);
            m = m.compose(&m);
        }
        Self {
            start,
            inverted: taps(pattern).2,
            payload_bits,
            pow,
        }
    }

    /// The register at the start of packet `seq`.
    pub fn state_at(&self, seq: u64) -> Lfsr {
        let mut state = self.start.state;
        let mut s = seq;
        while s != 0 {
            let i = s.trailing_zeros();
            state = self.pow[i as usize].apply(state);
            s &= s - 1;
        }
        Lfsr {
            state,
            ..self.start
        }
    }

    /// Fill `out` with the bits of packet `seq`.
    pub fn fill(&self, seq: u64, out: &mut [u8]) {
        let mut r = self.state_at(seq);
        let inv = if self.inverted { 0xff } else { 0 };
        for b in out.iter_mut() {
            let mut v = 0u8;
            for _ in 0..8 {
                v = (v << 1) | r.step() as u8;
            }
            *b = v ^ inv;
        }
    }

    /// Payload bits per packet.
    pub fn payload_bits(&self) -> u64 {
        self.payload_bits
    }

    /// Compare `got` with packet `seq`'s bits into `cmp`, a buffer the
    /// caller reuses: returns the errored-bit pattern's statistics.
    pub fn compare(&self, seq: u64, got: &[u8], scratch: &mut Vec<u8>) -> BitErrors {
        scratch.clear();
        scratch.resize(got.len(), 0);
        self.fill(seq, scratch);
        let mut e = BitErrors::default();
        let mut run = 0u64;
        for (g, x) in got.iter().zip(scratch.iter()) {
            let diff = g ^ x;
            e.errors += u64::from(diff.count_ones());
            if diff == 0 {
                if run > 0 {
                    e.close_run(run);
                    run = 0;
                }
                continue;
            }
            for bit in (0..8).rev() {
                if diff >> bit & 1 == 1 {
                    run += 1;
                } else if run > 0 {
                    e.close_run(run);
                    run = 0;
                }
            }
        }
        if run > 0 {
            e.close_run(run);
        }
        e
    }
}

/// The bit errors in one packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitErrors {
    pub errors: u64,
    /// Runs of consecutive errored bits.
    pub bursts: u64,
    /// The longest run.
    pub max_burst: u64,
}

impl BitErrors {
    fn close_run(&mut self, run: u64) {
        self.bursts += 1;
        self.max_burst = self.max_burst.max(run);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vectors: the first 16 bytes of each stream, and 8 bytes
    /// from bit 1000 on, from an independent list-based reference written in
    /// Python (not a shift register):
    ///
    /// ```text
    /// def bits(n, m, count, skip=0):
    ///     s = [1] * n; out = []
    ///     while len(out) < count + skip:
    ///         s.append(s[-n] ^ s[-m]); out.append(s[-1])
    ///     return out[skip:]
    /// # packed MSB-first, each bit XOR 1 for the inverted patterns
    /// ```
    ///
    /// For PRBS-7, the stream with the seven seed bits in front is
    /// `fe 04 18 51 e4 59 d4 fa ...`, the commonly published PRBS-7 table.
    const KAT: [(BertPattern, &str, &str); 4] = [
        (
            BertPattern::Prbs7,
            "020c28f22cea7d0e24dadec697732afe",
            "957f020c28f22cea",
        ),
        (
            BertPattern::Prbs15,
            "fffdfff3ffd7ff0ffddff33fd57f00fd",
            "57000dffd3ff17fd",
        ),
        (
            BertPattern::Prbs23,
            "ffffc1fff003fc1f07000031fff3e3fc",
            "db17c88c224def28",
        ),
        (
            BertPattern::Prbs31,
            "fffffff1ffffff03fffff1c7ffff000f",
            "ff0001fff1ffe3ff",
        ),
    ];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn streams_match_the_known_answers() {
        for (p, head, at1000) in KAT {
            let pp = PacketPattern::new(p, 16);
            let mut out = [0u8; 16];
            pp.fill(0, &mut out);
            assert_eq!(hex(&out), head, "{p:?}");
            // Bit 1000 is byte 125: packets of 125 bytes, packet 1.
            let pp = PacketPattern::new(p, 125);
            let mut out = [0u8; 125];
            pp.fill(1, &mut out);
            assert_eq!(hex(&out[..8]), at1000, "{p:?} at bit 1000");
        }
    }

    /// Each sequence repeats after exactly `2^n - 1` bits, not before, and
    /// a period holds `2^(n-1)` ones (balance of an m-sequence).
    #[test]
    fn short_patterns_have_their_period_and_balance() {
        for p in [BertPattern::Prbs7, BertPattern::Prbs15, BertPattern::Prbs23] {
            let mut r = Lfsr::new(p);
            let start = r.state;
            let mut ones = 0u64;
            let mut len = 0u64;
            loop {
                ones += u64::from(r.step());
                len += 1;
                if r.state == start {
                    break;
                }
                assert!(len < period(p), "{p:?} longer than its period");
            }
            assert_eq!(len, period(p), "{p:?}");
            assert_eq!(ones, period(p).div_ceil(2), "{p:?} balance");
        }
    }

    /// PRBS-31's period is too long to walk: check its recurrence over a
    /// stretch, and that jumping a whole period comes back to the start.
    #[test]
    fn prbs31_obeys_its_recurrence_and_its_period() {
        let mut r = Lfsr::new(BertPattern::Prbs31);
        let mut s: Vec<u32> = vec![1; 31];
        for _ in 0..20_000 {
            let b = r.step();
            let k = s.len();
            assert_eq!(b, s[k - 31] ^ s[k - 28]);
            s.push(b);
        }
        // One-bit packets: packet `period` starts where packet 0 does.
        let pp = PacketPattern::with_bits(BertPattern::Prbs31, 1);
        assert_eq!(pp.state_at(period(BertPattern::Prbs31)), pp.state_at(0));
        assert_ne!(pp.state_at(period(BertPattern::Prbs31) - 1), pp.state_at(0));
    }

    /// Jumping to a packet gives the same bits as stepping through every
    /// packet before it, for every pattern and odd payload sizes.
    #[test]
    fn jump_ahead_matches_stepping() {
        for p in BertPattern::ALL {
            for len in [1usize, 13, 1200] {
                let pp = PacketPattern::new(p, len);
                let mut r = Lfsr::new(p);
                for seq in 0..40u64 {
                    assert_eq!(pp.state_at(seq), r, "{p:?} len {len} seq {seq}");
                    for _ in 0..len * 8 {
                        r.step();
                    }
                }
                // And far out, against the composed powers.
                let far = 123_456_789u64;
                let a = pp.state_at(far);
                let b = pp.pow[0].apply(pp.state_at(far - 1).state);
                assert_eq!(a.state, b, "{p:?}");
            }
        }
    }

    #[test]
    fn compare_counts_errors_and_bursts() {
        let pp = PacketPattern::new(BertPattern::Prbs15, 64);
        assert_eq!(pp.payload_bits(), 64 * 8);
        let mut buf = vec![0u8; 64];
        pp.fill(7, &mut buf);
        let mut scratch = Vec::new();
        assert_eq!(pp.compare(7, &buf, &mut scratch), BitErrors::default());
        // Byte 0 bit 0 followed by zero byte 1 and byte 2 bit 7 (kills line 209 `>` -> `<`),
        // two runs inside byte 30 (`0xa0`, kills line 218 `>` -> `<`),
        // a 9-bit run across bytes 20..21, and a trailing run at byte 63 bit 0 (kills line 224).
        buf[0] ^= 0x01;
        buf[2] ^= 0x80;
        buf[20] ^= 0xff;
        buf[21] ^= 0x80;
        buf[30] ^= 0xa0;
        buf[63] ^= 0x01;
        let e = pp.compare(7, &buf, &mut scratch);
        assert_eq!(
            e,
            BitErrors {
                errors: 1 + 1 + 9 + 2 + 1,
                bursts: 6,
                max_burst: 9
            }
        );
        // The wrong seq is mostly errors: the pattern is seq-bound.
        pp.fill(7, &mut buf);
        let e = pp.compare(8, &buf, &mut scratch);
        assert!(e.errors > 64 * 8 / 4, "{e:?}");
    }
}
