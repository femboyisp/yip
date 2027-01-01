//! Dense sliding-window RLC over GF(256), RFC 8681 sections 3.5–3.7 and 4.
//!
//! RLC uses consecutive symbols and TinyMT32. Each repair starts a
//! fresh generator with its repair key. The field, row operations and
//! bounded decoder are shared with RLNC. See [`crate::rlnc_window`] for
//! how yip carries the window and its coded bytes.
#![forbid(unsafe_code)]

use crate::rlnc_window::MAX_WINDOW;

/// RFC 8681 section 3.6, m=8, DT=15. The low byte of each draw is used in
/// source order. A zero consumes a draw but never a source position.
#[expect(
    clippy::expect_used,
    reason = "32 draws hold 16 nonzero weights for every key"
)]
pub(crate) fn coefficients(key: u16, count: usize) -> [u8; MAX_WINDOW] {
    let mut generator = TinyMt32::new(key);
    let mut result = [0; MAX_WINDOW];
    // Check the bound exhaustively for the complete 16-bit key space
    // below. A malformed packet cannot trigger an unbounded retry loop.
    let mut draws = (0..32).map(|_| generator.next().to_le_bytes()[0]);
    for coefficient in &mut result[..count] {
        *coefficient = draws
            .find(|&v| v != 0)
            .expect("16 nonzero weights in 32 draws");
    }
    result
}

// RFC 8682 section 2 fixes the parameters, initial mixing and eight warm-up steps.
// Only the public repair key is used here. This generator supplies FEC weights.
const MAT1: u32 = 0x8f70_11ee;
const MAT2: u32 = 0xfc78_ff1f;
const TMAT: u32 = 0x3793_fdff;

struct TinyMt32([u32; 4]);

impl TinyMt32 {
    #[expect(clippy::expect_used, reason = "a remainder of 4 fits usize")]
    fn new(key: u16) -> Self {
        let mut previous = u32::from(key);
        let mut state = [previous, MAT1, MAT2, TMAT];
        for i in 1..8_u32 {
            let slot = usize::try_from(i % 4).expect("four words");
            let mixed = (previous ^ (previous >> 30)).wrapping_mul(1_812_433_253);
            state[slot] ^= mixed.wrapping_add(i);
            previous = state[slot];
        }
        let mut generator = Self(state);
        for _ in 0..8 {
            generator.advance();
        }
        generator
    }

    fn advance(&mut self) {
        let [a, b, c, d] = self.0;
        let bits = (a & 0x7fff_ffff) ^ b ^ c;
        let x = bits ^ (bits << 1);
        let y = d ^ (d >> 1) ^ x;
        self.0 = [b, c, x ^ (y << 10), y];
        if y & 1 != 0 {
            self.0[1] ^= MAT1;
            self.0[2] ^= MAT2;
        }
    }

    fn next(&mut self) -> u32 {
        self.advance();
        let [a, _, c, d] = self.0;
        let t = a.wrapping_add(c >> 8);
        let word = d ^ t;
        if t & 1 == 0 {
            word
        } else {
            word ^ TMAT
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlc_zero_draws_are_skipped_for_all_repair_keys() {
        // Key 20 draws zero in its fifth and eleventh positions.
        assert_eq!(
            coefficients(20, 10),
            [249, 54, 108, 45, 84, 3, 93, 241, 183, 142, 0, 0, 0, 0, 0, 0]
        );
        for key in 0..=u16::MAX {
            assert!(!coefficients(key, MAX_WINDOW).contains(&0), "key {key}");
        }
    }

    #[test]
    fn rlc_tinymt32_matches_rfc_8682_and_rfc_8681_appendix_a() {
        let mut rng = TinyMt32::new(1);
        assert_eq!(rng.next(), 2_545_341_989);
        assert_eq!(rng.next(), 981_918_433);
        assert_eq!(rng.next(), 3_715_302_833);
        assert_eq!(
            coefficients(1, MAX_WINDOW),
            [37, 225, 177, 176, 21, 246, 54, 139, 168, 237, 211, 187, 62, 190, 104, 135]
        );
    }
}
