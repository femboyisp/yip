//! Kani proofs and exhaustive tests for the GF(2^8) tables behind the SIMD kernels.
//!
//! Under GF(2^8) with reducing polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D):
//! 1. GFNI bit-matrix affine transformation (`GF2P8AFFINEQB`) applies an 8x8 binary matrix
//!    to an input byte, where bit i of the output is the parity of (mat_byte[7 - i] & src).
//! 2. SSSE3, AVX2, AVX-512, and ARM NEON vectorized multiplication split `src` into low and
//!    high nibbles (`src & 0x0f` and `src >> 4`), look up precomputed multiples in `lo` and `hi`
//!    tables, and XOR the partial products (`lo ^ hi`).
//!
//! What the Kani harnesses (`#[cfg(kani)]`) prove, for every symbolic input:
//! - `gf256::mul` equals an 8-step shift-and-xor multiply (`ref_mul`), so its compile-time
//!   log/antilog tables are right.
//! - Every byte of the low/high nibble rows the kernels load from the compile-time
//!   `rs_simd` tables (all 32 of each row) equals the value `ref_mul` gives, and each
//!   stored GFNI matrix equals `gfni_matrix(coeff)`.
//! - A scalar model of `GF2P8AFFINEQB` over `gfni_matrix(coeff)`, and a scalar model of the
//!   nibble shuffle over `nibble_tables(coeff)`, both equal `gf256::mul(coeff, src)`.
//!
//! The GFNI matrices the kernels use are shown correct only by these together: the
//! stored matrix equals `gfni_matrix`, the instruction model over `gfni_matrix` equals
//! `gf256::mul`, and `gf256::mul` equals `ref_mul`. No single proof says it alone.
//! - `gf256::mul_slice_into` (the scalar fallback row path) does `dst[i] ^= mul(src[i], c)`
//!   for every row of length 0 to `ROW_MAX`.
//!
//! What they do not prove: the SIMD kernels themselves. Kani 0.68 cannot run the x86
//! intrinsics (a harness calling `mul_add_ssse3` stops at `llvm.x86.ssse3.pshuf.b.128`,
//! "not currently supported by Kani"), so the vector loops, their pointer arithmetic
//! and their scalar tails are covered only by the SIMD-vs-scalar tests in `rs_simd.rs`
//! and `tests/rs_simd_test.rs`, and only on CPUs that have the feature (CI prints the
//! features each runner reports). CI runs the x86 kernel tests on `ubuntu-24.04`, and the
//! NEON kernel tests on the `ubuntu-24.04-arm` runner. The WASM SIMD128 kernel is not
//! tested anywhere: off wasm32 its test only reaches the scalar fallback.
//!
//! Each proof carries `kani::cover!` checks (CI fails if one is not satisfied, so no
//! proof passes vacuously) and has a `#[kani::should_panic]` twin that checks a
//! deliberately broken copy and must fail.
//!
//! The exhaustive unit tests (`#[cfg(test)]`) check all 256 * 256 = 65,536 combinations
//! on every `cargo test` run without Kani.

use crate::gf256;
use crate::rs_simd::{gfni_matrix, nibble_tables};

/// Evaluates the GFNI 8x8 affine bit-matrix transform for byte `src` given 64-bit matrix `mat`.
///
/// In Intel GFNI `GF2P8AFFINEQB`, bit `i` of the result byte is computed as the parity
/// (XOR sum of bits) of `(mat_byte[7 - i] & src)`.
#[inline]
pub fn eval_gfni_affine(mat: u64, src: u8) -> u8 {
    let bytes = mat.to_le_bytes();
    let mut res = 0u8;
    for i in 0..8 {
        let mask = bytes[7 - i];
        let bit_parity = ((mask & src).count_ones() & 1) as u8;
        res |= bit_parity << i;
    }
    res
}

/// Evaluates the nibble table lookup for `src` given `lo` and `hi` 16-entry multiplication tables.
///
/// By the distributive property of field multiplication over XOR addition in GF(2^8):
/// `coeff * src = coeff * ((src & 0x0f) ^ (src & 0xf0)) = (coeff * (src & 0x0f)) ^ (coeff * (src & 0xf0))`
/// `            = lo[src & 0x0f] ^ hi[src >> 4]`.
#[inline]
pub fn eval_nibble_lookup(lo: &[u8; 16], hi: &[u8; 16], src: u8) -> u8 {
    let l = (src & 0x0f) as usize;
    let h = (src >> 4) as usize;
    lo[l] ^ hi[h]
}

/// Reference GF(2^8) multiply: 8 steps of shift-and-xor with reduction by 0x11D.
/// Independent of every table in this crate.
#[inline]
pub fn ref_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d; // 0x11D truncated to 8 bits
        }
        b >>= 1;
    }
    p
}

// ============================================================================
// Kani Symbolic Verification Harnesses
// ============================================================================

// The tables are built at compile time (`static`s with `const fn` builders), so the
// harnesses read their values and never unroll a builder. The longest loop left is
// the 16-step element copy in `nibble_tables`; the rest are 8 steps (`ref_mul`,
// `gfni_matrix`, `eval_gfni_affine`) or `ROW_MAX`, so `unwind(17)` covers every loop. Kani's unwinding assertions stay on: a loop
// that needed more would fail the proof, not be cut short.
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::rs_simd::kernel_tables;

    /// Longest row in the scalar row proof.
    const ROW_MAX: usize = 4;

    /// `gf256::mul` (compile-time log/antilog tables) equals `ref_mul`.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_gf256_mul_matches_shift_and_xor() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let got = gf256::mul(a, b);
        kani::cover!(a == 0 || b == 0, "zero operand");
        kani::cover!(
            a & 0x80 != 0 && b > 1 && got != 0,
            "product needs reduction"
        );
        assert_eq!(got, ref_mul(a, b));
    }

    /// Broken copy: a multiply reduced by the AES polynomial (0x11B) must not pass.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_gf256_mul_reference_is_caught() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let mut x = a;
        let mut y = b;
        let mut p = 0u8;
        for _ in 0..8 {
            if y & 1 != 0 {
                p ^= x;
            }
            let hi = x & 0x80;
            x <<= 1;
            if hi != 0 {
                x ^= 0x1b;
            }
            y >>= 1;
        }
        assert_eq!(gf256::mul(a, b), p);
    }

    /// Every byte the kernels load for `coeff` is right: both 16-byte halves of the
    /// low and high nibble rows, and the GFNI matrix.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_kernel_tables_match_reference() {
        let coeff: u8 = kani::any();
        let idx: usize = kani::any();
        kani::assume(idx < 32);
        let (lo, hi, gfni) = kernel_tables(coeff);
        let nib = u8::try_from(idx & 0x0f).expect("< 16");
        kani::cover!(idx >= 16, "upper half (256/512-bit lanes)");
        kani::cover!(idx < 16 && coeff > 1, "lower half");
        assert_eq!(lo[idx], ref_mul(coeff, nib));
        assert_eq!(hi[idx], ref_mul(coeff, nib << 4));
        assert_eq!(gfni, gfni_matrix(coeff));
    }

    /// Broken copy: reading the upper half of a row as if it held `coeff * idx` must fail.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_kernel_table_index_is_caught() {
        let coeff: u8 = kani::any();
        let idx: usize = kani::any();
        kani::assume(idx < 32);
        let (lo, _, _) = kernel_tables(coeff);
        let unmasked = u8::try_from(idx).expect("< 32");
        assert_eq!(lo[idx], ref_mul(coeff, unmasked));
    }

    /// The GFNI affine model over `gfni_matrix(coeff)` equals `gf256::mul`.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_gfni_matrix_multiplication_equivalence() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();

        let mat = gfni_matrix(coeff);
        let gfni_res = eval_gfni_affine(mat, src);
        let expected = gf256::mul(coeff, src);

        kani::cover!(coeff > 1 && src > 1 && expected != 0, "nontrivial product");
        assert_eq!(gfni_res, expected);
    }

    /// Broken copy: reading matrix byte `i` instead of `7 - i` must fail.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_gfni_byte_order_is_caught() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();
        let bytes = gfni_matrix(coeff).to_le_bytes();
        let mut res = 0u8;
        for (i, &mask) in bytes.iter().enumerate() {
            let bit_parity = u8::try_from((mask & src).count_ones() & 1).expect("0 or 1");
            res |= bit_parity << i;
        }
        assert_eq!(res, gf256::mul(coeff, src));
    }

    /// The nibble-shuffle model over `nibble_tables(coeff)` equals `gf256::mul`.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_nibble_table_multiplication_equivalence() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();

        let (lo, hi) = nibble_tables(coeff);
        let nibble_res = eval_nibble_lookup(&lo, &hi, src);
        let expected = gf256::mul(coeff, src);

        kani::cover!(
            src & 0x0f != 0 && src >> 4 != 0 && coeff > 1,
            "both nibbles set"
        );
        assert_eq!(nibble_res, expected);
    }

    /// Broken copy: swapping the low and high nibble lookups must fail.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_nibble_swap_is_caught() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();
        let (lo, hi) = nibble_tables(coeff);
        let swapped = lo[usize::from(src >> 4)] ^ hi[usize::from(src & 0x0f)];
        assert_eq!(swapped, gf256::mul(coeff, src));
    }

    /// GFNI model, nibble model and scalar multiply agree with each other.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_galois_simd_mutual_equivalence() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();

        let mat = gfni_matrix(coeff);
        let gfni_res = eval_gfni_affine(mat, src);

        let (lo, hi) = nibble_tables(coeff);
        let nibble_res = eval_nibble_lookup(&lo, &hi, src);

        let expected = gf256::mul(coeff, src);

        kani::cover!(coeff > 1 && src > 1, "nontrivial operands");
        assert_eq!(gfni_res, expected);
        assert_eq!(nibble_res, expected);
        assert_eq!(gfni_res, nibble_res);
    }

    /// Broken copy: the GFNI model with an off-by-one coefficient must disagree.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_mutual_coefficient_is_caught() {
        let coeff: u8 = kani::any();
        let src: u8 = kani::any();
        let gfni_res = eval_gfni_affine(gfni_matrix(coeff.wrapping_add(1)), src);
        let (lo, hi) = nibble_tables(coeff);
        assert_eq!(gfni_res, eval_nibble_lookup(&lo, &hi, src));
    }

    /// Scalar fallback row path: `mul_slice_into` XORs `mul(src[i], c)` into every
    /// `dst[i]` and leaves nothing else, for rows of length 0 to `ROW_MAX`.
    #[kani::proof]
    #[kani::unwind(17)]
    pub fn verify_mul_slice_into_rows() {
        let src: [u8; ROW_MAX] = kani::any();
        let dst0: [u8; ROW_MAX] = kani::any();
        let c: u8 = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= ROW_MAX);
        let mut dst = dst0;
        gf256::mul_slice_into(&mut dst[..len], &src[..len], c);
        kani::cover!(len == 0, "empty row");
        kani::cover!(len == ROW_MAX && c > 1, "full row");
        for i in 0..ROW_MAX {
            let want = if i < len {
                dst0[i] ^ ref_mul(src[i], c)
            } else {
                dst0[i]
            };
            assert_eq!(dst[i], want);
        }
    }

    /// Broken copy: a row that skips its last byte must fail.
    #[kani::proof]
    #[kani::unwind(17)]
    #[kani::should_panic]
    pub fn broken_row_short_by_one_is_caught() {
        let src: [u8; ROW_MAX] = kani::any();
        let dst0: [u8; ROW_MAX] = kani::any();
        let c: u8 = kani::any();
        let len: usize = kani::any();
        kani::assume(len >= 1 && len <= ROW_MAX);
        let mut dst = dst0;
        gf256::mul_slice_into(&mut dst[..len - 1], &src[..len - 1], c);
        for i in 0..len {
            assert_eq!(dst[i], dst0[i] ^ ref_mul(src[i], c));
        }
    }
}

// ============================================================================
// Unit and Exhaustive Equivalence Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exhaustive_galois_simd_equivalence() {
        // Exhaustively verify all 256 * 256 = 65,536 combinations of coeff and src.
        for coeff in 0..=255u8 {
            let mat = gfni_matrix(coeff);
            let (lo, hi) = nibble_tables(coeff);

            for src in 0..=255u8 {
                let expected = gf256::mul(coeff, src);
                let gfni_res = eval_gfni_affine(mat, src);
                let nibble_res = eval_nibble_lookup(&lo, &hi, src);

                assert_eq!(
                    gfni_res, expected,
                    "GFNI mismatch: coeff={coeff}, src={src}"
                );
                assert_eq!(
                    nibble_res, expected,
                    "Nibble lookup mismatch: coeff={coeff}, src={src}"
                );
                assert_eq!(
                    gfni_res, nibble_res,
                    "Mutual SIMD mismatch: coeff={coeff}, src={src}"
                );
            }
        }
    }

    #[test]
    fn test_kernel_tables_match_reference_exhaustively() {
        for coeff in 0..=255u8 {
            let (lo, hi, gfni) = crate::rs_simd::kernel_tables(coeff);
            for (idx, (&l, &h)) in lo.iter().zip(hi.iter()).enumerate() {
                let nib = u8::try_from(idx & 0x0f).expect("< 16");
                assert_eq!(l, ref_mul(coeff, nib), "lo coeff={coeff} idx={idx}");
                assert_eq!(h, ref_mul(coeff, nib << 4), "hi coeff={coeff} idx={idx}");
            }
            assert_eq!(gfni, gfni_matrix(coeff), "gfni coeff={coeff}");
            for src in 0..=255u8 {
                assert_eq!(gf256::mul(coeff, src), ref_mul(coeff, src));
            }
        }
    }

    #[test]
    fn test_zero_coefficient_annihilates() {
        let mat = gfni_matrix(0);
        assert_eq!(mat, 0, "GFNI matrix for coeff=0 must be zero");

        let (lo, hi) = nibble_tables(0);
        assert_eq!(lo, [0u8; 16]);
        assert_eq!(hi, [0u8; 16]);

        for src in 0..=255u8 {
            assert_eq!(eval_gfni_affine(mat, src), 0);
            assert_eq!(eval_nibble_lookup(&lo, &hi, src), 0);
            assert_eq!(gf256::mul(0, src), 0);
        }
    }

    #[test]
    fn test_identity_coefficient_preserves_input() {
        let mat = gfni_matrix(1);
        let (lo, hi) = nibble_tables(1);

        for src in 0..=255u8 {
            let expected = src;
            assert_eq!(eval_gfni_affine(mat, src), expected);
            assert_eq!(eval_nibble_lookup(&lo, &hi, src), expected);
            assert_eq!(gf256::mul(1, src), expected);
        }
    }

    #[test]
    fn test_galois_distributivity_over_xor() {
        // Multiplication in GF(2^8) is linear over addition (XOR):
        // mul(c, a ^ b) == mul(c, a) ^ mul(c, b)
        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xaa, 0xff] {
            for a in [0u8, 1, 15, 16, 127, 255] {
                for b in [0u8, 2, 14, 32, 128, 240] {
                    let lhs = gf256::mul(coeff, a ^ b);
                    let rhs = gf256::mul(coeff, a) ^ gf256::mul(coeff, b);
                    assert_eq!(lhs, rhs, "Linearity failed for coeff={coeff}, a={a}, b={b}");
                }
            }
        }
    }
}
