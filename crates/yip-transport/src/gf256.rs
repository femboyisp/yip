//! GF(2^8) arithmetic (reducing polynomial 0x11D, primitive element 2) — the
//! reusable field core for yip's Reed–Solomon FEC (and the future RLC codec).
#![forbid(unsafe_code)]

/// Reducing polynomial x^8 + x^4 + x^3 + x^2 + 1, low 8 bits (0x11D & 0xFF).
const POLY: u8 = 0x1d;

struct Tables {
    /// EXP[i] = 2^i in GF(256); doubled to 512 so `mul` needs no modular reduction.
    exp: [u8; 512],
    /// LOG[v] = discrete log of v base 2 (LOG[0] unused).
    log: [u8; 256],
}

/// The log/antilog tables, computed by the compiler (#569). Being a constant, they
/// cost nothing at run time and give `mul` no lazy-initialisation check, and the
/// Kani proofs in `rs_simd_kani.rs` see their values instead of a 512-step loop.
static TABLES: Tables = build_tables();

// `as` below: a `const fn` cannot call `From`/`TryFrom`, and every cast is lossless
// (`u8` -> `usize`) or bounded (`i < 255` -> `u8`).
const fn build_tables() -> Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u8 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x;
        #[expect(clippy::cast_possible_truncation, reason = "loop index i is in 0..255")]
        {
            log[x as usize] = i as u8;
        }
        // x *= 2  (i.e. multiply by the primitive element)
        let hi = x & 0x80;
        x <<= 1;
        if hi != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Tables { exp, log }
}

/// Field addition (and subtraction) — XOR.
#[inline]
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Field multiplication. `const` so the SIMD tables in `rs_simd` can be built at
/// compile time from it.
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = &TABLES;
    // `as`: lossless `u8` -> `usize`; `usize::from` is not callable in a `const fn`.
    let idx = t.log[a as usize] as usize + t.log[b as usize] as usize;
    t.exp[idx] // idx <= 254+254 = 508 < 512
}

/// Multiplicative inverse. Precondition: `a != 0`.
#[inline]
pub fn inv(a: u8) -> u8 {
    assert!(a != 0, "gf256::inv(0) is undefined");
    let t = &TABLES;
    // 2^(255 - log a)
    t.exp[255 - usize::from(t.log[usize::from(a)])]
}

/// Accumulate `c * src` into `dst` (`dst[i] ^= mul(src[i], c)`). Lengths must match.
#[inline]
pub fn mul_slice_into(dst: &mut [u8], src: &[u8], c: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if c == 0 {
        return;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mul(s, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Brute-force reference multiply over GF(2^8) with reducing poly 0x11D.
    fn ref_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p: u8 = 0;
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

    #[test]
    fn mul_matches_reference() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), ref_mul(a, b), "mul({a},{b})");
            }
        }
    }

    #[test]
    fn exp_table_is_primitive() {
        assert_eq!(TABLES.log[1], 0, "log(1) must be 0, not 255");
        // A primitive generator visits all 255 nonzero elements before repeating.
        let mut seen = [false; 256];
        let mut x = 1u8;
        for _ in 0..255 {
            assert!(
                !seen[usize::from(x)],
                "generator not primitive: repeat at {x}"
            );
            seen[usize::from(x)] = true;
            x = mul(x, 2);
        }
        assert_eq!(x, 1, "order of 2 must be 255");
    }

    #[test]
    fn inverse_is_correct() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a*inv(a) for {a}");
        }
    }

    #[test]
    fn mul_slice_into_accumulates() {
        let src = [1u8, 2, 3, 4];
        let mut dst = [10u8, 20, 30, 40];
        mul_slice_into(&mut dst, &src, 5);
        for i in 0..4 {
            assert_eq!(dst[i], (10 * (i as u8 + 1)) ^ mul(src[i], 5));
        }
    }
}
