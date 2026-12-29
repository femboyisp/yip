//! Poly-vector SIMD-accelerated Cauchy Reed–Solomon Galois Field engine over GF(2^8).
//!
//! Provides tiered SIMD acceleration:
//! - GFNI (Galois Field New Instructions bit-matrix affine transformation)
//! - AVX-512BW (512-bit nibble shuffle, 64 bytes per iteration)
//! - AVX2 (256-bit nibble shuffle, 32 bytes per iteration)
//! - SSSE3 (128-bit nibble shuffle, 16 bytes per iteration)
//! - ARM64 NEON (128-bit table lookup `vqtbl1q_u8`, 16 bytes per iteration)
//! - Pure-Rust scalar fallback
//!
//! This is the only module in `yip-transport` allowed to contain `unsafe` (#569):
//! the crate root is `#![deny(unsafe_code)]` and every other module either inherits
//! that or is `#![forbid(unsafe_code)]`. `tests/unsafe_confinement_test.rs` fails if
//! `unsafe` or an `unsafe_code` lint override appears in any other source file.
#![allow(unsafe_code)]

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// 64-byte aligned lookup tables for nibble multiplication and GFNI bit matrices in GF(2^8).
#[repr(C, align(64))]
struct SimdTables {
    lo: [[u8; 32]; 256],
    hi: [[u8; 32]; 256],
    gfni: [u64; 256],
}

/// The kernels' lookup tables, computed by the compiler from `gf256::mul` (#569),
/// so the kernels read them with no lazy-initialisation check and the Kani proofs
/// in `rs_simd_kani.rs` see their values instead of unrolling the builder.
static TABLES: SimdTables = build_tables();

/// Computes the 8x8 Galois field bit-matrix $A$ representing multiplication by `coeff`
/// in $GF(2^8)$ under polynomial $x^8 + x^4 + x^3 + x^2 + 1$ (0x11d).
///
/// In GFNI `GF2P8AFFINEQB`, bit `i` of the output byte is computed as the parity of
/// `src AND byte[7-i]` of the 64-bit matrix operand. Therefore, byte `7-i` has bit `k`
/// equal to bit `i` of `coeff * (1 << k)`.
pub const fn gfni_matrix(coeff: u8) -> u64 {
    let mut matrix_bytes = [0u8; 8];
    let mut k = 0;
    while k < 8 {
        let c_k = crate::gf256::mul(coeff, 1 << k);
        let mut i = 0;
        while i < 8 {
            if (c_k & (1 << i)) != 0 {
                matrix_bytes[7 - i] |= 1 << k;
            }
            i += 1;
        }
        k += 1;
    }
    u64::from_le_bytes(matrix_bytes)
}

// `as` below: a `const fn` cannot call `From`, and every cast is a lossless `u8` ->
// `usize` or a `usize` < 256 -> `u8`.
const fn build_tables() -> SimdTables {
    let mut lo = [[0u8; 32]; 256];
    let mut hi = [[0u8; 32]; 256];
    let mut gfni = [0u64; 256];
    let mut c = 0usize;
    while c < 256 {
        let coeff = c as u8;
        let mut b = 0usize;
        while b < 16 {
            let v_lo = crate::gf256::mul(coeff, b as u8);
            let v_hi = crate::gf256::mul(coeff, (b as u8) << 4);
            lo[c][b] = v_lo;
            lo[c][b + 16] = v_lo;
            hi[c][b] = v_hi;
            hi[c][b + 16] = v_hi;
            b += 1;
        }
        gfni[c] = gfni_matrix(coeff);
        c += 1;
    }
    SimdTables { lo, hi, gfni }
}

#[inline]
fn tables() -> &'static SimdTables {
    &TABLES
}

/// The 32-byte low/high nibble rows and the GFNI matrix the kernels load for
/// `coeff`, for the proofs and tests in `rs_simd_kani.rs`.
#[cfg(any(test, kani))]
pub(crate) fn kernel_tables(coeff: u8) -> (&'static [u8; 32], &'static [u8; 32], u64) {
    let t = tables();
    let c = usize::from(coeff);
    (&t.lo[c], &t.hi[c], t.gfni[c])
}

/// Returns the 16-entry low and high nibble multiplication tables for `coeff`.
///
/// - `lo[b] = mul(coeff, b)` for `b ∈ 0..16`.
/// - `hi[b] = mul(coeff, b << 4)` for `b ∈ 0..16`.
pub fn nibble_tables(coeff: u8) -> ([u8; 16], [u8; 16]) {
    let t = tables();
    let c = usize::from(coeff);
    // Element by element rather than a 16-byte block copy: Kani 0.68 mis-models
    // block copies out of this static (both `copy_from_slice` and `*first_chunk()`
    // gave it a nonzero `lo[0] ^ hi[0]` for coeff 16, which is 0 at run time), so
    // the nibble proofs failed on correct values. Only the NEON and WASM kernels
    // call this, once per row.
    let lo = core::array::from_fn(|b| t.lo[c][b]);
    let hi = core::array::from_fn(|b| t.hi[c][b]);
    (lo, hi)
}

/// Check if SSSE3 is supported at runtime on this CPU.
pub fn ssse3_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Check if AVX2 is supported at runtime on this CPU.
pub fn avx2_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Check if AVX-512BW is supported at runtime on this CPU.
pub fn avx512bw_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx512bw")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Check if GFNI is supported at runtime on this CPU.
pub fn gfni_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("gfni")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Check if ARM64 NEON is supported at runtime on this CPU.
pub fn neon_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("neon")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Check if WebAssembly SIMD128 is supported on this target.
pub fn wasm_simd_supported() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        true
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using 128-bit SSSE3 SIMD.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the SSSE3 target feature (e.g. verified
/// via [`ssse3_supported`]).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
pub unsafe fn mul_add_ssse3(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }

    let len = src.len();
    let chunks = len / 16;
    let t = tables();
    let c = coeff as usize;

    // SAFETY: t.lo and t.hi hold at least 16 bytes per entry, so reading 16 bytes via unaligned load is in-bounds.
    let v_tbl_lo = unsafe { _mm_loadu_si128(t.lo[c].as_ptr().cast::<__m128i>()) };
    // SAFETY: t.lo and t.hi hold at least 16 bytes per entry, so reading 16 bytes via unaligned load is in-bounds.
    let v_tbl_hi = unsafe { _mm_loadu_si128(t.hi[c].as_ptr().cast::<__m128i>()) };
    let mask_lo = _mm_set1_epi8(0x0f);

    for i in 0..chunks {
        let offset = i * 16;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m128i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m128i>();

        // SAFETY: offset + 16 <= len, and src and dst have verified length `len`. Pointers are valid
        // for 16-byte unaligned load and store operations without overlap (by Rust borrow rules).
        let data = unsafe { _mm_loadu_si128(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm_loadu_si128(dst_ptr) };

        let v_lo = _mm_and_si128(data, mask_lo);
        let shifted = _mm_srli_epi16(data, 4);
        let v_hi = _mm_and_si128(shifted, mask_lo);

        let p_lo = _mm_shuffle_epi8(v_tbl_lo, v_lo);
        let p_hi = _mm_shuffle_epi8(v_tbl_hi, v_hi);

        let prod = _mm_xor_si128(p_lo, p_hi);
        let acc = _mm_xor_si128(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm_storeu_si128(dst_ptr, acc) };
    }

    let remainder = chunks * 16;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Fallback implementation of `mul_add_ssse3` for non-x86_64 target architectures.
///
/// # Safety
///
/// Safe to call on non-x86_64 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn mul_add_ssse3(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using 256-bit AVX2 SIMD.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the AVX2 target feature (e.g. verified
/// via [`avx2_supported`]).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn mul_add_avx2(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }

    let len = src.len();
    let chunks = len / 32;
    let t = tables();
    let c = coeff as usize;

    // SAFETY: t.lo and t.hi hold 32 bytes per entry, so reading 32 bytes via unaligned load is in-bounds.
    let v_tbl_lo = unsafe { _mm256_loadu_si256(t.lo[c].as_ptr().cast::<__m256i>()) };
    // SAFETY: t.lo and t.hi hold 32 bytes per entry, so reading 32 bytes via unaligned load is in-bounds.
    let v_tbl_hi = unsafe { _mm256_loadu_si256(t.hi[c].as_ptr().cast::<__m256i>()) };
    let mask_lo = _mm256_set1_epi8(0x0f);

    for i in 0..chunks {
        let offset = i * 32;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m256i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m256i>();

        // SAFETY: offset + 32 <= len, and src and dst have verified length `len`. Pointers are valid
        // for 32-byte unaligned load and store operations without overlap (by Rust borrow rules).
        let data = unsafe { _mm256_loadu_si256(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm256_loadu_si256(dst_ptr) };

        let v_lo = _mm256_and_si256(data, mask_lo);
        let shifted = _mm256_srli_epi16(data, 4);
        let v_hi = _mm256_and_si256(shifted, mask_lo);

        let p_lo = _mm256_shuffle_epi8(v_tbl_lo, v_lo);
        let p_hi = _mm256_shuffle_epi8(v_tbl_hi, v_hi);

        let prod = _mm256_xor_si256(p_lo, p_hi);
        let acc = _mm256_xor_si256(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm256_storeu_si256(dst_ptr, acc) };
    }

    let remainder = chunks * 32;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Fallback implementation of `mul_add_avx2` for non-x86_64 target architectures.
///
/// # Safety
///
/// Safe to call on non-x86_64 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn mul_add_avx2(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using 512-bit AVX-512BW SIMD.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the AVX-512BW target feature (e.g. verified
/// via [`avx512bw_supported`]).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
pub unsafe fn mul_add_avx512(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }

    let len = src.len();
    let chunks = len / 64;
    let t = tables();
    let c = coeff as usize;

    // SAFETY: t.lo holds at least 16 bytes per entry in the first 16 bytes, so reading 16 bytes is in-bounds.
    let tbl_lo_128 = unsafe { _mm_loadu_si128(t.lo[c].as_ptr().cast::<__m128i>()) };
    // SAFETY: t.hi holds at least 16 bytes per entry in the first 16 bytes, so reading 16 bytes is in-bounds.
    let tbl_hi_128 = unsafe { _mm_loadu_si128(t.hi[c].as_ptr().cast::<__m128i>()) };

    // Broadcast 128-bit table across all 4 128-bit lanes of 512-bit ZMM registers.
    let v_tbl_lo = _mm512_broadcast_i32x4(tbl_lo_128);
    let v_tbl_hi = _mm512_broadcast_i32x4(tbl_hi_128);
    let mask_lo = _mm512_set1_epi8(0x0f);

    for i in 0..chunks {
        let offset = i * 64;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m512i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m512i>();

        // SAFETY: offset + 64 <= len, and src and dst have verified length `len`. Pointers are valid
        // for 64-byte unaligned load and store operations without overlap (by Rust borrow rules).
        let data = unsafe { _mm512_loadu_si512(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm512_loadu_si512(dst_ptr) };

        let v_lo = _mm512_and_si512(data, mask_lo);
        let shifted = _mm512_srli_epi16(data, 4);
        let v_hi = _mm512_and_si512(shifted, mask_lo);

        let p_lo = _mm512_shuffle_epi8(v_tbl_lo, v_lo);
        let p_hi = _mm512_shuffle_epi8(v_tbl_hi, v_hi);

        let prod = _mm512_xor_si512(p_lo, p_hi);
        let acc = _mm512_xor_si512(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm512_storeu_si512(dst_ptr, acc) };
    }

    let remainder = chunks * 64;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Fallback implementation of `mul_add_avx512` for non-x86_64 target architectures.
///
/// # Safety
///
/// Safe to call on non-x86_64 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn mul_add_avx512(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx512f")]
unsafe fn mul_add_gfni_512(mat: u64, coeff: u8, src: &[u8], dst: &mut [u8]) {
    let len = src.len();
    let chunks = len / 64;
    let v_mat = _mm512_set1_epi64(mat as i64);

    for i in 0..chunks {
        let offset = i * 64;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m512i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m512i>();

        // SAFETY: offset + 64 <= len, src and dst have verified length len, unaligned 64-byte pointers valid.
        let data = unsafe { _mm512_loadu_si512(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm512_loadu_si512(dst_ptr) };

        let prod = _mm512_gf2p8affine_epi64_epi8::<0>(data, v_mat);
        let acc = _mm512_xor_si512(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm512_storeu_si512(dst_ptr, acc) };
    }

    let remainder = chunks * 64;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni,avx2")]
unsafe fn mul_add_gfni_256(mat: u64, coeff: u8, src: &[u8], dst: &mut [u8]) {
    let len = src.len();
    let chunks = len / 32;
    let v_mat = _mm256_set1_epi64x(mat as i64);

    for i in 0..chunks {
        let offset = i * 32;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m256i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m256i>();

        // SAFETY: offset + 32 <= len, src and dst have verified length len, unaligned 32-byte pointers valid.
        let data = unsafe { _mm256_loadu_si256(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm256_loadu_si256(dst_ptr) };

        let prod = _mm256_gf2p8affine_epi64_epi8::<0>(data, v_mat);
        let acc = _mm256_xor_si256(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm256_storeu_si256(dst_ptr, acc) };
    }

    let remainder = chunks * 32;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "gfni")]
unsafe fn mul_add_gfni_128(mat: u64, coeff: u8, src: &[u8], dst: &mut [u8]) {
    let len = src.len();
    let chunks = len / 16;
    let v_mat = _mm_set1_epi64x(mat as i64);

    for i in 0..chunks {
        let offset = i * 16;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<__m128i>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<__m128i>();

        // SAFETY: offset + 16 <= len, src and dst have verified length len, unaligned 16-byte pointers valid.
        let data = unsafe { _mm_loadu_si128(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { _mm_loadu_si128(dst_ptr) };

        let prod = _mm_gf2p8affine_epi64_epi8::<0>(data, v_mat);
        let acc = _mm_xor_si128(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { _mm_storeu_si128(dst_ptr, acc) };
    }

    let remainder = chunks * 16;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using GFNI SIMD.
///
/// Dispatches dynamically to the widest vector width supported by the host CPU:
/// 512-bit (AVX-512F), 256-bit (AVX2), or 128-bit (SSE).
///
/// # Safety
///
/// The caller must ensure that the CPU supports GFNI (e.g. verified via [`gfni_supported`]).
#[cfg(target_arch = "x86_64")]
pub unsafe fn mul_add_gfni(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }
    let mat = tables().gfni[coeff as usize];
    if std::is_x86_feature_detected!("avx512f") {
        // SAFETY: Caller verified gfni_supported(), and avx512f is detected. Lengths verified equal.
        unsafe { mul_add_gfni_512(mat, coeff, src, dst) };
    } else if std::is_x86_feature_detected!("avx2") {
        // SAFETY: Caller verified gfni_supported(), and avx2 is detected. Lengths verified equal.
        unsafe { mul_add_gfni_256(mat, coeff, src, dst) };
    } else {
        // SAFETY: Caller verified gfni_supported(). Lengths verified equal.
        unsafe { mul_add_gfni_128(mat, coeff, src, dst) };
    }
}

/// Fallback implementation of `mul_add_gfni` for non-x86_64 target architectures.
///
/// # Safety
///
/// Safe to call on non-x86_64 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn mul_add_gfni(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using 128-bit ARM64 NEON.
///
/// # Safety
///
/// The caller must ensure that the CPU supports ARM64 NEON (e.g. verified via [`neon_supported`]).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn mul_add_neon(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }

    use core::arch::aarch64::*;

    let len = src.len();
    let chunks = len / 16;
    let (tbl_lo, tbl_hi) = nibble_tables(coeff);

    // SAFETY: tbl_lo is a 16-byte fixed array, so reading 16 bytes via unaligned load is in-bounds.
    let t_lo = unsafe { vld1q_u8(tbl_lo.as_ptr()) };
    // SAFETY: tbl_hi is a 16-byte fixed array, so reading 16 bytes via unaligned load is in-bounds.
    let t_hi = unsafe { vld1q_u8(tbl_hi.as_ptr()) };
    let mask_lo = vdupq_n_u8(0x0f);

    for i in 0..chunks {
        let offset = i * 16;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) };
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) };

        // SAFETY: offset + 16 <= len, and src and dst have verified length `len`. Pointers are valid
        // for 16-byte unaligned load and store operations without overlap (by Rust borrow rules).
        let data = unsafe { vld1q_u8(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { vld1q_u8(dst_ptr) };

        let v_lo = vandq_u8(data, mask_lo);
        let shifted = vshrq_n_u8(data, 4);
        let v_hi = vandq_u8(shifted, mask_lo);

        let p_lo = vqtbl1q_u8(t_lo, v_lo);
        let p_hi = vqtbl1q_u8(t_hi, v_hi);

        let prod = veorq_u8(p_lo, p_hi);
        let acc = veorq_u8(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { vst1q_u8(dst_ptr, acc) };
    }

    let remainder = chunks * 16;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Fallback implementation of `mul_add_neon` for non-aarch64 target architectures.
///
/// # Safety
///
/// Safe to call on non-aarch64 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn mul_add_neon(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

/// Multiplies `src` by `coeff` in GF(2^8) and accumulates (XORs) into `dst` using 128-bit WebAssembly SIMD128.
///
/// # Safety
///
/// The caller must ensure that the CPU supports WebAssembly SIMD128 (e.g. verified via [`wasm_simd_supported`]).
#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn mul_add_wasm128(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    if coeff == 0 {
        return;
    }

    use core::arch::wasm32::*;

    let len = src.len();
    let chunks = len / 16;
    let (tbl_lo, tbl_hi) = nibble_tables(coeff);

    // SAFETY: tbl_lo is a 16-byte fixed array, so reading 16 bytes via unaligned load is in-bounds.
    let t_lo = unsafe { v128_load(tbl_lo.as_ptr().cast::<v128>()) };
    // SAFETY: tbl_hi is a 16-byte fixed array, so reading 16 bytes via unaligned load is in-bounds.
    let t_hi = unsafe { v128_load(tbl_hi.as_ptr().cast::<v128>()) };
    let mask_lo = u8x16_splat(0x0f);

    for i in 0..chunks {
        let offset = i * 16;
        // SAFETY: `offset` + the vector width <= `len` == `src.len()`, so the offset
        // pointer stays inside `src`.
        let src_ptr = unsafe { src.as_ptr().add(offset) }.cast::<v128>();
        // SAFETY: as for `src_ptr`, inside `dst` (`dst.len()` == `len`).
        let dst_ptr = unsafe { dst.as_mut_ptr().add(offset) }.cast::<v128>();

        // SAFETY: offset + 16 <= len, and src and dst have verified length `len`. Pointers are valid
        // for 16-byte unaligned load and store operations without overlap (by Rust borrow rules).
        let data = unsafe { v128_load(src_ptr) };
        // SAFETY: as for `data`, for `dst_ptr` in bounds of `dst`.
        let prev_dst = unsafe { v128_load(dst_ptr) };

        let v_lo = v128_and(data, mask_lo);
        let shifted = u8x16_shr(data, 4);
        let v_hi = v128_and(shifted, mask_lo);

        let p_lo = i8x16_swizzle(t_lo, v_lo);
        let p_hi = i8x16_swizzle(t_hi, v_hi);

        let prod = v128_xor(p_lo, p_hi);
        let acc = v128_xor(prev_dst, prod);

        // SAFETY: `dst_ptr` is in bounds of `dst` (see above), which we borrow mutably.
        unsafe { v128_store(dst_ptr, acc) };
    }

    let remainder = chunks * 16;
    for i in remainder..len {
        dst[i] ^= crate::gf256::mul(src[i], coeff);
    }
}

/// Fallback implementation of `mul_add_wasm128` for non-wasm32 target architectures.
///
/// # Safety
///
/// Safe to call on non-wasm32 architectures; adheres to the same safety contract.
#[cfg(not(target_arch = "wasm32"))]
pub unsafe fn mul_add_wasm128(coeff: u8, src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len(), "src and dst lengths must match");
    crate::gf256::mul_slice_into(dst, src, coeff);
}

/// Safe tiered dispatch behind [`crate::rs::mul_add_row`]: the widest SIMD kernel the
/// CPU reports (GFNI -> AVX-512BW -> AVX2 -> SSSE3 -> ARM64 NEON -> WASM SIMD128),
/// else the scalar `gf256::mul_slice_into`.
///
/// This is the only place outside this module's own tests that calls the `unsafe`
/// kernels, so `rs.rs` and the rest of the crate stay free of `unsafe`. Every kernel
/// asserts `src.len() == dst.len()` itself, so this function is sound for any input;
/// `mul_add_row` checks the lengths (and the `coeff` 0/1 shortcuts) before calling it.
///
/// `#[inline]` keeps the code where it was before #569 moved it here from
/// `rs::mul_add_row`: inlined into that function's codegen unit.
#[inline]
pub(crate) fn mul_add_dispatch(coeff: u8, src: &[u8], dst: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if gfni_supported() {
            // SAFETY: gfni_supported() confirmed CPU supports GFNI; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_gfni(coeff, src, dst);
            }
            return;
        }
        if avx512bw_supported() {
            // SAFETY: avx512bw_supported() confirmed CPU supports AVX-512BW; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_avx512(coeff, src, dst);
            }
            return;
        }
        if avx2_supported() {
            // SAFETY: avx2_supported() confirmed CPU supports AVX2; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_avx2(coeff, src, dst);
            }
            return;
        }
        if ssse3_supported() {
            // SAFETY: ssse3_supported() confirmed CPU supports SSSE3; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_ssse3(coeff, src, dst);
            }
            return;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if neon_supported() {
            // SAFETY: neon_supported() confirmed CPU supports ARM64 NEON; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_neon(coeff, src, dst);
            }
            return;
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        if wasm_simd_supported() {
            // SAFETY: wasm_simd_supported() confirmed target is wasm32; the kernel asserts `src.len() == dst.len()` itself.
            unsafe {
                mul_add_wasm128(coeff, src, dst);
            }
            return;
        }
    }

    crate::gf256::mul_slice_into(dst, src, coeff);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nibble_tables_match_scalar_gf256() {
        for coeff in 0..=255u8 {
            let (lo, hi) = nibble_tables(coeff);
            for b in 0..16u8 {
                assert_eq!(lo[b as usize], crate::gf256::mul(coeff, b));
                assert_eq!(hi[b as usize], crate::gf256::mul(coeff, b << 4));
            }
        }
    }

    #[test]
    fn test_gfni_matrix_matches_scalar_gf256() {
        for coeff in 0..=255u8 {
            let mat = gfni_matrix(coeff);
            let bytes = mat.to_le_bytes();
            for x in 0..=255u8 {
                let mut res = 0u8;
                for i in 0..8 {
                    let mask = bytes[7 - i];
                    let bit_parity = (mask & x).count_ones() as u8 % 2;
                    res |= bit_parity << i;
                }
                assert_eq!(
                    res,
                    crate::gf256::mul(coeff, x),
                    "GFNI bit matrix mismatch for coeff={coeff}, x={x}"
                );
            }
        }
    }

    #[test]
    fn test_mul_add_ssse3_matches_scalar() {
        if !ssse3_supported() {
            return;
        }

        let mut src = [0u8; 128];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }

        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 31, 32, 33, 64, 100, 128] {
                let mut dst_simd = vec![0xaa; len];
                let mut dst_scalar = vec![0xaa; len];

                // SAFETY: ssse3_supported() confirmed SSSE3 is available, slice lengths match.
                unsafe {
                    mul_add_ssse3(coeff, &src[..len], &mut dst_simd);
                }
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);

                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }

    #[test]
    fn test_mul_add_avx2_matches_scalar() {
        if !avx2_supported() {
            return;
        }

        let mut src = [0u8; 128];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }

        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 31, 32, 33, 64, 100, 128] {
                let mut dst_simd = vec![0xaa; len];
                let mut dst_scalar = vec![0xaa; len];

                // SAFETY: avx2_supported() confirmed AVX2 is available, slice lengths match.
                unsafe {
                    mul_add_avx2(coeff, &src[..len], &mut dst_simd);
                }
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);

                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }

    #[test]
    fn test_mul_add_avx512_matches_scalar() {
        if !avx512bw_supported() {
            return;
        }

        let mut src = [0u8; 256];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(23);
        }

        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 31, 32, 63, 64, 65, 128, 200, 256] {
                let mut dst_simd = vec![0x55; len];
                let mut dst_scalar = vec![0x55; len];

                // SAFETY: avx512bw_supported() confirmed AVX-512BW is available, slice lengths match.
                unsafe {
                    mul_add_avx512(coeff, &src[..len], &mut dst_simd);
                }
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);

                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }

    #[test]
    fn test_mul_add_gfni_matches_scalar() {
        if !gfni_supported() {
            return;
        }

        let mut src = [0u8; 256];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(19).wrapping_add(41);
        }

        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 31, 32, 63, 64, 65, 128, 200, 256] {
                let mut dst_simd = vec![0xcc; len];
                let mut dst_scalar = vec![0xcc; len];

                // SAFETY: gfni_supported() confirmed GFNI is available, slice lengths match.
                unsafe {
                    mul_add_gfni(coeff, &src[..len], &mut dst_simd);
                }
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);

                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }

    /// `mul_add_gfni` runs only its widest variant on a given CPU, so call each GFNI
    /// width directly: on an AVX-512 machine the 256- and 128-bit variants would
    /// otherwise never run in any test.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_mul_add_gfni_every_width_matches_scalar() {
        if !gfni_supported() {
            return;
        }
        let mut src = [0u8; 256];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(5);
        }
        let has_512 = std::is_x86_feature_detected!("avx512f");
        let has_256 = std::is_x86_feature_detected!("avx2");
        for coeff in [2u8, 0x1d, 0x57, 0xff] {
            let mat = tables().gfni[coeff as usize];
            for len in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128, 200, 256] {
                let mut want = vec![0x3c; len];
                crate::gf256::mul_slice_into(&mut want, &src[..len], coeff);

                if has_512 {
                    let mut got = vec![0x3c; len];
                    // SAFETY: GFNI and AVX-512F detected above; slice lengths match.
                    unsafe { mul_add_gfni_512(mat, coeff, &src[..len], &mut got) };
                    assert_eq!(got, want, "gfni_512 coeff={coeff} len={len}");
                }
                if has_256 {
                    let mut got = vec![0x3c; len];
                    // SAFETY: GFNI and AVX2 detected above; slice lengths match.
                    unsafe { mul_add_gfni_256(mat, coeff, &src[..len], &mut got) };
                    assert_eq!(got, want, "gfni_256 coeff={coeff} len={len}");
                }
                let mut got = vec![0x3c; len];
                // SAFETY: GFNI detected above; slice lengths match.
                unsafe { mul_add_gfni_128(mat, coeff, &src[..len], &mut got) };
                assert_eq!(got, want, "gfni_128 coeff={coeff} len={len}");
            }
        }
    }

    /// Every kernel this CPU supports (and the dispatch), at unaligned `src` and
    /// `dst` starts and every length 0 to 130 — the 16/32/64-byte vector bodies and
    /// every tail — against scalar. Guard bytes after `dst` must stay untouched.
    #[test]
    fn test_every_kernel_at_unaligned_offsets_matches_scalar() {
        type Kernel = unsafe fn(u8, &[u8], &mut [u8]);
        let mut kernels: Vec<(&str, Kernel)> = vec![("dispatch", mul_add_dispatch)];
        #[cfg(target_arch = "x86_64")]
        {
            if ssse3_supported() {
                kernels.push(("ssse3", mul_add_ssse3));
            }
            if avx2_supported() {
                kernels.push(("avx2", mul_add_avx2));
            }
            if avx512bw_supported() {
                kernels.push(("avx512bw", mul_add_avx512));
            }
            if gfni_supported() {
                kernels.push(("gfni", mul_add_gfni));
                if std::is_x86_feature_detected!("avx512f") {
                    kernels.push(("gfni_512", gfni_512_row));
                }
                if std::is_x86_feature_detected!("avx2") {
                    kernels.push(("gfni_256", gfni_256_row));
                }
                kernels.push(("gfni_128", gfni_128_row));
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if neon_supported() {
                kernels.push(("neon", mul_add_neon));
            }
        }

        let pattern: Vec<u8> = (0..200u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let offsets = [0usize, 1, 3, 7, 13, 31];
        for &(name, kernel) in &kernels {
            for coeff in [2u8, 0x1d, 0x8e, 0xff] {
                for src_off in offsets {
                    for dst_off in offsets {
                        for len in 0..=130 {
                            let src = &pattern[src_off..src_off + len];
                            let mut got = vec![0x5a; dst_off + len + 8];
                            let mut want = got.clone();
                            crate::gf256::mul_slice_into(
                                &mut want[dst_off..dst_off + len],
                                src,
                                coeff,
                            );
                            // SAFETY: `kernel` was added above only after its CPU
                            // feature was detected, and the slice lengths match.
                            unsafe { kernel(coeff, src, &mut got[dst_off..dst_off + len]) };
                            assert_eq!(
                                got, want,
                                "{name}: coeff={coeff} src_off={src_off} dst_off={dst_off} len={len}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// # Safety
    /// The CPU must support GFNI and AVX-512F; `src.len() == dst.len()`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn gfni_512_row(coeff: u8, src: &[u8], dst: &mut [u8]) {
        let mat = tables().gfni[usize::from(coeff)];
        // SAFETY: forwarded from this function's own contract.
        unsafe { mul_add_gfni_512(mat, coeff, src, dst) }
    }

    /// # Safety
    /// The CPU must support GFNI and AVX2; `src.len() == dst.len()`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn gfni_256_row(coeff: u8, src: &[u8], dst: &mut [u8]) {
        let mat = tables().gfni[usize::from(coeff)];
        // SAFETY: forwarded from this function's own contract.
        unsafe { mul_add_gfni_256(mat, coeff, src, dst) }
    }

    /// # Safety
    /// The CPU must support GFNI; `src.len() == dst.len()`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn gfni_128_row(coeff: u8, src: &[u8], dst: &mut [u8]) {
        let mat = tables().gfni[usize::from(coeff)];
        // SAFETY: forwarded from this function's own contract.
        unsafe { mul_add_gfni_128(mat, coeff, src, dst) }
    }

    /// NEON is mandatory on aarch64 Linux, so on the arm CI runner this test must
    /// run the NEON kernel rather than skip.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_mul_add_neon_matches_scalar() {
        assert!(
            neon_supported(),
            "aarch64 without NEON: the NEON kernel would go untested"
        );
        let mut src = [0u8; 128];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }
        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 17, 31, 32, 33, 64, 100, 128] {
                let mut dst_simd = vec![0xaa; len];
                let mut dst_scalar = vec![0xaa; len];
                // SAFETY: neon_supported() is asserted above; slice lengths match.
                unsafe { mul_add_neon(coeff, &src[..len], &mut dst_simd) };
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);
                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }

    /// Off wasm32 (that is, in every CI run) this calls the scalar fallback
    /// `mul_add_wasm128`, not the SIMD128 kernel: CI never runs the WASM kernel.
    #[test]
    fn test_mul_add_wasm128_matches_scalar() {
        let mut src = [0u8; 128];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }

        for coeff in [0u8, 1, 2, 0x1d, 0x57, 0xff] {
            for len in [0, 1, 15, 16, 31, 32, 33, 64, 100, 128] {
                let mut dst_simd = vec![0xaa; len];
                let mut dst_scalar = vec![0xaa; len];

                // SAFETY: Slice lengths match.
                unsafe {
                    mul_add_wasm128(coeff, &src[..len], &mut dst_simd);
                }
                crate::gf256::mul_slice_into(&mut dst_scalar, &src[..len], coeff);

                assert_eq!(
                    dst_simd, dst_scalar,
                    "mismatch for coeff={coeff}, len={len}"
                );
            }
        }
    }
}

/// #491 experiment. Keep the prototype out of the runtime dispatcher until
/// real K=16 traffic and other GFNI machines confirm the microbenchmark.
#[cfg(test)]
#[cfg(target_arch = "x86_64")]
mod blocked_gfni {
    use super::*;
    use crate::rs::{encode_repair_into, repair_row_into, Scheme};
    use std::hint::black_box;
    use std::time::Instant;

    const K: usize = 16;

    fn supported() -> bool {
        gfni_supported()
            && std::is_x86_feature_detected!("avx512bw")
            && std::is_x86_feature_detected!("avx512f")
    }

    /// Reuse each source vector across R accumulators. Mask the final
    /// vector so a partial shard costs one iteration, with no padding.
    #[target_feature(enable = "gfni,avx512f,avx512bw")]
    unsafe fn encode<const R: usize>(source: &[&[u8]; K], parity: &mut [&mut [u8]; R]) {
        let len = source[0].len();
        assert!(source.iter().all(|s| s.len() == len));
        assert!(parity.iter().all(|p| p.len() == len));
        let matrices: [[i64; K]; R] = std::array::from_fn(|row| {
            let mut coefficients = [0; K];
            repair_row_into(Scheme::Cauchy, K, row, &mut coefficients);
            coefficients.map(|c| i64::from_ne_bytes(tables().gfni[usize::from(c)].to_ne_bytes()))
        });
        for offset in (0..len).step_by(64) {
            let lanes = (len - offset).min(64);
            let mask = u64::MAX >> (64 - lanes);
            let mut acc = [_mm512_setzero_si512(); R];
            for (i, shard) in source.iter().enumerate() {
                // SAFETY: offset is within this equal-length shard. The
                // mask enables only the remaining bytes on a short tail.
                let data =
                    unsafe { _mm512_maskz_loadu_epi8(mask, shard[offset..].as_ptr().cast()) };
                for (a, row) in acc.iter_mut().zip(&matrices) {
                    let m = _mm512_set1_epi64(row[i]);
                    let prod = _mm512_gf2p8affine_epi64_epi8::<0>(data, m);
                    *a = _mm512_xor_si512(*a, prod);
                }
            }
            for (dst, a) in parity.iter_mut().zip(acc) {
                // SAFETY: the disjoint equal-length parity slices have the
                // same valid lanes as the sources, including the final tail.
                unsafe { _mm512_mask_storeu_epi8(dst[offset..].as_mut_ptr().cast(), mask, a) };
            }
        }
    }

    fn sample<const R: usize>(len: usize, timed: bool) {
        let data: [Vec<u8>; K] =
            std::array::from_fn(|i| (0u8..=255).cycle().skip(i * 13).take(len).collect());
        let source = data.each_ref().map(Vec::as_slice);
        let mut regular = [(); R].map(|_| vec![0; len]);
        let mut blocked = [(); R].map(|_| vec![0x55; len]);
        let mut rows = || {
            encode_repair_into(
                black_box(&source),
                &mut regular.each_mut().map(Vec::as_mut_slice),
                Scheme::Cauchy,
            );
            black_box(&regular);
        };
        let mut block = || {
            assert!(supported());
            // SAFETY: supported() checked all the required target features.
            unsafe {
                encode(
                    black_box(&source),
                    &mut blocked.each_mut().map(Vec::as_mut_slice),
                )
            };
            black_box(&blocked);
        };
        rows();
        block();
        if timed {
            let measure = |f: &mut dyn FnMut()| {
                let start = Instant::now();
                for _ in 0..10_000 {
                    f();
                }
                start.elapsed().as_nanos()
            };
            for trial in 1..=7 {
                let (old, new) = if trial % 2 == 0 {
                    (measure(&mut rows), measure(&mut block))
                } else {
                    let new = measure(&mut block);
                    (measure(&mut rows), new)
                };
                println!("gfni\t{R}\t{len}\t{trial}\t{old}\t{new}");
            }
        }
        assert_eq!(blocked, regular);
    }

    #[test]
    fn k16_parity_matches_regular_rows_and_partial_vectors() {
        if supported() {
            for len in [0, 1, 31, 32, 33, 63, 64, 65, 1120, 1200, 1436, 1530] {
                sample::<2>(len, false);
                sample::<3>(len, false);
                sample::<4>(len, false);
            }
        }
    }

    #[test]
    #[ignore = "manual timing on a GFNI + AVX-512BW host, run in release mode"]
    fn time_k16_parity() {
        assert!(supported(), "GFNI and AVX-512BW required");
        for len in [1120, 1200, 1436, 1536] {
            sample::<2>(len, true);
            sample::<3>(len, true);
            sample::<4>(len, true);
        }
    }
}
