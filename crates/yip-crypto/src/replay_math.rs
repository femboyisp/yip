//! Pure bitset arithmetic for [`crate::ReplayWindow`], isolated in a
//! `core`-only module so Anneal can formally verify it against unmodified source.
#![forbid(unsafe_code)]

/// Compute the 64-bit bitmask for `counter` within its 64-bit word.
#[inline]
pub const fn bit_mask(counter: u64) -> u64 {
    1u64 << (counter & 63)
}

/// Whether `counter` (at most `latest`) falls in a 64-bit word already reused
/// by a circular ring of `words` 64-bit words.
#[inline]
pub const fn is_too_old(latest: u64, counter: u64, words: u64) -> bool {
    (latest / 64).saturating_sub(counter / 64) >= words
}
