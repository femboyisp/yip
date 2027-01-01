//! Pure RFC 1035 §4.1.4 DNS compression-pointer validation math.
//!
//! Kept free of external dependencies so `cargo-anneal` can formally verify
//! compression-pointer loop freedom and DNS header protection directly against
//! this module (see `verify/anneal/dns-compression-ptr`).
#![forbid(unsafe_code)]

/// Fixed DNS header size in bytes (RFC 1035 §4.1.1).
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum compression-pointer jumps permitted while decoding a single name.
pub const MAX_POINTER_JUMPS: usize = 16;

/// Validate a 2-byte RFC 1035 §4.1.4 DNS compression pointer `(hi, lo)` encountered
/// at byte offset `pos` after `jumps` prior jumps.
///
/// Returns the validated 14-bit target offset (`>= 12`, `< pos`), or `0` if the
/// pointer must be rejected:
/// - `hi & 0xC0 != 0xC0` (not a compression pointer),
/// - `jumps >= 16` (jump budget exhausted),
/// - `target < 12` (points into the fixed DNS header), or
/// - `target >= pos` (forward or self-referential pointer; enforcing strict
///   backward progress guarantees termination without loops).
#[inline]
#[must_use]
pub const fn checked_compression_target(hi: u8, lo: u8, pos: u16, jumps: u8) -> u16 {
    if (hi & 0xC0) != 0xC0 {
        return 0;
    }
    if jumps >= 16 {
        return 0;
    }
    let ptr = (((hi & 0x3F) as u16) << 8) | (lo as u16);
    if ptr < 12 || ptr >= pos {
        return 0;
    }
    ptr
}

#[cfg(test)]
mod tests {
    use super::checked_compression_target;

    #[test]
    fn valid_backward_pointer_boundaries() {
        // Exact minimum target (12) and exact max prior jumps (15).
        assert_eq!(checked_compression_target(0xC0, 12, 13, 15), 12);
        // Offset >= 256 (0x0100 = 256) at pos = 300.
        assert_eq!(checked_compression_target(0xC1, 0x00, 300, 0), 256);
        // Max 14-bit target (0x3FFF = 16383) at pos = 16384.
        assert_eq!(checked_compression_target(0xFF, 0xFF, 16384, 0), 16383);
    }

    #[test]
    fn rejects_invalid_tag_jumps_header_and_non_backward_targets() {
        // Non-0xC0 tags rejected (0x00, 0x40, 0x80).
        assert_eq!(checked_compression_target(0x00, 12, 100, 0), 0);
        assert_eq!(checked_compression_target(0x40, 12, 100, 0), 0);
        assert_eq!(checked_compression_target(0x80, 12, 100, 0), 0);
        // Jump limit reached (jumps == 16).
        assert_eq!(checked_compression_target(0xC0, 12, 100, 16), 0);
        // Target into 12-byte DNS header (11 < 12).
        assert_eq!(checked_compression_target(0xC0, 11, 100, 0), 0);
        // Self-referential (ptr == pos) and forward (ptr > pos) rejected.
        assert_eq!(checked_compression_target(0xC0, 20, 20, 0), 0);
        assert_eq!(checked_compression_target(0xC0, 21, 20, 0), 0);
    }
}
