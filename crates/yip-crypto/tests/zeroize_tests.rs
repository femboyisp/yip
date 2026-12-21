//! Volatile zeroize verification for sensitive cryptographic state and key types.
//!
//! Verifies that `SymmetricState`, `Zeroizing<[u8; 32]>`, and `PqDecapsKey` overwrite their
//! underlying memory with zeroes upon `Drop`. A canary-filled (`0xA5`) slot, allocated with the
//! type's own layout, is pre-allocated; the value is written into it and dropped in place,
//! followed by a full compiler fence (`SeqCst`) and volatile memory reads to detect lingering
//! secrets.
//!
//! These tests read a value's bytes after its destructor ran, padding included, so they are
//! not run under Miri (which reports padding bytes as uninitialized).

use std::mem::{size_of, MaybeUninit};
use std::sync::atomic::{compiler_fence, Ordering};
use yip_crypto::{generate_pq_keypair, PqDecapsKey, SymmetricState};
use zeroize::Zeroizing;

const CANARY_BYTE: u8 = 0xA5;

/// Write `value` into a canary-filled slot with `T`'s own size and alignment, drop it in
/// place without freeing the slot, and return the slot's bytes as read afterwards.
fn bytes_after_drop<T>(value: T) -> Vec<u8> {
    let size = size_of::<T>();
    let mut slot: Box<MaybeUninit<T>> = Box::new(MaybeUninit::uninit());
    let ptr = slot.as_mut_ptr();
    let bytes = ptr.cast::<u8>();

    // SAFETY: `bytes` points at the start of `slot`, a live allocation of `size` bytes.
    unsafe { bytes.write_bytes(CANARY_BYTE, size) };
    // SAFETY: `ptr` is valid for writes and aligned for `T`: `slot` was allocated with
    // `MaybeUninit<T>`'s layout, which is `T`'s.
    unsafe { ptr.write(value) };
    // SAFETY: `ptr` holds the `T` just written, dropped here exactly once; `slot` stays
    // allocated (it holds a `MaybeUninit`, whose own drop does nothing).
    unsafe { std::ptr::drop_in_place(ptr) };

    compiler_fence(Ordering::SeqCst);

    (0..size)
        .map(|i| {
            // SAFETY: `i < size`, so `bytes.wrapping_add(i)` is inside `slot`, which is still
            // allocated; `u8` needs no alignment.
            unsafe { core::ptr::read_volatile(bytes.wrapping_add(i)) }
        })
        .collect()
}

#[test]
fn test_zeroize_symmetric_state_on_drop() {
    let bytes = bytes_after_drop(SymmetricState::new(b"canary_protocol_test"));
    for (i, val) in bytes.into_iter().enumerate() {
        assert_eq!(
            val, 0x00,
            "SymmetricState memory at offset {i} was not zeroized on drop"
        );
    }
}

#[test]
fn test_zeroize_zeroizing_array_on_drop() {
    let bytes = bytes_after_drop(Zeroizing::new([0x5Au8; 32]));
    for (i, val) in bytes.into_iter().enumerate() {
        assert_eq!(
            val, 0x00,
            "Zeroizing<[u8; 32]> memory at offset {i} was not zeroized on drop"
        );
    }
}

#[test]
fn test_zeroize_pq_decaps_key_on_drop() {
    let (_, dk) = generate_pq_keypair();
    let bytes = bytes_after_drop::<PqDecapsKey>(dk);
    for (i, val) in bytes.into_iter().enumerate() {
        assert_eq!(
            val, 0x00,
            "PqDecapsKey memory at offset {i} was not zeroized on drop"
        );
    }
}
