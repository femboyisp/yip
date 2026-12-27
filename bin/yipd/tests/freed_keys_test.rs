//! No copy of a node's hex private keys is left in freed memory by the
//! enrolment files' reads and writes, nor by `cli_config` (#478, #484).
//!
//! The allocator scans every freed block for whole 64-character hex private
//! keys and the 128-character hex `local_pq_seed` only (not split fragments or
//! raw key arrays). Blocks are
//! allocated zeroed so unused bytes start initialized, though writing a padded
//! Rust type can still leave struct-padding bytes uninitialized — this test is
//! a pragmatic regression harness, not a formal soundness proof. One test only:
//! the keys looked for are global.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::SeqCst};

use yipd::ctrl_client::EnrollParams;
use yipd::ctrl_state::{
    cli_config, load_identity, load_pending, pending_path, save_identity, CliControl, CtrlIdentity,
};

const KEY: usize = 64;
const PQ_SEED: usize = 128;
static KEYS: [[AtomicU8; KEY]; 2] = [const { [const { AtomicU8::new(0) }; KEY] }; 2];
static PQ_KEY: [AtomicU8; PQ_SEED] = [const { AtomicU8::new(0) }; PQ_SEED];
static ARMED: AtomicUsize = AtomicUsize::new(0);
static FOUND: AtomicUsize = AtomicUsize::new(0);

struct Scanning;

// SAFETY: every call is passed on to `System` with the layout it was given;
// `alloc_zeroed` meets `alloc`'s contract. `realloc` is the default one,
// which allocates, copies and frees through these.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps `alloc`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(SeqCst) == 1 && layout.size() >= KEY {
            // SAFETY: the block is still allocated, `layout.size()` bytes
            // long, was zeroed when allocated, and is the caller's alone.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let holds = |key: &[AtomicU8]| {
                block
                    .windows(key.len())
                    .any(|w| w.iter().zip(key).all(|(b, k)| *b == k.load(SeqCst)))
            };
            let found_key = KEYS.iter().any(|key| holds(key));
            let found_pq = layout.size() >= PQ_SEED && holds(&PQ_KEY);
            if found_key || found_pq {
                FOUND.fetch_add(1, SeqCst);
            }
        }
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Scanning = Scanning;

/// How many blocks freed while `f` ran held one of the keys.
fn freed_with_a_key(f: impl FnOnce()) -> usize {
    FOUND.store(0, SeqCst);
    ARMED.store(1, SeqCst);
    f();
    ARMED.store(0, SeqCst);
    FOUND.load(SeqCst)
}

#[test]
fn no_freed_memory_holds_a_private_key() {
    let dir = std::env::temp_dir().join(format!("yipd-freed-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("n.ctrl");
    let cli = CliControl {
        url: "http://127.0.0.1:1".into(),
        ticket: Some("t".into()),
        device: "yip0".into(),
        listen: "127.0.0.1:0".into(),
        state: Some(state.clone()),
        ..CliControl::default()
    };
    let fail = |_: &EnrollParams<'_>| Err("unreachable".to_string());

    // A failed enrolment makes the keys and leaves them pending.
    cli_config(&cli, &fail).unwrap_err();
    let pend = load_pending(&state).unwrap().unwrap();
    let private = pend.local_private.as_ref().unwrap();
    let pq_seed = pend.local_pq_seed.as_ref().unwrap();
    for (slot, key) in KEYS.iter().zip([private, &pend.sign_private]) {
        assert_eq!(key.len(), KEY);
        for (s, b) in slot.iter().zip(key.bytes()) {
            s.store(b, SeqCst);
        }
    }
    assert_eq!(pq_seed.len(), PQ_SEED);
    for (s, b) in PQ_KEY.iter().zip(pq_seed.bytes()) {
        s.store(b, SeqCst);
    }

    // The scan sees plain copies, so finding none means something.
    let plain = private.to_string();
    assert_eq!(freed_with_a_key(|| drop(plain)), 1);
    let plain_pq = pq_seed.to_string();
    assert_eq!(freed_with_a_key(|| drop(plain_pq)), 1);

    let n = freed_with_a_key(|| drop(load_pending(&state).unwrap().unwrap()));
    assert_eq!(n, 0, "load_pending");
    let n = freed_with_a_key(|| drop(cli_config(&cli, &fail).unwrap_err()));
    assert_eq!(n, 0, "cli_config, retrying the pending enrolment");

    let id = CtrlIdentity {
        version: 1,
        control_url: cli.url.clone(),
        mesh_id: "m".into(),
        node_id: "n".into(),
        local_public: pend.local_public.clone(),
        local_private: pend.local_private.clone(),
        local_pq_seed: pend.local_pq_seed.clone(),
        pq_public: None,
        sign_private: pend.sign_private.clone(),
        ipv4: None,
        ca_addr: None,
        ctrl_public: None,
        ctrl_rotated_from: None,
    };
    let n = freed_with_a_key(|| save_identity(&state, &id).unwrap());
    assert_eq!(n, 0, "save_identity");
    std::fs::remove_file(pending_path(&state)).unwrap();
    let n = freed_with_a_key(|| drop(load_identity(&state).unwrap().unwrap()));
    assert_eq!(n, 0, "load_identity");
    let n = freed_with_a_key(|| drop(cli_config(&cli, &fail).unwrap()));
    assert_eq!(n, 0, "cli_config, with a saved enrolment");
    let _ = std::fs::remove_dir_all(&dir);
}
