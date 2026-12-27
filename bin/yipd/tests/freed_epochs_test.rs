//! An epoch's keys are wiped before the memory that held them is freed: by a
//! data plane, and by an epoch message on its way between shards, including
//! the queue slot it passed through.
//!
//! The allocator scans every freed block for whole raw 32-byte keys, like
//! `freed_keys_test`. It does not see stack frames. One test only: the keys
//! looked for are global.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use yipd::control_codec::{derive_control_keys, ControlCodec};
use yipd::dataplane::DataPlane;
use yipd::handshake::Established;
use yipd::mode::TunnelMode;
use yipd::sharding::{SessionEpochMsg, ShardMsg};

const KEY: usize = 32;
const SEND: [u8; KEY] = *b"the send key of the epoch, 32 by";
const RECV: [u8; KEY] = *b"the recv key of the epoch, 32 by";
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
            if block.windows(KEY).any(|w| w == SEND || w == RECV) {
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

/// Leave copies of a key all over the stack below the caller, as earlier work
/// with the key may: wiping must not copy them into the block it wipes.
#[inline(never)]
fn dirty_stack() {
    let mut keys = [SEND; 1024];
    std::hint::black_box(&mut keys);
}

fn data_plane() -> Box<DataPlane> {
    let auth_key = [3u8; 16];
    let (init, resp) = derive_control_keys(&auth_key);
    let established = Established {
        session: yip_crypto::Session::from_raw_keys(&SEND, &RECV, 0, 1).expect("session"),
        auth_key,
        hp_key: [4u8; 16],
        raw_send_key: SEND,
        raw_recv_key: RECV,
        ctrl_codec: ControlCodec::new(init, resp),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let peer = "192.0.2.1:1".parse().expect("address");
    Box::new(DataPlane::new(
        established,
        7,
        TunnelMode::L3Tun,
        peer,
        false,
        1200,
    ))
}

fn epoch_msg() -> SessionEpochMsg {
    SessionEpochMsg {
        peer_pk: [1u8; 32],
        send_key: SEND,
        recv_key: RECV,
        auth_key: [3u8; 16],
        hp_key: [4u8; 16],
        endpoint: None,
        confirmed_endpoint: None,
        confirmed: true,
        replay: yip_crypto::SharedReplay::for_peer_shards(2),
        relay: false,
        cert_routes_v4: Vec::new(),
        cert_routes_v4_withheld: false,
    }
}

#[test]
fn freed_epochs_are_wiped() {
    // The scan sees a plain copy, so finding none means something.
    let plain = SEND.to_vec();
    assert_eq!(freed_with_a_key(|| drop(plain)), 1);

    let dp = data_plane();
    dirty_stack();
    assert_eq!(freed_with_a_key(|| drop(dp)), 0, "a data plane");

    let msg = Box::new(epoch_msg());
    let copy = msg.clone();
    assert_eq!(freed_with_a_key(|| drop((msg, copy))), 0, "a message");

    // Taken off the queue, dropped by a full one, and left in one.
    let n = freed_with_a_key(|| {
        let (tx, rx) = yip_io::spsc::spsc_pair::<ShardMsg, 2>();
        for _ in 0..3 {
            let _ = tx.push(ShardMsg::SessionEpoch(epoch_msg().into()));
        }
        drop(rx.pop());
        drop((tx, rx));
    });
    assert_eq!(n, 0, "a queue");
}
