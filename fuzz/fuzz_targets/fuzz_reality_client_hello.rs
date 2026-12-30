#![no_main]

//! The REALITY front's `parse_client_hello` reads the raw TLS ClientHello of
//! every TCP connection to the relay, before any authentication. It lives in
//! the bin-only `yip-rendezvous-bin` crate, so the module is included by path.

use libfuzzer_sys::fuzz_target;

#[path = "../../bin/yip-rendezvous/src/reality.rs"]
#[allow(dead_code)]
mod reality;

const REALITY_PRIV: [u8; 32] = [0x42; 32];
const SHORT_IDS: [[u8; 8]; 1] = [[0x01; 8]];

fn check(msg: &[u8]) {
    if let Some(info) = reality::parse_client_hello(msg) {
        // The auth open runs on every parsed hello; it must fail closed, not panic.
        let _ = reality::reality_auth_recover(&REALITY_PRIV, &info, &SHORT_IDS, 29_000_000, 2);
        let _ =
            reality::reality_auth_recover_shared(&REALITY_PRIV, &info, &SHORT_IDS, 29_000_000, 2);
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw bytes, and the same bytes wrapped in a correct handshake type and
    // u24 length header so mutations get past the exact-length check.
    check(data);
    if data.len() <= 0x00FF_FFFF {
        let len = data.len() as u32;
        let mut msg = Vec::with_capacity(4 + data.len());
        msg.push(0x01);
        msg.extend_from_slice(&len.to_be_bytes()[1..]);
        msg.extend_from_slice(data);
        check(&msg);
    }
});
