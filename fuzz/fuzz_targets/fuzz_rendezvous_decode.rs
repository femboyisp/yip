#![no_main]

//! `yip_rendezvous::proto::decode` parses unauthenticated UDP datagrams from
//! anyone on the internet. It must never panic, and anything it accepts must
//! survive an encode/decode round trip (decode accepts trailing bytes, so the
//! oracle compares decoded messages, not bytes).

use libfuzzer_sys::fuzz_target;
use yip_rendezvous::{decode, encode};

fuzz_target!(|data: &[u8]| {
    if let Some(msg) = decode(data) {
        let mut out = Vec::new();
        encode(&msg, &mut out);
        assert_eq!(
            decode(&out).as_ref(),
            Some(&msg),
            "re-encoded message must decode equal"
        );
    }
});
