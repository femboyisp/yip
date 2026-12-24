#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_wire::cookie::{
    decode_init_with_cookie, encode_init_with_cookie, msg1_ephemeral, split_mac1, CookieReply,
    COOKIE_LEN, COOKIE_REPLY_LEN, MAC1_LEN, MIN_COOKIE_MSG1_LEN,
};

fuzz_target!(|data: &[u8]| {
    // A cookie reply parses only at its exact length, and re-encodes to the
    // same bytes.
    if let Some(reply) = CookieReply::decode(data) {
        assert_eq!(data.len(), COOKIE_REPLY_LEN);
        assert_eq!(&reply.encode()[..], data);
    }

    // An Init with a cookie splits into cookie and msg1 that frame back into
    // the same datagram, and its msg1 always holds an ephemeral key.
    if let Some((cookie, msg1)) = decode_init_with_cookie(data) {
        assert_eq!(1 + COOKIE_LEN + msg1.len(), data.len());
        assert!(msg1.len() >= MIN_COOKIE_MSG1_LEN);
        assert!(msg1_ephemeral(msg1).is_some());
        assert_eq!(encode_init_with_cookie(&cookie, msg1), data);
    }

    // Taking off the trailing mac1 never panics and keeps the rest intact.
    match split_mac1(data) {
        Some(body) => {
            assert_eq!(body.len() + MAC1_LEN, data.len());
            assert_eq!(body, &data[..body.len()]);
        }
        None => assert!(data.len() < MAC1_LEN),
    }
});
