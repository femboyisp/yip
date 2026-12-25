#![no_main]

//! `parse_init_payload` / `parse_init_payload_with_cookie` /
//! `parse_resp_payload` split the decrypted Noise
//! payload of handshake msg1/msg2. Msg1 needs only the responder's public
//! static key to build (the initiator is not yet authorized), so its payload
//! is attacker-controlled; msg2's comes from whoever answered.

use libfuzzer_sys::fuzz_target;
use yipd::handshake::{
    frame_init_payload_with_cookie, frame_resp_payload, parse_init_payload,
    parse_init_payload_with_cookie, parse_resp_payload, INIT_FORM_COOKIE, INIT_FORM_PLAIN,
};

fuzz_target!(|data: &[u8]| {
    // #566: msg1's payload leads with a form byte, and each form parses
    // only as itself, so no input is both a plain and a cookie payload.
    let plain = parse_init_payload(data);
    let with_cookie = parse_init_payload_with_cookie(data);
    assert!(plain.is_none() || with_cookie.is_none());
    if let Some((ts, rest)) = plain {
        assert_eq!(data[0], INIT_FORM_PLAIN);
        assert_eq!(1 + 12 + rest.len(), data.len());
        assert_eq!(&data[1..13], &ts[..]);
    }
    // `form ‖ ts ‖ cookie ‖ cert` re-frames to the same bytes (the ts is
    // the frame's own, so compare the rest).
    if let Some((ts, cookie, cert)) = with_cookie {
        assert_eq!(data[0], INIT_FORM_COOKIE);
        assert_eq!(1 + 12 + cookie.len() + cert.len(), data.len());
        assert_eq!(&data[1..13], &ts[..]);
        let reframed = frame_init_payload_with_cookie(&cookie, cert);
        assert_eq!(reframed[0], data[0]);
        assert_eq!(&reframed[13..], &data[13..]);
    }
    let (cert, observed) = parse_resp_payload(data);
    assert!(cert.len() <= data.len());
    // A payload with a whole cert and a parsed address must re-frame to one
    // that parses to the same cert and address.
    if observed.is_some() && !cert.is_empty() {
        let reframed = frame_resp_payload(cert, observed);
        let (cert2, observed2) = parse_resp_payload(&reframed);
        assert_eq!(cert2, cert);
        assert_eq!(
            observed2.map(|a| (a.ip().to_canonical(), a.port())),
            observed.map(|a| (a.ip().to_canonical(), a.port()))
        );
    }
});
