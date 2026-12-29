#![no_main]

//! `parse_init_payload` / `parse_init_payload_with_cookie` /
//! `parse_resp_payload` split the decrypted Noise
//! payload of handshake msg1/msg2. Msg1 needs only the responder's public
//! static key to build (the initiator is not yet authorized), so its payload
//! is attacker-controlled; msg2's comes from whoever answered.

use libfuzzer_sys::fuzz_target;
use yip_crypto::{cookie::Cookie, PqKemAlgorithm};
use yipd::handshake::{
    frame_init_payload_with_cookie, frame_member_init_payload, frame_resp_payload,
    parse_init_payload, parse_init_payload_with_cookie, parse_resp_payload, INIT_FORM_COOKIE,
    INIT_FORM_PADDED, INIT_FORM_PADDED_COOKIE, INIT_FORM_PLAIN, MAX_INIT_CERT_LEN, TAI64N_LEN,
};

const AFTER_TS: usize = 1 + TAI64N_LEN;

// Each algorithm has its own minimum padding. A cert larger than the
// minimum can have the same encoding at multiple KEM sizes.
fn check_member(data: &[u8], cert: &[u8], cookie: Option<&Cookie>) {
    assert!((1..=MAX_INIT_CERT_LEN).contains(&cert.len()));

    assert!([
        PqKemAlgorithm::MlKem512,
        PqKemAlgorithm::MlKem768,
        PqKemAlgorithm::MlKem1024,
    ]
    .into_iter()
    .any(|kem| {
        let frame = frame_member_init_payload(kem, cert, cookie);
        frame[0] == data[0] && frame[AFTER_TS..] == data[AFTER_TS..]
    }));
}

fuzz_target!(|data: &[u8]| {
    // #566: msg1's payload leads with a form byte, and each form parses
    // only as itself, so no input is both a plain and a cookie payload.
    let plain = parse_init_payload(data);
    let with_cookie = parse_init_payload_with_cookie(data);
    assert!(plain.is_none() || with_cookie.is_none());
    if let Some((ts, rest)) = plain {
        assert_eq!(&data[1..AFTER_TS], &ts[..]);
        if data[0] == INIT_FORM_PADDED {
            check_member(data, rest, None);
        } else {
            assert_eq!(data[0], INIT_FORM_PLAIN);
            assert_eq!(rest, &data[AFTER_TS..]);
        }
    }
    // `form ‖ ts ‖ cookie ‖ cert` re-frames to the same bytes (the ts is
    // the frame's own, so compare the rest).
    if let Some((ts, cookie, cert)) = with_cookie {
        assert_eq!(&data[1..AFTER_TS], &ts[..]);
        if data[0] == INIT_FORM_PADDED_COOKIE {
            check_member(data, cert, Some(&cookie));
        } else {
            assert_eq!(data[0], INIT_FORM_COOKIE);
            let reframed = frame_init_payload_with_cookie(&cookie, cert);
            assert_eq!(reframed[0], data[0]);
            assert_eq!(&reframed[AFTER_TS..], &data[AFTER_TS..]);
        }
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
