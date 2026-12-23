#![no_main]

//! `parse_init_payload` / `parse_resp_payload` split the decrypted Noise
//! payload of handshake msg1/msg2. Msg1 needs only the responder's public
//! static key to build (the initiator is not yet authorized), so its payload
//! is attacker-controlled; msg2's comes from whoever answered.

use libfuzzer_sys::fuzz_target;
use yipd::handshake::{frame_resp_payload, parse_init_payload, parse_resp_payload};

fuzz_target!(|data: &[u8]| {
    if let Some((_ts, rest)) = parse_init_payload(data) {
        assert_eq!(rest.len() + 12, data.len());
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
