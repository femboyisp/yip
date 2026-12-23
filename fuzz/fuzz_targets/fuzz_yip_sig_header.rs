#![no_main]

//! `parse_yip_sig_header` parses the `Authorization: YipSig ...` header of
//! every request to yip-ctrl before the signature is checked. It must not
//! panic, and a parsed header must format and parse back to the same fields.

use libfuzzer_sys::fuzz_target;
use yip_proto::ctrl::{format_yip_sig_header, parse_yip_sig_header};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(parsed) = parse_yip_sig_header(text) {
        let header = format_yip_sig_header(
            &parsed.node_id,
            parsed.unix_secs,
            &parsed.nonce_hex,
            &parsed.sig_bytes,
        );
        assert_eq!(parse_yip_sig_header(&header), Ok(parsed));
    }
});
