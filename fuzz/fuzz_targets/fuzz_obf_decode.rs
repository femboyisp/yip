#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_obf::{deobfuscate, derive_key, peek_header, peek_strict};

fuzz_target!(|data: &[u8]| {
    let key = derive_key(b"yip-fuzz-obf-psk");

    let header = peek_header(&key, data);
    let strict = peek_strict(&key, data);
    let decoded = deobfuscate(&key, data);

    // peek_header must agree exactly with deobfuscate's (ptype, body.len()).
    assert_eq!(header, decoded.as_ref().map(|(t, b)| (*t, b.len())));

    // peek_strict is strictly stronger than peek_header.
    if let Some((t, body_len, _pad_len)) = strict {
        assert_eq!(header, Some((t, body_len)));
    }
});
