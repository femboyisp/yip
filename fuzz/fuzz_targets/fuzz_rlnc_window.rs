#![no_main]

//! RLNC-v1 repair headers and the window decoder under attacker-chosen
//! fields (#570): parsing never panics, a parsed header stays in its window,
//! and the decoder's work and memory stay bounded whatever arrives.

use libfuzzer_sys::fuzz_target;
use yip_transport::rlnc_window::{
    Member, RepairHeader, WindowDecoder, MAX_CODED_LEN, MAX_UNKNOWNS, MAX_WINDOW,
};

fuzz_target!(|data: &[u8]| {
    let mut d = WindowDecoder::new();
    let mut cursor = data;
    let mut now_ms = 0u64;
    let mut steps = 0;
    // Each step: kind(1) newest(8) object_id(2) payload_id(4) meta(4)
    // known_bits(2) len(2) then `len` bytes (clamped to what is left).
    while cursor.len() >= 23 && steps < 64 {
        steps += 1;
        let kind = cursor[0];
        let newest = u64::from_be_bytes(cursor[1..9].try_into().unwrap());
        let object_id = u16::from_be_bytes([cursor[9], cursor[10]]);
        let payload_id = [cursor[11], cursor[12], cursor[13], cursor[14]];
        let meta = [cursor[15], cursor[16], cursor[17], cursor[18]];
        let known_bits = u16::from_be_bytes([cursor[19], cursor[20]]);
        let len = usize::from(u16::from_be_bytes([cursor[21], cursor[22]]));
        cursor = &cursor[23..];
        let take = len.min(cursor.len());
        let body = &cursor[..take];
        cursor = &cursor[take..];
        now_ms += u64::from(kind >> 4) * 100;

        if kind & 1 == 0 {
            let Some(h) = RepairHeader::from_wire(newest, object_id, payload_id) else {
                continue;
            };
            let mut m = [0u64; MAX_WINDOW];
            let n = h.members(&mut m);
            assert!((1..=MAX_WINDOW).contains(&n));
            assert_eq!(m[n - 1], newest);
            assert!(newest - m[0] <= 24 * u64::from(h.stride()));
            let known = body.get(..body.len() / 2).unwrap_or(&[]);
            let mut i = 0;
            let _ = d.on_repair(&h, meta, body, now_ms, |_| {
                let bit = known_bits >> (i % 16) & 1;
                i += 1;
                match (bit, kind & 2) {
                    (1, _) => Member::Known { meta, data: known },
                    (0, 0) => Member::Missing,
                    _ => Member::Unusable,
                }
            });
        } else {
            let _ = d.on_source(newest, meta, body);
        }
        while let Some(r) = d.pop_recovered() {
            assert!(!r.data.is_empty() && r.data.len() <= MAX_CODED_LEN);
        }
        assert!(d.pending() <= MAX_UNKNOWNS);
    }
});
