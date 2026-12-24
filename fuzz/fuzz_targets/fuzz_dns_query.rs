#![no_main]

//! `yip_dns::wire::parse_query` reads whatever reaches the DNS stub's socket,
//! and `answers_question` what an upstream sends back. Neither may panic, and
//! the stub's own answer to a query must be a response with its ID that fits
//! a datagram.

use libfuzzer_sys::fuzz_target;
use yip_dns::resolver::{resolve_query, DnsAction};
use yip_dns::split::SplitDnsTable;
use yip_dns::wire::{
    answers_question, encode_error_response, encode_response, parse_query, WireParseError,
};
use yip_membership::names::NameTable;

fuzz_target!(|data: &[u8]| {
    let (query, reply) = data.split_at(data.len() / 2);
    let _ = answers_question(query, reply);

    match parse_query(data) {
        Ok(q) => {
            assert!(answers_question(data, data), "a query matches itself");
            let (names, split) = (NameTable::default(), SplitDnsTable::default());
            let DnsAction::Respond(resp) =
                resolve_query(&q, &names, "yip.internal", None, &split, false, None)
            else {
                return;
            };
            let out = encode_response(&resp, false);
            assert!(out.len() <= 4096);
            assert_eq!(out[..2], data[..2]);
            assert_eq!(out[2] & 0x80, 0x80);
            assert_eq!(parse_query(&out), Err(WireParseError::NotAQuery));
        }
        Err(e) => {
            if let Some(out) = encode_error_response(&e) {
                assert_eq!(out[..2], data[..2]);
                assert_eq!(parse_query(&out), Err(WireParseError::NotAQuery));
            }
        }
    }
});
