#![no_main]

//! `yip_dns::mdns::parse_mdns_packet` parses untrusted LAN multicast (UDP 5353)
//! and mesh-reflected mDNS packets (including name compression pointers, SRV,
//! TXT, and NSEC bitmaps). It must never panic or loop infinitely, and any
//! parsed packet must re-encode cleanly without panicking.

use libfuzzer_sys::fuzz_target;
use yip_dns::mdns::{encode_mdns_packet, parse_mdns_packet};

fuzz_target!(|data: &[u8]| {
    if let Some(pkt) = parse_mdns_packet(data) {
        let encoded = encode_mdns_packet(&pkt, false);
        let _ = parse_mdns_packet(&encoded);
        let encoded_legacy = encode_mdns_packet(&pkt, true);
        let _ = parse_mdns_packet(&encoded_legacy);
    }
});
