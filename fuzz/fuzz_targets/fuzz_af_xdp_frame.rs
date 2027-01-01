#![no_main]

//! `yip_io::af_xdp::frame::parse_udp_frame` parses raw Ethernet/VLAN/IPv4/IPv6/UDP
//! frames straight off AF_XDP UMEM rings. It must never panic or index out of
//! bounds on arbitrary bytes, and any returned payload slice must stay within
//! the input frame.

use libfuzzer_sys::fuzz_target;
use yip_io::af_xdp::frame::parse_udp_frame;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = parse_udp_frame(data) {
        assert!(parsed.payload.len() <= data.len());
    }
});
