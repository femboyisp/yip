#![no_main]

//! `yip_io::tun_offload` parses virtio-net GSO/GRO headers and splits/coalesces
//! inner IP/TCP/UDP packets across the TUN boundary. Arbitrary bytes must never
//! panic or index out of bounds.

use libfuzzer_sys::fuzz_target;
use yip_io::tun_offload::{read_vnet_hdr, slice_gso_packet, split_gro, Coalescer};

fuzz_target!(|data: &[u8]| {
    let _ = read_vnet_hdr(data);

    let mut out = Vec::new();
    let mut offsets = Vec::new();
    let _ = split_gro(data, &mut out, &mut offsets);
    for (start, len) in offsets {
        assert!(start.saturating_add(len) <= out.len());
    }

    if data.len() >= 2 {
        let mss = u16::from_le_bytes([data[0], data[1]]) as usize;
        if mss > 0 {
            let _ = slice_gso_packet(&data[2..], mss);
        }
    }

    let (first, second) = data.split_at(data.len() / 2);
    for has_uso in [false, true] {
        let mut coalescer = Coalescer::new(has_uso);
        let _ = coalescer.push(first);
        let _ = coalescer.push(second);
        let _ = coalescer.flush();
    }
});
