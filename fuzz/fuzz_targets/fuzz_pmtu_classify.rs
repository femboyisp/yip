#![no_main]

//! `yip_transport::pmtu` and `yip_transport::classify` parse untrusted inner
//! IPv4/IPv6/TCP/UDP/Ethernet headers for MSS clamping and flow classification.
//! Arbitrary bytes must never panic or corrupt packet length.

use libfuzzer_sys::fuzz_target;
use yip_transport::classify::{is_pure_tcp_ack, is_tcp_handshake, Classifier};
use yip_transport::pmtu::{
    clamp_tcp_mss, clamp_tcp_mss_for_mtu, is_tcp_syn, maybe_clamp_tcp_syn,
};

fuzz_target!(|data: &[u8]| {
    let _ = is_tcp_syn(data);
    let _ = is_tcp_handshake(data, false);
    let _ = is_tcp_handshake(data, true);
    let _ = is_pure_tcp_ack(data, false);
    let _ = is_pure_tcp_ack(data, true);

    let mut fc = Classifier::new(Vec::new());
    let _ = fc.classify(data, false, 1_000);
    let _ = fc.classify(data, true, 1_000);
    fc.observe_ingress(data, false, 1_000);

    if data.len() >= 2 {
        let mtu = u16::from_le_bytes([data[0], data[1]]);
        let payload = &data[2..];

        let mut buf = payload.to_vec();
        let _ = clamp_tcp_mss(&mut buf, mtu.max(1));
        assert_eq!(buf.len(), payload.len());

        let mut buf2 = payload.to_vec();
        let _ = clamp_tcp_mss_for_mtu(&mut buf2, mtu);
        assert_eq!(buf2.len(), payload.len());

        let mut scratch = Vec::new();
        let clamped = maybe_clamp_tcp_syn(payload, &mut scratch, mtu);
        assert_eq!(clamped.len(), payload.len());
    }
});
