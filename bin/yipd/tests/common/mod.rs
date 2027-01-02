//! Drive the initial flight of a pair of ML-KEM-768 peers without certificates.

use std::net::SocketAddr;
use yip_io::poll::Dispatch;
use yipd::peer_manager::PeerManager;

/// Deliver the entire Init, including any leading obfuscation junk, in wire
/// order. Only a complete Init elicits the single, certificate-free response.
pub fn handshake_response(
    initiator: &mut PeerManager,
    responder: &mut PeerManager,
    from: SocketAddr,
    packet: &[u8],
) -> Vec<u8> {
    let init = initiator.on_tun(packet, 0);
    let (last, prefix) = init.split_last().expect("handshake Init emitted");
    assert!(!prefix.is_empty(), "v3 Init must span multiple datagrams");
    let mut replies = Vec::new();
    for dg in prefix {
        Dispatch::on_udp(responder, from, &dg.bytes, 0, &mut replies);
        assert!(replies.is_empty(), "response before the Init was complete");
    }
    Dispatch::on_udp(responder, from, &last.bytes, 0, &mut replies);
    assert_eq!(replies.len(), 1, "expected one handshake response");
    replies.pop().unwrap().bytes
}
