#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_proto::control::{parse_cidr, ControlCmd, ControlResponse};
use yip_proto::ctrl::{
    netmap_signing_bytes, CtrlEnrollRequest, CtrlEnrollResponse, CtrlHeartbeat, NetmapDelta,
    NetmapFrame, SignedRelayManifest,
};
use yip_proto::ticket::NetworkTicket;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = serde_json::from_slice::<NetmapFrame>(data) {
        let _ = netmap_signing_bytes("fuzz-mesh", "fuzz-node", "fuzz-nonce", &frame);
    }

    let _ = serde_json::from_slice::<NetmapDelta>(data);
    let _ = serde_json::from_slice::<CtrlEnrollRequest>(data);
    let _ = serde_json::from_slice::<CtrlEnrollResponse>(data);
    let _ = serde_json::from_slice::<CtrlHeartbeat>(data);
    let _ = serde_json::from_slice::<SignedRelayManifest>(data);
    let _ = serde_json::from_slice::<ControlCmd>(data);
    let _ = serde_json::from_slice::<ControlResponse>(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = NetworkTicket::parse(text);
        let _ = parse_cidr(text);
    }
});
