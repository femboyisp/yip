#![no_main]

//! `ControlFrame::decode` (PLPMTU probes/acks, shard and capability
//! announcements) and `LossReport::decode` (loss feedback) parse control
//! frames from the peer. Neither may panic, and anything accepted must
//! round-trip through encode (compared decoded, since `LossReport` caps the
//! missing list at `MAX_NACK`).

use libfuzzer_sys::fuzz_target;
use yip_transport::{ControlFrame, LossReport, MAX_NACK};

fuzz_target!(|data: &[u8]| {
    if let Some(report) = LossReport::decode(data) {
        assert!(report.missing.len() <= MAX_NACK);
        assert_eq!(LossReport::decode(&report.encode()), Some(report));
    }
    if let Some(frame) = ControlFrame::decode(data) {
        let again = ControlFrame::decode(&frame.encode());
        assert_eq!(
            again,
            Some(frame),
            "re-encoded control frame must decode equal"
        );
    }
});
