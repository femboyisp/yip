#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_wire::{Codec, FrameRef, HandshakeFragment, HandshakeReassembler, WireCodec, HEADER_LEN};

const AUTH_KEY: [u8; 16] = [0x11; 16];
const HP_KEY: [u8; 16] = [0x22; 16];

fuzz_target!(|data: &[u8]| {
    let codec = Codec::new(AUTH_KEY, HP_KEY);

    // 1. Direct untrusted datagram decoding (SipHash pre-filter + header mask + auth tag).
    let borrowed = codec.deframe_borrowed(data);
    let owned = codec.deframe(data);
    assert_eq!(borrowed.map(|f| f.to_owned()), owned);

    // A frame deframe accepts must re-frame and deframe back to an equal frame
    // (folded in from the former crates/yip-wire/fuzz `deframe` target).
    if let Ok(frame) = &owned {
        let reframed = codec.frame(frame);
        let again = codec
            .deframe(&reframed)
            .expect("re-framed frame must deframe");
        assert_eq!(*frame, again);
    }

    // 2. If enough bytes exist, exercise frame_in_place + deframe_borrowed roundtrip.
    if data.len() >= HEADER_LEN {
        let conn_tag = u64::from_be_bytes(data[0..8].try_into().unwrap());
        let object_id = u16::from_be_bytes(data[8..10].try_into().unwrap());
        let payload_id: [u8; 4] = data[10..14].try_into().unwrap();
        let flags = data[14];
        let payload = &data[HEADER_LEN..];

        let mut buf = Vec::with_capacity(HEADER_LEN + payload.len() + yip_wire::TAG_LEN);
        buf.resize(HEADER_LEN, 0);
        buf.extend_from_slice(payload);
        codec.frame_in_place(&mut buf, 0, conn_tag, object_id, payload_id, flags);

        let decoded = codec
            .deframe_borrowed(&buf)
            .expect("valid framed datagram must deframe");
        assert_eq!(
            decoded,
            FrameRef {
                conn_tag,
                object_id,
                payload_id,
                flags,
                payload,
            }
        );
    }

    // 3. Handshake fragment decoding and reassembly.
    if let Ok(frag) = HandshakeFragment::decode(data) {
        let mut reencoded = Vec::new();
        frag.encode(&mut reencoded);
        assert_eq!(HandshakeFragment::decode(&reencoded), Ok(frag.clone()));

        let mut reassembler = HandshakeReassembler::new();
        let _ = reassembler.add_fragment(&frag);
    }
});
