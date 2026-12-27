//! Glue mapping the FEC transport's `Symbol`s onto authenticated wire `Frame`s,
//! and deriving the wire codec keys from the session channel binding.

use yip_transport::{FlowClass, Symbol};
use yip_wire::{Frame, FrameRef};

/// Send each object's first datagram before any repeat of it (#522).
///
/// FEC copies and the rest of a multi-symbol object are framed right behind
/// the first symbol, so a burst of consecutive losses took an object and its
/// copies together. Within `dgs[start..]`, a datagram with the same `fate`
/// (object id) and destination as the one framed before it is a repeat; repeats move to the
/// end, in order, so they leave as far from their object's first datagram as
/// the batch allows. Nothing is delayed: the batch leaves as one send, and
/// the extra distance is a few microseconds, well inside the receiver's loss
/// detector grace. A batch of one object is unchanged.
pub fn defer_repeats(dgs: &mut Vec<yip_io::poll::EgressDatagram>, start: usize) {
    use std::cell::RefCell;
    thread_local! {
        static TAIL: RefCell<Vec<yip_io::poll::EgressDatagram>> = const { RefCell::new(Vec::new()) };
        static REPEATS: RefCell<Vec<yip_io::poll::EgressDatagram>> = const { RefCell::new(Vec::new()) };
    }
    let Some(tail) = dgs.get(start..) else {
        return;
    };
    if !has_repeats_to_spread(tail) {
        return;
    }
    TAIL.with(|t| {
        REPEATS.with(|r| {
            let (mut t, mut r) = (t.borrow_mut(), r.borrow_mut());
            t.extend(dgs.drain(start..));
            let mut prev = None;
            for dg in t.drain(..) {
                let key = (dg.fate, dg.dst);
                if prev == Some(key) {
                    r.push(dg);
                } else {
                    dgs.push(dg);
                }
                prev = Some(key);
            }
            dgs.append(&mut r);
        });
    });
}

/// Whether reordering `tail` would move anything: some datagram repeats the
/// one before it, but not every one does (a batch of one object is already in
/// order). The fast path of [`defer_repeats`].
fn has_repeats_to_spread(tail: &[yip_io::poll::EgressDatagram]) -> bool {
    let same = |a: &yip_io::poll::EgressDatagram, b: &yip_io::poll::EgressDatagram| {
        a.fate == b.fate && a.dst == b.dst
    };
    tail.windows(2).any(|w| same(&w[0], &w[1])) && !tail.windows(2).all(|w| same(&w[0], &w[1]))
}

#[cfg(test)]
mod defer_repeats_tests {
    use super::{defer_repeats, has_repeats_to_spread};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use yip_io::poll::EgressDatagram;

    fn dgs(fates: &[(u16, u8)]) -> Vec<EgressDatagram> {
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        fates
            .iter()
            .map(|&(fate, tag)| EgressDatagram {
                fate,
                dst,
                bytes: vec![tag],
                df_clear: false,
            })
            .collect()
    }
    fn order(v: &[EgressDatagram]) -> Vec<(u16, u8)> {
        v.iter().map(|d| (d.fate, d.bytes[0])).collect()
    }

    #[test]
    fn copies_follow_every_first_datagram_in_order() {
        // objects 1..3, each source (tag 0) then copies (tags 1, 2)
        let mut v = dgs(&[(1, 0), (1, 1), (2, 0), (3, 0), (3, 1), (3, 2)]);
        defer_repeats(&mut v, 0);
        assert_eq!(
            order(&v),
            vec![(1, 0), (2, 0), (3, 0), (1, 1), (3, 1), (3, 2)]
        );
    }

    #[test]
    fn only_the_tail_after_start_is_reordered() {
        let mut v = dgs(&[(9, 0), (9, 1), (1, 0), (1, 1), (2, 0)]);
        defer_repeats(&mut v, 2);
        assert_eq!(order(&v), vec![(9, 0), (9, 1), (1, 0), (2, 0), (1, 1)]);
    }

    #[test]
    fn nothing_to_spread_is_left_alone() {
        let one_object = [(5, 0), (5, 1), (5, 2)];
        let mut v = dgs(&one_object);
        defer_repeats(&mut v, 0);
        assert_eq!(order(&v), one_object.to_vec());
        let no_repeats = [(1, 0), (2, 0), (3, 0)];
        let mut v = dgs(&no_repeats);
        defer_repeats(&mut v, 0);
        assert_eq!(order(&v), no_repeats.to_vec());
        let mut v = dgs(&no_repeats);
        defer_repeats(&mut v, 7);
        assert_eq!(order(&v), no_repeats.to_vec());
    }

    /// Two datagrams repeat each other only with the same object id AND the
    /// same destination.
    fn to(dgs: &mut [EgressDatagram], i: usize, port: u16) {
        dgs[i].dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    }

    #[test]
    fn a_repeat_needs_the_same_object_and_destination() {
        // Object 1 twice to one peer, then object 2 to another: the copy of
        // object 1 goes after object 2.
        let mut v = dgs(&[(1, 0), (1, 1), (2, 0)]);
        to(&mut v, 2, 2);
        defer_repeats(&mut v, 0);
        assert_eq!(order(&v), vec![(1, 0), (2, 0), (1, 1)]);
        // The same object id to two peers is two objects: nothing moves.
        let mut v = dgs(&[(1, 0), (1, 1), (2, 0)]);
        to(&mut v, 1, 2);
        defer_repeats(&mut v, 0);
        assert_eq!(order(&v), vec![(1, 0), (1, 1), (2, 0)]);
    }

    #[test]
    fn has_repeats_to_spread_only_for_a_mix() {
        assert!(has_repeats_to_spread(&dgs(&[(1, 0), (1, 1), (2, 0)])));
        assert!(has_repeats_to_spread(&dgs(&[(2, 0), (1, 0), (1, 1)])));
        // One object, or no repeats at all: already in order.
        assert!(!has_repeats_to_spread(&dgs(&[(5, 0), (5, 1), (5, 2)])));
        assert!(!has_repeats_to_spread(&dgs(&[(1, 0), (2, 0), (3, 0)])));
        assert!(!has_repeats_to_spread(&dgs(&[(1, 0)])));
        assert!(!has_repeats_to_spread(&[]));
        // Different destinations: not repeats.
        let mut v = dgs(&[(1, 0), (1, 1), (2, 0)]);
        to(&mut v, 2, 2);
        assert!(has_repeats_to_spread(&v));
        to(&mut v, 1, 3);
        assert!(!has_repeats_to_spread(&v));
        // Different objects to one destination: not repeats either.
        let mut v = dgs(&[(1, 0), (2, 0), (2, 1)]);
        to(&mut v, 1, 2);
        to(&mut v, 2, 2);
        assert!(has_repeats_to_spread(&v));
    }
}

/// Derive a session's (auth_key, hp_key) from its channel binding. Both peers
/// compute the same binding, so both derive the same keys. They are what the
/// session's `conn_tag`, control and obfuscation keys come from; the wire
/// codec's keys differ per direction ([`derive_direction_keys`]).
pub fn derive_wire_keys(channel_binding: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    let mut auth = [0u8; 16];
    let mut hp = [0u8; 16];
    let a = blake3::derive_key("yip wire auth", channel_binding);
    let h = blake3::derive_key("yip wire hp", channel_binding);
    auth.copy_from_slice(&a[..16]);
    hp.copy_from_slice(&h[..16]);
    (auth, hp)
}

/// Derive the wire codec's (auth_key, hp_key) for one direction of a session.
///
/// `data_key` is that direction's first data key. The handshake gives one to
/// the initiator to send with and the other to the responder, so it ties the
/// codec's keys to the sender's role, and every holder of the session (a
/// worker shard, say) has it. It does not follow from the result.
pub fn derive_direction_keys(
    auth_key: &[u8; 16],
    hp_key: &[u8; 16],
    data_key: &[u8; 32],
) -> ([u8; 16], [u8; 16]) {
    let derive = |context: &str, key: &[u8; 16]| {
        let mut kdf = blake3::Hasher::new_derive_key(context);
        kdf.update(key);
        kdf.update(data_key);
        let mut out = [0u8; 16];
        kdf.finalize_xof().fill(&mut out);
        out
    };
    (
        derive("yip v1 wire auth, one direction", auth_key),
        derive("yip v1 wire hp, one direction", hp_key),
    )
}

/// Encode a flow class into the low bits of the frame flags byte.
pub fn class_to_flags(c: FlowClass) -> u8 {
    match c {
        FlowClass::Realtime => 0,
        FlowClass::Bulk => 1,
        FlowClass::Default => 2,
        FlowClass::Ack => 3,
    }
}

/// Decode the flow class from the frame flags byte.
pub fn flags_to_class(f: u8) -> FlowClass {
    match f & 0x03 {
        0 => FlowClass::Realtime,
        1 => FlowClass::Bulk,
        2 => FlowClass::Default,
        _ => FlowClass::Ack,
    }
}

/// Build a wire frame for one FEC symbol: the AEAD counter and object size ride
/// in the (authenticated) payload prefix; the class rides in flags.
pub fn symbol_to_frame(conn_tag: u64, sym: &Symbol, counter: u64, class: FlowClass) -> Frame {
    let mut payload = Vec::with_capacity(12 + sym.data.len());
    payload.extend_from_slice(&counter.to_be_bytes());
    payload.extend_from_slice(&sym.object_size.to_be_bytes());
    payload.extend_from_slice(&sym.data);
    Frame {
        conn_tag,
        object_id: sym.object_id,
        payload_id: sym.payload_id,
        flags: class_to_flags(class),
        payload,
    }
}

/// Build a borrowed wire frame for one FEC symbol using caller-owned `payload_scratch`.
pub fn symbol_to_frame_into<'a>(
    conn_tag: u64,
    sym: &Symbol,
    counter: u64,
    class: FlowClass,
    payload_scratch: &'a mut Vec<u8>,
) -> FrameRef<'a> {
    payload_scratch.clear();
    payload_scratch.reserve(12 + sym.data.len());
    payload_scratch.extend_from_slice(&counter.to_be_bytes());
    payload_scratch.extend_from_slice(&sym.object_size.to_be_bytes());
    payload_scratch.extend_from_slice(&sym.data);
    FrameRef {
        conn_tag,
        object_id: sym.object_id,
        payload_id: sym.payload_id,
        flags: class_to_flags(class),
        payload: payload_scratch.as_slice(),
    }
}

/// Parse a received frame back into a `(Symbol, counter, class)`, or None if the
/// payload is shorter than the 12-byte counter+object_size prefix.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "retained for owned Frame conversions and compatibility"
    )
)]
pub fn frame_to_symbol(frame: &Frame) -> Option<(Symbol, u64, FlowClass)> {
    if frame.payload.len() < 12 {
        return None;
    }
    let counter = u64::from_be_bytes(frame.payload[0..8].try_into().ok()?);
    let object_size = u32::from_be_bytes(frame.payload[8..12].try_into().ok()?);
    let sym = Symbol {
        object_id: frame.object_id,
        object_size,
        payload_id: frame.payload_id,
        data: frame.payload[12..].to_vec(),
    };
    Some((sym, counter, flags_to_class(frame.flags)))
}

/// Zero-allocation borrowed view of a received frame's symbol metadata and
/// ciphertext slice (avoids per-packet `Vec` allocation on the pipeline hot path).
pub struct BorrowedSymbolParts<'a> {
    pub object_size: u32,
    pub payload_id: [u8; 4],
    pub counter: u64,
    pub class: FlowClass,
    pub data: &'a [u8],
}

/// Parse a received borrowed frame into a zero-allocation [`BorrowedSymbolParts`].
pub fn frame_ref_to_symbol_parts<'a>(frame: &FrameRef<'a>) -> Option<BorrowedSymbolParts<'a>> {
    if frame.payload.len() < 12 {
        return None;
    }
    let counter = u64::from_be_bytes(frame.payload[0..8].try_into().ok()?);
    let object_size = u32::from_be_bytes(frame.payload[8..12].try_into().ok()?);
    Some(BorrowedSymbolParts {
        object_size,
        payload_id: frame.payload_id,
        counter,
        class: flags_to_class(frame.flags),
        data: &frame.payload[12..],
    })
}

/// Zero-allocation `FrameRef` construction when `payload` already holds
/// `[counter (8B)][object_size (4B)][ciphertext]`.
pub fn single_symbol_frame_ref<'a>(
    conn_tag: u64,
    object_id: u16,
    class: FlowClass,
    payload: &'a [u8],
) -> FrameRef<'a> {
    FrameRef {
        conn_tag,
        object_id,
        payload_id: yip_transport::fec::SINGLE_SYMBOL_PAYLOAD_ID,
        flags: class_to_flags(class),
        payload,
    }
}

/// Parse a received borrowed frame into `(Symbol, u64, FlowClass)` without allocating intermediate buffers.
pub fn frame_ref_to_symbol(frame: &FrameRef<'_>) -> Option<(Symbol, u64, FlowClass)> {
    if frame.payload.len() < 12 {
        return None;
    }
    let counter = u64::from_be_bytes(frame.payload[0..8].try_into().ok()?);
    let object_size = u32::from_be_bytes(frame.payload[8..12].try_into().ok()?);
    let sym = Symbol {
        object_id: frame.object_id,
        object_size,
        payload_id: frame.payload_id,
        data: frame.payload[12..].to_vec(),
    };
    Some((sym, counter, flags_to_class(frame.flags)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_keys_are_deterministic_and_distinct() {
        let cb = [7u8; 32];
        let (a, h) = derive_wire_keys(&cb);
        let (a2, h2) = derive_wire_keys(&cb);
        assert_eq!((a, h), (a2, h2), "deterministic");
        assert_ne!(a, h, "auth and hp keys differ");
    }

    #[test]
    fn symbol_frame_roundtrips_with_counter_and_class() {
        let sym = Symbol {
            object_id: 5,
            object_size: 1234,
            payload_id: [1, 2, 3, 4],
            data: vec![9, 8, 7],
        };
        let frame = symbol_to_frame(42, &sym, 99, FlowClass::Bulk);
        assert_eq!(frame.object_id, 5);
        assert_eq!(frame.payload_id, [1, 2, 3, 4]);
        let (got, counter, class) = frame_to_symbol(&frame).unwrap();
        assert_eq!(got, sym);
        assert_eq!(counter, 99);
        assert_eq!(class, FlowClass::Bulk);
    }

    #[test]
    fn frame_to_symbol_rejects_short_payload() {
        let frame = Frame {
            conn_tag: 1,
            object_id: 0,
            payload_id: [0; 4],
            flags: 0,
            payload: vec![0; 4],
        };
        assert!(frame_to_symbol(&frame).is_none());
    }

    #[test]
    fn symbol_frame_ref_roundtrips_with_counter_and_class() {
        let sym = Symbol {
            object_id: 5,
            object_size: 1234,
            payload_id: [1, 2, 3, 4],
            data: vec![9, 8, 7],
        };
        let frame = symbol_to_frame(42, &sym, 99, FlowClass::Bulk);
        let frame_ref = FrameRef {
            conn_tag: frame.conn_tag,
            object_id: frame.object_id,
            payload_id: frame.payload_id,
            flags: frame.flags,
            payload: &frame.payload,
        };
        let (got, counter, class) = frame_ref_to_symbol(&frame_ref).unwrap();
        assert_eq!(got, sym);
        assert_eq!(counter, 99);
        assert_eq!(class, FlowClass::Bulk);
    }

    #[test]
    fn frame_ref_to_symbol_length_boundaries() {
        let frame_empty = FrameRef {
            conn_tag: 1,
            object_id: 0,
            payload_id: [0; 4],
            flags: 0,
            payload: &[0; 11],
        };
        assert!(frame_ref_to_symbol(&frame_empty).is_none());

        let frame_exact_12 = FrameRef {
            conn_tag: 1,
            object_id: 7,
            payload_id: [1, 2, 3, 4],
            flags: 0,
            payload: &[
                0, 0, 0, 0, 0, 0, 0, 42, // counter = 42
                0, 0, 0, 100, // object_size = 100
            ],
        };
        let (sym, counter, class) = frame_ref_to_symbol(&frame_exact_12).unwrap();
        assert_eq!(sym.object_id, 7);
        assert_eq!(sym.object_size, 100);
        assert!(sym.data.is_empty());
        assert_eq!(counter, 42);
        assert_eq!(class, FlowClass::Realtime);

        let frame_default = FrameRef {
            conn_tag: 1,
            object_id: 8,
            payload_id: [1, 2, 3, 4],
            flags: 2,
            payload: &[
                0, 0, 0, 0, 0, 0, 0, 43, // counter = 43
                0, 0, 0, 200, // object_size = 200
            ],
        };
        let (_, _, class_def) = frame_ref_to_symbol(&frame_default).unwrap();
        assert_eq!(class_def, FlowClass::Default);

        let frame_ack = FrameRef {
            conn_tag: 1,
            object_id: 9,
            payload_id: [1, 2, 3, 4],
            flags: 3,
            payload: &[
                0, 0, 0, 0, 0, 0, 0, 44, // counter = 44
                0, 0, 0, 200, // object_size = 200
            ],
        };
        let (_, _, class_ack) = frame_ref_to_symbol(&frame_ack).unwrap();
        assert_eq!(class_ack, FlowClass::Ack);

        // Borrowed variant boundary tests (kills < -> <= / == in frame_ref_to_symbol_parts).
        assert!(frame_ref_to_symbol_parts(&frame_empty).is_none());
        let parts_12 = frame_ref_to_symbol_parts(&frame_exact_12).unwrap();
        assert_eq!(parts_12.counter, 42);
        assert_eq!(parts_12.object_size, 100);
        assert!(parts_12.data.is_empty());
        assert_eq!(parts_12.class, FlowClass::Realtime);
        let frame_13 = FrameRef {
            conn_tag: 1,
            object_id: 10,
            payload_id: [1, 2, 3, 4],
            flags: 1,
            payload: &[0, 0, 0, 0, 0, 0, 0, 45, 0, 0, 0, 1, 0xAB],
        };
        let parts_13 = frame_ref_to_symbol_parts(&frame_13).unwrap();
        assert_eq!(parts_13.counter, 45);
        assert_eq!(parts_13.data, &[0xAB]);
        assert_eq!(parts_13.class, FlowClass::Bulk);
    }
}
