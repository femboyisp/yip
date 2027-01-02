//! Handshake message fragmentation and reassembly.
//!
//! The v3 Init always exceeds a 1,400-byte datagram. Reassembly happens
//! before the cookie or handshake can be checked, so a fragment may only
//! reserve its own payload and must contribute to a fully covered flight.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::WireError;

/// Length of the handshake fragment header in bytes.
pub const FRAGMENT_HEADER_LEN: usize = 12;

/// Packet type discriminant for fragmented handshake messages.
pub const PACKET_TYPE_HANDSHAKE_FRAG: u8 = 5;

/// A single handshake message fragment with wire header.
///
/// Wire layout:
/// - `[0]`: packet_type (u8, `PACKET_TYPE_HANDSHAKE_FRAG = 5`)
/// - `[1]`: target_packet_type (u8, e.g. 0 for `HandshakeInit`, 1 for `HandshakeResp`)
/// - `[2..6]`: message_id (u32, big-endian)
/// - `[6]`: frag_index (u8, 0-indexed)
/// - `[7]`: total_frags (u8, 1..=64)
/// - `[8..10]`: total_len (u16, big-endian unfragmented payload length)
/// - `[10..12]`: offset (u16, big-endian byte offset in unfragmented payload)
/// - `[12..]`: fragment payload bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeFragment {
    /// Target packet type (e.g. 0 for Init, 1 for Resp).
    pub target_packet_type: u8,
    /// Message identifier linking fragments of the same flight and layout.
    pub message_id: u32,
    /// 0-indexed fragment number.
    pub frag_index: u8,
    /// Total number of fragments.
    pub total_frags: u8,
    /// Total length of the original unfragmented payload (excluding discriminant).
    pub total_len: u16,
    /// Byte offset of this fragment in the original payload.
    pub offset: u16,
    /// Chunk payload bytes.
    pub payload: Vec<u8>,
}

/// Check both decoded and directly supplied fragments before copying bytes
/// or reserving a session. Each remaining fragment needs at least one byte.
fn validate_fragment(
    target: u8,
    index: u8,
    count: u8,
    total: u16,
    offset: u16,
    len: usize,
) -> Result<(), WireError> {
    let total = usize::from(total);
    if index >= count
        || count > 64
        || total > max_reassembled_len(target)
        || len == 0
        || len > total.saturating_sub(usize::from(offset))
        || total - len < usize::from(count - 1)
        || (count == 1 && len != total)
    {
        return Err(WireError::Malformed);
    }
    Ok(())
}

impl HandshakeFragment {
    /// Serialize this fragment into an outgoing datagram buffer.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.reserve(FRAGMENT_HEADER_LEN + self.payload.len());
        out.push(PACKET_TYPE_HANDSHAKE_FRAG);
        out.push(self.target_packet_type);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.push(self.frag_index);
        out.push(self.total_frags);
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    /// Parse a fragment from a received datagram.
    pub fn decode(datagram: &[u8]) -> Result<Self, WireError> {
        if datagram.len() < FRAGMENT_HEADER_LEN {
            return Err(WireError::Malformed);
        }
        if datagram[0] != PACKET_TYPE_HANDSHAKE_FRAG {
            return Err(WireError::Malformed);
        }
        let target_packet_type = datagram[1];
        let message_id = u32::from_be_bytes(
            datagram[2..6]
                .try_into()
                .map_err(|_| WireError::Malformed)?,
        );
        let frag_index = datagram[6];
        let total_frags = datagram[7];
        let total_len = u16::from_be_bytes(
            datagram[8..10]
                .try_into()
                .map_err(|_| WireError::Malformed)?,
        );
        let offset = u16::from_be_bytes(
            datagram[10..12]
                .try_into()
                .map_err(|_| WireError::Malformed)?,
        );

        validate_fragment(
            target_packet_type,
            frag_index,
            total_frags,
            total_len,
            offset,
            datagram.len() - FRAGMENT_HEADER_LEN,
        )?;
        let payload = datagram[FRAGMENT_HEADER_LEN..].to_vec();

        Ok(Self {
            target_packet_type,
            message_id,
            frag_index,
            total_frags,
            total_len,
            offset,
            payload,
        })
    }
}

/// Chunk a complete handshake datagram (starting with its packet type byte, e.g. `[HandshakeInit, msg1...]`)
/// into multiple [`HandshakeFragment`] packets if it exceeds `max_packet_len`.
///
/// If `full_datagram.len() <= max_packet_len`, returns `vec![full_datagram.to_vec()]` unfragmented.
pub fn chunk_handshake_datagram(
    full_datagram: &[u8],
    max_packet_len: usize,
    message_id: u32,
) -> Vec<Vec<u8>> {
    if full_datagram.len() <= max_packet_len {
        return vec![full_datagram.to_vec()];
    }
    if full_datagram.is_empty() {
        return Vec::new();
    }

    let target_packet_type = full_datagram[0];
    let payload = &full_datagram[1..];
    let total_len = match u16::try_from(payload.len()) {
        Ok(l) => l,
        Err(_) => return vec![full_datagram.to_vec()],
    };

    let max_chunk_payload = max_packet_len.saturating_sub(FRAGMENT_HEADER_LEN).max(64);
    let frags_needed = payload.len().div_ceil(max_chunk_payload);
    if frags_needed > 64 {
        return vec![full_datagram.to_vec()];
    }
    let Ok(total_frags) = u8::try_from(frags_needed) else {
        return vec![full_datagram.to_vec()];
    };

    let mut frags = Vec::with_capacity(usize::from(total_frags));
    for (i, chunk) in payload.chunks(max_chunk_payload).enumerate() {
        let Ok(frag_index) = u8::try_from(i) else {
            return vec![full_datagram.to_vec()];
        };
        let Ok(offset) = u16::try_from(i.saturating_mul(max_chunk_payload)) else {
            return vec![full_datagram.to_vec()];
        };
        let frag = HandshakeFragment {
            target_packet_type,
            message_id,
            frag_index,
            total_frags,
            total_len,
            offset,
            payload: chunk.to_vec(),
        };
        let mut encoded = Vec::with_capacity(FRAGMENT_HEADER_LEN + chunk.len());
        frag.encode(&mut encoded);
        frags.push(encoded);
    }
    frags
}

/// Largest permitted payload per target. A v3 ML-KEM-1024 Init with a
/// 2 KiB certificate, both copies of a cookie and mac1 fits in 5,359 bytes.
/// At 256 sessions the combined payload limit stays at 2 MiB.
pub fn max_reassembled_len(target_packet_type: u8) -> usize {
    match target_packet_type {
        // HandshakeInit, HandshakeResp, EncryptedControl, HandshakeInitCookie.
        0 | 1 | 6 | crate::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE => 8 * 1024,
        _ => 2 * 1024,
    }
}

/// Maximum concurrent active reassembly sessions tracked to prevent memory exhaustion DoS.
pub const MAX_REASSEMBLY_SESSIONS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum FragmentSource {
    Datagram(Option<SocketAddr>),
    Stream(u64),
}

/// Manages in-progress reassembly of fragmented handshake messages.
#[derive(Debug, Clone)]
pub struct HandshakeReassembler {
    sessions: HashMap<(FragmentSource, u32), InProgressReassembly>,
    ttl: Duration,
}

#[derive(Debug, Clone)]
struct InProgressReassembly {
    target_packet_type: u8,
    total_len: u16,
    total_frags: u8,
    received_mask: u64,
    // Each (offset, payload) covers a disjoint range of the flight.
    // Only store bytes that arrived, even for the last fragment first.
    pieces: Vec<(usize, Box<[u8]>)>,
    updated_at: Instant,
}

impl Default for HandshakeReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeReassembler {
    /// Create a new reassembler with default 5-second fragment TTL.
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            ttl: Duration::from_secs(5),
        }
    }

    /// Create a new reassembler with custom fragment TTL.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            ttl,
        }
    }

    /// Reassemble frames by connection token. Different streams can share
    /// a remote address, for example on listeners bound to all interfaces.
    pub fn process_datagram_on_stream(
        &mut self,
        token: u64,
        datagram: &[u8],
    ) -> Result<Option<Vec<u8>>, WireError> {
        self.process(FragmentSource::Stream(token), datagram)
    }

    /// Forget incomplete flights on disconnect, before reusing a token.
    pub fn remove_stream(&mut self, token: u64) {
        self.sessions
            .retain(|(source, _), _| *source != FragmentSource::Stream(token));
    }

    /// Process a received datagram without source address binding.
    ///
    /// - If it is a fragment (first byte is [`PACKET_TYPE_HANDSHAKE_FRAG`]):
    ///   Decodes the fragment and records it. When all fragments for the message arrive,
    ///   returns `Ok(Some(reconstructed_datagram))` starting with the original packet type discriminant.
    ///   Otherwise returns `Ok(None)` while waiting for remaining fragments.
    /// - If it is not a fragment: returns `Ok(Some(datagram.to_vec()))` immediately.
    pub fn process_datagram(&mut self, datagram: &[u8]) -> Result<Option<Vec<u8>>, WireError> {
        self.process_datagram_from(None, datagram)
    }

    /// Process a received datagram associated with an optional remote source address.
    ///
    /// Keying sessions by `(src, message_id)` keeps different senders apart.
    /// The caller still authenticates the complete message after reassembly.
    pub fn process_datagram_from(
        &mut self,
        src: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<Option<Vec<u8>>, WireError> {
        self.process(FragmentSource::Datagram(src), datagram)
    }

    fn process(
        &mut self,
        src: FragmentSource,
        datagram: &[u8],
    ) -> Result<Option<Vec<u8>>, WireError> {
        if datagram.is_empty() {
            return Err(WireError::Malformed);
        }
        if datagram[0] != PACKET_TYPE_HANDSHAKE_FRAG {
            return Ok(Some(datagram.to_vec()));
        }

        let frag = HandshakeFragment::decode(datagram)?;
        self.add_validated(src, frag)
    }

    /// Ingest a decoded [`HandshakeFragment`] without source address binding.
    pub fn add_fragment(&mut self, frag: &HandshakeFragment) -> Result<Option<Vec<u8>>, WireError> {
        self.add_fragment_from(None, frag)
    }

    /// Ingest a decoded [`HandshakeFragment`] associated with an optional remote source address.
    pub fn add_fragment_from(
        &mut self,
        src: Option<SocketAddr>,
        frag: &HandshakeFragment,
    ) -> Result<Option<Vec<u8>>, WireError> {
        validate_fragment(
            frag.target_packet_type,
            frag.frag_index,
            frag.total_frags,
            frag.total_len,
            frag.offset,
            frag.payload.len(),
        )?;
        self.add_validated(FragmentSource::Datagram(src), frag.clone())
    }

    fn add_validated(
        &mut self,
        src: FragmentSource,
        frag: HandshakeFragment,
    ) -> Result<Option<Vec<u8>>, WireError> {
        let now = Instant::now();
        self.sessions
            .retain(|_, s| now.duration_since(s.updated_at) < self.ttl);

        let key = (src, frag.message_id);
        if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_REASSEMBLY_SESSIONS {
            if let Some((&oldest_key, _)) = self.sessions.iter().min_by_key(|(_, s)| s.updated_at) {
                self.sessions.remove(&oldest_key);
            }
        }

        let entry = self
            .sessions
            .entry(key)
            .or_insert_with(|| InProgressReassembly {
                target_packet_type: frag.target_packet_type,
                total_len: frag.total_len,
                total_frags: frag.total_frags,
                received_mask: 0,
                pieces: Vec::new(),
                updated_at: now,
            });

        if entry.target_packet_type != frag.target_packet_type
            || entry.total_len != frag.total_len
            || entry.total_frags != frag.total_frags
        {
            return Err(WireError::Malformed);
        }

        let bit = 1u64 << frag.frag_index;
        if entry.received_mask & bit != 0 {
            // Retries cannot extend the lifetime of an incomplete flight.
            return Ok(None);
        }
        let start = usize::from(frag.offset);
        let end = start + frag.payload.len();
        if entry
            .pieces
            .iter()
            .any(|(other, bytes)| start < *other + bytes.len() && *other < end)
        {
            return Err(WireError::Malformed);
        }
        entry.pieces.push((start, frag.payload.into_boxed_slice()));
        entry.received_mask |= bit;
        entry.updated_at = now;
        if entry.pieces.len() < usize::from(entry.total_frags) {
            return Ok(None);
        }

        // All fragment indices arrived. Because ranges are disjoint and
        // in bounds, their total is the number of distinct bytes received.
        // Never count a zero-filled hole toward the handshake reply budget.
        let Some(completed) = self.sessions.remove(&key) else {
            return Err(WireError::Malformed);
        };
        let total = usize::from(completed.total_len);
        if completed
            .pieces
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>()
            != total
        {
            return Err(WireError::Malformed);
        }
        let mut out = vec![0; 1 + total];
        out[0] = completed.target_packet_type;
        for (offset, bytes) in completed.pieces {
            out[1 + offset..1 + offset + bytes.len()].copy_from_slice(&bytes);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unfragmented_passthrough() {
        let mut reassembler = HandshakeReassembler::new();
        let original = vec![0u8, 1, 2, 3, 4, 5];
        let res = reassembler.process_datagram(&original).unwrap();
        assert_eq!(res, Some(original));
    }

    #[test]
    fn test_chunk_and_reassemble_in_order() {
        let mut data = vec![0u8]; // HandshakeInit discriminant
        data.extend((0..1664).map(|i| (i % 256) as u8)); // 1664 bytes payload

        let chunks = chunk_handshake_datagram(&data, 1200, 0x12345678);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].len() <= 1200);
        assert!(chunks[1].len() <= 1200);

        let mut reassembler = HandshakeReassembler::new();
        let r1 = reassembler.process_datagram(&chunks[0]).unwrap();
        assert_eq!(r1, None);

        let r2 = reassembler.process_datagram(&chunks[1]).unwrap();
        assert_eq!(r2, Some(data));
    }

    #[test]
    fn test_chunk_and_reassemble_out_of_order() {
        let mut data = vec![1u8]; // HandshakeResp discriminant
        data.extend((0..2000).map(|i| (i % 256) as u8));

        let chunks = chunk_handshake_datagram(&data, 800, 0xABCDEF01);
        assert!(chunks.len() >= 3);

        let mut reassembler = HandshakeReassembler::new();
        // Feed all except chunks[0] in reverse order
        for chunk in chunks[1..].iter().rev() {
            let r = reassembler.process_datagram(chunk).unwrap();
            assert_eq!(r, None);
        }
        // Feed the first chunk last
        let final_res = reassembler.process_datagram(&chunks[0]).unwrap();
        assert_eq!(final_res, Some(data));
    }

    #[test]
    fn test_duplicate_fragments_ignored() {
        let mut data = vec![0u8];
        data.extend((0..1500).map(|i| (i % 256) as u8));

        let chunks = chunk_handshake_datagram(&data, 1000, 0x55555555);
        assert_eq!(chunks.len(), 2);

        let mut reassembler = HandshakeReassembler::new();
        assert_eq!(reassembler.process_datagram(&chunks[0]).unwrap(), None);
        // Duplicate chunk 0
        assert_eq!(reassembler.process_datagram(&chunks[0]).unwrap(), None);
        // Chunk 1 finishes
        assert_eq!(
            reassembler.process_datagram(&chunks[1]).unwrap(),
            Some(data)
        );
    }

    #[test]
    fn test_malformed_fragments_rejected() {
        let mut reassembler = HandshakeReassembler::new();
        // Too short
        assert_eq!(
            reassembler.process_datagram(&[5, 0, 1]),
            Err(WireError::Malformed)
        );

        // Invalid frag_index >= total_frags
        let bad_frag = vec![
            5, 0, 0, 0, 0, 1, // type, target, id
            2, 2, // frag 2 of 2 (0-indexed so 2 is invalid)
            0, 10, // total_len 10
            0, 0, // offset 0
            1, 2, 3,
        ];
        assert_eq!(
            reassembler.process_datagram(&bad_frag),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn test_reassembly_session_cap_dos_protection() {
        let mut reassembler = HandshakeReassembler::new();
        // Insert 300 distinct message IDs (1 fragment of 2 each)
        for id in 0..300u32 {
            let frag = HandshakeFragment {
                target_packet_type: 0,
                message_id: id,
                frag_index: 0,
                total_frags: 2,
                total_len: 200,
                offset: 0,
                payload: vec![0x42; 100],
            };
            let mut enc = Vec::new();
            frag.encode(&mut enc);
            assert_eq!(reassembler.process_datagram(&enc).unwrap(), None);
        }
        // Sessions must be capped at MAX_REASSEMBLY_SESSIONS
        assert!(reassembler.sessions.len() <= MAX_REASSEMBLY_SESSIONS);
    }

    #[test]
    fn test_fragment_offset_overflow_rejected() {
        let mut reassembler = HandshakeReassembler::new();
        // offset (150) + payload len (100) = 250 > total_len (200)
        let frag = HandshakeFragment {
            target_packet_type: 0,
            message_id: 42,
            frag_index: 1,
            total_frags: 2,
            total_len: 200,
            offset: 150,
            payload: vec![0x99; 100],
        };
        let mut enc = Vec::new();
        frag.encode(&mut enc);
        assert_eq!(
            reassembler.process_datagram(&enc),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn test_fragment_metadata_mismatch_rejected() {
        let mut reassembler = HandshakeReassembler::new();
        let frag1 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 100,
            frag_index: 0,
            total_frags: 2,
            total_len: 200,
            offset: 0,
            payload: vec![1; 100],
        };
        let mut enc1 = Vec::new();
        frag1.encode(&mut enc1);
        assert_eq!(reassembler.process_datagram(&enc1).unwrap(), None);

        // Same message_id, but target_packet_type mismatched (1 instead of 0)
        let frag2 = HandshakeFragment {
            target_packet_type: 1,
            message_id: 100,
            frag_index: 1,
            total_frags: 2,
            total_len: 200,
            offset: 100,
            payload: vec![2; 100],
        };
        let mut enc2 = Vec::new();
        frag2.encode(&mut enc2);
        assert_eq!(
            reassembler.process_datagram(&enc2),
            Err(WireError::Malformed)
        );

        // Same message_id, but total_len mismatched (201 instead of 200)
        let frag3 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 100,
            frag_index: 1,
            total_frags: 2,
            total_len: 201,
            offset: 100,
            payload: vec![2; 100],
        };
        let mut enc3 = Vec::new();
        frag3.encode(&mut enc3);
        assert_eq!(
            reassembler.process_datagram(&enc3),
            Err(WireError::Malformed)
        );

        // Same message_id, but total_frags mismatched (3 instead of 2)
        let frag4 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 100,
            frag_index: 1,
            total_frags: 3,
            total_len: 200,
            offset: 100,
            payload: vec![2; 100],
        };
        let mut enc4 = Vec::new();
        frag4.encode(&mut enc4);
        assert_eq!(
            reassembler.process_datagram(&enc4),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn test_decode_edge_cases_and_limits() {
        // Datagram shorter than header
        assert_eq!(
            HandshakeFragment::decode(&[5; FRAGMENT_HEADER_LEN - 1]),
            Err(WireError::Malformed)
        );

        // Exact header length with 0 payload
        let mut min_dg = vec![
            5, 0, // type, target
            0, 0, 0, 1, // msg_id
            0, 1, // frag_index 0, total_frags 1
            0, 0, // total_len 0
            0, 0, // offset 0
        ];
        assert_eq!(
            HandshakeFragment::decode(&min_dg),
            Err(WireError::Malformed)
        );
        min_dg[9] = 64;
        min_dg.push(1);

        // total_frags == 0
        min_dg[7] = 0;
        assert_eq!(
            HandshakeFragment::decode(&min_dg),
            Err(WireError::Malformed)
        );

        // total_frags == 65 (> 64)
        min_dg[7] = 65;
        assert_eq!(
            HandshakeFragment::decode(&min_dg),
            Err(WireError::Malformed)
        );

        // total_frags == 64, frag_index == 63 (valid)
        min_dg[6] = 63;
        min_dg[7] = 64;
        assert!(HandshakeFragment::decode(&min_dg).is_ok());

        // frag_index == total_frags (64 == 64, invalid)
        min_dg[6] = 64;
        min_dg[7] = 64;
        assert_eq!(
            HandshakeFragment::decode(&min_dg),
            Err(WireError::Malformed)
        );

        // frag_index > total_frags (65 > 64, invalid)
        min_dg[6] = 65;
        min_dg[7] = 64;
        assert_eq!(
            HandshakeFragment::decode(&min_dg),
            Err(WireError::Malformed)
        );

        // Payload length arithmetic check: offset + payload_len == total_len
        let mut exact_dg = vec![
            5, 0, 0, 0, 0, 2, // type, target, id
            0, 1, // 0 of 1
            0, 4, // total_len = 4
            0, 0, // offset = 0
            1, 2, 3, 4, // payload = 4 bytes
        ];
        let exact_frag = HandshakeFragment::decode(&exact_dg).unwrap();
        assert_eq!(exact_frag.payload.len(), 4);
        assert_eq!(exact_frag.payload, vec![1, 2, 3, 4]);

        // offset + payload_len > total_len by 1 byte
        exact_dg[9] = 3; // total_len = 3, payload = 4
        assert_eq!(
            HandshakeFragment::decode(&exact_dg),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn test_reassembler_with_ttl_and_expiration() {
        let mut reassembler = HandshakeReassembler::with_ttl(Duration::from_millis(20));
        let frag = HandshakeFragment {
            target_packet_type: 0,
            message_id: 999,
            frag_index: 0,
            total_frags: 2,
            total_len: 200,
            offset: 0,
            payload: vec![1; 100],
        };
        let mut enc = Vec::new();
        frag.encode(&mut enc);
        assert_eq!(reassembler.process_datagram(&enc).unwrap(), None);
        assert_eq!(reassembler.sessions.len(), 1);

        // Sleep to let TTL expire
        std::thread::sleep(Duration::from_millis(30));

        // Adding any fragment causes expired sessions to be retained only if updated_at < ttl
        let frag2 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 1000,
            frag_index: 0,
            total_frags: 2,
            total_len: 200,
            offset: 0,
            payload: vec![2; 100],
        };
        let mut enc2 = Vec::new();
        frag2.encode(&mut enc2);
        assert_eq!(reassembler.process_datagram(&enc2).unwrap(), None);
        // Session 999 was pruned, only 1000 remains
        assert_eq!(reassembler.sessions.len(), 1);
        assert!(reassembler
            .sessions
            .contains_key(&(FragmentSource::Datagram(None), 1000)));
        assert!(!reassembler
            .sessions
            .contains_key(&(FragmentSource::Datagram(None), 999)));
    }

    #[test]
    fn test_reassembler_bitmask_64_fragments() {
        let mut reassembler = HandshakeReassembler::new();
        // frag 63 of 64
        let frag63 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 777,
            frag_index: 63,
            total_frags: 64,
            total_len: 640,
            offset: 630,
            payload: vec![0xEE; 10],
        };
        assert_eq!(reassembler.add_fragment(&frag63).unwrap(), None);
        let entry = reassembler
            .sessions
            .get(&(FragmentSource::Datagram(None), 777))
            .unwrap();
        assert_eq!(entry.received_mask, 1u64 << 63);
        assert_eq!(entry.pieces.len(), 1);

        // Duplicate frag 63 does nothing
        assert_eq!(reassembler.add_fragment(&frag63).unwrap(), None);
        let entry2 = reassembler
            .sessions
            .get(&(FragmentSource::Datagram(None), 777))
            .unwrap();
        assert_eq!(entry2.received_mask, 1u64 << 63);
        assert_eq!(entry2.pieces.len(), 1);

        // Invalid frag: total_frags == 0
        let bad_zero = HandshakeFragment {
            target_packet_type: 0,
            message_id: 888,
            frag_index: 0,
            total_frags: 0,
            total_len: 100,
            offset: 0,
            payload: vec![1; 10],
        };
        assert_eq!(
            reassembler.add_fragment(&bad_zero),
            Err(WireError::Malformed)
        );

        // Invalid frag: total_frags > 64
        let bad_65 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 888,
            frag_index: 0,
            total_frags: 65,
            total_len: 100,
            offset: 0,
            payload: vec![1; 10],
        };
        assert_eq!(reassembler.add_fragment(&bad_65), Err(WireError::Malformed));

        // Invalid frag: frag_index >= total_frags
        let bad_idx = HandshakeFragment {
            target_packet_type: 0,
            message_id: 888,
            frag_index: 2,
            total_frags: 2,
            total_len: 100,
            offset: 0,
            payload: vec![1; 10],
        };
        assert_eq!(
            reassembler.add_fragment(&bad_idx),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn test_reassembler_session_cap_reinsertion_for_existing_id() {
        let mut reassembler = HandshakeReassembler::with_ttl(Duration::from_secs(3600));
        // Fill up to MAX_REASSEMBLY_SESSIONS
        for id in 0..MAX_REASSEMBLY_SESSIONS as u32 {
            let frag = HandshakeFragment {
                target_packet_type: 0,
                message_id: id,
                frag_index: 0,
                total_frags: 2,
                total_len: 200,
                offset: 0,
                payload: vec![1; 100],
            };
            assert_eq!(reassembler.add_fragment(&frag).unwrap(), None);
        }
        assert_eq!(reassembler.sessions.len(), MAX_REASSEMBLY_SESSIONS);

        // Send second fragment for message_id 0 (which already exists in sessions).
        // It should complete without evicting any other session.
        let frag_complete = HandshakeFragment {
            target_packet_type: 0,
            message_id: 0,
            frag_index: 1,
            total_frags: 2,
            total_len: 200,
            offset: 100,
            payload: vec![2; 100],
        };
        let completed = reassembler.add_fragment(&frag_complete).unwrap();
        assert!(completed.is_some());
        // Message 0 removed on completion, remaining is MAX_REASSEMBLY_SESSIONS - 1
        assert_eq!(reassembler.sessions.len(), MAX_REASSEMBLY_SESSIONS - 1);
    }

    #[test]
    fn test_reassembler_different_sources_do_not_collide() {
        use std::net::SocketAddr;
        let mut reassembler = HandshakeReassembler::new();
        let src1: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let src2: SocketAddr = "192.0.2.2:51820".parse().unwrap();

        let frag1_peer1 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 42,
            frag_index: 0,
            total_frags: 2,
            total_len: 200,
            offset: 0,
            payload: vec![0xaa; 100],
        };
        let frag1_peer2 = HandshakeFragment {
            target_packet_type: 1,
            message_id: 42,
            frag_index: 0,
            total_frags: 2,
            total_len: 200,
            offset: 0,
            payload: vec![0xbb; 100],
        };

        // Ingest first fragments for each peer under same message_id
        assert_eq!(
            reassembler
                .add_fragment_from(Some(src1), &frag1_peer1)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_fragment_from(Some(src2), &frag1_peer2)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.sessions.len(), 2);

        // Ingest second fragment for peer 1
        let frag2_peer1 = HandshakeFragment {
            target_packet_type: 0,
            message_id: 42,
            frag_index: 1,
            total_frags: 2,
            total_len: 200,
            offset: 100,
            payload: vec![0xcc; 100],
        };
        let res1 = reassembler
            .add_fragment_from(Some(src1), &frag2_peer1)
            .unwrap()
            .unwrap();
        assert_eq!(res1[0], 0);
        assert_eq!(&res1[1..101], &vec![0xaa; 100][..]);
        assert_eq!(&res1[101..], &vec![0xcc; 100][..]);
        // Peer 2 session still in progress
        assert_eq!(reassembler.sessions.len(), 1);

        // Ingest second fragment for peer 2
        let frag2_peer2 = HandshakeFragment {
            target_packet_type: 1,
            message_id: 42,
            frag_index: 1,
            total_frags: 2,
            total_len: 200,
            offset: 100,
            payload: vec![0xdd; 100],
        };
        let res2 = reassembler
            .add_fragment_from(Some(src2), &frag2_peer2)
            .unwrap()
            .unwrap();
        assert_eq!(res2[0], 1);
        assert_eq!(&res2[1..101], &vec![0xbb; 100][..]);
        assert_eq!(&res2[101..], &vec![0xdd; 100][..]);
        assert_eq!(reassembler.sessions.len(), 0);
    }

    #[test]
    fn test_chunk_handshake_datagram_oversized_fallback() {
        // If chunking would exceed 64 fragments, fallback to unfragmented datagram.
        let large_payload = vec![0x42; 65 * 64 + 1];
        let frags = chunk_handshake_datagram(&large_payload, 76, 123);
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], large_payload);
    }

    #[test]
    fn test_chunk_handshake_datagram_exact_64_fragments() {
        // Exactly 64 fragments must be chunked (not fall back to unfragmented).
        // 1 byte discriminant + 64 * 64 payload bytes = 4097 bytes.
        // With max_packet_len = 76 (chunk_payload = 64), 64 * 64 = 4096 bytes gives exactly 64 frags.
        let mut payload = vec![0x00];
        payload.extend_from_slice(&vec![0x42; 64 * 64]);
        let frags = chunk_handshake_datagram(&payload, 76, 123);
        assert_eq!(frags.len(), 64);
    }

    #[test]
    fn oversized_reassembly_is_refused_per_target_type() {
        let mut r = HandshakeReassembler::new();
        let frag = |target: u8, total_len: u16| HandshakeFragment {
            target_packet_type: target,
            message_id: u32::from(total_len) + u32::from(target),
            frag_index: 0,
            total_frags: 2,
            total_len,
            offset: 0,
            payload: vec![0u8; 16],
        };
        for t in [0u8, 1, 6, crate::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE] {
            assert!(r.add_fragment_from(None, &frag(t, 8 * 1024)).is_ok(), "{t}");
            assert!(
                r.add_fragment_from(None, &frag(t, 8 * 1024 + 1)).is_err(),
                "{t}"
            );
        }
        assert!(r.add_fragment_from(None, &frag(9, 2 * 1024)).is_ok());
        assert!(r.add_fragment_from(None, &frag(9, 2 * 1024 + 1)).is_err());
        assert_eq!(max_reassembled_len(2), 2 * 1024);
    }

    #[test]
    fn incomplete_ranges_are_never_counted_as_an_entire_flight() {
        let mut r = HandshakeReassembler::new();
        let first = HandshakeFragment {
            target_packet_type: 0,
            message_id: 3,
            frag_index: 0,
            total_frags: 2,
            total_len: 4,
            offset: 0,
            payload: vec![1, 2],
        };
        let second = HandshakeFragment {
            frag_index: 1,
            offset: 2,
            payload: vec![3, 4],
            ..first.clone()
        };
        // Inconsistent declarations cannot allocate a session or evict one.
        for bad in [
            HandshakeFragment {
                payload: vec![],
                ..first.clone()
            },
            HandshakeFragment {
                total_frags: 1,
                ..first.clone()
            },
            HandshakeFragment {
                total_frags: 4,
                ..first.clone()
            },
            HandshakeFragment {
                offset: 3,
                ..first.clone()
            },
            HandshakeFragment {
                total_len: 8193,
                ..first.clone()
            },
        ] {
            let mut wire = Vec::new();
            bad.encode(&mut wire);
            assert_eq!(r.process_datagram(&wire), Err(WireError::Malformed));
            assert_eq!(r.add_fragment(&bad), Err(WireError::Malformed));
            assert!(r.sessions.is_empty());
        }

        // All fragment indices present, but the middle byte was never sent.
        assert_eq!(r.add_fragment(&first), Ok(None));
        let gap = HandshakeFragment {
            offset: 3,
            payload: vec![4],
            ..second.clone()
        };
        assert_eq!(r.add_fragment(&gap), Err(WireError::Malformed));
        assert!(r.sessions.is_empty());

        // Overlaps are rejected in either arrival order. The correct piece
        // can still complete the pending copy.
        for (early, late) in [(&first, &second), (&second, &first)] {
            assert_eq!(r.add_fragment(early), Ok(None));
            let overlap = HandshakeFragment {
                offset: 1,
                ..late.clone()
            };
            assert_eq!(r.add_fragment(&overlap), Err(WireError::Malformed));
            assert_eq!(r.add_fragment(late), Ok(Some(vec![0, 1, 2, 3, 4])));
        }
    }

    #[test]
    fn short_fragments_only_hold_received_bytes_and_expire_on_disconnect() {
        let mut r = HandshakeReassembler::new();
        let (a, b) = (1, 2);
        let last = HandshakeFragment {
            target_packet_type: 1,
            message_id: 12,
            frag_index: 1,
            total_frags: 2,
            total_len: 8192,
            offset: 8191,
            payload: vec![9],
        };
        let mut packet = Vec::new();
        last.encode(&mut packet);
        for src in [a, b] {
            assert_eq!(r.process_datagram_on_stream(src, &packet), Ok(None));
            let stored = &r.sessions[&(FragmentSource::Stream(src), 12)];
            assert_eq!(stored.pieces.len(), 1);
            assert_eq!(stored.pieces[0].1.len(), 1);
            let updated = stored.updated_at;
            assert_eq!(r.process_datagram_on_stream(src, &packet), Ok(None));
            assert_eq!(
                r.sessions[&(FragmentSource::Stream(src), 12)].updated_at,
                updated
            );
        }
        r.remove_stream(a);
        let first = HandshakeFragment {
            frag_index: 0,
            offset: 0,
            payload: vec![3; 8191],
            ..last
        };
        packet.clear();
        first.encode(&mut packet);
        assert_eq!(r.process_datagram_on_stream(a, &packet), Ok(None));
        assert_eq!(r.process_datagram(&packet), Ok(None));
        let whole = r.process_datagram_on_stream(b, &packet).unwrap().unwrap();
        assert_eq!(whole.len(), 8193);
        assert_eq!(whole.last(), Some(&9));
    }

    /// Maximum v3 ML-KEM-1024 flights with a 2 KiB cert. The Init payload
    /// includes a form, timestamp and cert length. The cookie form adds a cookie twice.
    /// The response may have a 21-byte observed IPv6 address field.
    #[test]
    fn the_largest_flights_reassemble() {
        let init = 3232 + 2048 + 1 + 12 + 2 + crate::cookie::MAC1_LEN;
        for (target, len) in [
            (0, init),
            (
                crate::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE,
                init + 2 * crate::cookie::COOKIE_LEN,
            ),
            (1, 1616 + 2048 + 21),
        ] {
            let mut flight = vec![target];
            flight.extend((0..len).map(|n| n.to_le_bytes()[0]));
            for budget in [1400, 1162, 600] {
                let chunks = chunk_handshake_datagram(&flight, budget, 9);
                assert!(chunks.len() > 1);
                let mut r = HandshakeReassembler::new();
                for (n, chunk) in chunks.iter().enumerate().rev() {
                    assert!(chunk.len() <= budget);
                    let whole = r.process_datagram(chunk).unwrap();
                    assert_eq!(whole.as_deref(), (n == 0).then_some(flight.as_slice()));
                }
            }
        }
    }

    #[test]
    fn validate_fragment_remaining_bytes_boundary() {
        // total=10, len=8, count=3: total - len = 2 >= count - 1 (valid),
        // whereas total / len = 1 < 2.
        assert_eq!(validate_fragment(1, 0, 3, 10, 0, 8), Ok(()));
        assert_eq!(
            validate_fragment(1, 0, 3, 10, 0, 9),
            Err(WireError::Malformed)
        );
    }
}
