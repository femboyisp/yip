//! Handshake message fragmentation and reassembly.
//!
//! Required when post-quantum handshake flights (e.g. ML-KEM-1024 Flight 1 = 1664 bytes)
//! exceed standard Ethernet MTU (1500 bytes) or constrained path MTUs.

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
    /// Random or sequential message identifier linking fragments.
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

        if total_frags == 0 || frag_index >= total_frags || total_frags > 64 {
            return Err(WireError::Malformed);
        }
        let payload_len = datagram.len() - FRAGMENT_HEADER_LEN;
        if (offset as usize)
            .checked_add(payload_len)
            .ok_or(WireError::Malformed)?
            > total_len as usize
        {
            return Err(WireError::Malformed);
        }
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

/// Largest message reassembled for each target packet type. An Init is at
/// most about 4 KB (its certificate payload is capped at 2 KiB, plus msg1
/// with an ML-KEM key; a cookie Init adds the cookie), a `HandshakeResp` and
/// one gossip record under 2 KB, so a session never needs the 64 KiB a `u16`
/// length allows: 256 sessions cost at most 2 MiB, not 16.
pub fn max_reassembled_len(target_packet_type: u8) -> usize {
    match target_packet_type {
        // HandshakeInit, HandshakeResp, EncryptedControl, HandshakeInitCookie.
        0 | 1 | 6 | crate::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE => 8 * 1024,
        _ => 2 * 1024,
    }
}

/// Maximum concurrent active reassembly sessions tracked to prevent memory exhaustion DoS.
pub const MAX_REASSEMBLY_SESSIONS: usize = 256;

/// Manages in-progress reassembly of fragmented handshake messages.
#[derive(Debug, Clone)]
pub struct HandshakeReassembler {
    sessions: HashMap<(Option<SocketAddr>, u32), InProgressReassembly>,
    ttl: Duration,
}

#[derive(Debug, Clone)]
struct InProgressReassembly {
    target_packet_type: u8,
    total_len: u16,
    total_frags: u8,
    received_count: u8,
    received_mask: u64,
    buffer: Vec<u8>,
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
    /// Keying reassembly sessions by `(src, message_id)` prevents cross-peer ID collisions
    /// and ensures unauthenticated third parties cannot hijack or corrupt in-flight handshakes.
    pub fn process_datagram_from(
        &mut self,
        src: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<Option<Vec<u8>>, WireError> {
        if datagram.is_empty() {
            return Err(WireError::Malformed);
        }
        if datagram[0] != PACKET_TYPE_HANDSHAKE_FRAG {
            return Ok(Some(datagram.to_vec()));
        }

        let frag = HandshakeFragment::decode(datagram)?;
        self.add_fragment_from(src, &frag)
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
        let now = Instant::now();
        self.sessions
            .retain(|_, s| now.duration_since(s.updated_at) < self.ttl);

        if frag.total_frags == 0 || frag.total_frags > 64 || frag.frag_index >= frag.total_frags {
            return Err(WireError::Malformed);
        }
        if usize::from(frag.total_len) > max_reassembled_len(frag.target_packet_type) {
            return Err(WireError::Malformed);
        }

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
                received_count: 0,
                received_mask: 0,
                buffer: vec![0u8; frag.total_len as usize],
                updated_at: now,
            });

        if entry.target_packet_type != frag.target_packet_type
            || entry.total_len != frag.total_len
            || entry.total_frags != frag.total_frags
        {
            return Err(WireError::Malformed);
        }

        let bit = 1u64 << frag.frag_index;
        if (entry.received_mask & bit) == 0 {
            let start = frag.offset as usize;
            let end = start + frag.payload.len();
            if end > entry.buffer.len() {
                return Err(WireError::Malformed);
            }
            entry.buffer[start..end].copy_from_slice(&frag.payload);
            entry.received_mask |= bit;
            entry.received_count += 1;
            entry.updated_at = now;
        }

        if entry.received_count == entry.total_frags {
            let Some(completed) = self.sessions.remove(&key) else {
                return Err(WireError::Malformed);
            };
            let mut out = Vec::with_capacity(1 + completed.buffer.len());
            out.push(completed.target_packet_type);
            out.extend_from_slice(&completed.buffer);
            Ok(Some(out))
        } else {
            Ok(None)
        }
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
        let dec = HandshakeFragment::decode(&min_dg).unwrap();
        assert_eq!(dec.payload.len(), 0);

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
        assert!(reassembler.sessions.contains_key(&(None, 1000)));
        assert!(!reassembler.sessions.contains_key(&(None, 999)));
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
        let entry = reassembler.sessions.get(&(None, 777)).unwrap();
        assert_eq!(entry.received_mask, 1u64 << 63);
        assert_eq!(entry.received_count, 1);

        // Duplicate frag 63 does nothing
        assert_eq!(reassembler.add_fragment(&frag63).unwrap(), None);
        let entry2 = reassembler.sessions.get(&(None, 777)).unwrap();
        assert_eq!(entry2.received_mask, 1u64 << 63);
        assert_eq!(entry2.received_count, 1);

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

    /// The largest Inits there are (a 2 KiB certificate payload, an ML-KEM-1024
    /// key and a cookie: about 4 KB) reassemble whole, cut at 1400 bytes.
    #[test]
    fn the_largest_inits_reassemble() {
        for t in [0u8, crate::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE] {
            let mut init = vec![t];
            init.extend((0..4_200u32).map(|i| i as u8));
            let mut r = HandshakeReassembler::new();
            let mut whole = None;
            for frag in chunk_handshake_datagram(&init, 1400, 9) {
                whole = r.process_datagram(&frag).expect("valid fragment").or(whole);
            }
            assert_eq!(whole.as_deref(), Some(&init[..]), "type {t}");
        }
    }
}
