//! BERT test packets on the wire (#557).
//!
//! A data packet is two copies of a 24-byte header, then the PRBS payload:
//!
//! ```text
//! copy:  magic "YBT1" (4) | test id (8, BE) | seq (8, BE) | CRC-32C of the 20 bytes before (4, BE)
//! data:  copy | copy | PRBS bits of packet `seq` (payload_len - 48 bytes)
//! probe: magic "YBP1" (4) | test id (8, BE) | nonce (8, BE) | CRC-32C (4, BE)
//! ```
//!
//! The header can be hit by the same bit errors as the payload. The first
//! copy whose CRC holds is used; if neither does, the packet is counted as
//! header-errored and its payload is not checked (its seq is unknown). With
//! UDP-Lite the checksum also covers both copies.
//!
//! A probe goes from the sender's test socket to the receiver's before the
//! stream starts. The receiver reports each probe it gets over the
//! authenticated control channel, and the sender streams only once one of
//! its probes is confirmed: proof that the peer, and not some other host
//! behind its address, holds the test port.

/// One header copy.
pub const COPY_LEN: usize = 24;
/// Both header copies.
pub const HEADER_LEN: usize = 2 * COPY_LEN;
/// A probe.
pub const PROBE_LEN: usize = COPY_LEN;
/// The smallest test payload (UDP payload bytes, header included).
pub const MIN_PAYLOAD_LEN: u16 = 64;
/// The largest: fits one 1500-byte IPv6 packet (1500 - 40 - 8).
pub const MAX_PAYLOAD_LEN: u16 = 1452;
/// UDP-Lite checksum coverage: the UDP header and both header copies.
pub const UDPLITE_COVERAGE: u16 = 8 + HEADER_LEN as u16;

const DATA_MAGIC: [u8; 4] = *b"YBT1";
const PROBE_MAGIC: [u8; 4] = *b"YBP1";

/// CRC-32C (Castagnoli, reflected 0x82F63B78).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

fn write_copy(out: &mut [u8], magic: [u8; 4], id: u64, value: u64) {
    out[0..4].copy_from_slice(&magic);
    out[4..12].copy_from_slice(&id.to_be_bytes());
    out[12..20].copy_from_slice(&value.to_be_bytes());
    let crc = crc32c(&out[0..20]);
    out[20..24].copy_from_slice(&crc.to_be_bytes());
}

/// `Some((id, value))` if the copy's magic and CRC hold.
fn read_copy(c: &[u8], magic: [u8; 4]) -> Option<(u64, u64)> {
    if c.len() < COPY_LEN || c[0..4] != magic {
        return None;
    }
    let crc = u32::from_be_bytes(c[20..24].try_into().ok()?);
    if crc != crc32c(&c[0..20]) {
        return None;
    }
    let id = u64::from_be_bytes(c[4..12].try_into().ok()?);
    let v = u64::from_be_bytes(c[12..20].try_into().ok()?);
    Some((id, v))
}

/// Write data packet `seq`'s header into `pkt[..HEADER_LEN]`.
pub fn write_header(pkt: &mut [u8], id: u64, seq: u64) {
    write_copy(&mut pkt[..COPY_LEN], DATA_MAGIC, id, seq);
    let (a, b) = pkt[..HEADER_LEN].split_at_mut(COPY_LEN);
    b.copy_from_slice(a);
}

/// A probe for test `id`.
pub fn probe(id: u64, nonce: u64) -> [u8; PROBE_LEN] {
    let mut p = [0u8; PROBE_LEN];
    write_copy(&mut p, PROBE_MAGIC, id, nonce);
    p
}

/// What a datagram on the receiver's test socket is.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<'a> {
    /// Data packet `seq` of this test, with its payload and the bits in
    /// which its two header copies differ (the damaged copy's bit errors).
    Data {
        seq: u64,
        payload: &'a [u8],
        header_errors: u64,
    },
    /// One of this test's probes.
    Probe { nonce: u64 },
    /// A data packet of the test's size whose two header copies are both
    /// damaged.
    HeaderErrored,
    /// Not this test's.
    Other,
}

/// Classify a datagram on test `id`'s socket, `payload_len` bytes a packet.
pub fn classify(dg: &[u8], id: u64, payload_len: usize) -> Received<'_> {
    if dg.len() == PROBE_LEN {
        return match read_copy(dg, PROBE_MAGIC) {
            Some((i, nonce)) if i == id => Received::Probe { nonce },
            _ => Received::Other,
        };
    }
    if dg.len() != payload_len || dg.len() < HEADER_LEN {
        return Received::Other;
    }
    let found =
        read_copy(&dg[..COPY_LEN], DATA_MAGIC).or_else(|| read_copy(&dg[COPY_LEN..], DATA_MAGIC));
    match found {
        Some((i, seq)) if i == id => Received::Data {
            seq,
            payload: &dg[HEADER_LEN..],
            header_errors: dg[..COPY_LEN]
                .iter()
                .zip(&dg[COPY_LEN..HEADER_LEN])
                .map(|(a, b)| u64::from((a ^ b).count_ones()))
                .sum(),
        },
        Some(_) => Received::Other,
        None => Received::HeaderErrored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_check_value() {
        // The CRC-32C check value (RFC 3720, Appendix B.4).
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    }

    #[test]
    fn data_packets_survive_one_damaged_header_copy() {
        let id = 0x0123_4567_89ab_cdef;
        let mut pkt = vec![0x5a; 200];
        write_header(&mut pkt, id, 42);
        let data = |header_errors| Received::Data {
            seq: 42,
            payload: &[0x5a; 152][..],
            header_errors,
        };
        assert_eq!(classify(&pkt, id, 200), data(0));
        let ok = data(1);
        for byte in [3usize, 7, 15, 22] {
            let mut first = pkt.clone();
            first[byte] ^= 0x10;
            assert_eq!(classify(&first, id, 200), ok, "first copy byte {byte}");
            let mut second = pkt.clone();
            second[COPY_LEN + byte] ^= 0x10;
            assert_eq!(classify(&second, id, 200), ok, "second copy byte {byte}");
            let mut both = first.clone();
            both[COPY_LEN + byte] ^= 0x01;
            assert_eq!(classify(&both, id, 200), Received::HeaderErrored);
        }
        // Another test's packet, or the wrong size, is not this test's.
        assert_eq!(classify(&pkt, id ^ 1, 200), Received::Other);
        assert_eq!(classify(&pkt[..199], id, 200), Received::Other);
        assert_eq!(UDPLITE_COVERAGE, 8 + HEADER_LEN as u16);
        assert_eq!(
            classify(&[0u8; HEADER_LEN], id, HEADER_LEN),
            Received::HeaderErrored
        );
        assert_eq!(
            classify(&[0u8; HEADER_LEN - 1], id, HEADER_LEN - 1),
            Received::Other
        );
        // Valid CRC with wrong magic must still be rejected by read_copy (kills `||` -> `&&`).
        let mut wrong_magic = [0u8; COPY_LEN];
        write_copy(&mut wrong_magic, PROBE_MAGIC, id, 1);
        assert_eq!(read_copy(&wrong_magic, DATA_MAGIC), None);
    }

    #[test]
    fn probes_carry_their_nonce() {
        let p = probe(9, 77);
        assert_eq!(classify(&p, 9, 200), Received::Probe { nonce: 77 });
        assert_eq!(classify(&p, 8, 200), Received::Other);
        let mut bad = p;
        bad[14] ^= 1;
        assert_eq!(classify(&bad, 9, 200), Received::Other);
    }
}
