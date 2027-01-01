//! In-session authenticated encrypted control envelope codec.
#![forbid(unsafe_code)]

use crate::handshake::PacketType;
use yip_crypto::{
    rekey_control_key, rekey_control_key_mixed, split_wire_counter, ChaCha20Poly1305Cipher,
    ReplayWindow, PHASE_BIT,
};
use zeroize::Zeroize;

/// Inner payload type for gossip anti-entropy records.
pub const INNER_TYPE_GOSSIP: u8 = 0x01;

/// Inner payload type for an echo probe (`yipctl ping`, #558): the peer
/// answers with [`INNER_TYPE_ECHO_REPLY`] carrying the same payload. Peers
/// older than 0.3.0 drop it, which shows as loss.
pub const INNER_TYPE_ECHO_REQUEST: u8 = 0x02;

/// Inner payload type for the answer to an [`INNER_TYPE_ECHO_REQUEST`].
pub const INNER_TYPE_ECHO_REPLY: u8 = 0x03;

/// Length of an echo request or reply payload: an 8-byte probe-run id, a
/// 2-byte sequence number (both big-endian) and an 8-byte random value
/// drawn for each probe, so no reply can be sent before its request is
/// read. Any other length is dropped.
pub const ECHO_PAYLOAD_LEN: usize = 18;

/// Inner payload type for opt-in mDNS / DNS-SD mesh reflection frames (#383).
pub const INNER_TYPE_MDNS: u8 = 0x04;

/// Inner payload type for bit error rate test negotiation (#557,
/// [`crate::bert::msg::BertMsg`]). A peer that predates it drops the frame.
pub const INNER_TYPE_BERT: u8 = 0x05;
/// Pairwise LAN address request or reply between relayed members (#600).
pub const INNER_TYPE_LAN: u8 = 0x06;

// Next free inner type: 0x07. Every inner type above must stay distinct
// (`inner_types_are_distinct`); a peer drops any type it does not know.

/// Minimum valid length for an encrypted control frame:
/// 1 (packet type) + 8 (nonce) + 16 (Poly1305 tag) + 3 (inner type + payload length header).
pub const MIN_CONTROL_FRAME_LEN: usize = 1 + 8 + 16 + 3;

/// Errors arising during decoding and verification of encrypted control frames.
#[derive(Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Datagram shorter than `MIN_CONTROL_FRAME_LEN`.
    ShortDatagram,
    /// Packet type prefix is not `PacketType::EncryptedControl`.
    InvalidPacketType,
    /// Frame nonce rejected by anti-replay sliding window.
    Replay,
    /// Cryptographic authentication failed (tampered or wrong key).
    Crypto,
    /// Inner payload header specifies length exceeding decrypted plaintext.
    MalformedInner,
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlError::ShortDatagram => write!(f, "datagram too short for control frame"),
            ControlError::InvalidPacketType => {
                write!(f, "invalid packet type for encrypted control")
            }
            ControlError::Replay => write!(f, "control frame nonce rejected by replay window"),
            ControlError::Crypto => write!(f, "cryptographic authentication failed"),
            ControlError::MalformedInner => write!(f, "malformed inner control frame"),
        }
    }
}

impl std::error::Error for ControlError {}

/// Derive directional 32-byte symmetric control keys for initiator and responder
/// from an established 16-byte session `auth_key`.
///
/// Returns `(initiator_key, responder_key)`.
pub fn derive_control_keys(auth_key: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut kdf_init = blake3::Hasher::new_derive_key("yip-v1-ctrl-initiator");
    kdf_init.update(auth_key);
    let mut kdf_resp = blake3::Hasher::new_derive_key("yip-v1-ctrl-responder");
    kdf_resp.update(auth_key);
    (
        *kdf_init.finalize().as_bytes(),
        *kdf_resp.finalize().as_bytes(),
    )
}

/// Zeroize a held key in place, then drop it. (`take()` would move the bytes
/// out and erase only the copy, leaving them in the slot.)
fn erase(slot: &mut Option<[u8; 32]>) {
    if let Some(k) = slot {
        k.zeroize();
    }
    *slot = None;
}

/// Bytes [`ControlCodec::seal`] adds around a payload: packet type (1),
/// nonce (8), inner type and length (3), AEAD tag (16). A frame never pads
/// below `payload + SEAL_OVERHEAD`.
pub const SEAL_OVERHEAD: usize = 1 + 8 + 3 + 16;

/// In-session encrypted control codec with uniform padding and anti-replay protection.
pub struct ControlCodec {
    send_cipher: ChaCha20Poly1305Cipher,
    recv_cipher: ChaCha20Poly1305Cipher,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    /// Step the send key has been ratcheted to; its parity is the phase bit.
    send_step: u64,
    /// Step the receive key has been ratcheted to.
    recv_step: u64,
    /// Receive key of the step before `recv_step`, kept for packets sealed
    /// just before the step. Erased by `drop_previous_recv`.
    recv_prev: Option<(ChaCha20Poly1305Cipher, [u8; 32])>,
    /// The step-0 data key of each direction, mixed into that direction's
    /// first control step ([`rekey_control_key_mixed`]) and erased with it.
    /// The step-0 control keys come from `auth_key`, which the epoch keeps;
    /// the data keys are erased at their first step, so from step 1 on no
    /// kept key reaches a control key. Without them (a codec not built for a
    /// `DataPlane`) every step is the plain ratchet.
    send_mix: Option<[u8; 32]>,
    recv_mix: Option<[u8; 32]>,
}

impl std::fmt::Debug for ControlCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlCodec")
            .field("send_cipher", &"[redacted]")
            .field("recv_cipher", &"[redacted]")
            .field("send_key", &"[redacted]")
            .field("recv_key", &"[redacted]")
            .finish()
    }
}

impl Drop for ControlCodec {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
        if let Some((_, k)) = &mut self.recv_prev {
            k.zeroize();
        }
        for k in [&mut self.send_mix, &mut self.recv_mix]
            .into_iter()
            .flatten()
        {
            k.zeroize();
        }
    }
}

impl Clone for ControlCodec {
    fn clone(&self) -> Self {
        let mut c = Self::new(self.send_key, self.recv_key);
        c.send_step = self.send_step;
        c.recv_step = self.recv_step;
        c.recv_prev = self
            .recv_prev
            .as_ref()
            .map(|(_, k)| (ChaCha20Poly1305Cipher::new(*k), *k));
        c.send_mix = self.send_mix;
        c.recv_mix = self.recv_mix;
        c
    }
}

impl ControlCodec {
    /// Creates a new control codec with directional symmetric keys.
    pub fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            send_cipher: ChaCha20Poly1305Cipher::new(send_key),
            recv_cipher: ChaCha20Poly1305Cipher::new(recv_key),
            send_key,
            recv_key,
            send_step: 0,
            recv_step: 0,
            recv_prev: None,
            send_mix: None,
            recv_mix: None,
        }
    }

    /// Mix the step-0 data keys into the first control step, per direction:
    /// our send chain takes our data send key, our receive chain our data
    /// receive key, so both sides agree. Call before the first step.
    pub fn mix_into_first_step(&mut self, data_send: &[u8; 32], data_recv: &[u8; 32]) {
        if self.send_step == 0 {
            self.send_mix = Some(*data_send);
        }
        if self.recv_step == 0 {
            self.recv_mix = Some(*data_recv);
        }
    }

    /// The key one step on from `key` at `step`: mixed with `mix` for the
    /// first step, the plain ratchet after.
    fn step_from(key: &[u8; 32], step: u64, mix: Option<&[u8; 32]>) -> [u8; 32] {
        match mix {
            Some(data) if step == 0 => rekey_control_key_mixed(key, data),
            _ => rekey_control_key(key),
        }
    }

    /// The step the send key has been ratcheted to.
    pub fn send_step(&self) -> u64 {
        self.send_step
    }

    /// The step the receive key has been ratcheted to.
    pub fn recv_step(&self) -> u64 {
        self.recv_step
    }

    /// Ratchet the send key forward to `step` (control chain, tag `0x05`; the
    /// first step mixed with the step-0 data send key, see
    /// [`Self::mix_into_first_step`]), erasing each key it leaves. Does
    /// nothing if `step` is not ahead.
    pub fn advance_send_to(&mut self, step: u64) {
        for at in self.send_step..step {
            let next = Self::step_from(&self.send_key, at, self.send_mix.as_ref());
            self.send_key.zeroize();
            self.send_key = next;
            erase(&mut self.send_mix);
        }
        self.send_step = self.send_step.max(step);
        self.send_cipher = ChaCha20Poly1305Cipher::new(self.send_key);
    }

    /// Ratchet the receive key forward to `step`. Does nothing if `step` is
    /// not ahead. An advance of exactly one keeps the key it leaves as
    /// `previous`; any other advance keeps none, and an earlier `previous`
    /// is erased either way.
    pub fn advance_recv_to(&mut self, step: u64) {
        if step <= self.recv_step {
            return;
        }
        let exactly_one = step == self.recv_step + 1;
        let left = self.recv_key;
        for at in self.recv_step..step {
            let next = Self::step_from(&self.recv_key, at, self.recv_mix.as_ref());
            self.recv_key.zeroize();
            self.recv_key = next;
            erase(&mut self.recv_mix);
        }
        self.recv_step = step;
        self.recv_cipher = ChaCha20Poly1305Cipher::new(self.recv_key);
        self.drop_previous_recv();
        if exactly_one {
            self.recv_prev = Some((ChaCha20Poly1305Cipher::new(left), left));
        }
        let mut left = left;
        left.zeroize();
    }

    /// Erase the receive key of the previous step, if one is held: the key
    /// bytes, then the cipher's copy of them, in place as it is dropped (see
    /// `ChaCha20Poly1305Cipher::erase`).
    pub fn drop_previous_recv(&mut self) {
        if let Some((_, k)) = &mut self.recv_prev {
            k.zeroize();
        }
        self.recv_prev = None;
    }

    /// Seal an inner payload into an encrypted control frame with uniform padding.
    ///
    /// The frame body is padded out to `target_bucket` (or the minimum payload length
    /// if the target bucket is smaller than required).
    pub fn seal(
        &self,
        nonce: u64,
        inner_type: u8,
        payload: &[u8],
        target_bucket: usize,
    ) -> Vec<u8> {
        let inner_len = payload.len();
        assert!(
            inner_len <= u16::MAX as usize,
            "control payload exceeds maximum u16 length"
        );
        let min_plain_len = 3 + inner_len;
        let plain_len = min_plain_len.max(target_bucket.saturating_sub(1 + 8 + 16));
        let total_len = 1 + 8 + plain_len + 16;
        let wire = if self.send_step & 1 == 1 {
            nonce | PHASE_BIT
        } else {
            nonce & !PHASE_BIT
        };
        let mut out = vec![0u8; total_len];
        out[0] = PacketType::EncryptedControl as u8;
        out[1..9].copy_from_slice(&wire.to_le_bytes());
        out[9] = inner_type;
        out[10..12].copy_from_slice(&(inner_len as u16).to_be_bytes());
        out[12..12 + inner_len].copy_from_slice(payload);
        // Trailing bytes in out[12 + inner_len..9 + plain_len] remain 0x00 padding

        #[expect(
            clippy::expect_used,
            reason = "out buffer allocated with exact plain_len + TAG_LEN capacity"
        )]
        self.send_cipher
            .seal_in_place(wire, &mut out[9..], plain_len)
            .expect("seal buffer capacity is sufficient");

        out
    }

    /// Open and verify an encrypted control frame, updating the anti-replay window upon success.
    ///
    /// The key is the current receive step's if the frame's phase bit matches
    /// it, else the previous step's if held, else (only with `allow_next`) the
    /// next step's, derived for this frame and erased after. Replay runs on the
    /// plain nonce; a failed open changes no key and commits nothing.
    ///
    /// Returns `(inner_type, payload)` with padding cleanly stripped.
    pub fn open(
        &self,
        replay: &mut ReplayWindow,
        datagram: &[u8],
        allow_next: bool,
    ) -> Result<(u8, Vec<u8>), ControlError> {
        if datagram.len() < MIN_CONTROL_FRAME_LEN {
            return Err(ControlError::ShortDatagram);
        }
        if datagram[0] != PacketType::EncryptedControl as u8 {
            return Err(ControlError::InvalidPacketType);
        }
        let wire = u64::from_le_bytes([
            datagram[1],
            datagram[2],
            datagram[3],
            datagram[4],
            datagram[5],
            datagram[6],
            datagram[7],
            datagram[8],
        ]);
        let (nonce, phase) = split_wire_counter(wire);
        if !replay.check(nonce) {
            return Err(ControlError::Replay);
        }
        let next;
        let cipher = if phase == (self.recv_step & 1 == 1) {
            &self.recv_cipher
        } else if let Some((prev, _)) = &self.recv_prev {
            prev
        } else if allow_next {
            let mut k = Self::step_from(&self.recv_key, self.recv_step, self.recv_mix.as_ref());
            next = ChaCha20Poly1305Cipher::new(k);
            k.zeroize();
            &next
        } else {
            return Err(ControlError::Crypto);
        };

        let mut cipher_buf = datagram[9..].to_vec();
        let cipher_len = cipher_buf.len();
        let plain_len = cipher
            .open_in_place(wire, &mut cipher_buf, cipher_len)
            .map_err(|_| ControlError::Crypto)?;

        if plain_len < 3 {
            return Err(ControlError::MalformedInner);
        }

        let inner_type = cipher_buf[0];
        let payload_len = u16::from_be_bytes([cipher_buf[1], cipher_buf[2]]) as usize;
        if payload_len > plain_len - 3 {
            return Err(ControlError::MalformedInner);
        }

        replay.commit(nonce);
        Ok((inner_type, cipher_buf[3..3 + payload_len].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    /// Echo (#558) and mDNS (#383) both took 0x02 once: no two inner types
    /// may share a value.
    #[test]
    fn inner_types_are_distinct() {
        let all = [
            super::INNER_TYPE_GOSSIP,
            super::INNER_TYPE_ECHO_REQUEST,
            super::INNER_TYPE_ECHO_REPLY,
            super::INNER_TYPE_MDNS,
            super::INNER_TYPE_BERT,
            super::INNER_TYPE_LAN,
        ];
        let set: std::collections::BTreeSet<u8> = all.iter().copied().collect();
        assert_eq!(set.len(), all.len(), "{all:?}");
        assert!(!all.contains(&0x07), "0x07 is next free");
    }

    use super::*;

    #[test]
    fn erase_empties_the_slot() {
        let mut slot = Some([7u8; 32]);
        erase(&mut slot);
        assert!(slot.is_none());
    }

    #[test]
    fn step_from_mixes_only_the_first_step() {
        let key = [1u8; 32];
        let data = [2u8; 32];
        assert_eq!(
            ControlCodec::step_from(&key, 0, Some(&data)),
            rekey_control_key_mixed(&key, &data)
        );
        assert_eq!(
            ControlCodec::step_from(&key, 1, Some(&data)),
            rekey_control_key(&key),
            "a mix key left past step 0 must not be mixed in again"
        );
        assert_eq!(
            ControlCodec::step_from(&key, 0, None),
            rekey_control_key(&key)
        );
    }

    /// `SEAL_OVERHEAD` is exactly what an unpadded seal adds to a payload:
    /// gossip batches over QUIC are sized from it (#533).
    #[test]
    fn seal_overhead_is_what_an_unpadded_seal_adds() {
        assert_eq!(SEAL_OVERHEAD, 28);
        let codec = ControlCodec::new([3u8; 32], [4u8; 32]);
        for len in [0usize, 1, 100, 1134] {
            let sealed = codec.seal(0, 1, &vec![0x5a; len], 0);
            assert_eq!(sealed.len(), len + SEAL_OVERHEAD, "payload of {len}");
        }
    }

    #[test]
    fn seal_sets_the_phase_bit_on_an_odd_step_even_if_already_set() {
        let mut codec = ControlCodec::new([3u8; 32], [4u8; 32]);
        codec.advance_send_to(1);
        let nonce = 5 | PHASE_BIT;
        let out = codec.seal(nonce, 1, b"x", 0);
        let wire = u64::from_le_bytes(out[1..9].try_into().unwrap());
        assert_eq!(wire, nonce, "an odd step keeps the phase bit set");
        codec.advance_send_to(2);
        let out = codec.seal(nonce, 1, b"x", 0);
        let wire = u64::from_le_bytes(out[1..9].try_into().unwrap());
        assert_eq!(wire, 5, "an even step clears it");
    }

    #[test]
    fn test_derive_control_keys_properties() {
        let auth_key = [0x42u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        assert_ne!(
            init_key, resp_key,
            "initiator and responder keys must differ"
        );

        let (init_key_2, resp_key_2) = derive_control_keys(&auth_key);
        assert_eq!(init_key, init_key_2, "key derivation must be deterministic");
        assert_eq!(resp_key, resp_key_2, "key derivation must be deterministic");

        let auth_key_diff = [0x43u8; 16];
        let (init_key_diff, resp_key_diff) = derive_control_keys(&auth_key_diff);
        assert_ne!(init_key, init_key_diff);
        assert_ne!(resp_key, resp_key_diff);
    }

    #[test]
    fn test_roundtrip_seal_and_open() {
        let auth_key = [0x55u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let payload = b"anti-entropy-gossip-payload";
        let nonce = 1u64;
        let sealed = init_codec.seal(nonce, INNER_TYPE_GOSSIP, payload, 128);

        let mut replay = ReplayWindow::new();
        let (inner_type, opened) = resp_codec
            .open(&mut replay, &sealed, false)
            .expect("open should succeed");
        assert_eq!(inner_type, INNER_TYPE_GOSSIP);
        assert_eq!(opened, payload);

        // Reverse direction: responder seals to initiator
        let resp_payload = b"reply-gossip-digest";
        let resp_nonce = 1u64;
        let resp_sealed = resp_codec.seal(resp_nonce, INNER_TYPE_GOSSIP, resp_payload, 128);

        let mut init_replay = ReplayWindow::new();
        let (r_type, r_opened) = init_codec
            .open(&mut init_replay, &resp_sealed, false)
            .expect("initiator open should succeed");
        assert_eq!(r_type, INNER_TYPE_GOSSIP);
        assert_eq!(r_opened, resp_payload);
    }

    #[test]
    fn test_padding_verification() {
        let auth_key = [0x77u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let payload = b"small payload";
        let mut replay = ReplayWindow::new();

        for bucket in [64, 128, 256, 512] {
            let sealed = init_codec.seal(bucket as u64, INNER_TYPE_GOSSIP, payload, bucket);
            assert_eq!(
                sealed.len(),
                bucket,
                "sealed datagram length must match target_bucket"
            );

            let (inner_type, opened) = resp_codec
                .open(&mut replay, &sealed, false)
                .expect("open padded frame");
            assert_eq!(inner_type, INNER_TYPE_GOSSIP);
            assert_eq!(opened, payload, "unpadded payload must match original");
        }

        // Target bucket smaller than minimum frame size does not truncate
        let min_expected = 1 + 8 + 16 + 3 + payload.len();
        let sealed_min = init_codec.seal(999, INNER_TYPE_GOSSIP, payload, 0);
        assert_eq!(sealed_min.len(), min_expected);
        let (inner_type, opened_min) = resp_codec
            .open(&mut replay, &sealed_min, false)
            .expect("open unpadded frame");
        assert_eq!(inner_type, INNER_TYPE_GOSSIP);
        assert_eq!(opened_min, payload);
    }

    #[test]
    fn test_replay_rejection() {
        let auth_key = [0x88u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let payload = b"replay test";
        let sealed = init_codec.seal(42, INNER_TYPE_GOSSIP, payload, 128);

        let mut replay = ReplayWindow::new();
        assert!(resp_codec.open(&mut replay, &sealed, false).is_ok());

        // Second attempt with identical nonce must be rejected
        let err = resp_codec.open(&mut replay, &sealed, false).unwrap_err();
        assert_eq!(err, ControlError::Replay);
    }

    #[test]
    fn test_tamper_rejection() {
        let auth_key = [0x99u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let payload = b"tamper test payload";
        let sealed = init_codec.seal(100, INNER_TYPE_GOSSIP, payload, 128);
        let mut replay = ReplayWindow::new();

        // Tamper ciphertext byte
        let mut tampered_cipher = sealed.clone();
        tampered_cipher[12] ^= 0x01;
        assert_eq!(
            resp_codec
                .open(&mut replay, &tampered_cipher, false)
                .unwrap_err(),
            ControlError::Crypto
        );

        // Tamper authentication tag byte
        let mut tampered_tag = sealed.clone();
        *tampered_tag.last_mut().unwrap() ^= 0x80;
        assert_eq!(
            resp_codec
                .open(&mut replay, &tampered_tag, false)
                .unwrap_err(),
            ControlError::Crypto
        );

        // Tamper nonce byte
        let mut tampered_nonce = sealed.clone();
        tampered_nonce[1] ^= 0x01;
        assert_eq!(
            resp_codec
                .open(&mut replay, &tampered_nonce, false)
                .unwrap_err(),
            ControlError::Crypto
        );

        // Tamper packet type prefix
        let mut tampered_type = sealed.clone();
        tampered_type[0] = 0x01; // Not EncryptedControl
        assert_eq!(
            resp_codec
                .open(&mut replay, &tampered_type, false)
                .unwrap_err(),
            ControlError::InvalidPacketType
        );

        // Truncated frame
        let truncated = &sealed[..MIN_CONTROL_FRAME_LEN - 1];
        assert_eq!(
            resp_codec.open(&mut replay, truncated, false).unwrap_err(),
            ControlError::ShortDatagram
        );
    }

    #[test]
    fn test_key_isolation() {
        let auth_key = [0xAAu8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let payload = b"isolation test";
        let sealed = init_codec.seal(1, INNER_TYPE_GOSSIP, payload, 128);

        let mut replay = ReplayWindow::new();

        // Initiator cannot open frames sealed with its own send key
        assert_eq!(
            init_codec.open(&mut replay, &sealed, false).unwrap_err(),
            ControlError::Crypto
        );

        // Unrelated session keys cannot open frames
        let other_auth_key = [0xBBu8; 16];
        let (other_init, other_resp) = derive_control_keys(&other_auth_key);
        let other_codec = ControlCodec::new(other_resp, other_init);
        assert_eq!(
            other_codec.open(&mut replay, &sealed, false).unwrap_err(),
            ControlError::Crypto
        );

        // Intended recipient can open
        assert!(resp_codec.open(&mut replay, &sealed, false).is_ok());
    }

    #[test]
    fn test_empty_payload() {
        let auth_key = [0xCCu8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let init_codec = ControlCodec::new(init_key, resp_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        let sealed = init_codec.seal(5, INNER_TYPE_GOSSIP, &[], 64);
        let mut replay = ReplayWindow::new();
        let (inner_type, opened) = resp_codec
            .open(&mut replay, &sealed, false)
            .expect("open empty payload");
        assert_eq!(inner_type, INNER_TYPE_GOSSIP);
        assert!(opened.is_empty());
    }

    #[test]
    fn test_malformed_inner_payload_length() {
        let auth_key = [0xDDu8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let send_cipher = ChaCha20Poly1305Cipher::new(init_key);
        let resp_codec = ControlCodec::new(resp_key, init_key);

        // Build a plaintext where inner payload length (200) exceeds plain_len - 3 (which is 5)
        let plain_len = 8usize; // 3 byte header + 5 bytes
        let mut buf = vec![0u8; plain_len + 16];
        buf[0] = INNER_TYPE_GOSSIP;
        buf[1..3].copy_from_slice(&200u16.to_be_bytes()); // Claims 200 bytes, but only 5 available
        send_cipher.seal_in_place(1, &mut buf, plain_len).unwrap();

        let mut datagram = Vec::with_capacity(1 + 8 + buf.len());
        datagram.push(PacketType::EncryptedControl as u8);
        datagram.extend_from_slice(&1u64.to_le_bytes());
        datagram.extend_from_slice(&buf);

        let mut replay = ReplayWindow::new();
        assert_eq!(
            resp_codec.open(&mut replay, &datagram, false).unwrap_err(),
            ControlError::MalformedInner
        );
        // Nonce was not committed due to validation failure
        assert!(replay.check(1), "uncommitted nonce should still be valid");
    }

    #[test]
    fn test_control_codec_debug_redacted() {
        let auth_key = [0x42u8; 16];
        let (init_key, resp_key) = derive_control_keys(&auth_key);
        let codec = ControlCodec::new(init_key, resp_key);
        let debug_str = format!("{codec:?}");
        assert!(debug_str.contains("[redacted]"));
        assert!(!debug_str.contains(&format!("{:02x?}", init_key)));
        assert!(!debug_str.contains(&format!("{:02x?}", resp_key)));
    }

    fn pair() -> (ControlCodec, ControlCodec) {
        let (i, r) = derive_control_keys(&[0x31u8; 16]);
        (ControlCodec::new(i, r), ControlCodec::new(r, i))
    }

    #[test]
    fn control_roundtrip_across_steps() {
        let (mut tx, mut rx) = pair();
        let mut replay = ReplayWindow::new();
        for step in 0..4u64 {
            tx.advance_send_to(step);
            rx.advance_recv_to(step);
            let sealed = tx.seal(step + 1, INNER_TYPE_GOSSIP, b"hi", 64);
            let wire = u64::from_le_bytes(sealed[1..9].try_into().unwrap());
            assert_eq!(wire & PHASE_BIT != 0, step & 1 == 1);
            let (t, p) = rx.open(&mut replay, &sealed, false).unwrap();
            assert_eq!((t, p.as_slice()), (INNER_TYPE_GOSSIP, &b"hi"[..]));
        }
        assert_eq!((tx.send_step(), rx.recv_step()), (3, 3));
    }

    #[test]
    fn control_previous_step_opens_until_dropped() {
        let (tx, mut rx) = pair();
        let old = tx.seal(1, INNER_TYPE_GOSSIP, b"old", 64);
        rx.advance_recv_to(1);
        let mut replay = ReplayWindow::new();
        // Sender still at step 0: phase 0 opens under the held previous key.
        assert!(rx.open(&mut replay, &old, false).is_ok());
        let old2 = tx.seal(2, INNER_TYPE_GOSSIP, b"old2", 64);
        rx.drop_previous_recv();
        assert_eq!(
            rx.open(&mut replay, &old2, false).unwrap_err(),
            ControlError::Crypto
        );
        // A multi-step advance keeps no previous.
        let (tx2, mut rx2) = pair();
        let s0 = tx2.seal(1, INNER_TYPE_GOSSIP, b"x", 64);
        rx2.advance_recv_to(2);
        assert!(rx2.open(&mut ReplayWindow::new(), &s0, false).is_err());
        // allow_next derives the next key on demand without moving the step.
        let (mut tx3, rx3) = pair();
        tx3.advance_send_to(1);
        let s1 = tx3.seal(1, INNER_TYPE_GOSSIP, b"n", 64);
        let mut rep = ReplayWindow::new();
        assert!(rx3.open(&mut rep, &s1, false).is_err());
        assert!(rx3.open(&mut rep, &s1, true).is_ok());
        assert_eq!(rx3.recv_step(), 0);
    }

    #[test]
    fn control_flipped_bit_fails_and_changes_nothing() {
        let (mut tx, mut rx) = pair();
        tx.advance_send_to(1);
        rx.advance_recv_to(1);
        let sealed = tx.seal(7, INNER_TYPE_GOSSIP, b"p", 64);
        let mut flipped = sealed.clone();
        flipped[8] ^= 0x80; // phase bit
        let mut replay = ReplayWindow::new();
        assert_eq!(
            rx.open(&mut replay, &flipped, true).unwrap_err(),
            ControlError::Crypto
        );
        assert_eq!(rx.recv_step(), 1);
        assert!(replay.check(7), "nothing committed");
        assert!(rx.open(&mut replay, &sealed, false).is_ok());
    }

    #[test]
    fn control_chain_is_independent_of_data_chain() {
        let (i, r) = derive_control_keys(&[0x31u8; 16]);
        let mut tx = ControlCodec::new(i, r);
        tx.advance_send_to(1);
        let sealed = tx.seal(1, INNER_TYPE_GOSSIP, b"c", 64);
        let good = ControlCodec::new(r, rekey_control_key(&i));
        let bad = ControlCodec::new(r, yip_crypto::rekey_transport_key(&i));
        let mut rx_good = good;
        let mut rx_bad = bad;
        // Receivers built at step 0 from the candidate key, so open the
        // phase-1 frame via the previous-key path by setting recv_step 1.
        rx_good.recv_step = 1;
        rx_bad.recv_step = 1;
        assert!(rx_good
            .open(&mut ReplayWindow::new(), &sealed, false)
            .is_ok());
        assert_eq!(
            rx_bad
                .open(&mut ReplayWindow::new(), &sealed, false)
                .unwrap_err(),
            ControlError::Crypto
        );
    }
}
