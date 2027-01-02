//! Packetization Layer Path MTU Discovery (PLPMTUD, RFC 8899).
//!
//! Provides in-band MTU probe and acknowledgment control frames alongside
//! the 4-tier discrete search ladder state machine (`PlpmtuController`).
#![forbid(unsafe_code)]

use crate::{FecCodec, LossReport};

/// Magic 2-byte header identifying an MTU probe frame ("FP" = 0xFF50).
pub const MAGIC_MTU_PROBE: [u8; 2] = [0xFF, 0x50];

/// Magic 2-byte header identifying an MTU probe acknowledgment frame ("FA" = 0xFF41).
pub const MAGIC_MTU_PROBE_ACK: [u8; 2] = [0xFF, 0x41];

/// Magic 2-byte header identifying a shard count frame ("SH" = 0xFF53).
pub const MAGIC_SHARDS: [u8; 2] = [0xFF, 0x53];

/// Magic 2-byte header identifying a capabilities frame ("C" = 0xFF43).
pub const MAGIC_CAPABILITIES: [u8; 2] = [0xFF, 0x43];

/// A separate, versioned offer. Older hybrid peers ignore this short frame.
/// Reusing both existing codec bits would make an older RLNC peer see bit 2.
const RLC_V1_OFFER: [u8; 3] = [0xff, b'R', 1];

/// [`ControlFrame::Capabilities`] flag: the sender steps its keys on the clock.
const CAP_RATCHET: u8 = 0b01;
/// [`ControlFrame::Capabilities`] flag: the sender has received the peer's.
const CAP_SEEN: u8 = 0b10;
/// [`ControlFrame::Capabilities`] flag: the sender decodes RLNC-v1 repairs and
/// sends them to a peer that says it does too (#570).
const CAP_RLNC: u8 = 0b100;
/// Independent of CAP_RLNC so an RLNC-v1-only peer cannot select Hybrid.
const CAP_HYBRID: u8 = 0b1000;
/// Bits 2 and 3 together encode the offer. The value 0b1100 is reserved.
const CAP_CODEC_MASK: u8 = 0b1100;

impl FecCodec {
    /// Capability flags for this offer. RS-v1 is always available.
    #[must_use]
    pub const fn offer_flags(self) -> u8 {
        match self {
            Self::Rs => 0,
            Self::Rlnc => CAP_RLNC,
            Self::Hybrid => CAP_HYBRID,
        }
    }

    /// Decode only the codec field. An absent or ambiguous offer selects RS.
    #[must_use]
    pub fn from_offer_flags(flags: u8) -> Self {
        match flags & CAP_CODEC_MASK {
            CAP_RLNC => Self::Rlnc,
            CAP_HYBRID => Self::Hybrid,
            _ => Self::Rs,
        }
    }
}

/// [`ControlFrame::Capabilities`]: the flags' high four bits hold the sender's
/// shard count, 0 for not said. A version that does not know them ignores them,
/// as it does any flag it does not know.
const CAP_SHARDS_SHIFT: u32 = 4;

/// Discrete search ladder of candidate symbol sizes corresponding to common MTU standards:
/// - Tier 0: 1120 (safe minimum wire budget / IPv6 1280 / cellular relays)
/// - Tier 1: 1320 (PPPoE / tunnel-in-tunnel)
/// - Tier 2: 1436 (1500-byte Ethernet over IPv4)
/// - Tier 3: 1530 (jumbo / LAN / loopback)
pub const PLPMTU_LADDER: [u16; 4] = [1120, 1320, 1436, 1530];

/// Interval in milliseconds between probe attempts.
pub const PROBE_INTERVAL_MS: u64 = 1000;

/// Periodic search interval in milliseconds to re-probe higher MTU tiers after converging (RFC 8899 §5.2).
pub const REPROBE_INTERVAL_MS: u64 = 15_000;

/// Maximum number of probe attempts per candidate tier before declaring it failed.
pub const MAX_PROBE_ATTEMPTS: u8 = 3;

/// In-band control frames exchanged over the transport control channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFrame {
    /// Loss feedback report (receiver → sender).
    Feedback(LossReport),
    /// In-band MTU probe carrying zero user data. `target_symbol_size` is the
    /// probe's encoded length, which the receiver checks and echoes in its
    /// ack. Senders since #536 make that [`probe_len`] of the symbol size
    /// probed, so the probe is as large on the wire as data at that size;
    /// older ones made it the symbol size itself.
    MtuProbe {
        probe_id: u16,
        target_symbol_size: u16,
        padding: Vec<u8>,
    },
    /// Acknowledgment confirming candidate MTU arrived intact.
    MtuProbeAck {
        probe_id: u16,
        accepted_symbol_size: u16,
    },
    /// The sender's number of worker shards.
    Shards(u8),
    /// The sender of this authenticated control frame can receive RLC-v1
    /// repairs within an already negotiated hybrid session.
    RlcV1,
    /// What the sender supports. Three bytes, too short for a loss report, so
    /// a version without it drops it as malformed; one with it ignores the
    /// flags it does not know.
    Capabilities {
        /// The sender steps its keys on the clock (the idle key ratchet).
        ratchet: bool,
        /// The sender has received the peer's `Capabilities`.
        seen: bool,
        /// The sender's number of worker shards, which its packet counters
        /// are split by; `None` from a version that does not say. Only 1-15
        /// can be said: any other count is sent as `None`.
        shards: Option<u8>,
        /// The offered FEC mode. Only matching offers enable sliding
        /// repairs. An older peer ignores a mode it does not know.
        codec: FecCodec,
    },
}

/// Bytes a raw-path data datagram carries beyond its symbol: 1 packet type,
/// 15 header, 8 counter, 4 object size, 8 FEC payload ID.
pub const DATA_DATAGRAM_OVERHEAD: usize = 36;
/// Bytes a raw-path control datagram carries beyond its plaintext: 1 packet
/// type, 8 counter, 16 AEAD tag.
pub const CONTROL_DATAGRAM_OVERHEAD: usize = 25;
/// `MtuProbe` bytes before the padding: magic, probe id, target size.
const MTU_PROBE_HEADER: usize = 6;

/// Encoded length of a probe for `symbol_size`: as large on the wire as a
/// data datagram carrying a symbol of that size, so a probe that gets through
/// proves the data will (#536). Before, probes were 11 bytes smaller and
/// could confirm a size whose data did not fit.
pub fn probe_len(symbol_size: u16) -> u16 {
    let len = usize::from(symbol_size) + DATA_DATAGRAM_OVERHEAD - CONTROL_DATAGRAM_OVERHEAD;
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// Padding of a probe for `symbol_size` (see [`probe_len`]).
pub fn probe_padding_len(symbol_size: u16) -> usize {
    usize::from(probe_len(symbol_size)).saturating_sub(MTU_PROBE_HEADER)
}

impl ControlFrame {
    /// Serialize the control frame to bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Feedback(report) => report.encode(),
            Self::MtuProbe {
                probe_id,
                target_symbol_size,
                padding,
            } => {
                let mut bytes = Vec::with_capacity(6 + padding.len());
                bytes.extend_from_slice(&MAGIC_MTU_PROBE);
                bytes.extend_from_slice(&probe_id.to_be_bytes());
                bytes.extend_from_slice(&target_symbol_size.to_be_bytes());
                bytes.extend_from_slice(padding);
                bytes
            }
            Self::MtuProbeAck {
                probe_id,
                accepted_symbol_size,
            } => {
                let mut bytes = Vec::with_capacity(6);
                bytes.extend_from_slice(&MAGIC_MTU_PROBE_ACK);
                bytes.extend_from_slice(&probe_id.to_be_bytes());
                bytes.extend_from_slice(&accepted_symbol_size.to_be_bytes());
                bytes
            }
            Self::RlcV1 => RLC_V1_OFFER.to_vec(),
            Self::Shards(count) => {
                let mut bytes = MAGIC_SHARDS.to_vec();
                bytes.push(*count);
                bytes
            }
            Self::Capabilities {
                ratchet,
                seen,
                shards,
                codec,
            } => {
                let mut bytes = MAGIC_CAPABILITIES.to_vec();
                let mut flags = codec.offer_flags();
                if *ratchet {
                    flags |= CAP_RATCHET;
                }
                if *seen {
                    flags |= CAP_SEEN;
                }
                if let Some(count @ 1..=15) = *shards {
                    flags |= count << CAP_SHARDS_SHIFT;
                }
                bytes.push(flags);
                bytes
            }
        }
    }

    /// Decode a control frame from untrusted bytes.
    ///
    /// Preserves full backward and forward compatibility with raw [`LossReport`]
    /// byte streams.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() >= 6 && bytes[0..2] == MAGIC_MTU_PROBE {
            let probe_id = u16::from_be_bytes([bytes[2], bytes[3]]);
            let target_symbol_size = u16::from_be_bytes([bytes[4], bytes[5]]);
            if bytes.len() != usize::from(target_symbol_size) {
                return None;
            }
            let padding = bytes[6..].to_vec();
            Some(Self::MtuProbe {
                probe_id,
                target_symbol_size,
                padding,
            })
        } else if bytes.len() == 6 && bytes[0..2] == MAGIC_MTU_PROBE_ACK {
            let probe_id = u16::from_be_bytes([bytes[2], bytes[3]]);
            let accepted_symbol_size = u16::from_be_bytes([bytes[4], bytes[5]]);
            Some(Self::MtuProbeAck {
                probe_id,
                accepted_symbol_size,
            })
        } else if bytes.len() == 3 && bytes[0..2] == MAGIC_SHARDS {
            Some(Self::Shards(bytes[2]))
        } else if bytes == RLC_V1_OFFER {
            Some(Self::RlcV1)
        } else if bytes.len() == 3 && bytes[0..2] == MAGIC_CAPABILITIES {
            // Flags this version does not know are ignored.
            let shards = bytes[2] >> CAP_SHARDS_SHIFT;
            Some(Self::Capabilities {
                ratchet: bytes[2] & CAP_RATCHET != 0,
                seen: bytes[2] & CAP_SEEN != 0,
                shards: (shards != 0).then_some(shards),
                codec: FecCodec::from_offer_flags(bytes[2]),
            })
        } else {
            LossReport::decode(bytes).map(Self::Feedback)
        }
    }
}

/// Probing state of the search ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControllerState {
    Probing { target: u16, attempts: u8 },
    Converged,
}

/// Search ladder controller managing in-band PLPMTUD state transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlpmtuController {
    confirmed_symbol_size: u16,
    probe_ceiling: u16,
    state: ControllerState,
    next_probe_id: u16,
    active_probe_id: u16,
    last_probe_ms: Option<u64>,
    last_converged_ms: Option<u64>,
    backoff_exp: u32,
}

impl Default for PlpmtuController {
    fn default() -> Self {
        Self::new()
    }
}

impl PlpmtuController {
    /// Create a new controller starting at confirmed Tier 0 (1120) and ready to probe Tier 1 (1320).
    pub fn new() -> Self {
        Self {
            confirmed_symbol_size: PLPMTU_LADDER[0],
            probe_ceiling: u16::MAX,
            state: ControllerState::Probing {
                target: PLPMTU_LADDER[1],
                attempts: 0,
            },
            next_probe_id: 2,
            active_probe_id: 1,
            last_probe_ms: Some(0),
            last_converged_ms: None,
            backoff_exp: 0,
        }
    }

    /// Return the currently confirmed symbol size.
    pub fn current_symbol_size(&self) -> u16 {
        self.confirmed_symbol_size
    }

    /// Return true if the controller has converged at its highest supported tier.
    pub fn is_converged(&self) -> bool {
        matches!(self.state, ControllerState::Converged)
    }

    /// A larger local MTU could reopen the search without an address change.
    pub fn at_local_ceiling(&self) -> bool {
        self.is_converged()
            && self.probe_ceiling <= self.confirmed_symbol_size
            && self.probe_ceiling < PLPMTU_LADDER[PLPMTU_LADDER.len() - 1]
    }

    /// Finish a round already started, or give data since the last probe
    /// one chance to start a pending tier. On a coarse tick, feedback can
    /// take every send opportunity before the data goes idle.
    pub fn probe_pending(&self, last_data_ms: u64) -> bool {
        match self.state {
            ControllerState::Probing { attempts, .. } => {
                attempts > 0 || last_data_ms > self.last_probe_ms.unwrap_or(0)
            }
            // Feedback can occupy every tick during a short burst even
            // after a failed tier becomes eligible again. A local ceiling
            // has no retry timer. A failed retry starts a new timer and
            // needs fresh data before another round.
            ControllerState::Converged => self
                .last_converged_ms
                .is_some_and(|at| last_data_ms.saturating_sub(at) >= REPROBE_INTERVAL_MS),
        }
    }

    /// Return the active candidate symbol size if probing.
    pub fn candidate_symbol_size(&self) -> Option<u16> {
        match self.state {
            ControllerState::Probing { target, .. } => Some(target),
            ControllerState::Converged => None,
        }
    }

    /// Return the active probe ID if probing.
    pub fn active_probe_id(&self) -> Option<u16> {
        match self.state {
            ControllerState::Probing { .. } => Some(self.active_probe_id),
            ControllerState::Converged => None,
        }
    }

    /// Current probe interval in milliseconds, accounting for exponential backoff.
    pub fn probe_interval_ms(&self) -> u64 {
        PROBE_INTERVAL_MS.saturating_mul(1 << self.backoff_exp.min(5))
    }

    /// Limit probes to the symbol budget of the local interface, after
    /// subtracting all headers. The last step can fall between ladder tiers
    /// (e.g. 1416 on 1500-byte IPv6). Use `u16::MAX` if the MTU is unknown.
    pub fn set_probe_ceiling(&mut self, ceiling: u16) {
        let previous = self.next_target();
        self.probe_ceiling = ceiling;
        self.confirmed_symbol_size = self
            .confirmed_symbol_size
            .min(ceiling.max(PLPMTU_LADDER[0]));
        if self.next_target() != previous {
            // An ack still on its way is for the old size.
            self.advance();
        }
    }

    fn next_target(&self) -> Option<u16> {
        PLPMTU_LADDER
            .into_iter()
            .map(|tier| tier.min(self.probe_ceiling))
            .find(|&size| size > self.confirmed_symbol_size)
    }

    fn advance(&mut self) {
        self.last_converged_ms = None;
        self.state = if let Some(target) = self.next_target() {
            self.active_probe_id = self.next_probe_id;
            self.next_probe_id = self.next_probe_id.wrapping_add(1);
            ControllerState::Probing {
                target,
                attempts: 0,
            }
        } else {
            ControllerState::Converged
        };
    }

    /// Periodic tick to advance probe transmission or detect timeout.
    ///
    /// If probing and `now_ms >= last_probe_ms + interval`:
    /// Increments `attempts`. If `attempts > MAX_PROBE_ATTEMPTS`, this candidate tier
    /// failed; the controller converges at the current confirmed tier and records convergence time.
    ///
    /// A failed tier is probed again after `REPROBE_INTERVAL_MS` (15s)
    /// (RFC 8899 §5.2). At the local ceiling no larger probe can leave.
    ///
    /// Otherwise, records `last_probe_ms = now_ms`, returns `Some((probe_id, target_symbol_size, pad_len))`
    /// where `pad_len` pads the probe wire size to `target_symbol_size`.
    pub fn on_tick(&mut self, now_ms: u64) -> Option<(u16, u16, usize)> {
        if self.is_converged() {
            if now_ms.saturating_sub(self.last_converged_ms?) < REPROBE_INTERVAL_MS {
                return None;
            }
            self.advance();
        }
        let ControllerState::Probing { target, attempts } = self.state else {
            return None;
        };
        if now_ms.saturating_sub(self.last_probe_ms.unwrap_or(0)) < self.probe_interval_ms() {
            return None;
        }
        if attempts >= MAX_PROBE_ATTEMPTS {
            self.state = ControllerState::Converged;
            self.last_converged_ms = Some(now_ms);
            return None;
        }

        self.last_probe_ms = Some(now_ms);
        self.state = ControllerState::Probing {
            target,
            attempts: attempts + 1,
        };
        Some((self.active_probe_id, target, probe_padding_len(target)))
    }

    /// Confirm the active probe and advance to the next size if there is one.
    pub fn on_ack(&mut self, probe_id: u16, accepted_symbol_size: u16) -> Option<u16> {
        let target = self.candidate_symbol_size()?;
        // The peer echoes the probe's length, or the symbol size itself.
        let echoed = accepted_symbol_size == probe_len(target) || accepted_symbol_size == target;
        if probe_id != self.active_probe_id || !echoed {
            return None;
        }
        self.confirmed_symbol_size = target;
        self.backoff_exp = 0;
        self.advance();
        Some(target)
    }

    /// Fast fallback on blackhole loss detection.
    ///
    /// If confirmed tier > Tier 0 (1120): drops confirmed tier back to Tier 0,
    /// restarts probing from Tier 1 with exponential backoff, and returns `Some(1120)`.
    /// Otherwise returns `None`.
    pub fn on_blackhole(&mut self) -> Option<u16> {
        if self.confirmed_symbol_size > PLPMTU_LADDER[0] {
            self.confirmed_symbol_size = PLPMTU_LADDER[0];
            self.advance();
            self.backoff_exp = self.backoff_exp.saturating_add(1);
            Some(PLPMTU_LADDER[0])
        } else {
            None
        }
    }

    /// Fast fallback on path roaming or endpoint change.
    ///
    /// Resets confirmed tier to `PLPMTU_LADDER[0] = 1120`, clears backoff,
    /// restarts probing from Tier 1, and returns `1120`.
    pub fn reset_to_floor(&mut self) -> u16 {
        self.confirmed_symbol_size = PLPMTU_LADDER[0];
        self.advance();
        self.backoff_exp = 0;
        PLPMTU_LADDER[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_control_frame_roundtrips() {
        // 1. MtuProbe roundtrip
        let probe = ControlFrame::MtuProbe {
            probe_id: 42,
            target_symbol_size: 1320,
            padding: vec![0xAA; 1314],
        };
        let encoded_probe = probe.encode();
        assert_eq!(encoded_probe.len(), 1320);
        assert_eq!(&encoded_probe[0..2], &MAGIC_MTU_PROBE);
        let decoded_probe = ControlFrame::decode(&encoded_probe).expect("decode probe");
        assert_eq!(probe, decoded_probe);

        // 2. MtuProbeAck roundtrip
        let ack = ControlFrame::MtuProbeAck {
            probe_id: 42,
            accepted_symbol_size: 1320,
        };
        let encoded_ack = ack.encode();
        assert_eq!(encoded_ack.len(), 6);
        assert_eq!(&encoded_ack[0..2], &MAGIC_MTU_PROBE_ACK);
        let decoded_ack = ControlFrame::decode(&encoded_ack).expect("decode ack");
        assert_eq!(ack, decoded_ack);

        // 3. Feedback(LossReport) roundtrip
        let report = LossReport {
            delivered_count: 500,
            high_counter: 1200,
            missing: vec![10, 15, 20],
        };
        let feedback = ControlFrame::Feedback(report.clone());
        let encoded_feedback = feedback.encode();
        let decoded_feedback = ControlFrame::decode(&encoded_feedback).expect("decode feedback");
        assert_eq!(feedback, decoded_feedback);
    }

    #[test]
    fn test_forward_compatibility_raw_loss_report() {
        // Ensure raw LossReport byte streams from existing peers decode transparently into ControlFrame::Feedback
        let report = LossReport {
            delivered_count: 1234,
            high_counter: 5678,
            missing: vec![1, 2, 3],
        };
        let raw_bytes = report.encode();
        let frame = ControlFrame::decode(&raw_bytes).expect("decode raw LossReport bytes");
        assert_eq!(frame, ControlFrame::Feedback(report));
    }

    #[test]
    fn shard_count_round_trips_and_rejects_other_lengths() {
        let encoded = ControlFrame::Shards(8).encode();
        assert_eq!(encoded, [0xFF, 0x53, 8]);
        assert_eq!(
            ControlFrame::decode(&encoded),
            Some(ControlFrame::Shards(8))
        );
        assert_eq!(ControlFrame::decode(&encoded[..2]), None);
        assert_eq!(ControlFrame::decode(&[0xFF, 0x53, 8, 0]), None);
        assert_eq!(ControlFrame::decode(&[0xFF, 0x54, 8]), None);
    }

    #[test]
    fn capabilities_frame_roundtrips() {
        for (ratchet, seen, flags) in [
            (false, false, 0b00),
            (true, false, 0b01),
            (false, true, 0b10),
            (true, true, 0b11),
        ] {
            let frame = ControlFrame::Capabilities {
                ratchet,
                seen,
                shards: None,
                codec: FecCodec::Rs,
            };
            let encoded = frame.encode();
            assert_eq!(encoded, [0xFF, 0x43, flags]);
            assert_eq!(ControlFrame::decode(&encoded), Some(frame));
            for count in [1, 4, 8, 15] {
                let frame = ControlFrame::Capabilities {
                    ratchet,
                    seen,
                    shards: Some(count),
                    codec: FecCodec::Rs,
                };
                let encoded = frame.encode();
                assert_eq!(encoded, [0xFF, 0x43, flags | count << 4]);
                assert_eq!(ControlFrame::decode(&encoded), Some(frame));
            }
            // A count that does not fit is not said.
            for count in [0, 16, 255] {
                let frame = ControlFrame::Capabilities {
                    ratchet,
                    seen,
                    shards: Some(count),
                    codec: FecCodec::Rs,
                };
                assert_eq!(frame.encode(), [0xFF, 0x43, flags]);
            }
        }
        // Too short to be a loss report, so an older peer drops it as malformed.
        assert_eq!(LossReport::decode(&[0xFF, 0x43, 0b01]), None);
        assert_eq!(ControlFrame::decode(&[0xFF, 0x43]), None);
        assert_eq!(ControlFrame::decode(&[0xFF, 0x43, 0b01, 0]), None);
    }

    #[test]
    fn rlc_v1_has_a_separate_exact_versioned_offer() {
        let offer = [0xff, 0x52, 1];
        assert_eq!(ControlFrame::RlcV1.encode(), offer);
        assert_eq!(ControlFrame::decode(&offer), Some(ControlFrame::RlcV1));
        assert_eq!(LossReport::decode(&offer), None);
        for invalid in [
            &offer[..2],
            &[0xff, 0x52, 0],
            &[0xff, 0x52, 2],
            &[0xff, 0x52, 1, 0],
        ] {
            assert_eq!(ControlFrame::decode(invalid), None);
        }
    }

    #[test]
    fn hybrid_is_distinct_from_rlnc_and_preserves_the_other_flags() {
        for flags in u8::MIN..=u8::MAX {
            let codec = match flags & 0x0c {
                4 => FecCodec::Rlnc,
                8 => FecCodec::Hybrid,
                _ => FecCodec::Rs,
            };
            let count = flags >> 4;
            let frame = ControlFrame::Capabilities {
                ratchet: flags & 1 != 0,
                seen: flags & 2 != 0,
                shards: (count != 0).then_some(count),
                codec,
            };
            assert_eq!(
                ControlFrame::decode(&[0xff, 0x43, flags]),
                Some(frame.clone())
            );
            let canonical = if flags & 12 == 12 { flags & !12 } else { flags };
            assert_eq!(frame.encode(), [0xff, 0x43, canonical]);
        }
    }

    /// The RLNC flag is bit 2 (#570): it round-trips beside the others, and a
    /// version that predates it still reads the ratchet, seen and shard bits.
    #[test]
    fn the_rlnc_flag_round_trips_and_older_versions_ignore_it() {
        for (ratchet, seen) in [(false, false), (true, false), (false, true), (true, true)] {
            for shards in [None, Some(1), Some(15)] {
                let frame = ControlFrame::Capabilities {
                    ratchet,
                    seen,
                    shards,
                    codec: FecCodec::Rlnc,
                };
                let encoded = frame.encode();
                assert_eq!(encoded[2] & CAP_RLNC, CAP_RLNC);
                assert_eq!(ControlFrame::decode(&encoded), Some(frame));
                let older = encoded[2] & !CAP_RLNC;
                let without = ControlFrame::Capabilities {
                    ratchet,
                    seen,
                    shards,
                    codec: FecCodec::Rs,
                };
                assert_eq!(without.encode()[2], older);
                assert_eq!(
                    (encoded[2] & CAP_RATCHET != 0, encoded[2] & CAP_SEEN != 0),
                    (ratchet, seen)
                );
            }
        }
        assert_eq!(
            ControlFrame::decode(&[0xFF, 0x43, 0b0000_0101]),
            Some(ControlFrame::Capabilities {
                ratchet: true,
                seen: false,
                shards: None,
                codec: FecCodec::Rlnc,
            })
        );
    }

    /// A version that knows `Capabilities` but not the shard count reads the
    /// ratchet and seen flags of one that says it, since it ignores flags it
    /// does not know: the shard count travels inside the three-byte frame.
    #[test]
    fn a_version_without_the_shard_count_still_reads_the_flags() {
        let older = |bytes: &[u8]| {
            (bytes.len() == 3 && bytes[0..2] == MAGIC_CAPABILITIES)
                .then(|| (bytes[2] & CAP_RATCHET != 0, bytes[2] & CAP_SEEN != 0))
        };
        for (ratchet, seen) in [(false, false), (true, false), (false, true), (true, true)] {
            for count in 1..=15 {
                let frame = ControlFrame::Capabilities {
                    ratchet,
                    seen,
                    shards: Some(count),
                    codec: FecCodec::Rs,
                };
                assert_eq!(older(&frame.encode()), Some((ratchet, seen)));
            }
        }
    }

    #[test]
    fn test_malformed_probe_handling() {
        // Empty slice
        assert_eq!(ControlFrame::decode(&[]), None);

        // Truncated probe (less than 6 bytes)
        assert_eq!(ControlFrame::decode(&[0xFF, 0x50, 0x00, 0x01]), None);

        // Probe whose payload length does not match target_symbol_size
        let mut bad_len_probe = vec![0xFF, 0x50, 0x00, 0x01, 0x05, 0x28]; // target 1320
        bad_len_probe.extend_from_slice(&[0u8; 100]); // only 106 bytes total
        assert_eq!(ControlFrame::decode(&bad_len_probe), None);

        // Probe ack with invalid length (!= 6)
        assert_eq!(
            ControlFrame::decode(&[0xFF, 0x41, 0x00, 0x01, 0x05, 0x00, 0x00]),
            None
        );
        assert_eq!(ControlFrame::decode(&[0xFF, 0x41, 0x00, 0x01, 0x05]), None);

        // Unknown magic header
        assert_eq!(
            ControlFrame::decode(&[0xFF, 0x99, 0x00, 0x01, 0x05, 0x00]),
            None
        );

        // Random garbage
        assert_eq!(ControlFrame::decode(&[0x12, 0x34, 0x56, 0x78]), None);
    }

    #[test]
    fn test_ladder_progression_to_converged() {
        let mut ctrl = PlpmtuController::new();
        assert_eq!(ctrl.current_symbol_size(), 1120);
        assert!(!ctrl.is_converged());
        assert_eq!(ctrl.candidate_symbol_size(), Some(1320));

        // Tier 1 (1320)
        let (id1, size1, pad1) = ctrl.on_tick(1000).expect("probe tier 1");
        assert_eq!(id1, 1);
        assert_eq!(size1, 1320);
        assert_eq!(pad1, 1325);

        // Early tick before interval elapses returns None
        assert_eq!(ctrl.on_tick(1500), None);

        // Invalid ack (mismatched ID or size) does not advance
        assert_eq!(ctrl.on_ack(999, 1320), None);
        assert_eq!(ctrl.on_ack(999, probe_len(1320)), None);
        assert_eq!(ctrl.on_ack(id1, 1436), None);
        assert_eq!(ctrl.current_symbol_size(), 1120);

        // Valid ack for Tier 1 confirms 1320 and promotes to Tier 2 (1436)
        assert_eq!(ctrl.on_ack(id1, 1320), Some(1320));
        assert_eq!(ctrl.current_symbol_size(), 1320);
        assert_eq!(ctrl.candidate_symbol_size(), Some(1436));
        assert!(!ctrl.is_converged());

        // Tier 2 (1436)
        let (id2, size2, pad2) = ctrl.on_tick(2000).expect("probe tier 2");
        assert_eq!(id2, 2);
        assert_eq!(size2, 1436);
        assert_eq!(pad2, 1441);

        assert_eq!(ctrl.on_ack(id2, 1436), Some(1436));
        assert_eq!(ctrl.current_symbol_size(), 1436);
        assert_eq!(ctrl.candidate_symbol_size(), Some(1530));
        assert!(!ctrl.is_converged());

        // Tier 3 (1530)
        let (id3, size3, pad3) = ctrl.on_tick(3000).expect("probe tier 3");
        assert_eq!(id3, 3);
        assert_eq!(size3, 1530);
        assert_eq!(pad3, 1535);

        // Valid ack for highest tier confirms 1530 and marks Converged
        assert_eq!(ctrl.on_ack(id3, 1530), Some(1530));
        assert_eq!(ctrl.current_symbol_size(), 1530);
        assert_eq!(ctrl.candidate_symbol_size(), None);
        assert!(ctrl.is_converged());

        // Once converged, further ticks and acks do nothing
        assert_eq!(ctrl.on_tick(4000), None);
        assert_eq!(ctrl.on_ack(id3, 1530), None);
    }

    #[test]
    fn idle_probes_finish_the_current_round_then_wait_for_new_data() {
        let mut ctrl = PlpmtuController::new();
        assert!(!ctrl.probe_pending(0));
        assert!(ctrl.probe_pending(1), "data arrived before the first tick");
        let (id, size, _) = ctrl.on_tick(1000).unwrap();
        assert!(ctrl.probe_pending(1), "a retry is still due");
        assert_eq!(ctrl.on_ack(id, size), Some(size));
        assert!(!ctrl.probe_pending(1000), "no data since the first probe");
        assert!(ctrl.probe_pending(1001));
    }

    #[test]
    fn local_ceiling_limits_retries_and_can_rise_to_jumbo() {
        let mut ctrl = PlpmtuController::new();
        ctrl.set_probe_ceiling(1408);
        assert!(!ctrl.at_local_ceiling());
        let (first, size, _) = ctrl.on_tick(1000).unwrap();
        assert_eq!(size, 1320);
        assert_eq!(ctrl.on_ack(first, probe_len(size)), Some(size));
        let (old, size, _) = ctrl.on_tick(2000).unwrap();
        assert_eq!(size, 1408);

        // Shrink while the old probe is outstanding. Its symbol size now
        // matches the new probe's encoded length, but the id must differ.
        ctrl.set_probe_ceiling(1397);
        assert_eq!(ctrl.on_ack(old, size), None);
        for now in [3000, 4000, 5000] {
            let (id, target, _) = ctrl.on_tick(now).unwrap();
            assert_ne!(id, old);
            assert_eq!(target, 1397);
        }
        assert_eq!(ctrl.on_tick(6000), None);
        assert!(ctrl.is_converged());
        assert!(
            !ctrl.at_local_ceiling(),
            "the path timed out below the limit"
        );
        assert!(!ctrl.probe_pending(6000 + REPROBE_INTERVAL_MS - 1));
        assert!(ctrl.probe_pending(6000 + REPROBE_INTERVAL_MS));
        let (id, target, _) = ctrl.on_tick(6000 + REPROBE_INTERVAL_MS).unwrap();
        assert_eq!(target, 1397);
        assert_eq!(ctrl.on_ack(id, probe_len(target)), Some(target));
        assert!(ctrl.is_converged());
        assert!(ctrl.at_local_ceiling());
        assert!(!ctrl.probe_pending(60_000));
        assert_eq!(ctrl.on_tick(60_000), None);

        ctrl.set_probe_ceiling(9000);
        for (now, expected) in [(61_000, 1436), (62_000, 1530)] {
            let (id, size, _) = ctrl.on_tick(now).unwrap();
            assert_eq!(size, expected);
            assert_eq!(ctrl.on_ack(id, probe_len(size)), Some(size));
        }
        assert!(ctrl.is_converged());
        ctrl.set_probe_ceiling(1530);
        assert!(!ctrl.at_local_ceiling(), "the ladder ends here anyway");
    }

    #[test]
    fn no_probe_is_possible_below_the_floor() {
        let mut ctrl = PlpmtuController::new();
        ctrl.set_probe_ceiling(1036);
        assert!(ctrl.is_converged());
        assert!(ctrl.at_local_ceiling());
        assert_eq!(ctrl.on_tick(1000), None);
        assert_eq!(ctrl.on_tick(30_000), None);
        ctrl.set_probe_ceiling(u16::MAX);
        assert_eq!(ctrl.candidate_symbol_size(), Some(1320));
    }

    #[test]
    fn test_max_attempts_timeout_drops_to_converged() {
        let mut ctrl = PlpmtuController::new();

        // Advance to Tier 1 first
        let (id1, _, _) = ctrl.on_tick(1000).unwrap();
        assert_eq!(ctrl.on_ack(id1, 1320), Some(1320));
        assert_eq!(ctrl.current_symbol_size(), 1320);

        // Attempt 1 for Tier 2
        let (id2_a, size2, _) = ctrl.on_tick(2000).expect("attempt 1");
        assert_eq!(id2_a, 2);
        assert_eq!(size2, 1436);

        // Attempt 2 for Tier 2
        let (id2_b, _, _) = ctrl.on_tick(3000).expect("attempt 2");
        assert_eq!(id2_b, 2);

        // Attempt 3 for Tier 2
        let (id2_c, _, _) = ctrl.on_tick(4000).expect("attempt 3");
        assert_eq!(id2_c, 2);

        // Attempt 4 times out (attempts > MAX_PROBE_ATTEMPTS = 3) -> converges at Tier 1 without promoting
        assert_eq!(ctrl.on_tick(5000), None);
        assert!(ctrl.is_converged());
        assert_eq!(ctrl.current_symbol_size(), 1320);
        assert_eq!(ctrl.candidate_symbol_size(), None);

        // Subsequent ticks remain Converged
        assert_eq!(ctrl.on_tick(6000), None);
    }

    #[test]
    fn test_blackhole_and_roam_resets_to_floor() {
        let mut ctrl = PlpmtuController::new();

        // Already at floor 1120: blackhole returns None
        assert_eq!(ctrl.on_blackhole(), None);
        assert_eq!(ctrl.current_symbol_size(), 1120);

        // Promote to Tier 2 (1436)
        let (id1, _, _) = ctrl.on_tick(1000).unwrap();
        ctrl.on_ack(id1, 1320);
        let (id2, _, _) = ctrl.on_tick(2000).unwrap();
        ctrl.on_ack(id2, 1436);
        assert_eq!(ctrl.current_symbol_size(), 1436);

        // Trigger blackhole: drops confirmed tier to 1120, restarts probing with backoff
        assert_eq!(ctrl.on_blackhole(), Some(1120));
        assert_eq!(ctrl.current_symbol_size(), 1120);
        assert!(!ctrl.is_converged());
        assert_eq!(ctrl.candidate_symbol_size(), Some(1320));
        assert_eq!(ctrl.probe_interval_ms(), 2000); // 1000 * 2^1

        // Blackhole while already at floor returns None
        assert_eq!(ctrl.on_blackhole(), None);

        // Verify backoff is observed during tick:
        // Last probe was at 2000, interval is 2000 => next probe due at >= 4000
        assert_eq!(ctrl.on_tick(3000), None);
        let (id_post_bh, size_post_bh, _) = ctrl.on_tick(4000).expect("probe after backoff");
        assert_eq!(size_post_bh, 1320);

        // Promoting clears backoff
        assert_eq!(ctrl.on_ack(id_post_bh, 1320), Some(1320));
        assert_eq!(ctrl.probe_interval_ms(), 1000);

        // Now test roaming / path reset
        assert_eq!(ctrl.reset_to_floor(), 1120);
        assert_eq!(ctrl.current_symbol_size(), 1120);
        assert_eq!(ctrl.candidate_symbol_size(), Some(1320));
        assert_eq!(ctrl.probe_interval_ms(), 1000);
        assert!(!ctrl.is_converged());
    }

    #[test]
    fn active_probe_id_tracks_probing_and_converged_states() {
        let mut ctrl = PlpmtuController::new();
        // Initially in Probing state with active_probe_id = 1
        assert_eq!(ctrl.active_probe_id(), Some(1));

        let (id1, _, _) = ctrl.on_tick(1000).expect("first probe");
        assert_eq!(id1, 1);
        assert_eq!(ctrl.active_probe_id(), Some(1));

        // Acking 1 transitions to next probe (id 2)
        assert_eq!(ctrl.on_ack(id1, 1320), Some(1320));
        assert_eq!(ctrl.active_probe_id(), Some(2));

        let (id2, _, _) = ctrl.on_tick(2000).expect("second probe");
        assert_eq!(id2, 2);
        assert_eq!(ctrl.on_ack(id2, 1436), Some(1436));
        assert_eq!(ctrl.active_probe_id(), Some(3));

        let (id3, _, _) = ctrl.on_tick(3000).expect("third probe");
        assert_eq!(id3, 3);
        assert_eq!(ctrl.on_ack(id3, 1530), Some(1530));
        assert!(ctrl.is_converged());
        assert_eq!(ctrl.active_probe_id(), None);
    }

    #[test]
    fn test_periodic_reprobe_unfreezes_converged_state_rfc8899() {
        let mut ctrl = PlpmtuController::new();

        // Fail 3 attempts on Tier 1 (1320), causing controller to converge at Tier 0 (1120)
        let _ = ctrl.on_tick(1000).expect("attempt 1");
        let _ = ctrl.on_tick(2000).expect("attempt 2");
        let _ = ctrl.on_tick(3000).expect("attempt 3");
        assert_eq!(ctrl.on_tick(4000), None); // timeout triggers Converged
        assert!(ctrl.is_converged());
        assert_eq!(ctrl.current_symbol_size(), 1120);

        // Before 15 seconds (REPROBE_INTERVAL_MS = 15_000): stays Converged
        assert_eq!(ctrl.on_tick(5000), None);
        assert_eq!(ctrl.on_tick(18_999), None); // 18_999 - 4000 = 14_999 < 15_000
        assert!(ctrl.is_converged());

        // At exactly 15 seconds elapsed (4000 + 15_000 = 19_000): unfreezes and emits re-probe for Tier 1 (1320)
        let (reprobe_id, target_size, pad_len) = ctrl
            .on_tick(19_000)
            .expect("re-probe must fire after 15s interval");
        assert_eq!(target_size, 1320);
        assert_eq!(pad_len, 1325);
        assert!(!ctrl.is_converged());
        assert_eq!(ctrl.candidate_symbol_size(), Some(1320));

        // When re-probe is ACKed, promotes to 1320!
        assert_eq!(ctrl.on_ack(reprobe_id, 1320), Some(1320));
        assert_eq!(ctrl.current_symbol_size(), 1320);

        // Advance and ACK tier 2 (1436)
        let (p2_id, p2_size, _) = ctrl.on_tick(20_000).expect("probe tier 2");
        assert_eq!(p2_size, 1436);
        assert_eq!(ctrl.on_ack(p2_id, 1436), Some(1436));
        assert_eq!(ctrl.current_symbol_size(), 1436);

        // Advance and ACK maximum tier 3 (1530)
        let (p3_id, p3_size, _) = ctrl.on_tick(21_000).expect("probe tier 3");
        assert_eq!(p3_size, 1530);
        assert_eq!(ctrl.on_ack(p3_id, 1530), Some(1530));
        assert!(ctrl.is_converged());
        assert_eq!(ctrl.current_symbol_size(), 1530);

        // When converged at maximum ladder tier, periodic re-probe must not trigger
        assert_eq!(ctrl.on_tick(50_000), None);
        assert_eq!(ctrl.on_tick(50_000 + REPROBE_INTERVAL_MS + 1), None);
        assert!(ctrl.is_converged());
        assert_eq!(ctrl.current_symbol_size(), 1530);
    }
}
