//! Bit error rate test (BERT) types shared by `yipd` and `yipctl` (#557).
//!
//! A BERT measures the underlay path to one peer, below the tunnel: the AEAD
//! turns every damaged tunnel packet into an erasure, so bit errors can only
//! be counted on test packets that bypass it. The initiator sends a PRBS
//! test stream to the peer on a separate socket; the peer counts bit errors
//! and losses and returns a [`BertReport`] over the authenticated control
//! channel.

use serde::{Deserialize, Serialize};

/// An ITU-T O.150 pseudo-random binary sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BertPattern {
    /// 2^7-1, `x^7 + x^6 + 1`, not inverted.
    Prbs7,
    /// 2^15-1, `x^15 + x^14 + 1`, inverted (O.150 5.3).
    Prbs15,
    /// 2^23-1, `x^23 + x^18 + 1`, inverted (O.150 5.6).
    Prbs23,
    /// 2^31-1, `x^31 + x^28 + 1`, inverted (O.150 5.8).
    #[default]
    Prbs31,
}

impl BertPattern {
    /// Every pattern, shortest first.
    pub const ALL: [Self; 4] = [Self::Prbs7, Self::Prbs15, Self::Prbs23, Self::Prbs31];

    /// The name the CLI and config use (`prbs31`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Prbs7 => "prbs7",
            Self::Prbs15 => "prbs15",
            Self::Prbs23 => "prbs23",
            Self::Prbs31 => "prbs31",
        }
    }

    /// Parse `prbs31`, `PRBS-31` or `31`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        let digits = s
            .strip_prefix("prbs")
            .map(|r| r.trim_start_matches('-'))
            .unwrap_or(&s);
        match digits {
            "7" => Some(Self::Prbs7),
            "15" => Some(Self::Prbs15),
            "23" => Some(Self::Prbs23),
            "31" => Some(Self::Prbs31),
            _ => None,
        }
    }
}

/// How the test packets get past the receiver's UDP checksum check, so a
/// damaged payload still reaches the checker instead of being dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BertTransport {
    /// UDP with a zero checksum: `SO_NO_CHECK` on IPv4; on IPv6 (RFC 6936)
    /// `UDP_NO_CHECK6_TX` at the sender and `UDP_NO_CHECK6_RX` at the
    /// receiver. Crosses NATs that leave a zero checksum alone.
    #[default]
    #[serde(rename = "udp0")]
    ZeroChecksum,
    /// UDP-Lite (RFC 3828, IP protocol 136) with checksum coverage of the UDP
    /// and test headers only. Linux and FreeBSD only, and NATs and
    /// firewalls rarely pass protocol 136. Linux has marked it deprecated.
    #[serde(rename = "udplite")]
    UdpLite,
}

impl BertTransport {
    /// The name the CLI uses.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroChecksum => "udp0",
            Self::UdpLite => "udplite",
        }
    }

    /// Parse `udp0` / `zero-checksum` or `udplite` / `udp-lite`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp0" | "udp" | "zero-checksum" | "zero_checksum" => Some(Self::ZeroChecksum),
            "udplite" | "udp-lite" | "udp_lite" => Some(Self::UdpLite),
            _ => None,
        }
    }
}

/// The parameters of one test, as asked for and as the peer accepted them
/// (each end clamps them to its own limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BertParams {
    pub pattern: BertPattern,
    pub transport: BertTransport,
    /// Test payload bit rate (UDP payload, headers excluded), kbit/s.
    pub rate_kbps: u32,
    /// How long the sender transmits, ms.
    pub duration_ms: u64,
    /// UDP payload bytes per test packet, test header included.
    pub payload_len: u16,
}

/// Packets by the number of bit errors in their payload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BertErrorHistogram {
    /// Exactly one errored bit.
    pub one: u64,
    /// 2 to 7 errored bits.
    pub two_to_seven: u64,
    /// 8 to 63 errored bits.
    pub eight_to_63: u64,
    /// 64 or more errored bits.
    pub sixty_four_plus: u64,
}

/// A NIC's receive error counters over the test, read on the receiver from
/// `/sys/class/net/<iface>/statistics` (Linux). Frames the NIC drops for a
/// bad FCS never reach the BERT, so they are shown beside its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BertNicDelta {
    pub iface: String,
    pub rx_crc_errors: u64,
    pub rx_frame_errors: u64,
}

/// What the receiver measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BertReport {
    pub params: BertParams,
    /// Packets the sender says it sent; `None` if its final count never
    /// arrived (then `packets_lost` is a lower bound from the highest seq).
    pub packets_sent: Option<u64>,
    /// Distinct test packets whose header was readable.
    pub packets_received: u64,
    /// Sent but never received (header-errored packets not counted here).
    pub packets_lost: u64,
    /// Received with at least one bit error in the tested bits.
    pub packets_errored: u64,
    /// Received with both header copies damaged: errored, but neither
    /// attributable to a seq nor counted in `bits_tested`, so the BER and
    /// its bounds leave them out.
    pub packets_header_errored: u64,
    /// Received again after a copy with the same seq.
    pub packets_duplicate: u64,
    /// Received after a packet with a higher seq.
    pub packets_reordered: u64,
    /// Bits compared: the whole UDP payload with `udp0` (a damaged header
    /// copy shows as the bits in which the copies differ), the PRBS payload
    /// only with `udplite` (the kernel drops a packet whose covered header
    /// is damaged, so that shows as loss).
    pub bits_tested: u64,
    pub bit_errors: u64,
    /// `bit_errors / bits_tested` (0 with nothing tested).
    pub ber: f64,
    /// One-sided 95% Poisson lower bound on the BER (0 with no errors).
    pub ber_lower_95: f64,
    /// One-sided 95% Poisson upper bound on the BER; about `3 / bits_tested`
    /// with no errors.
    pub ber_upper_95: f64,
    pub errors_per_packet: BertErrorHistogram,
    /// One-second intervals of the sender's schedule the test covered.
    pub seconds: u64,
    /// Seconds with at least one errored or lost packet (G.826 ES).
    pub errored_seconds: u64,
    /// Seconds with at least 30% errored or lost packets (G.826 SES).
    pub severely_errored_seconds: u64,
    /// Runs of consecutive errored bits.
    pub bursts: u64,
    /// The longest run of consecutive errored bits.
    pub max_burst_bits: u64,
    /// Interface-wide receive error counters on the receiver that changed
    /// during the test: drops of any traffic on that interface, not only
    /// the test's.
    #[serde(default)]
    pub nic: Vec<BertNicDelta>,
    /// Whether the receiver could read NIC counters at all (`nic` empty and
    /// this true: no change; false: not available).
    #[serde(default)]
    pub nic_counters_read: bool,
    /// How long the sender took from its first to its last packet.
    #[serde(default)]
    pub sender_elapsed_ms: Option<u64>,
    /// Packets the sender's socket refused (a full buffer, no route): not
    /// in `packets_sent`, so not counted as path loss.
    #[serde(default)]
    pub packets_send_errors: Option<u64>,
}

/// Where a test is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BertPhase {
    /// Asking the peer, or checking the test port is reachable.
    Negotiating,
    /// Sending the test stream.
    Running,
    /// Sent; waiting for the peer's report.
    Collecting,
    Done,
    Failed,
}

/// One test as `bert_status` shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BertStatus {
    /// The test's id (16 hex digits).
    pub id: String,
    /// The peer's public key (hex).
    pub peer: String,
    pub phase: BertPhase,
    /// The accepted parameters once the peer answered, else those asked for.
    pub params: BertParams,
    /// Packets sent so far.
    pub packets_sent: u64,
    /// Why the test failed or was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<BertReport>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_transports_parse_their_spellings() {
        for p in BertPattern::ALL {
            assert_eq!(BertPattern::parse(p.name()), Some(p));
        }
        assert_eq!(BertPattern::parse("PRBS-23"), Some(BertPattern::Prbs23));
        assert_eq!(BertPattern::parse("15"), Some(BertPattern::Prbs15));
        assert_eq!(BertPattern::parse("prbs9"), None);
        assert_eq!(
            BertTransport::parse("udp-lite"),
            Some(BertTransport::UdpLite)
        );
        assert_eq!(
            BertTransport::parse("udp0"),
            Some(BertTransport::ZeroChecksum)
        );
        assert_eq!(BertTransport::ZeroChecksum.name(), "udp0");
        assert_eq!(BertTransport::UdpLite.name(), "udplite");
        assert_eq!(BertTransport::parse("tcp"), None);
    }

    #[test]
    fn params_use_the_cli_names_on_the_wire() {
        let p = BertParams {
            pattern: BertPattern::Prbs15,
            transport: BertTransport::UdpLite,
            rate_kbps: 1000,
            duration_ms: 5000,
            payload_len: 1200,
        };
        let j = serde_json::to_string(&p).unwrap();
        assert!(j.contains("\"prbs15\"") && j.contains("\"udplite\""), "{j}");
        assert_eq!(serde_json::from_str::<BertParams>(&j).unwrap(), p);
    }
}
