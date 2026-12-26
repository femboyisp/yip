//! BERT negotiation messages, carried sealed in `EncryptedControl` frames
//! with inner type [`crate::control_codec::INNER_TYPE_BERT`] (#557).
//!
//! The initiator (I) sends the test stream; the responder (R) receives it.
//!
//! ```text
//! I -> R  Request  {id, params}          resent every second, three times
//! R -> I  Accept   {id, port, params}    params clamped to R's limits; or
//! R -> I  Refuse   {id, reason}          not allowed, busy, cooling down, ...
//! I -> R  (probe packets on the test port)
//! R -> I  ProbeSeen {id, nonce}          I starts the stream after this
//! R -> I  Progress {id, received}        every second while the test runs
//! I -> R  Finish   {id, sent, elapsed_ms, send_errors}  resent every second until the report
//! R -> I  Report   {id, report}
//! either  Abort    {id, reason}
//! ```
//!
//! Every message names the test, and a peer answers a repeated message
//! with the same answer, so any of them can be lost and resent. A peer that
//! predates BERT drops the unknown inner type, and the initiator gives up
//! after its retries.

use serde::{Deserialize, Serialize};
use yip_proto::bert::{BertParams, BertReport};

/// The longest message accepted (a report is well under 2 KiB).
pub const MAX_MSG_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum BertMsg {
    Request {
        id: u64,
        params: BertParams,
    },
    Accept {
        id: u64,
        port: u16,
        params: BertParams,
    },
    Refuse {
        id: u64,
        reason: String,
    },
    ProbeSeen {
        id: u64,
        nonce: u64,
    },
    Progress {
        id: u64,
        /// Test packets that arrived so far, damaged ones included (only
        /// whether it grows matters).
        received: u64,
    },
    Finish {
        id: u64,
        sent: u64,
        /// The sender's first-to-last packet time and refused sends.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        send_errors: Option<u64>,
    },
    Report {
        id: u64,
        report: Box<BertReport>,
    },
    Abort {
        id: u64,
        reason: String,
    },
}

impl BertMsg {
    pub fn id(&self) -> u64 {
        match self {
            Self::Request { id, .. }
            | Self::Accept { id, .. }
            | Self::Refuse { id, .. }
            | Self::ProbeSeen { id, .. }
            | Self::Progress { id, .. }
            | Self::Finish { id, .. }
            | Self::Report { id, .. }
            | Self::Abort { id, .. } => *id,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// `None` for anything oversized or malformed.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() > MAX_MSG_LEN {
            return None;
        }
        serde_json::from_slice(b).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_proto::bert::{BertPattern, BertTransport};

    #[test]
    fn messages_round_trip_and_junk_is_refused() {
        let params = BertParams {
            pattern: BertPattern::Prbs23,
            transport: BertTransport::ZeroChecksum,
            rate_kbps: 1000,
            duration_ms: 3000,
            payload_len: 1200,
        };
        for m in [
            BertMsg::Request { id: 1, params },
            BertMsg::Accept {
                id: 2,
                port: 40000,
                params,
            },
            BertMsg::Refuse {
                id: 3,
                reason: "no".into(),
            },
            BertMsg::ProbeSeen { id: 4, nonce: 9 },
            BertMsg::Progress { id: 5, received: 8 },
            BertMsg::Finish {
                id: 6,
                sent: 7,
                elapsed_ms: Some(8),
                send_errors: Some(0),
            },
            BertMsg::Abort {
                id: 7,
                reason: "x".into(),
            },
        ] {
            let b = m.encode();
            assert_eq!(BertMsg::decode(&b), Some(m.clone()));
        }
        assert_eq!(BertMsg::decode(b"{\"t\":\"nope\",\"id\":1}"), None);
        assert_eq!(BertMsg::decode(&[b' '; MAX_MSG_LEN + 1]), None);
        assert_eq!(BertMsg::decode(&[b' '; MAX_MSG_LEN + 2]), None);
        let mut exact = BertMsg::Abort {
            id: 1,
            reason: "x".into(),
        }
        .encode();
        exact.resize(MAX_MSG_LEN, b' ');
        assert!(matches!(
            BertMsg::decode(&exact),
            Some(BertMsg::Abort { id: 1, .. })
        ));
    }
}
