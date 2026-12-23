//! Bit error rate tests (#557): the `PeerManager` side. The test itself
//! lives in [`crate::bert`]; this carries its messages over each peer's
//! encrypted control channel and tells it which sessions are direct.
use super::gossip::seal_control;
use super::*;
use crate::bert::msg::BertMsg;
use yip_proto::bert::{BertParams, BertStatus};

impl PeerManager {
    /// This node's BERT limits (config `bert_allow`, `bert_max_*`).
    pub fn set_bert_policy(&mut self, policy: crate::bert::BertPolicy) {
        let now_ms = self.last_tick_ms;
        self.bert.set_policy(policy, now_ms);
    }

    /// yipd's `listen` address: test sockets bind to its IP when specific.
    pub fn set_bert_bind(&mut self, listen: SocketAddr) {
        self.bert.set_bind(listen);
    }

    /// Stop test `id`, or the one running, as sender or receiver.
    pub fn bert_stop(&mut self, id: Option<&str>) -> Result<String, String> {
        if self.num_shards > 1 && self.shard_id != 0 {
            return Err("bit error rate tests run on shard 0".into());
        }
        let now_ms = self.last_tick_ms;
        self.bert.stop(id, now_ms)
    }

    pub fn bert_policy(&self) -> crate::bert::BertPolicy {
        self.bert.policy()
    }

    /// Peer `idx`'s committed endpoint while its session is established and
    /// reached directly (not through a relay).
    fn bert_direct_endpoint(&self, idx: usize) -> Option<SocketAddr> {
        let p = self.peers.get(idx)?;
        if p.relay || !matches!(p.state, PeerSessionState::Established(_)) {
            return None;
        }
        p.endpoint
    }

    /// Start a test towards `target` (key, mesh address or alias).
    pub fn bert_start(&mut self, target: &str, params: BertParams) -> Result<BertStatus, String> {
        if self.num_shards > 1 && self.shard_id != 0 {
            return Err("bit error rate tests run on shard 0".into());
        }
        if target.trim().is_empty() {
            return Err("name the peer to test".into());
        }
        let idx = self
            .find_peer_index_by_id(target)
            .ok_or_else(|| format!("peer '{target}' not found"))?;
        let p = &self.peers[idx];
        if !matches!(p.state, PeerSessionState::Established(_)) {
            return Err(format!("no established session with peer '{target}'"));
        }
        let endpoint = self.bert_direct_endpoint(idx).ok_or_else(|| {
            format!("peer '{target}' is reached through a relay; a test needs a direct path")
        })?;
        let pubkey = p.pubkey;
        let now_ms = self.last_tick_ms;
        let status = self.bert.start(pubkey, endpoint, params, now_ms)?;
        Ok(status)
    }

    /// Test `id`, or the latest.
    pub fn bert_status(&self, id: Option<&str>) -> Option<BertStatus> {
        self.bert.status(id)
    }

    /// An authenticated BERT frame from peer `idx`.
    pub(super) fn on_bert_frame(&mut self, idx: usize, payload: &[u8], now_ms: u64) {
        let Some(m) = BertMsg::decode(payload) else {
            return;
        };
        let pubkey = self.peers[idx].pubkey;
        let direct = self.bert_direct_endpoint(idx);
        self.bert.on_msg(pubkey, direct, m, now_ms);
    }

    /// Advance the tests and send their messages (shard 0, from `tick`).
    pub(super) fn tick_bert(&mut self, now_ms: u64) {
        // `endpoint_of` borrows `peers` and `by_node` alone, `bert` mutably.
        let peers = &self.peers;
        let by_node = &self.by_node;
        let endpoint_of = |pk: &[u8; 32]| -> Option<SocketAddr> {
            let idx = by_node
                .get(&node_id(pk))
                .copied()
                .filter(|&i| peers.get(i).is_some_and(|p| p.pubkey == *pk))?;
            let p = &peers[idx];
            if p.relay || !matches!(p.state, PeerSessionState::Established(_)) {
                return None;
            }
            p.endpoint
        };
        self.bert.tick(now_ms, endpoint_of);
        let out = self.bert.take_outbox();
        if out.is_empty() {
            return;
        }
        let bucket = self.control_bucket();
        for (pk, m) in out {
            let Some(idx) = self.index_of_pubkey(&pk) else {
                continue;
            };
            // Only to a direct, established session: never relayed.
            let Some(dst) = self.bert_direct_endpoint(idx) else {
                continue;
            };
            let raw = m.encode();
            let Some(est) = self.peers[idx].state.as_established_mut() else {
                continue;
            };
            let Some(bytes) =
                seal_control(est, crate::control_codec::INNER_TYPE_BERT, &raw, bucket)
            else {
                continue;
            };
            self.tick_egress.push(EgressDatagram {
                fate: 0,
                dst,
                bytes,
                df_clear: true,
            });
        }
    }
}
