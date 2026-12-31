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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::bert::BertPolicy;
    use yip_proto::bert::{BertPattern, BertTransport};

    fn test_params() -> BertParams {
        BertParams {
            pattern: BertPattern::Prbs15,
            transport: BertTransport::ZeroChecksum,
            rate_kbps: 1_000,
            duration_ms: 1_000,
            payload_len: 1200,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_manager_bert_policy_bind_shard_guards_and_direct_endpoint() {
        let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
        let ep: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let peer_hex: String = peer_kp.public.iter().map(|b| format!("{b:02x}")).collect();

        // Policy round-trip
        let pol = BertPolicy {
            allow: true,
            max_rate_kbps: 5_000,
            max_duration_secs: 10,
        };
        pm.set_bert_policy(pol);
        assert_eq!(pm.bert_policy(), pol);
        let bind_ep: SocketAddr = "127.0.0.1:41235".parse().unwrap();
        pm.set_bert_bind(bind_ep);
        assert_eq!(pm.bert.bind_addr(), Some(bind_ep));

        // Shard guards on bert_start and bert_stop (num_shards > 1 && shard_id != 0)
        pm.num_shards = 2;
        pm.set_shard_id(1);
        assert!(pm
            .bert_start(&peer_hex, test_params())
            .unwrap_err()
            .contains("shard 0"));
        assert!(pm.bert_stop(None).unwrap_err().contains("shard 0"));
        pm.set_shard_id(0);
        // On (num_shards=2, shard_id=0), shard guard allows through (errors on "no bit error rate test", not "shard 0")
        assert!(pm
            .bert_stop(None)
            .unwrap_err()
            .contains("no bit error rate"));
        // On (num_shards=1, shard_id=1), `num_shards > 1` is false (kills `>` -> `>=` on bert_start/bert_stop).
        pm.num_shards = 1;
        pm.set_shard_id(1);
        assert!(pm
            .bert_stop(None)
            .unwrap_err()
            .contains("no bit error rate"));
        assert!(pm
            .bert_start("", test_params())
            .unwrap_err()
            .contains("name the peer"));
        pm.set_shard_id(0);

        // Relayed peer -> bert_direct_endpoint is None, bert_start refused
        pm.peers[0].relay = true;
        pm.peers[0].endpoint = Some(ep);
        assert_eq!(pm.bert_direct_endpoint(0), None);
        assert!(pm.bert_start(&peer_hex, test_params()).is_err());

        // Direct, established peer -> bert_direct_endpoint is Some(ep)
        pm.peers[0].relay = false;
        assert_eq!(pm.bert_direct_endpoint(0), Some(ep));

        // Idle peer -> bert_direct_endpoint is None, bert_start refused
        let saved = std::mem::replace(&mut pm.peers[0].state, PeerSessionState::Idle);
        assert_eq!(pm.bert_direct_endpoint(0), None);
        assert!(pm.bert_start(&peer_hex, test_params()).is_err());
        pm.peers[0].state = saved;

        // Start a test on multi-shard shard 0 (kills num_shards > 1 && shard_id != 0 mutants)
        pm.num_shards = 2;
        pm.set_shard_id(0);
        let st = pm.bert_start(&peer_hex, test_params()).expect("start ok");
        assert!(pm.bert_status(Some(&st.id)).is_some());
        pm.tick_egress.clear();
        pm.tick_bert(200);
        assert!(!pm.tick_egress.is_empty(), "tick_bert must emit Request");
        assert_eq!(pm.tick_egress[0].dst, ep);
        assert_ne!(
            pm.bert_status(Some(&st.id)).unwrap().phase,
            yip_proto::bert::BertPhase::Failed,
            "direct established peer must stay active on tick_bert"
        );

        // Reject Accept with duration_ms == 0 (kills duration_ms > 0 -> >=)
        let mut zero_dur = test_params();
        zero_dur.duration_ms = 0;
        let bad_accept = BertMsg::Accept {
            id: u64::from_str_radix(&st.id, 16).unwrap(),
            port: 40000,
            params: zero_dur,
        }
        .encode();
        pm.on_bert_frame(0, &bad_accept, 250);
        let after = pm.bert_status(Some(&st.id)).unwrap();
        assert_eq!(after.phase, yip_proto::bert::BertPhase::Failed);

        // Start a second test; moving peer to relay fails it via tick_bert's endpoint_of
        // (kills tick_bert endpoint_of ==/||/! mutants).
        let st2 = pm.bert_start(&peer_hex, test_params()).expect("start2 ok");
        pm.peers[0].relay = true;
        pm.tick_bert(300);
        assert_eq!(
            pm.bert_status(Some(&st2.id)).unwrap().phase,
            yip_proto::bert::BertPhase::Failed
        );
        pm.peers[0].relay = false;

        // Start a third test and stop it via bert_stop on (num_shards=2, shard_id=0)
        let st3 = pm.bert_start(&peer_hex, test_params()).expect("start3 ok");
        assert!(pm.bert_stop(Some(&st3.id)).is_ok());

        // Inbound INNER_TYPE_BERT frame through process_encrypted_control reaches on_bert_frame
        // (kills delete match arm INNER_TYPE_BERT in gossip.rs).
        let (mut pm_a, mut pm_b, _ep_b) = established_pair_for_roaming();
        pm_a.set_bert_policy(pol);
        pm_b.set_bert_policy(pol);
        let _ = pm_a.bert.take_outbox();
        let _ = pm_b.bert.take_outbox();
        let req_payload = BertMsg::Request {
            id: 0xfeed_beef,
            params: test_params(),
        }
        .encode();
        let framed = {
            let est = pm_a.peers[0].state.as_established_mut().unwrap();
            seal_control(est, crate::control_codec::INNER_TYPE_BERT, &req_payload, 0).expect("seal")
        };
        let _ = pm_b.process_encrypted_control(0, &framed, 400, false);
        assert!(
            !pm_b.bert.take_outbox().is_empty(),
            "INNER_TYPE_BERT must dispatch to bert manager and emit Accept"
        );
    }
}
