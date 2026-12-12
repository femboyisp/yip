//! Ephemeral in-memory presence, per-mesh revision broadcast, and `YipSig`
//! replay protection (#370).
//!
//! Heartbeats and presence live strictly in RAM so 1,000+ nodes heartbeating
//! never touch SQLite.

use std::collections::HashMap;
use std::sync::RwLock;

use tokio::sync::broadcast;

/// How long a node is considered online after its last heartbeat.
pub const PRESENCE_TTL_SECS: u64 = 90;

/// Maximum entries kept in the in-memory `YipSig` nonce replay cache before
/// pruning expired nonces.
/// Longest request nonce accepted.
pub const MAX_NONCE_LEN: usize = 64;
const MAX_REPLAY_ENTRIES: usize = 65_536;

/// Live ephemeral state for a single node.
#[derive(Clone, Debug)]
pub struct NodePresence {
    pub last_seen_unix: u64,
    pub endpoint: Option<String>,
}

/// Event broadcast to active `/sync` subscribers on a mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshEvent {
    /// A durable SQLite mutation bumped the mesh revision to `rev`.
    Revision(u64),
    /// A node's ephemeral observed UDP endpoint changed via heartbeat.
    PresenceEndpoint { node_id: String },
}

/// Shared in-memory hub for presence, per-mesh revision notifications, and
/// `YipSig` request replay protection.
pub struct PresenceHub {
    /// `mesh_id -> (node_id -> NodePresence)`
    presence: RwLock<HashMap<String, HashMap<String, NodePresence>>>,
    /// `mesh_id -> broadcast::Sender<MeshEvent>`
    notifiers: RwLock<HashMap<String, broadcast::Sender<MeshEvent>>>,
    /// `(node_id, nonce_hex) -> unix_secs` for replay detection within `CTRL_AUTH_SKEW_SECS`.
    seen_nonces: RwLock<HashMap<(String, String), u64>>,
}

impl Default for PresenceHub {
    fn default() -> Self {
        Self::new()
    }
}

impl PresenceHub {
    pub fn new() -> Self {
        Self {
            presence: RwLock::new(HashMap::new()),
            notifiers: RwLock::new(HashMap::new()),
            seen_nonces: RwLock::new(HashMap::new()),
        }
    }

    /// Subscribes to revision / presence notifications for `mesh_id`.
    pub fn subscribe(&self, mesh_id: &str) -> broadcast::Receiver<MeshEvent> {
        {
            let map = self.notifiers.read().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = map.get(mesh_id) {
                return tx.subscribe();
            }
        }
        let mut map = self.notifiers.write().unwrap_or_else(|e| e.into_inner());
        let tx = map
            .entry(mesh_id.to_string())
            .or_insert_with(|| broadcast::channel(1024).0);
        tx.subscribe()
    }

    /// Notifies all active sync subscribers on `mesh_id` that `rev` was committed.
    pub fn notify_revision(&self, mesh_id: &str, rev: u64) {
        let map = self.notifiers.read().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(mesh_id) {
            let _ = tx.send(MeshEvent::Revision(rev));
        }
    }

    /// Notifies all active sync subscribers on `mesh_id` that `node_id`'s
    /// ephemeral endpoint changed.
    pub fn notify_presence_endpoint(&self, mesh_id: &str, node_id: String) {
        let map = self.notifiers.read().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(mesh_id) {
            let _ = tx.send(MeshEvent::PresenceEndpoint { node_id });
        }
    }

    /// Records a heartbeat in memory; returns `true` if the node's observed
    /// endpoint changed.
    pub fn record_heartbeat(
        &self,
        mesh_id: &str,
        node_id: &str,
        endpoint: Option<String>,
        now_unix: u64,
    ) -> bool {
        let mut map = self.presence.write().unwrap_or_else(|e| e.into_inner());
        let mesh_map = map.entry(mesh_id.to_string()).or_default();
        let changed = match mesh_map.get_mut(node_id) {
            Some(entry) => {
                entry.last_seen_unix = now_unix;
                if endpoint.is_some() && entry.endpoint != endpoint {
                    entry.endpoint = endpoint;
                    true
                } else {
                    false
                }
            }
            None => {
                let has_ep = endpoint.is_some();
                mesh_map.insert(
                    node_id.to_string(),
                    NodePresence {
                        last_seen_unix: now_unix,
                        endpoint,
                    },
                );
                has_ep
            }
        };
        changed
    }

    /// Returns `(online, latest_endpoint)` for `(mesh_id, node_id)` at `now_unix`.
    pub fn get_presence(
        &self,
        mesh_id: &str,
        node_id: &str,
        now_unix: u64,
    ) -> (bool, Option<String>) {
        let map = self.presence.read().unwrap_or_else(|e| e.into_inner());
        match map.get(mesh_id).and_then(|m| m.get(node_id)) {
            Some(p) => {
                let online = now_unix.saturating_sub(p.last_seen_unix) <= PRESENCE_TTL_SECS;
                (online, p.endpoint.clone())
            }
            None => (false, None),
        }
    }

    /// Removes ephemeral presence when a node is deleted.
    pub fn remove_node(&self, mesh_id: &str, node_id: &str) {
        let mut map = self.presence.write().unwrap_or_else(|e| e.into_inner());
        if let Some(mesh_map) = map.get_mut(mesh_id) {
            mesh_map.remove(node_id);
        }
    }

    /// Checks and records `(node_id, nonce_hex)` for `YipSig` replay protection.
    /// Returns `Ok(())` if fresh, `Err` if replayed.
    pub fn check_and_record_nonce(
        &self,
        node_id: &str,
        nonce_hex: &str,
        now_unix: u64,
        skew_secs: u64,
    ) -> Result<(), &'static str> {
        if nonce_hex.is_empty()
            || nonce_hex.len() > MAX_NONCE_LEN
            || !nonce_hex.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("request nonce must be 1-64 printable characters");
        }
        let mut map = self.seen_nonces.write().unwrap_or_else(|e| e.into_inner());
        let cutoff = now_unix.saturating_sub(skew_secs);
        if map.len() >= MAX_REPLAY_ENTRIES {
            map.retain(|_, ts| *ts >= cutoff);
            if map.len() >= MAX_REPLAY_ENTRIES {
                return Err("nonce replay cache saturated");
            }
        }
        let key = (node_id.to_string(), nonce_hex.to_string());
        if let Some(&prev_ts) = map.get(&key) {
            if prev_ts >= cutoff {
                return Err("replayed request nonce");
            }
        }
        map.insert(key, now_unix);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_are_bounded() {
        let hub = PresenceHub::new();
        let max = "a".repeat(MAX_NONCE_LEN);
        assert!(hub.check_and_record_nonce("n", &max, 100, 300).is_ok());
        let long = "a".repeat(MAX_NONCE_LEN + 1);
        assert!(hub.check_and_record_nonce("n", &long, 100, 300).is_err());
        assert!(hub.check_and_record_nonce("n", "", 100, 300).is_err());
        assert!(hub.check_and_record_nonce("n", "a b", 100, 300).is_err());
        assert!(hub.check_and_record_nonce("n", "n-1", 100, 300).is_ok());
        assert!(
            hub.check_and_record_nonce("n", "n-1", 101, 300).is_err(),
            "replay"
        );
    }

    #[test]
    fn presence_tracks_online_and_endpoint_changes() {
        let hub = PresenceHub::new();
        assert_eq!(hub.get_presence("m1", "n1", 100), (false, None));
        assert!(hub.record_heartbeat("m1", "n1", Some("1.2.3.4:443".into()), 100));
        assert!(!hub.record_heartbeat("m1", "n1", Some("1.2.3.4:443".into()), 110));
        assert_eq!(
            hub.get_presence("m1", "n1", 150),
            (true, Some("1.2.3.4:443".into()))
        );
        assert_eq!(
            hub.get_presence("m1", "n1", 110 + PRESENCE_TTL_SECS + 1),
            (false, Some("1.2.3.4:443".into()))
        );
        hub.remove_node("m1", "n1");
        assert_eq!(hub.get_presence("m1", "n1", 150), (false, None));
    }

    #[test]
    fn nonce_replay_cache_rejects_duplicate_within_window() {
        let hub = PresenceHub::new();
        assert!(hub.check_and_record_nonce("n1", "abc", 1_000, 300).is_ok());
        assert!(hub.check_and_record_nonce("n1", "abc", 1_100, 300).is_err());
        assert!(hub.check_and_record_nonce("n1", "abc", 1_301, 300).is_ok());
    }
}
