//! Per-relay manifest revision notifications (#386).
//!
//! Store ops that bump a relay's `manifest_rev` call [`RelayHub::notify`]
//! after their transaction commits; a relay's long-poll waits on
//! [`RelayHub::subscribe`].

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::sync::watch;

/// Latest manifest revision per relay, observable by long-polling relays.
#[derive(Default)]
pub struct RelayHub {
    senders: Mutex<HashMap<String, watch::Sender<u64>>>,
}

impl RelayHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn sender(&self, relay_id: &str) -> watch::Sender<u64> {
        let mut map = self.senders.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(relay_id.to_string())
            .or_insert_with(|| watch::channel(0).0)
            .clone()
    }

    /// Record that `relay_id`'s manifest is now at `rev`. The stored value
    /// never goes down, and is kept even when nobody is subscribed yet.
    pub fn notify(&self, relay_id: &str, rev: u64) {
        self.sender(relay_id).send_if_modified(|cur| {
            if rev > *cur {
                *cur = rev;
                true
            } else {
                false
            }
        });
    }

    /// Watch `relay_id`'s manifest revision.
    pub fn subscribe(&self, relay_id: &str) -> watch::Receiver<u64> {
        self.sender(relay_id).subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_notify_before_subscribe_is_seen_and_never_lowered() {
        let hub = RelayHub::new();
        hub.notify("r1", 5);
        let mut rx = hub.subscribe("r1");
        assert_eq!(*rx.borrow_and_update(), 5);
        hub.notify("r1", 3);
        assert!(!rx.has_changed().unwrap());
        hub.notify("r1", 7);
        rx.changed().await.unwrap();
        assert_eq!(*rx.borrow(), 7);
        assert_eq!(*hub.subscribe("r2").borrow(), 0);
    }
}
