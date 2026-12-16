//! Per-relay manifest revision notifications (#386).
//!
//! Store ops that bump a relay's `manifest_rev` call [`RelayHub::notify`]
//! after their transaction commits; a relay's long-poll waits on
//! [`RelayHub::subscribe`].

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// First pause a relay must leave after an unacknowledged pull before the
/// next one is answered (#457); doubles per consecutive one.
pub const UNTRUSTED_BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Longest such pause.
pub const UNTRUSTED_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Latest manifest revision per relay, observable by long-polling relays.
pub struct RelayHub {
    senders: Mutex<HashMap<String, watch::Sender<u64>>>,
    /// Per relay, the last `since` logged as not issued by this controller.
    untrusted_logged: Mutex<HashMap<String, u64>>,
    /// Per relay, when its next unacknowledged pull may be answered, and
    /// the pause after that one.
    untrusted: Mutex<HashMap<String, (Instant, Duration)>>,
    backoff_min: Duration,
    backoff_max: Duration,
}

impl Default for RelayHub {
    fn default() -> Self {
        Self::with_untrusted_backoff(UNTRUSTED_BACKOFF_MIN, UNTRUSTED_BACKOFF_MAX)
    }
}

impl RelayHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// A hub pacing unacknowledged pulls from `min` (doubling) to `max`;
    /// `min` zero turns the pacing off (tests).
    pub fn with_untrusted_backoff(min: Duration, max: Duration) -> Self {
        Self {
            senders: Mutex::default(),
            untrusted_logged: Mutex::default(),
            untrusted: Mutex::default(),
            backoff_min: min,
            backoff_max: max.max(min),
        }
    }

    /// A pull with `since > 0` that acknowledges nothing (no tag, a tag
    /// this controller did not draw, a relay ahead of it) is answered with
    /// a full snapshot, which is expensive. The first is answered at once;
    /// each next one only after a pause that doubles from the minimum to
    /// the maximum, until [`trusted_pull`](Self::trusted_pull). `Err` holds
    /// how long the relay must still wait (answer 429).
    pub fn untrusted_pull(&self, relay_id: &str, now: Instant) -> Result<(), Duration> {
        if self.backoff_min.is_zero() {
            return Ok(());
        }
        let mut map = self.untrusted.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(relay_id) {
            Some((next, _)) if now < *next => Err(*next - now),
            Some((next, delay)) => {
                *delay = delay.saturating_mul(2).min(self.backoff_max);
                *next = now + *delay;
                Ok(())
            }
            None => {
                map.insert(
                    relay_id.to_string(),
                    (now + self.backoff_min, self.backoff_min),
                );
                Ok(())
            }
        }
    }

    /// A pull that acknowledged a rev: the relay is in step, its pacing of
    /// unacknowledged pulls starts over.
    pub fn trusted_pull(&self, relay_id: &str) {
        self.untrusted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(relay_id);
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

    /// Whether a pull from `since` that this controller did not issue
    /// (see `op_acked_since`) should be logged: once per relay per `since`,
    /// not on every retry.
    pub fn first_untrusted_since(&self, relay_id: &str, since: u64) -> bool {
        let mut map = self
            .untrusted_logged
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(relay_id.to_string(), since) != Some(since)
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

    #[test]
    fn unacknowledged_pulls_back_off_until_a_trusted_one() {
        let hub = RelayHub::new();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        assert_eq!(hub.untrusted_pull("r1", t0), Ok(()), "the first at once");
        assert_eq!(hub.untrusted_pull("r1", t0), Err(s(1)));
        assert_eq!(hub.untrusted_pull("r2", t0), Ok(()), "per relay");
        assert_eq!(hub.untrusted_pull("r1", t0 + s(1)), Ok(()));
        assert_eq!(hub.untrusted_pull("r1", t0 + s(2)), Err(s(1)), "now 2 s");
        let mut at = t0 + s(3);
        let mut want = s(2);
        for _ in 0..8 {
            assert_eq!(hub.untrusted_pull("r1", at), Ok(()));
            want = (want * 2).min(UNTRUSTED_BACKOFF_MAX);
            assert_eq!(hub.untrusted_pull("r1", at), Err(want));
            at += want;
        }
        assert_eq!(want, UNTRUSTED_BACKOFF_MAX, "capped");
        hub.trusted_pull("r1");
        assert_eq!(hub.untrusted_pull("r1", at), Ok(()));
        assert_eq!(hub.untrusted_pull("r1", at), Err(s(1)), "started over");
        let off = RelayHub::with_untrusted_backoff(Duration::ZERO, Duration::ZERO);
        for _ in 0..3 {
            assert_eq!(off.untrusted_pull("r1", t0), Ok(()));
        }
    }

    #[test]
    fn an_untrusted_since_is_logged_once_per_relay_and_rev() {
        let hub = RelayHub::new();
        assert!(hub.first_untrusted_since("r1", 9));
        assert!(!hub.first_untrusted_since("r1", 9));
        assert!(hub.first_untrusted_since("r2", 9));
        assert!(hub.first_untrusted_since("r1", 11));
        assert!(
            hub.first_untrusted_since("r1", 9),
            "a new mismatch logs again"
        );
    }
}
