//! Split-tunnel domain and application rules (#563).
//!
//! - [`domains`]: DNS answers seen by yipd's resolver become time-limited
//!   host entries ([`domains::LearnedSet`]), which the data path matches
//!   like `--cidrs` and the route backend gets as routes.
//! - [`apps`]: on Linux, an app's cgroup is marked with nftables and routed
//!   with an `ip rule` fwmark table.
//!
//! Fail closed, in both modes: traffic a rule names that yipd cannot
//! enforce the rule for is blocked, never sent by the other path. A DNS
//! answer that cannot be recorded becomes SERVFAIL; a learned address that
//! reaches the TUN in exclude mode is dropped; a marked packet with no route
//! in the app table hits the terminal `unreachable` rule; a `split set`
//! whose kernel policy does not go in changes nothing.

pub mod apps;
pub mod dns_answer;
pub mod domains;

use std::sync::Arc;
use std::time::Instant;

use crate::control::SplitTunnelState;

/// How often expired domain entries are swept from the packet loop.
const SWEEP_EVERY_MS: u64 = 1000;

/// The split-tunnel parts that live outside the data path: the app policy
/// thread and the domain table. Shard 0 owns it.
#[derive(Default)]
pub struct SplitRuntime {
    /// The tunnel device the app policy routes to; `None` in a manager
    /// built by a test, which never touches the host.
    pub device: Option<String>,
    /// Whether yipd's DNS stub is in the resolution path, so domain answers
    /// reach [`domains::DomainSplit::on_answer`] (#510). Without it, domain
    /// rules are refused.
    pub dns_stub: bool,
    /// Tests: the app ops to use instead of the system's.
    pub app_ops: Option<Box<dyn apps::AppOps>>,
    apps: Option<apps::AppSync>,
    applied: Option<apps::AppPolicy>,
    domains: Option<Arc<domains::DomainSplit>>,
    last_sweep_ms: u64,
}

impl std::fmt::Debug for SplitRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitRuntime")
            .field("device", &self.device)
            .field("dns_stub", &self.dns_stub)
            .field("applied", &self.applied)
            .finish()
    }
}

impl SplitRuntime {
    /// The hook yipd's DNS stub calls on each forwarded answer, if domain
    /// rules are set.
    pub fn dns_hook(&self) -> Option<Arc<domains::DomainSplit>> {
        self.domains.clone()
    }

    /// Apps whose cgroup does not exist yet.
    pub fn waiting_apps(&self) -> Vec<String> {
        self.apps
            .as_ref()
            .map(|a| a.waiting().iter().map(ToString::to_string).collect())
            .unwrap_or_default()
    }

    /// Checks `next` and puts its kernel policy in place. On `Err` nothing
    /// changed, and the caller must keep `cur`.
    pub fn apply(&mut self, cur: &SplitTunnelState, next: &SplitTunnelState) -> Result<(), String> {
        let rules = domains::DomainRules::parse(&next.domains)?;
        if !rules.is_empty() && !self.dns_stub {
            return Err(
                "split-tunnel domain rules need yipd's DNS stub in the resolution path \
                 (#510), which is not running; use --cidrs"
                    .into(),
            );
        }
        let app_ids = apps::parse_apps(&next.apps)?;
        if !app_ids.is_empty() {
            apps::platform_supported()?;
        }
        let desired = (next.enabled && !app_ids.is_empty()).then_some(apps::AppPolicy {
            mode: next.mode,
            apps: app_ids,
        });
        if desired != self.applied {
            if desired.is_some() && self.apps.is_none() {
                self.apps = Some(self.spawn_apps()?);
            }
            if let Some(a) = &self.apps {
                a.apply(desired.clone())?;
            }
            self.applied = desired;
        }
        if next.domains != cur.domains || self.domains.is_none() != rules.is_empty() {
            self.domains = (!rules.is_empty()).then(|| {
                Arc::new(domains::DomainSplit::new(
                    rules,
                    domains::Limits::default(),
                    Arc::clone(&next.learned),
                    Box::new(domains::MatcherOnly),
                ))
            });
            if self.domains.is_none() {
                // No rules: nothing learned stays matched.
                next.learned.clear();
            }
        }
        Ok(())
    }

    fn spawn_apps(&mut self) -> Result<apps::AppSync, String> {
        let device = self.device.clone();
        if let Some(ops) = self.app_ops.take() {
            return Ok(apps::AppSync::inline(
                ops,
                device.as_deref().unwrap_or("yip0"),
            ));
        }
        let device = device.ok_or(
            "split-tunnel app rules need the daemon's tunnel device (none in this manager)",
        )?;
        apps::AppSync::spawn(apps::system_app_ops()?, device)
    }

    /// Sweeps expired domain entries, at most once a second; returns the
    /// domain table when it did, so the caller can refresh what it refuses.
    pub fn tick(&mut self, now_ms: u64) -> Option<Arc<domains::DomainSplit>> {
        if now_ms.saturating_sub(self.last_sweep_ms) < SWEEP_EVERY_MS {
            return None;
        }
        self.last_sweep_ms = now_ms;
        let d = self.domains.clone()?;
        d.sweep(Instant::now());
        Some(d)
    }

    /// Tests: one app-policy poll.
    pub fn refresh_apps(&self, underlay: bool) -> Result<(), String> {
        self.apps.as_ref().map_or(Ok(()), |a| a.refresh(underlay))
    }
}

#[cfg(test)]
mod tests;
