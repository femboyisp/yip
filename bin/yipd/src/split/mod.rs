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

use std::net::IpAddr;
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::Instant;

use crate::control::SplitTunnelState;

/// How often the packet loop schedules a domain sweep.
const SWEEP_EVERY_MS: u64 = 1000;

/// The split-tunnel parts that live outside the data path: the app policy
/// thread and the domain table. Shard 0 owns it.
#[derive(Default)]
pub struct SplitRuntime {
    /// The tunnel device the app policy routes to; `None` in a manager
    /// built by a test, which never touches the host.
    pub device: Option<String>,
    /// Mesh ranges to keep on their normal routes for excluded apps.
    pub(crate) mesh: Vec<(IpAddr, u8)>,
    /// Whether yipd's DNS stub is in the resolution path, so domain answers
    /// reach [`domains::DomainSplit::on_answer`] (#510). Without it, domain
    /// rules are refused.
    pub dns_stub: bool,
    /// Tests: the app ops to use instead of the system's.
    pub app_ops: Option<Box<dyn apps::AppOps>>,
    sweeper: Option<DomainSweeper>,
    apps: Option<Arc<apps::AppSync>>,
    applied: Option<Arc<Mutex<Option<apps::AppPolicy>>>>,
    domains: Option<Arc<domains::DomainSplit>>,
    last_sweep_ms: u64,
}

/// A sweep may wait for a DNS install and for the app worker's kernel
/// transaction. Keep both waits off the packet loop. One pending request
/// suffices while a sweep is in progress. Recheck expiry when it runs.
struct DomainSweeper {
    tx: Option<mpsc::SyncSender<Weak<domains::DomainSplit>>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl DomainSweeper {
    fn spawn() -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<Weak<domains::DomainSplit>>(1);
        let worker = std::thread::Builder::new()
            .name("yipd-split-dns".into())
            .spawn(move || {
                while let Ok(weak) = rx.recv() {
                    if let Some(domains) = weak.upgrade() {
                        domains.sweep(Instant::now());
                    }
                }
            })
            .map_err(|e| format!("cannot start the split-tunnel DNS expiry thread: {e}"))?;
        Ok(Self {
            tx: Some(tx),
            worker: Some(worker),
        })
    }
}

impl Drop for DomainSweeper {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The DNS workers hold weak references so an obsolete hook cannot
/// resurrect rules after a replacement or keep the kernel policy alive.
struct HostRoutes {
    sync: Weak<apps::AppSync>,
    policy: Weak<Mutex<Option<apps::AppPolicy>>>,
}

impl HostRoutes {
    fn change(&self, ips: &[IpAddr], add: bool) -> Result<(), String> {
        let policy = self.policy.upgrade().ok_or("split policy replaced")?;
        let mut current = policy.lock().map_err(|_| "split policy lock poisoned")?;
        let mut next = current.clone().ok_or("split policy replaced")?;
        for ip in ips {
            if add {
                next.hosts.insert(*ip);
            } else {
                next.hosts.remove(ip);
            }
        }
        self.sync
            .upgrade()
            .ok_or("split routing stopped")?
            .apply(Some(next.clone()))?;
        *current = Some(next);
        Ok(())
    }
}

impl domains::DomainRoutes for HostRoutes {
    fn add(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        self.change(ips, true)
    }

    fn remove(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        self.change(ips, false)
    }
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
        apps::check_platform(&app_ids, !rules.is_empty(), std::env::consts::OS)?;
        let active_domains = next.enabled && !rules.is_empty();
        let active = next.enabled && (!app_ids.is_empty() || active_domains);
        if active && self.apps.is_none() {
            self.apps = Some(Arc::new(self.spawn_apps()?));
        }
        if active_domains && self.sweeper.is_none() {
            self.sweeper = Some(DomainSweeper::spawn()?);
        }
        let same_domains = active_domains && self.domains.is_some() && next.domains == cur.domains;
        let previous = self.applied.clone();
        let mut current = previous
            .as_ref()
            .map(|p| p.lock().map_err(|_| "split policy lock poisoned"))
            .transpose()?;
        let installed = current.as_deref().and_then(Option::as_ref);
        let hosts = if same_domains {
            installed.map(|p| p.hosts.clone()).unwrap_or_default()
        } else {
            Default::default()
        };
        let desired = active.then_some(apps::AppPolicy {
            mode: next.mode,
            apps: app_ids,
            mesh: self.mesh.clone(),
            hosts,
        });
        if desired.as_ref() != installed {
            if let Some(a) = &self.apps {
                a.apply(desired.clone())?;
            }
        }
        // A queued sweep may already have upgraded its weak reference
        // and be waiting for this lock. Retire the old policy under the
        // lock only after a successful transaction.
        if let Some(old) = current.as_deref_mut() {
            if same_domains {
                *old = desired;
                return Ok(());
            }
            *old = None;
        }
        if let Some(policy) = desired {
            let applied = Arc::new(Mutex::new(Some(policy)));
            if active_domains {
                #[expect(
                    clippy::expect_used,
                    reason = "active domain rules spawn the app worker earlier in apply"
                )]
                let sync = self
                    .apps
                    .as_ref()
                    .expect("active split policy has a worker");
                self.domains = Some(Arc::new(domains::DomainSplit::new(
                    rules,
                    domains::Limits::default(),
                    Arc::clone(&next.learned),
                    Box::new(HostRoutes {
                        sync: Arc::downgrade(sync),
                        policy: Arc::downgrade(&applied),
                    }),
                )));
            }
            self.applied = Some(applied);
        } else {
            self.applied = None;
        }
        if !active_domains && self.domains.take().is_some() {
            next.learned.clear();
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

    /// Schedule expiry at most once per second. Refresh the refused
    /// addresses on this cadence even when a previous sweep is unfinished.
    pub fn tick(&mut self, now_ms: u64) -> Option<Arc<domains::DomainSplit>> {
        if now_ms.saturating_sub(self.last_sweep_ms) < SWEEP_EVERY_MS {
            return None;
        }
        self.last_sweep_ms = now_ms;
        let d = self.domains.clone()?;
        if let Some(tx) = self.sweeper.as_ref().and_then(|s| s.tx.as_ref()) {
            let _ = tx.try_send(Arc::downgrade(&d));
        }
        Some(d)
    }

    /// Tests: one app-policy poll.
    pub fn refresh_apps(&self, underlay: bool) -> Result<(), String> {
        self.apps.as_ref().map_or(Ok(()), |a| a.refresh(underlay))
    }
}

#[cfg(test)]
mod tests;
