//! Unified `yipd` DNS stub resolver runtime state, snapshot handle,
//! loop-prevention helpers, and isolated Tokio UDP/TCP server.
//!
//! Zero datapath lock contention: `DnsHandle` owns an independently swapped
//! `Arc<DnsSnapshot>` and runs its UDP/TCP server on a dedicated Tokio thread,
//! never acquiring any lock touched by `dataplane.rs` or `sharding.rs`.

pub mod forward;
pub mod os;
pub mod server;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::oneshot;
use yip_dns::mdns::PeerServiceCatalog;
use yip_dns::split::{RuleOrigin, SplitDnsRule, SplitDnsTable};
use yip_membership::names::{NameTable, ResolvedName};

/// Shared optional handle to the mDNS reflector's [`PeerServiceCatalog`] for
/// Track 2 unicast DNS-SD resolution (`_services._dns-sd._udp.<mesh_domain>`).
pub type SharedServiceCatalog = Arc<RwLock<Option<Arc<RwLock<PeerServiceCatalog>>>>>;

pub use crate::config::{DnsMode, IpCidr};
use crate::metrics::MetricsRegistry;

const SYSTEMD_RESOLVED_STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);
const SYSTEMD_RESOLVED_PROXY_STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 54);

/// Immutable DNS resolution snapshot atomically swapped on name/split/config updates.
#[derive(Debug, Clone)]
pub struct DnsSnapshot {
    pub names: Arc<NameTable>,
    pub mesh_domain: String,
    pub mesh_ipv4_cidr: Option<(Ipv4Addr, u8)>,
    pub split: SplitDnsTable,
    pub fallback_upstreams: Vec<SocketAddr>,
    pub own_overlay_ipv6: Ipv6Addr,
    pub allow_cidrs: Vec<IpCidr>,
    pub listen_addr: SocketAddr,
}

/// Snapshot of runtime DNS state reported by `yipctl dns status` (Task 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRuntimeStatus {
    pub enabled: bool,
    pub listen_addr: Option<SocketAddr>,
    pub os_backend: String,
    pub fallback_upstreams: Vec<SocketAddr>,
    pub split_rules: Vec<SplitDnsRule>,
    pub mesh_domain: String,
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their IPv4 form.
#[must_use]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Strip any upstream resolver that could cause a forwarding loop.
///
/// Removes entries matching `listen_ip`, `own_overlay_ipv6`, `127.0.0.53`,
/// or `127.0.0.54` (including IPv4-mapped IPv6 equivalents), as well as any
/// loopback address when `listen_ip` is unspecified (`0.0.0.0` or `::`), and
/// returns `(filtered_upstreams, stripped_count)`.
#[must_use]
pub fn filter_looping_upstreams(
    upstreams: &[SocketAddr],
    listen_ip: IpAddr,
    own_overlay_ipv6: Ipv6Addr,
) -> (Vec<SocketAddr>, usize) {
    let listen_canon = canonical_ip(listen_ip);
    let listen_unspecified = listen_ip.is_unspecified() || listen_canon.is_unspecified();
    let own_v6 = IpAddr::V6(own_overlay_ipv6);
    let own_v6_canon = canonical_ip(own_v6);
    let stub53 = IpAddr::V4(SYSTEMD_RESOLVED_STUB);
    let stub54 = IpAddr::V4(SYSTEMD_RESOLVED_PROXY_STUB);

    let mut filtered = Vec::with_capacity(upstreams.len());
    let mut stripped = 0usize;

    for &addr in upstreams {
        let ip = addr.ip();
        let canon = canonical_ip(ip);
        let is_loop = ip == listen_ip
            || canon == listen_canon
            || (listen_unspecified && (ip.is_loopback() || canon.is_loopback()))
            || ip == own_v6
            || canon == own_v6_canon
            || canon == stub53
            || canon == stub54;
        if is_loop {
            stripped += 1;
        } else {
            filtered.push(addr);
        }
    }

    (filtered, stripped)
}

/// Source-IP guard for the DNS stub server.
///
/// Allows queries only from this node's own overlay IPv6 address, loopback
/// (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback), or an explicitly opted-in
/// `dns_allow_cidrs` subnet. Remote mesh peers and unallowed LAN hosts are blocked.
#[must_use]
pub fn is_source_allowed(
    src_ip: IpAddr,
    own_overlay_ipv6: Ipv6Addr,
    allow_cidrs: &[IpCidr],
) -> bool {
    let canon = canonical_ip(src_ip);
    if src_ip == IpAddr::V6(own_overlay_ipv6) || canon == canonical_ip(IpAddr::V6(own_overlay_ipv6))
    {
        return true;
    }
    if src_ip.is_loopback() || canon.is_loopback() {
        return true;
    }
    allow_cidrs
        .iter()
        .any(|cidr| cidr.contains(src_ip) || cidr.contains(canon))
}

/// Emit a clear warning when an exit-node default route (`0.0.0.0/0` or `::/0`)
/// is active while `dns_mode == DnsMode::None`.
pub fn warn_exit_node_without_os_dns(has_exit_route: bool, dns_mode: DnsMode) {
    if has_exit_route && dns_mode == DnsMode::None {
        eprintln!(
            "yipd: warning: a full tunnel through an exit node is active, and the \
             host keeps its own nameservers: queries to one on the local network do not go \
             through the exit node. dns_mode= does not change that (it adds the mesh names and \
             split-DNS domains only); configure a nameserver that is reached through the exit \
             node if the queries must not stay local."
        );
    }
}

fn sanitize_snapshot(
    mut snapshot: DnsSnapshot,
    loop_counter: &AtomicU64,
    metrics: Option<&MetricsRegistry>,
) -> DnsSnapshot {
    let listen_ip = snapshot.listen_addr.ip();
    let own_v6 = snapshot.own_overlay_ipv6;

    let (filtered_fallback, stripped_fb) =
        filter_looping_upstreams(&snapshot.fallback_upstreams, listen_ip, own_v6);
    if stripped_fb > 0 {
        loop_counter.fetch_add(stripped_fb as u64, Ordering::Relaxed);
        if let Some(m) = metrics {
            m.record_dns_loop_prevented(stripped_fb as u64);
        }
    }
    snapshot.fallback_upstreams = filtered_fallback;

    let mut local_rules = Vec::new();
    let mut ctrl_rules = Vec::new();
    let mut stripped_split = 0usize;
    for rule in snapshot.split.rules() {
        let (filtered, stripped) = filter_looping_upstreams(&rule.upstreams, listen_ip, own_v6);
        stripped_split += stripped;
        if filtered.is_empty() {
            continue;
        }
        let clean = SplitDnsRule {
            domain: rule.domain.clone(),
            upstreams: filtered,
            origin: rule.origin,
        };
        match rule.origin {
            RuleOrigin::Local => local_rules.push(clean),
            RuleOrigin::Controller => ctrl_rules.push(clean),
        }
    }
    if stripped_split > 0 {
        loop_counter.fetch_add(stripped_split as u64, Ordering::Relaxed);
        if let Some(m) = metrics {
            m.record_dns_loop_prevented(stripped_split as u64);
        }
        snapshot.split = SplitDnsTable::build(&local_rules, &ctrl_rules);
    }

    snapshot
}

struct ReconcileState {
    pending: Option<DnsMode>,
    in_flight: bool,
    shutdown: bool,
}

struct OsReconcileContext {
    snapshot: Arc<RwLock<Arc<DnsSnapshot>>>,
    os_backend: Arc<RwLock<String>>,
    actual_listen_addr: Arc<RwLock<Option<SocketAddr>>>,
    loop_prevented: Arc<AtomicU64>,
    metrics: Option<Arc<MetricsRegistry>>,
    dev: String,
    os_manager: Mutex<os::OsDnsManager>,
    watcher_stop: Mutex<Option<mpsc::Sender<()>>>,
    watcher_thread: Mutex<Option<JoinHandle<()>>>,
}

impl OsReconcileContext {
    fn snapshot(&self) -> Arc<DnsSnapshot> {
        self.snapshot
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    fn actual_listen_addr(&self) -> Option<SocketAddr> {
        self.actual_listen_addr
            .read()
            .map(|g| *g)
            .unwrap_or_else(|p| *p.into_inner())
    }

    fn set_os_backend(&self, backend: impl Into<String>) {
        if let Ok(mut guard) = self.os_backend.write() {
            *guard = backend.into();
        }
    }

    fn replace_fallback_upstreams(&self, upstreams: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.snapshot.write() {
            let mut updated = (**guard).clone();
            updated.fallback_upstreams = upstreams;
            let sanitized =
                sanitize_snapshot(updated, &self.loop_prevented, self.metrics.as_deref());
            *guard = Arc::new(sanitized);
        }
    }

    fn lock_manager(&self) -> std::sync::MutexGuard<'_, os::OsDnsManager> {
        // Also after a panic: the host's settings must still be restored.
        self.os_manager.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Watches for changes of the host's own DNS settings: an overwritten
    /// `/etc/resolv.conf`, or other entries in `openresolv`. Also tries again
    /// what failed.
    fn ensure_watcher_running(self: &Arc<Self>) {
        #[cfg(not(test))]
        const POLL_INTERVAL: Duration = Duration::from_secs(1);
        #[cfg(test)]
        const POLL_INTERVAL: Duration = Duration::from_millis(20);
        #[cfg(not(test))]
        const DEBOUNCE_DELAY: Duration = Duration::from_millis(500);
        #[cfg(test)]
        const DEBOUNCE_DELAY: Duration = Duration::from_millis(10);
        /// Asking openresolv runs a program, so not at every poll.
        const RESOLVCONF_POLLS: u32 = 10;
        /// Between two tries of something that failed.
        const RETRY_POLLS: u32 = 30;

        let Ok(mut thread_guard) = self.watcher_thread.lock() else {
            return;
        };
        if thread_guard.is_some() {
            return;
        }
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        if let Ok(mut stop_guard) = self.watcher_stop.lock() {
            *stop_guard = Some(stop_tx);
        }

        let ctx = Arc::clone(self);
        let stopped = move |wait| {
            !matches!(
                stop_rx.recv_timeout(wait),
                Err(mpsc::RecvTimeoutError::Timeout)
            )
        };
        *thread_guard = std::thread::Builder::new()
            .name("yipd-dns-watch".to_owned())
            .spawn(move || {
                let mut polls = 0u32;
                while !stopped(POLL_INTERVAL) {
                    polls = polls.wrapping_add(1);
                    let (overwritten, ask, retry) = {
                        let mgr = ctx.lock_manager();
                        (
                            mgr.needs_external_overwrite_recovery(),
                            mgr.active_backend() == os::OsDnsBackend::Resolvconf
                                && polls.is_multiple_of(RESOLVCONF_POLLS),
                            !mgr.settled() && polls.is_multiple_of(RETRY_POLLS),
                        )
                    };
                    if !overwritten && !ask && !retry {
                        continue;
                    }
                    // Let a DHCP client that writes in several steps finish.
                    if overwritten && stopped(DEBOUNCE_DELAY) {
                        break;
                    }
                    let mut mgr = ctx.lock_manager();
                    let before = mgr.current();
                    if retry {
                        mgr.retry();
                    } else {
                        mgr.refresh();
                    }
                    let now = mgr.current();
                    if now != before {
                        ctx.publish(now);
                    }
                }
            })
            .ok();
    }

    fn stop_watcher(&self) {
        if let Ok(mut stop_guard) = self.watcher_stop.lock() {
            if let Some(tx) = stop_guard.take() {
                let _ = tx.send(());
            }
        }
        if let Ok(mut thread_guard) = self.watcher_thread.lock() {
            if let Some(join) = thread_guard.take() {
                let _ = join.join();
            }
        }
    }

    fn reconcile_sync(self: &Arc<Self>, dns_mode: DnsMode) {
        let bound = self.actual_listen_addr();
        let mode = if bound.is_none() && dns_mode != DnsMode::None {
            eprintln!(
                "yipd: warning: the DNS stub is not listening over UDP; the host's DNS settings \
                 are left alone (dns_mode={})",
                dns_mode.as_str()
            );
            DnsMode::None
        } else {
            dns_mode
        };
        let snap = self.snapshot();
        let os_cfg = build_os_dns_config(&self.dev, &snap, bound.unwrap_or(snap.listen_addr));
        let watch = {
            let mut mgr = self.lock_manager();
            let result = mgr.reconcile(mode, os_cfg);
            let backend = result.backend;
            self.publish(result);
            !mgr.settled()
                || matches!(
                    backend,
                    os::OsDnsBackend::ResolvConf | os::OsDnsBackend::Resolvconf
                )
        };
        if watch {
            self.ensure_watcher_running();
        } else {
            self.stop_watcher();
        }
    }

    /// Tells the stub and `yipctl`. Called with the manager locked, so that
    /// the last change is also the last one told.
    fn publish(&self, result: os::OsDnsApplyResult) {
        self.set_os_backend(result.backend.as_str());
        // Still the upstreams in use if the host could not be put back: it
        // depends on the stub then.
        self.replace_fallback_upstreams(result.fallback_upstreams);
    }
}

/// Handle to the background `yipd` DNS stub server thread, its lock-free
/// snapshot, and its optional host `OsDnsManager`.
pub struct DnsHandle {
    ctx: Arc<OsReconcileContext>,
    service_catalog: SharedServiceCatalog,
    dns_mode: Mutex<DnsMode>,
    reconcile_state: Arc<(Mutex<ReconcileState>, Condvar)>,
    reconcile_thread: Mutex<Option<JoinHandle<()>>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Stops a running reconcile at its next command.
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for DnsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsHandle")
            .field("listen_addr", &self.actual_listen_addr())
            .field("os_backend", &self.os_backend())
            .field("loop_prevented", &self.loop_prevented_count())
            .finish()
    }
}

fn effective_os_listen_ip(bound_ip: IpAddr) -> IpAddr {
    match bound_ip {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    }
}

fn build_os_dns_config(dev: &str, snap: &DnsSnapshot, bound_addr: SocketAddr) -> os::OsDnsConfig {
    let split_domains = snap
        .split
        .rules()
        .iter()
        .map(|r| r.domain.clone())
        .collect();
    os::OsDnsConfig {
        dev: dev.to_owned(),
        listen: SocketAddr::new(effective_os_listen_ip(bound_addr.ip()), bound_addr.port()),
        mesh_domain: snap.mesh_domain.clone(),
        split_domains,
        own_overlay_ipv6: snap.own_overlay_ipv6,
    }
}

impl DnsHandle {
    /// Start the dedicated Tokio DNS stub server thread with `initial_snapshot`
    /// and apply host OS DNS integration when `dns_mode != DnsMode::None`.
    ///
    /// Fail-soft: if binding the configured address fails (e.g., port 53
    /// without `CAP_NET_BIND_SERVICE`), a warning is logged and the handle
    /// remains valid with `actual_listen_addr() == None`.
    #[must_use]
    pub fn start(initial_snapshot: DnsSnapshot, dns_mode: DnsMode, dev: impl Into<String>) -> Self {
        Self::start_with_metrics(initial_snapshot, dns_mode, dev, None)
    }

    /// Start the DNS stub server wired to a lock-free [`MetricsRegistry`].
    #[must_use]
    pub fn start_with_metrics(
        initial_snapshot: DnsSnapshot,
        dns_mode: DnsMode,
        dev: impl Into<String>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        Self::start_with_ops_and_metrics(
            initial_snapshot,
            dns_mode,
            dev,
            forward::DnsForwarder::new().with_metrics(metrics.clone()),
            Arc::new(os::RealOsDnsOps),
            metrics,
        )
    }

    /// Start the DNS stub server with a custom [`forward::DnsForwarder`] (used in tests).
    #[must_use]
    pub fn start_with_forwarder(
        initial_snapshot: DnsSnapshot,
        dns_mode: DnsMode,
        dev: impl Into<String>,
        forwarder: forward::DnsForwarder,
    ) -> Self {
        Self::start_with_ops_and_metrics(
            initial_snapshot,
            dns_mode,
            dev,
            forwarder,
            Arc::new(os::RealOsDnsOps),
            None,
        )
    }

    /// Start the DNS stub server with custom [`forward::DnsForwarder`] and
    /// [`os::OsDnsOps`] (used in unit tests without root).
    #[must_use]
    pub fn start_with_ops(
        initial_snapshot: DnsSnapshot,
        dns_mode: DnsMode,
        dev: impl Into<String>,
        forwarder: forward::DnsForwarder,
        ops: Arc<dyn os::OsDnsOps>,
    ) -> Self {
        Self::start_with_ops_and_metrics(initial_snapshot, dns_mode, dev, forwarder, ops, None)
    }

    /// Start the DNS stub server with custom forwarder, OS adapter ops, and metrics registry.
    #[must_use]
    pub fn start_with_ops_and_metrics(
        initial_snapshot: DnsSnapshot,
        dns_mode: DnsMode,
        dev: impl Into<String>,
        forwarder: forward::DnsForwarder,
        ops: Arc<dyn os::OsDnsOps>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        let loop_prevented = Arc::new(AtomicU64::new(0));
        let sanitized = sanitize_snapshot(initial_snapshot, &loop_prevented, metrics.as_deref());
        let listen_addr = sanitized.listen_addr;

        let snapshot = Arc::new(RwLock::new(Arc::new(sanitized)));
        let service_catalog: SharedServiceCatalog = Arc::new(RwLock::new(None));
        let os_backend = Arc::new(RwLock::new(os::OsDnsBackend::None.as_str().to_owned()));
        let actual_listen_addr = Arc::new(RwLock::new(None));

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Option<SocketAddr>>(1);

        let snap_for_thread = Arc::clone(&snapshot);
        let catalog_for_thread = Arc::clone(&service_catalog);
        let actual_for_thread = Arc::clone(&actual_listen_addr);
        let metrics_for_thread = metrics.clone();
        let forwarder = forwarder.with_metrics(metrics.clone());

        let thread = std::thread::Builder::new()
            .name("yipd-dns".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        eprintln!("yipd: warning: failed to create DNS Tokio runtime: {e}");
                        let _ = ready_tx.send(None);
                        return;
                    }
                };
                rt.block_on(async move {
                    let sockets = server::bind_dns_sockets(listen_addr).await;
                    let bound = sockets.bound_addr;
                    if let Ok(mut guard) = actual_for_thread.write() {
                        *guard = bound;
                    }
                    let _ = ready_tx.send(bound);
                    server::run_server(
                        sockets,
                        snap_for_thread,
                        catalog_for_thread,
                        forwarder,
                        metrics_for_thread,
                        shutdown_rx,
                    )
                    .await;
                });
            })
            .ok();

        if thread.is_some() {
            let _ = ready_rx.recv();
        }

        let os_manager = os::OsDnsManager::with_ops(ops);
        let stop = os_manager.stop_flag();
        let ctx = Arc::new(OsReconcileContext {
            snapshot,
            os_backend,
            actual_listen_addr,
            loop_prevented,
            metrics,
            dev: dev.into(),
            os_manager: Mutex::new(os_manager),
            watcher_stop: Mutex::new(None),
            watcher_thread: Mutex::new(None),
        });

        let reconcile_state = Arc::new((
            Mutex::new(ReconcileState {
                pending: None,
                in_flight: false,
                shutdown: false,
            }),
            Condvar::new(),
        ));

        let ctx_for_worker = Arc::clone(&ctx);
        let state_for_worker = Arc::clone(&reconcile_state);
        let reconcile_thread = std::thread::Builder::new()
            .name("yipd-dns-reconcile".to_owned())
            .spawn(move || {
                let (lock, cv) = &*state_for_worker;
                loop {
                    let mode = {
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        loop {
                            if guard.shutdown {
                                return;
                            }
                            if let Some(mode) = guard.pending.take() {
                                guard.in_flight = true;
                                break mode;
                            }
                            guard = match cv.wait(guard) {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                        }
                    };

                    ctx_for_worker.reconcile_sync(mode);

                    let mut guard = match lock.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    guard.in_flight = false;
                    cv.notify_all();
                }
            })
            .ok();

        let handle = Self {
            ctx,
            service_catalog,
            dns_mode: Mutex::new(dns_mode),
            reconcile_state,
            reconcile_thread: Mutex::new(reconcile_thread),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            thread: Mutex::new(thread),
            stop,
        };

        if dns_mode != DnsMode::None {
            handle.ctx.reconcile_sync(dns_mode);
        }

        handle
    }

    /// Atomically update only the `PeerManager`-owned fields of [`DnsSnapshot`]
    /// inside the write lock, preserving `fallback_upstreams`, `own_overlay_ipv6`,
    /// and `listen_addr` without any read-modify-write TOCTOU race.
    ///
    /// If `mesh_domain` or split-DNS domains changed and OS DNS is active,
    /// enqueues an asynchronous reconcile on the background worker thread.
    pub fn update_peer_state(
        &self,
        names: Arc<NameTable>,
        mesh_domain: String,
        mesh_ipv4_cidr: Option<(Ipv4Addr, u8)>,
        split: SplitDnsTable,
        allow_cidrs: Vec<IpCidr>,
    ) {
        let mut os_cfg_changed = false;
        if let Ok(mut guard) = self.ctx.snapshot.write() {
            let prev = &**guard;
            let prev_mesh_domain = prev.mesh_domain.clone();
            let prev_domains: Vec<String> = prev
                .split
                .rules()
                .iter()
                .map(|r| r.domain.clone())
                .collect();

            let mut updated = prev.clone();
            updated.names = names;
            updated.mesh_domain = mesh_domain;
            updated.mesh_ipv4_cidr = mesh_ipv4_cidr;
            updated.split = split;
            updated.allow_cidrs = allow_cidrs;

            let sanitized = sanitize_snapshot(
                updated,
                &self.ctx.loop_prevented,
                self.ctx.metrics.as_deref(),
            );
            let new_domains: Vec<String> = sanitized
                .split
                .rules()
                .iter()
                .map(|r| r.domain.clone())
                .collect();
            os_cfg_changed =
                prev_mesh_domain != sanitized.mesh_domain || prev_domains != new_domains;
            *guard = Arc::new(sanitized);
        }

        if os_cfg_changed {
            let mode = self.dns_mode.lock().map(|g| *g).unwrap_or(DnsMode::None);
            if mode != DnsMode::None {
                self.reconcile_os_dns(mode);
            }
        }
    }

    /// Atomically publish a fresh [`DnsSnapshot`] after filtering looping upstreams,
    /// and enqueue `OsDnsManager` reconciliation if `mesh_domain` or split-DNS domains changed.
    pub fn update_snapshot(&self, snapshot: DnsSnapshot) {
        let mut os_cfg_changed = false;
        if let Ok(mut guard) = self.ctx.snapshot.write() {
            let prev = &**guard;
            let prev_mesh_domain = prev.mesh_domain.clone();
            let prev_domains: Vec<String> = prev
                .split
                .rules()
                .iter()
                .map(|r| r.domain.clone())
                .collect();
            let sanitized = sanitize_snapshot(
                snapshot,
                &self.ctx.loop_prevented,
                self.ctx.metrics.as_deref(),
            );
            let new_domains: Vec<String> = sanitized
                .split
                .rules()
                .iter()
                .map(|r| r.domain.clone())
                .collect();
            os_cfg_changed =
                prev_mesh_domain != sanitized.mesh_domain || prev_domains != new_domains;
            *guard = Arc::new(sanitized);
        }

        if os_cfg_changed {
            let mode = self.dns_mode.lock().map(|g| *g).unwrap_or(DnsMode::None);
            if mode != DnsMode::None {
                self.reconcile_os_dns(mode);
            }
        }
    }

    /// Enqueue host OS DNS reconciliation for `dns_mode` onto the dedicated
    /// background worker thread (coalescing queued requests) so callers on
    /// shard 0 / the tunnel packet loop never block on subprocesses or `fsync`.
    pub fn reconcile_os_dns(&self, dns_mode: DnsMode) {
        if let Ok(mut mode_guard) = self.dns_mode.lock() {
            *mode_guard = dns_mode;
        }
        let (lock, cv) = &*self.reconcile_state;
        let mut guard = match lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !guard.shutdown {
            guard.pending = Some(dns_mode);
            cv.notify_one();
        }
    }

    /// Wait until all queued background OS DNS reconciliations have completed.
    #[cfg(test)]
    pub(crate) fn flush_os_reconcile(&self) {
        let (lock, cv) = &*self.reconcile_state;
        let mut guard = match lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !guard.shutdown && (guard.pending.is_some() || guard.in_flight) {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for background OS DNS reconcile worker"
            );
            let (next_guard, wait_res) = match cv.wait_timeout(guard, remaining) {
                Ok(pair) => pair,
                Err(p) => p.into_inner(),
            };
            guard = next_guard;
            if wait_res.timed_out()
                && !guard.shutdown
                && (guard.pending.is_some() || guard.in_flight)
            {
                panic!("timed out waiting for background OS DNS reconcile worker");
            }
        }
    }

    /// Attach or clear the mDNS reflector's [`PeerServiceCatalog`] so Track 2's
    /// stub resolver serves unicast DNS-SD (`_services._dns-sd._udp.<mesh_domain>`
    /// and allowlisted `PTR`/`SRV`/`TXT`/`A`/`AAAA` records) directly.
    pub fn set_service_catalog(&self, catalog: Option<Arc<RwLock<PeerServiceCatalog>>>) {
        if let Ok(mut guard) = self.service_catalog.write() {
            *guard = catalog;
        }
    }

    #[cfg(test)]
    pub(crate) fn has_service_catalog(&self) -> bool {
        self.service_catalog.read().unwrap().is_some()
    }

    /// Clone the current immutable [`DnsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> Arc<DnsSnapshot> {
        self.ctx.snapshot()
    }

    /// Update the active OS DNS backend label (used by Task 5 `OsDnsManager`).
    pub fn set_os_backend(&self, backend: impl Into<String>) {
        self.ctx.set_os_backend(backend);
    }

    /// Current OS DNS backend label.
    #[must_use]
    pub fn os_backend(&self) -> String {
        self.ctx
            .os_backend
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    /// Actual bound socket address, or `None` if binding failed.
    #[must_use]
    pub fn actual_listen_addr(&self) -> Option<SocketAddr> {
        self.ctx.actual_listen_addr()
    }

    /// Total number of looping upstream entries stripped by [`filter_looping_upstreams`].
    #[must_use]
    pub fn loop_prevented_count(&self) -> u64 {
        self.ctx.loop_prevented.load(Ordering::Relaxed)
    }

    /// Return a runtime status summary for `yipctl dns status`.
    #[must_use]
    pub fn status(&self) -> DnsRuntimeStatus {
        let snap = self.snapshot();
        DnsRuntimeStatus {
            enabled: true,
            listen_addr: self.actual_listen_addr(),
            os_backend: self.os_backend(),
            fallback_upstreams: snap.fallback_upstreams.clone(),
            split_rules: snap.split.rules().to_vec(),
            mesh_domain: snap.mesh_domain.clone(),
        }
    }

    /// Direct `NameTable` lookup for `yipctl dns lookup <name>`.
    ///
    /// Accepts either a bare `<device>` label or `<device>.<mesh_domain>`
    /// (with optional trailing `.`), case-insensitively.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<ResolvedName> {
        let snap = self.snapshot();
        let trimmed = name.trim().strip_suffix('.').unwrap_or(name.trim());
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let suffix = format!(".{}", snap.mesh_domain.to_ascii_lowercase());
        let label = lower.strip_suffix(&suffix).unwrap_or(&lower);
        snap.names.by_name(label).cloned()
    }

    /// Gracefully restore host OS DNS and stop the background DNS server thread.
    ///
    /// Must run while the TUN device still exists. Bounded: it waits for one
    /// running resolver command and the ones that undo the changes.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        {
            let (lock, cv) = &*self.reconcile_state;
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.shutdown = true;
            guard.pending = None;
            cv.notify_all();
        }
        if let Ok(mut handle) = self.reconcile_thread.lock() {
            if let Some(join) = handle.take() {
                let _ = join.join();
            }
        }
        self.ctx.stop_watcher();
        let backend = {
            let mut mgr = self.ctx.lock_manager();
            mgr.shutdown();
            mgr.active_backend()
        };
        self.set_os_backend(backend.as_str());
        if let Ok(mut tx) = self.shutdown_tx.lock() {
            if let Some(sender) = tx.take() {
                let _ = sender.send(());
            }
        }
        if let Ok(mut handle) = self.thread.lock() {
            if let Some(join) = handle.take() {
                let _ = join.join();
            }
        }
    }
}

impl Drop for DnsHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::os::fake::FakeHost;
    use super::*;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use yip_dns::wire::{
        encode_response, parse_query, DnsResponse, QType, RData, Rcode, ResourceRecord,
    };
    use yip_membership::names::{NameClaim, NameSource};

    fn sample_overlay_v6() -> Ipv6Addr {
        "fd12:3456:789a::1".parse().unwrap()
    }

    fn build_query_wire(
        id: u16,
        qname: &str,
        qtype: u16,
        edns_ver: Option<u8>,
        edns_udp_size: u16,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        buf.extend_from_slice(&(u16::from(edns_ver.is_some())).to_be_bytes()); // ARCOUNT
        for label in qname.trim_end_matches('.').split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        if let Some(ver) = edns_ver {
            buf.push(0); // root name
            buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT
            buf.extend_from_slice(&edns_udp_size.to_be_bytes()); // UDP payload size
            buf.push(0); // extended RCODE
            buf.push(ver); // EDNS version
            buf.extend_from_slice(&0u16.to_be_bytes()); // Z flags
            buf.extend_from_slice(&0u16.to_be_bytes()); // RDLEN=0
        }
        buf
    }

    fn extract_qname_wire(resp: &[u8]) -> &[u8] {
        let mut idx = 12;
        while idx < resp.len() && resp[idx] != 0 {
            idx += 1 + usize::from(resp[idx]);
        }
        &resp[12..=idx]
    }

    fn test_name_table() -> Arc<NameTable> {
        let claims = vec![
            NameClaim {
                node_id: [1u8; 16],
                base_name: "laptop".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 100,
                source: NameSource::CaPinned,
                ipv6: "fd12:3456:789a::10".parse().unwrap(),
                ipv4: Some(Ipv4Addr::new(10, 99, 0, 10)),
            },
            NameClaim {
                node_id: [2u8; 16],
                base_name: "v6only".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 101,
                source: NameSource::CaPinned,
                ipv6: "fd12:3456:789a::20".parse().unwrap(),
                ipv4: None,
            },
        ];
        Arc::new(NameTable::build(claims))
    }

    #[test]
    fn source_ip_guard_allows_local_and_cidrs_blocks_remote() {
        let own_v6 = sample_overlay_v6();
        let allow = vec![
            IpCidr::V4(Ipv4Addr::new(172, 17, 0, 0), 16),
            IpCidr::V6("fc00:db8::".parse().unwrap(), 64),
        ];

        assert!(is_source_allowed(IpAddr::V6(own_v6), own_v6, &allow));
        assert!(is_source_allowed(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            own_v6,
            &allow
        ));
        assert!(is_source_allowed(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            own_v6,
            &allow
        ));
        assert!(is_source_allowed(
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 42)),
            own_v6,
            &allow
        ));
        assert!(is_source_allowed(
            IpAddr::V6("fc00:db8::99".parse().unwrap()),
            own_v6,
            &allow
        ));
        // IPv4-mapped loopback & allowed CIDR.
        assert!(is_source_allowed(
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
            own_v6,
            &allow
        ));
        assert!(is_source_allowed(
            IpAddr::V6("::ffff:172.17.1.2".parse().unwrap()),
            own_v6,
            &allow
        ));

        // Remote mesh peer IPv6 and unallowed LAN IPv4 must be blocked.
        assert!(!is_source_allowed(
            IpAddr::V6("fd12:3456:789a::2".parse().unwrap()),
            own_v6,
            &allow
        ));
        assert!(!is_source_allowed(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            own_v6,
            &allow
        ));
    }

    #[test]
    fn filter_looping_upstreams_strips_self_and_systemd_stubs() {
        let own_v6 = sample_overlay_v6();
        let listen_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let upstreams: Vec<SocketAddr> = vec![
            "127.0.0.1:53".parse().unwrap(),
            format!("[{own_v6}]:53").parse().unwrap(),
            "127.0.0.53:53".parse().unwrap(),
            "127.0.0.54:53".parse().unwrap(),
            "[::ffff:127.0.0.53]:53".parse().unwrap(),
            "[::ffff:127.0.0.1]:5353".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            "[2606:4700:4700::1111]:53".parse().unwrap(),
        ];

        let (kept, stripped) = filter_looping_upstreams(&upstreams, listen_ip, own_v6);
        assert_eq!(stripped, 6);
        assert_eq!(
            kept,
            vec![
                "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap(),
            ]
        );

        // When listen_ip is unspecified (`0.0.0.0` or `::`), loopback addresses
        // (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`) must also be treated as looping.
        let unspec_upstreams: Vec<SocketAddr> = vec![
            "127.0.0.1:53".parse().unwrap(),
            "[::1]:53".parse().unwrap(),
            "[::ffff:127.0.0.1]:53".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
        ];
        for unspec in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            let (kept_u, stripped_u) = filter_looping_upstreams(&unspec_upstreams, unspec, own_v6);
            assert_eq!(stripped_u, 3);
            assert_eq!(kept_u, vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn negative_failure_cache_hits_expires_and_evicts() {
        let mut cache = forward::NegativeFailureCache::new(2, Duration::from_secs(5));
        let t0 = Instant::now();
        let up1: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let up2: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let up3: SocketAddr = "9.9.9.9:53".parse().unwrap();

        assert!(!cache.is_failed("example.com", 1, up1, t0));
        cache.record_failure("example.com".to_owned(), 1, up1, t0);
        assert!(cache.is_failed("example.com", 1, up1, t0 + Duration::from_secs(4)));
        // Different QTYPE is independent.
        assert!(!cache.is_failed("example.com", 28, up1, t0 + Duration::from_secs(4)));
        // Expires at TTL boundary.
        assert!(!cache.is_failed("example.com", 1, up1, t0 + Duration::from_secs(5)));
        assert_eq!(cache.len(), 0);

        // Bounded eviction keeps capacity <= max_entries.
        cache.record_failure("a.test".to_owned(), 1, up1, t0);
        cache.record_failure("b.test".to_owned(), 1, up2, t0 + Duration::from_secs(1));
        cache.record_failure("c.test".to_owned(), 1, up3, t0 + Duration::from_secs(2));
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_failed("a.test", 1, up1, t0 + Duration::from_secs(2)));
        assert!(cache.is_failed("b.test", 1, up2, t0 + Duration::from_secs(2)));
        assert!(cache.is_failed("c.test", 1, up3, t0 + Duration::from_secs(2)));
    }

    #[tokio::test]
    async fn loopback_udp_and_tcp_stub_server_local_and_tc_retry_forwarding() {
        // Bind a mock upstream on 127.0.0.2:0 (distinct from stub's 127.0.0.1 so loop guard keeps it).
        // FreeBSD/OpenBSD/macOS only assign 127.0.0.1 to lo0 by default, so fall back to [::1]:0.
        let mock_udp = match UdpSocket::bind("127.0.0.2:0").await {
            Ok(sock) => sock,
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                UdpSocket::bind("[::1]:0").await.unwrap()
            }
            Err(e) => panic!("bind mock upstream UDP: {e}"),
        };
        let mock_addr = mock_udp.local_addr().unwrap();
        let mock_tcp = TcpListener::bind(mock_addr).await.unwrap();

        // Mock UDP upstream: answers `plain.corp.example` directly, sets TC=1 for `big.corp.example`.
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            for _ in 0..8 {
                let Ok((n, src)) = mock_udp.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(q) = parse_query(&buf[..n]) else {
                    continue;
                };
                let qname = q.qname_labels_lower.join(".");
                if qname == "big.corp.example" {
                    // Reply with TC=1 so forwarder retries over TCP.
                    let mut reply = encode_response(
                        &DnsResponse {
                            id: q.id,
                            rd: q.rd,
                            ra: true,
                            aa: false,
                            rcode: Rcode::NoError,
                            qname_raw: q.qname_raw,
                            qtype: q.qtype,
                            qclass: q.qclass,
                            answers: Vec::new(),
                            authorities: Vec::new(),
                            additionals: Vec::new(),
                            edns_client_max: None,
                            ede: None,
                        },
                        false,
                    );
                    reply[2] |= 0x02; // Set TC=1
                    let _ = mock_udp.send_to(&reply, src).await;
                } else {
                    let reply = encode_response(
                        &DnsResponse {
                            id: q.id,
                            rd: q.rd,
                            ra: true,
                            aa: false,
                            rcode: Rcode::NoError,
                            qname_raw: q.qname_raw,
                            qtype: q.qtype,
                            qclass: q.qclass,
                            answers: vec![ResourceRecord {
                                name: qname,
                                ttl: 30,
                                rdata: RData::A(Ipv4Addr::new(198, 51, 100, 7)),
                            }],
                            authorities: Vec::new(),
                            additionals: Vec::new(),
                            edns_client_max: q.edns.map(|e| e.udp_payload_size),
                            ede: None,
                        },
                        false,
                    );
                    let _ = mock_udp.send_to(&reply, src).await;
                }
            }
        });

        // Mock TCP upstream: serves full answer for `big.corp.example` after UDP TC=1 retry.
        let tcp_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = mock_tcp.accept().await {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut msg = vec![0u8; len];
                    if stream.read_exact(&mut msg).await.is_ok() {
                        if let Ok(q) = parse_query(&msg) {
                            let reply = encode_response(
                                &DnsResponse {
                                    id: q.id,
                                    rd: q.rd,
                                    ra: true,
                                    aa: false,
                                    rcode: Rcode::NoError,
                                    qname_raw: q.qname_raw,
                                    qtype: q.qtype,
                                    qclass: q.qclass,
                                    answers: vec![ResourceRecord {
                                        name: q.qname_labels_lower.join("."),
                                        ttl: 45,
                                        rdata: RData::A(Ipv4Addr::new(198, 51, 100, 99)),
                                    }],
                                    authorities: Vec::new(),
                                    additionals: Vec::new(),
                                    edns_client_max: q.edns.map(|e| e.udp_payload_size),
                                    ede: None,
                                },
                                true,
                            );
                            let mut framed = Vec::with_capacity(2 + reply.len());
                            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&reply);
                            let _ = stream.write_all(&framed).await;
                        }
                    }
                }
            }
        });

        let split = SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "corp.example".to_owned(),
                upstreams: vec![mock_addr],
                origin: RuleOrigin::Local,
            }],
            &[],
        );

        let snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: Some((Ipv4Addr::new(10, 99, 0, 0), 24)),
            split,
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };

        let handle = DnsHandle::start(snap, DnsMode::None, "yip0");
        let stub_addr = handle
            .actual_listen_addr()
            .expect("loopback DNS stub should bind");

        // Direct lookup helper check.
        assert_eq!(
            handle.lookup("LAPTOP.yip.internal.").unwrap().ipv6,
            "fd12:3456:789a::10".parse::<Ipv6Addr>().unwrap()
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut resp_buf = [0u8; 4096];

        // 1. Local AAAA with 0x20 mixed-case preservation + EDNS0 OPT echo.
        let q = build_query_wire(
            0x1122,
            "LaPtOp.YiP.iNtErNaL",
            QType::Aaaa.to_u16(),
            Some(0),
            1232,
        );
        client.send_to(&q, stub_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        let r = &resp_buf[..n];
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), 0x1122);
        assert_eq!(r[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1); // ANCOUNT=1
        assert_eq!(u16::from_be_bytes([r[10], r[11]]), 1); // ARCOUNT=1 (OPT echoed)
        assert_eq!(extract_qname_wire(r), b"\x06LaPtOp\x03YiP\x08iNtErNaL\x00");

        // 2. Local A hit (`laptop`) and NODATA (`v6only`).
        let q_a = build_query_wire(0x1123, "laptop.yip.internal", QType::A.to_u16(), None, 0);
        client.send_to(&q_a, stub_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp_buf[6], resp_buf[7]]), 1); // ANCOUNT=1
        assert_eq!(&resp_buf[n - 4..n], &[10, 99, 0, 10]);

        let q_nodata = build_query_wire(0x1124, "v6only.yip.internal", QType::A.to_u16(), None, 0);
        client.send_to(&q_nodata, stub_addr).await.unwrap();
        let (_n, _) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf[3] & 0x0F, 0); // NOERROR (not NXDOMAIN)
        assert_eq!(u16::from_be_bytes([resp_buf[6], resp_buf[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([resp_buf[8], resp_buf[9]]), 1); // NSCOUNT=1 (synthetic SOA)

        // 3. Local NXDOMAIN under mesh domain.
        let q_nx = build_query_wire(0x1125, "ghost.yip.internal", QType::Aaaa.to_u16(), None, 0);
        client.send_to(&q_nx, stub_addr).await.unwrap();
        let (_n, _) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf[3] & 0x0F, 3); // NXDOMAIN
        assert_eq!(u16::from_be_bytes([resp_buf[8], resp_buf[9]]), 1); // NSCOUNT=1 (SOA)

        // 4. Local reverse PTR (`10.0.99.10.in-addr.arpa`).
        let q_ptr = build_query_wire(
            0x1126,
            "10.0.99.10.in-addr.arpa",
            QType::Ptr.to_u16(),
            None,
            0,
        );
        client.send_to(&q_ptr, stub_addr).await.unwrap();
        let (_n, _) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp_buf[6], resp_buf[7]]), 1); // ANCOUNT=1

        // 5. EDNS version > 0 -> BADVERS (extended RCODE 16).
        let q_bv = build_query_wire(
            0x1127,
            "laptop.yip.internal",
            QType::Aaaa.to_u16(),
            Some(1),
            1232,
        );
        client.send_to(&q_bv, stub_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf[3] & 0x0F, 0); // low 4 bits of 16 == 0
        assert_eq!(u16::from_be_bytes([resp_buf[10], resp_buf[11]]), 1); // OPT RR present
                                                                         // Extended RCODE byte in OPT RR is 1 (1 << 4 == 16 == BADVERS).
        assert!(n >= 12 + 11);
        let opt_start = n - 11;
        assert_eq!(resp_buf[opt_start + 5], 1);

        // 6. Split-DNS forwarding over UDP (`plain.corp.example`).
        let q_fwd = build_query_wire(0x2233, "plain.corp.example", QType::A.to_u16(), None, 0);
        client.send_to(&q_fwd, stub_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), 0x2233);
        assert_eq!(resp_buf[3] & 0x0F, 0);
        assert_eq!(&resp_buf[n - 4..n], &[198, 51, 100, 7]);

        // 7. Split-DNS forwarding with UDP TC=1 -> automatic TCP retry (`big.corp.example`).
        let q_tc = build_query_wire(0x2244, "big.corp.example", QType::A.to_u16(), None, 0);
        client.send_to(&q_tc, stub_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), 0x2244);
        assert_eq!(resp_buf[3] & 0x0F, 0);
        assert_eq!(&resp_buf[n - 4..n], &[198, 51, 100, 99]);

        // 8. TCP stub server + MAX_TCP_QUERIES_PER_CONN (16) enforcement.
        let mut tcp = TcpStream::connect(stub_addr).await.unwrap();
        for i in 0..server::MAX_TCP_QUERIES_PER_CONN {
            let q_tcp = build_query_wire(
                0x3000 + i as u16,
                "laptop.yip.internal",
                QType::A.to_u16(),
                None,
                0,
            );
            let mut framed = Vec::with_capacity(2 + q_tcp.len());
            framed.extend_from_slice(&(q_tcp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&q_tcp);
            tcp.write_all(&framed).await.unwrap();

            let mut len_buf = [0u8; 2];
            tcp.read_exact(&mut len_buf).await.unwrap();
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; resp_len];
            tcp.read_exact(&mut body).await.unwrap();
            assert_eq!(u16::from_be_bytes([body[0], body[1]]), 0x3000 + i as u16);
            assert_eq!(&body[resp_len - 4..resp_len], &[10, 99, 0, 10]);
        }

        // The 17th query on the same TCP connection must see EOF (server closed connection).
        let q_extra = build_query_wire(0x3099, "laptop.yip.internal", QType::A.to_u16(), None, 0);
        let mut framed = Vec::with_capacity(2 + q_extra.len());
        framed.extend_from_slice(&(q_extra.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q_extra);
        let _ = tcp.write_all(&framed).await;
        let mut eof_buf = [0u8; 2];
        let read_res = tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut eof_buf))
            .await
            .unwrap();
        assert!(
            read_res.is_err(),
            "TCP connection should close after MAX_TCP_QUERIES_PER_CONN"
        );

        handle.shutdown();
        udp_task.abort();
        tcp_task.abort();
    }

    #[test]
    fn dns_handle_status_reflects_bind_failure_honestly() {
        // An unroutable documentation IPv6 address cannot be bound locally,
        // so `actual_listen_addr()` and `status().listen_addr` must be `None`.
        let snap = DnsSnapshot {
            names: Arc::new(NameTable::default()),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "[2001:db8::99]:5353".parse().unwrap(),
        };
        let handle = DnsHandle::start(snap, DnsMode::None, "yip0");
        assert_eq!(handle.actual_listen_addr(), None);
        assert_eq!(handle.status().listen_addr, None);
        handle.shutdown();
    }

    fn os_snapshot() -> DnsSnapshot {
        DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        }
    }

    fn start_on(host: &Arc<FakeHost>, mode: DnsMode) -> DnsHandle {
        DnsHandle::start_with_ops(
            os_snapshot(),
            mode,
            "yip0",
            forward::DnsForwarder::new(),
            Arc::clone(host) as Arc<dyn os::OsDnsOps>,
        )
    }

    /// As if the stub had port 53, which a test can't bind.
    fn on_port_53(handle: &DnsHandle, mode: DnsMode) {
        *handle.ctx.actual_listen_addr.write().unwrap() = Some("127.0.0.1:53".parse().unwrap());
        handle.reconcile_os_dns(mode);
        handle.flush_os_reconcile();
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Runs the test `f` and fails it if it has not finished within 30 s: a
    /// watcher that never stops hangs a reload or yipd's exit, and would
    /// hang the test too.
    fn within(test: &str, f: impl FnOnce() + Send + 'static) {
        let (tx, rx) = std::sync::mpsc::channel();
        let run = std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("{test}: timed out"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::panic::resume_unwind(run.join().expect_err("it panicked"))
            }
        }
    }

    /// How often the host was asked `command` while `window` passed, and
    /// the most watcher polls (one per 20 ms at best) that fit in it.
    fn asked_while(host: &Arc<FakeHost>, command: &str, window: Duration) -> (usize, u128) {
        host.with(|h| h.commands.clear());
        let start = Instant::now();
        std::thread::sleep(window);
        let asked = host.with(|h| h.commands.iter().filter(|c| *c == command).count());
        (asked, start.elapsed().as_millis() / 20 + 1)
    }

    fn corp_rule() -> SplitDnsTable {
        SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "corp.example".to_owned(),
                upstreams: vec!["1.1.1.1:53".parse().unwrap()],
                origin: RuleOrigin::Local,
            }],
            &[],
        )
    }

    #[test]
    fn resolved_is_told_the_port_follows_changes_and_is_reverted() {
        within(
            "resolved_is_told_the_port_follows_changes_and_is_reverted",
            || {
                let host = FakeHost::new(|h| {
                    h.programs.insert("resolvectl");
                });
                let handle = start_on(&host, DnsMode::Auto);
                assert_eq!(handle.os_backend(), "systemd-resolved");
                let bound = handle.actual_listen_addr().unwrap().to_string();
                assert_eq!(host.with(|h| h.resolved["yip0"][0][1].clone()), bound);

                // Only a change of the domains reaches the host.
                let update = |domain: &str, split: SplitDnsTable| {
                    host.with(|h| h.commands.clear());
                    handle.update_peer_state(
                        test_name_table(),
                        domain.into(),
                        None,
                        split,
                        Vec::new(),
                    );
                    handle.flush_os_reconcile();
                    host.with(|h| h.commands.join("\n"))
                };
                assert!(update("yip.internal", corp_rule()).contains(" yip.internal ~corp.example"));
                assert!(update("b.internal", corp_rule()).contains(" b.internal ~corp.example"));
                assert_eq!(update("b.internal", corp_rule()), "");
                host.with(|h| h.commands.clear());
                let mut snap = (*handle.snapshot()).clone();
                snap.mesh_domain = "c.internal".to_owned();
                handle.update_snapshot(snap);
                handle.flush_os_reconcile();
                assert!(host.with(|h| h.commands.join("\n").contains(" c.internal ")));

                handle.shutdown();
                assert_eq!(handle.os_backend(), "none");
                assert!(host.with(|h| h.resolved.is_empty()));
                // A request that comes late changes nothing any more.
                handle.reconcile_os_dns(DnsMode::Auto);
                assert!(host.with(|h| h.resolved.is_empty()));
            },
        );
    }

    #[test]
    fn a_stub_that_is_not_bound_or_not_on_port_53_gets_no_resolv_conf() {
        within(
            "a_stub_that_is_not_bound_or_not_on_port_53_gets_no_resolv_conf",
            || {
                let host = FakeHost::new(|h| h.set_resolv_conf("nameserver 9.9.9.9\n"));
                let handle = start_on(&host, DnsMode::ResolvConf);
                assert_eq!(handle.os_backend(), "none");
                *handle.ctx.actual_listen_addr.write().unwrap() = None;
                handle.reconcile_os_dns(DnsMode::ResolvConf);
                handle.flush_os_reconcile();
                assert_eq!(handle.os_backend(), "none");
                assert_eq!(
                    host.with(|h| h.resolv_conf().to_owned()),
                    "nameserver 9.9.9.9\n"
                );
            },
        );
    }

    /// A PeerManager that goes away puts the host's DNS back, even while
    /// another part of yipd still holds the stub's handle.
    #[test]
    fn a_dropped_peer_manager_puts_the_hosts_dns_back() {
        within("a_dropped_peer_manager_puts_the_hosts_dns_back", || {
            let host = FakeHost::new(|h| {
                h.programs.insert("resolvectl");
            });
            let handle = Arc::new(start_on(&host, DnsMode::Auto));
            assert_eq!(handle.os_backend(), "systemd-resolved");
            let mut pm = crate::peer_manager::testutil::test_peer_manager();
            pm.set_dns(
                Arc::clone(&handle),
                Vec::new(),
                DnsMode::Auto,
                Vec::new(),
                None,
            );
            drop(pm);
            assert_eq!(handle.os_backend(), "none");
            assert!(host.with(|h| h.resolved.is_empty()));
        });
    }

    #[test]
    fn a_stub_not_listening_over_udp_leaves_systemd_resolved_alone() {
        within(
            "a_stub_not_listening_over_udp_leaves_systemd_resolved_alone",
            || {
                let host = FakeHost::new(|h| {
                    h.programs.insert("resolvectl");
                });
                let handle = start_on(&host, DnsMode::None);
                *handle.ctx.actual_listen_addr.write().unwrap() = None;
                handle.reconcile_os_dns(DnsMode::Auto);
                handle.flush_os_reconcile();
                assert_eq!(handle.os_backend(), "none");
                assert!(host.with(|h| h.resolved.is_empty()));
                handle.shutdown();
            },
        );
    }

    /// openresolv is asked for the other interfaces' servers every tenth
    /// poll, not at every one: each ask runs a program.
    #[test]
    fn the_watcher_asks_openresolv_every_tenth_poll() {
        within("the_watcher_asks_openresolv_every_tenth_poll", || {
            let host = FakeHost::new(|h| {
                h.programs.insert("resolvconf");
                h.entries
                    .push(("eth0".into(), "nameserver 192.0.2.8\n".into(), false));
            });
            let handle = start_on(&host, DnsMode::None);
            on_port_53(&handle, DnsMode::Resolvconf);
            assert_eq!(handle.os_backend(), "resolvconf");
            let (asked, polls) = asked_while(&host, "resolvconf -l", Duration::from_secs(1));
            assert!(
                asked >= 1 && asked as u128 <= polls / 10 + 1,
                "asked {asked} times in at most {polls} polls"
            );
            drop(handle);
        });
    }

    /// A host DNS that could not be set up is tried again every thirtieth
    /// poll, not at every one.
    #[test]
    fn an_unsettled_host_is_retried_every_thirtieth_poll() {
        within("an_unsettled_host_is_retried_every_thirtieth_poll", || {
            let host = FakeHost::new(|h| {
                h.programs.insert("resolvectl");
                h.failing.insert("resolvectl status");
            });
            let handle = start_on(&host, DnsMode::Auto);
            assert_eq!(handle.os_backend(), "none");
            wait_for("a retry", || {
                host.with(|h| {
                    h.commands
                        .iter()
                        .filter(|c| *c == "resolvectl status")
                        .count()
                        > 1
                })
            });
            let (tried, polls) =
                asked_while(&host, "resolvectl status", Duration::from_millis(1500));
            assert!(
                tried as u128 <= polls / 30 + 1,
                "tried {tried} times in at most {polls} polls"
            );
            handle.shutdown();
        });
    }

    #[test]
    fn upstreams_follow_the_host_and_none_puts_it_back() {
        within("upstreams_follow_the_host_and_none_puts_it_back", || {
            let lease = "nameserver 9.9.9.9\n";
            let host = FakeHost::new(|h| h.set_resolv_conf(lease));
            let handle = start_on(&host, DnsMode::None);
            assert!(host.with(|h| h.commands.is_empty() && h.dirs.is_empty()));
            let upstream = || handle.snapshot().fallback_upstreams.first().copied();
            let addr = |s: &str| s.parse::<SocketAddr>().ok();

            // resolv.conf: overwritten by a DHCP client.
            on_port_53(&handle, DnsMode::ResolvConf);
            assert_eq!(handle.os_backend(), "resolv-conf");
            assert_eq!(upstream(), addr("9.9.9.9:53"));
            let lease = "nameserver 8.8.4.4\n";
            host.with(|h| h.set_resolv_conf(lease));
            wait_for("the new lease", || upstream() == addr("8.8.4.4:53"));
            assert!(host.with(|h| h.resolv_conf().starts_with(os::MANAGED_HEADER)));

            // A reload to dns_mode=none, with the stub still running.
            handle.reconcile_os_dns(DnsMode::None);
            handle.flush_os_reconcile();
            assert_eq!(host.with(|h| h.resolv_conf().to_owned()), lease);
            assert_eq!(upstream(), None);
            assert!(handle.ctx.watcher_thread.lock().unwrap().is_none());
            handle.update_peer_state(
                test_name_table(),
                "b.internal".to_owned(),
                None,
                corp_rule(),
                Vec::new(),
            );
            handle.flush_os_reconcile();
            assert_eq!(host.with(|h| h.resolv_conf().to_owned()), lease);

            // openresolv: another interface.
            host.with(|h| {
                h.programs.insert("resolvconf");
                h.entries.push(("eth0".into(), lease.into(), false));
            });
            on_port_53(&handle, DnsMode::Resolvconf);
            assert_eq!(handle.os_backend(), "resolvconf");
            host.with(|h| h.entries[0].1 = "nameserver 192.0.2.8\n".into());
            wait_for("openresolv", || upstream() == addr("192.0.2.8:53"));

            // A VPN takes the host's DNS over, and gives it back.
            host.with(|h| {
                h.entries
                    .push(("wg0".into(), "nameserver 10.0.0.1\n".into(), true));
            });
            wait_for("the withdrawal", || handle.os_backend() == "none");
            assert_eq!(upstream(), None);
            host.with(|h| h.entries.retain(|e| e.0 != "wg0"));
            wait_for("the return", || handle.os_backend() == "resolvconf");
            assert_eq!(upstream(), addr("192.0.2.8:53"));

            // Dropped without a shutdown().
            drop(handle);
            host.with(|h| {
                assert_eq!(h.entries.len(), 1);
                assert!(h.state_files().is_empty());
            });
        });
    }

    #[test]
    fn a_host_that_can_not_be_put_back_keeps_a_working_stub() {
        within(
            "a_host_that_can_not_be_put_back_keeps_a_working_stub",
            || {
                let host = FakeHost::new(|h| h.set_resolv_conf("nameserver 9.9.9.9\n"));
                let handle = start_on(&host, DnsMode::None);
                on_port_53(&handle, DnsMode::ResolvConf);
                host.with(|h| h.read_only = [std::path::PathBuf::from("/etc")].into());
                handle.reconcile_os_dns(DnsMode::None);
                handle.flush_os_reconcile();
                assert_eq!(handle.os_backend(), "resolv-conf");
                assert_eq!(handle.snapshot().fallback_upstreams.len(), 1);
                host.with(|h| h.read_only.clear());
                handle.shutdown();
                assert_eq!(
                    host.with(|h| h.resolv_conf().to_owned()),
                    "nameserver 9.9.9.9\n"
                );
            },
        );
    }

    #[test]
    fn update_peer_state_preserves_fallback_upstreams_and_helpers() {
        assert_eq!(
            effective_os_listen_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            effective_os_listen_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            effective_os_listen_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );

        let snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: vec![
                "127.0.0.53:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ],
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let handle = DnsHandle::start(snap, DnsMode::None, "yip0");
        assert!(format!("{handle:?}").contains("DnsHandle"));
        assert_eq!(handle.loop_prevented_count(), 1);
        assert_eq!(
            handle.snapshot().fallback_upstreams,
            vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );

        // `update_peer_state` updates PeerManager-owned fields while atomically preserving
        // `fallback_upstreams` and `listen_addr`.
        let new_split = SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "corp.example".to_owned(),
                upstreams: vec!["8.8.8.8:53".parse().unwrap()],
                origin: RuleOrigin::Local,
            }],
            &[],
        );
        handle.update_peer_state(
            Arc::new(NameTable::default()),
            "acme.internal".to_owned(),
            Some((Ipv4Addr::new(10, 99, 0, 1), 24)),
            new_split,
            vec![IpCidr::V4(Ipv4Addr::new(172, 17, 0, 0), 16)],
        );
        let after = handle.snapshot();
        assert_eq!(after.mesh_domain, "acme.internal");
        assert_eq!(
            after.fallback_upstreams,
            vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(after.split.rules().len(), 1);
        assert_eq!(after.allow_cidrs.len(), 1);
        handle.shutdown();
    }

    #[test]
    fn loop_filter_source_guard_sanitize_and_effective_ip_edge_cases() {
        // IPv4-mapped unspecified listen_ip (`::ffff:0.0.0.0`) still strips loopback upstreams.
        let v4_mapped_unspec: IpAddr = IpAddr::V6("::ffff:0.0.0.0".parse().unwrap());
        let (filtered, stripped) = filter_looping_upstreams(
            &[
                "127.0.0.1:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ],
            v4_mapped_unspec,
            sample_overlay_v6(),
        );
        assert_eq!(stripped, 1);
        assert_eq!(filtered, vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]);

        // IPv4-mapped own_overlay_ipv6 matches its canonical IPv4 upstream.
        let mapped_own: Ipv6Addr = "::ffff:10.20.30.40".parse().unwrap();
        let (filtered, stripped) = filter_looping_upstreams(
            &[
                "10.20.30.40:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ],
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            mapped_own,
        );
        assert_eq!(stripped, 1);
        assert_eq!(filtered, vec!["8.8.8.8:53".parse::<SocketAddr>().unwrap()]);

        // `is_source_allowed`: canonical IPv4 matching IPv4-mapped own_overlay_ipv6.
        assert!(is_source_allowed(
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            mapped_own,
            &[],
        ));
        // `is_source_allowed`: IPv4-mapped IPv6 matching an IPv4 allow_cidr AND a V6 allow_cidr
        // (kills `cidr.contains(src_ip) || cidr.contains(canon)` -> `&&`, since V6 CIDR matches
        // `src_ip` but not canonical V4 `canon`).
        assert!(is_source_allowed(
            IpAddr::V6("::ffff:10.99.0.5".parse().unwrap()),
            sample_overlay_v6(),
            &[IpCidr::V4(Ipv4Addr::new(10, 99, 0, 0), 24)],
        ));
        assert!(is_source_allowed(
            IpAddr::V6("::ffff:10.99.0.5".parse().unwrap()),
            sample_overlay_v6(),
            &[IpCidr::V6("::ffff:10.99.0.0".parse().unwrap(), 120)],
        ));

        // `effective_os_listen_ip` preserves non-unspecified IPv6 addresses.
        let specific_v6 = IpAddr::V6("fd12:3456::1".parse().unwrap());
        assert_eq!(effective_os_listen_ip(specific_v6), specific_v6);

        // `sanitize_snapshot` strips looping upstreams inside split-DNS rules and increments counter.
        let split_with_loop = SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "corp.example".to_owned(),
                upstreams: vec![
                    "127.0.0.53:53".parse().unwrap(),
                    "9.9.9.9:53".parse().unwrap(),
                ],
                origin: RuleOrigin::Local,
            }],
            &[],
        );
        let snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: split_with_loop,
            fallback_upstreams: vec!["1.1.1.1:53".parse().unwrap()],
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let handle = DnsHandle::start(snap, DnsMode::None, "yip0");
        assert_eq!(handle.loop_prevented_count(), 1);
        assert_eq!(
            handle.snapshot().split.rules()[0].upstreams,
            vec!["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );
        handle.shutdown();

        // Non-looping snapshot has loop_prevented_count() == 0 (kills `-> 1`).
        let clean_snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: vec!["1.1.1.1:53".parse().unwrap()],
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let clean_handle = DnsHandle::start(clean_snap, DnsMode::None, "yip0");
        assert_eq!(clean_handle.loop_prevented_count(), 0);
        clean_handle.shutdown();
    }
}
