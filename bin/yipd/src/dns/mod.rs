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
use std::sync::atomic::{AtomicU64, Ordering};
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
            "yipd: warning: an exit-node default route (0.0.0.0/0 or ::/0) is active while \
             dns_mode=none; host DNS queries may leak or fail to reach local resolvers. \
             Pass --accept-dns or set dns_mode=auto to configure host OS DNS."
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
    os_manager: Arc<Mutex<os::OsDnsManager>>,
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

    fn ensure_resolv_watcher_running(&self) {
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

        let os_manager = Arc::clone(&self.os_manager);
        let snapshot = Arc::clone(&self.snapshot);
        let loop_prevented = Arc::clone(&self.loop_prevented);
        let metrics = self.metrics.clone();

        let handle = std::thread::Builder::new()
            .name("yipd-dns-watch".to_owned())
            .spawn(move || {
                #[cfg(not(test))]
                const POLL_INTERVAL: Duration = Duration::from_secs(1);
                #[cfg(test)]
                const POLL_INTERVAL: Duration = Duration::from_millis(20);
                #[cfg(not(test))]
                const DEBOUNCE_DELAY: Duration = Duration::from_millis(500);
                #[cfg(test)]
                const DEBOUNCE_DELAY: Duration = Duration::from_millis(10);

                loop {
                    match stop_rx.recv_timeout(POLL_INTERVAL) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }

                    let needs_recovery = os_manager
                        .lock()
                        .map(|mgr| mgr.needs_external_overwrite_recovery())
                        .unwrap_or(false);
                    if !needs_recovery {
                        continue;
                    }

                    // 500ms debounce so multi-step DHCP writes settle before re-applying.
                    match stop_rx.recv_timeout(DEBOUNCE_DELAY) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }

                    let refreshed = os_manager
                        .lock()
                        .ok()
                        .and_then(|mut mgr| mgr.check_and_handle_external_overwrite());

                    if let Some(new_upstreams) = refreshed {
                        if let Ok(mut guard) = snapshot.write() {
                            let mut updated = (**guard).clone();
                            updated.fallback_upstreams = new_upstreams;
                            let sanitized =
                                sanitize_snapshot(updated, &loop_prevented, metrics.as_deref());
                            *guard = Arc::new(sanitized);
                        }
                    }
                }
            })
            .ok();

        *thread_guard = handle;
    }

    fn stop_resolv_watcher(&self) {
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

    fn reconcile_sync(&self, dns_mode: DnsMode) {
        if dns_mode == DnsMode::None {
            self.stop_resolv_watcher();
            if let Ok(mut mgr) = self.os_manager.lock() {
                mgr.restore();
            }
            self.set_os_backend(os::OsDnsBackend::None.as_str());
            self.replace_fallback_upstreams(Vec::new());
            return;
        }

        let Some(bound) = self.actual_listen_addr() else {
            eprintln!(
                "yipd: warning: DNS stub server did not bind; skipping host OS DNS configuration \
                 (dns_mode={})",
                dns_mode.as_str()
            );
            self.set_os_backend(os::OsDnsBackend::None.as_str());
            self.replace_fallback_upstreams(Vec::new());
            return;
        };

        let snap = self.snapshot();
        let os_cfg = build_os_dns_config(&self.dev, &snap, bound);

        let result = match self.os_manager.lock() {
            Ok(mut mgr) => mgr.reconcile(dns_mode, os_cfg),
            Err(poisoned) => poisoned.into_inner().reconcile(dns_mode, os_cfg),
        };

        self.set_os_backend(result.backend.as_str());
        if result.active {
            self.replace_fallback_upstreams(result.fallback_upstreams);
        } else {
            self.replace_fallback_upstreams(Vec::new());
        }

        if result.active && result.backend == os::OsDnsBackend::ResolvConf {
            self.ensure_resolv_watcher_running();
        } else {
            self.stop_resolv_watcher();
        }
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
        listen_ip: effective_os_listen_ip(bound_addr.ip()),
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

        let ctx = Arc::new(OsReconcileContext {
            snapshot,
            os_backend,
            actual_listen_addr,
            loop_prevented,
            metrics,
            dev: dev.into(),
            os_manager: Arc::new(Mutex::new(os::OsDnsManager::with_ops(ops))),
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
    pub fn shutdown(&self) {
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
        self.ctx.stop_resolv_watcher();
        if let Ok(mut mgr) = self.ctx.os_manager.lock() {
            mgr.restore();
        }
        self.set_os_backend(os::OsDnsBackend::None.as_str());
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
        let mock_udp = UdpSocket::bind("127.0.0.2:0").await.unwrap();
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

    #[test]
    fn dns_handle_os_dns_apply_reconcile_and_restore_lifecycle() {
        use std::collections::HashMap;
        use std::io;
        use std::path::{Path, PathBuf};
        use std::time::SystemTime;

        struct FakeOps {
            cmds: Mutex<Vec<(String, Vec<String>)>>,
            files: Mutex<HashMap<PathBuf, String>>,
        }

        impl os::OsDnsOps for FakeOps {
            fn command_exists(&self, program: &str) -> bool {
                program == "resolvectl"
            }
            fn run_command(
                &self,
                program: &str,
                args: &[&str],
                _stdin: Option<&str>,
            ) -> io::Result<os::CmdOutput> {
                self.cmds.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|s| (*s).to_owned()).collect(),
                ));
                Ok(os::CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            fn read_link(&self, _path: &Path) -> io::Result<PathBuf> {
                Ok(PathBuf::from("/run/systemd/resolve/stub-resolv.conf"))
            }
            fn read_to_string(&self, path: &Path) -> io::Result<String> {
                self.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
            }
            fn file_mtime(&self, _path: &Path) -> io::Result<SystemTime> {
                Ok(SystemTime::UNIX_EPOCH)
            }
            fn create_dir_0700(&self, _path: &Path) -> io::Result<()> {
                Ok(())
            }
            fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_path_buf(), content.to_owned());
                Ok(())
            }
            fn write_atomic_with_fsync(&self, path: &Path, content: &str) -> io::Result<()> {
                self.write_file_0600(path, content)
            }
            fn write_in_place_truncate(&self, path: &Path, content: &str) -> io::Result<()> {
                self.write_file_0600(path, content)
            }
            fn remove_file(&self, path: &Path) -> io::Result<()> {
                self.files.lock().unwrap().remove(path);
                Ok(())
            }
            fn path_exists(&self, path: &Path) -> bool {
                self.files.lock().unwrap().contains_key(path)
            }
        }

        let ops = Arc::new(FakeOps {
            cmds: Mutex::new(Vec::new()),
            files: Mutex::new(HashMap::new()),
        });

        let snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };

        let handle = DnsHandle::start_with_ops(
            snap.clone(),
            DnsMode::Auto,
            "yip0",
            forward::DnsForwarder::new(),
            Arc::clone(&ops) as Arc<dyn os::OsDnsOps>,
        );
        assert_eq!(handle.os_backend(), "systemd-resolved");

        // Updating split-DNS domains triggers reconcile.
        let mut updated = snap;
        updated.split = SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "corp.example".to_owned(),
                upstreams: vec!["1.1.1.1:53".parse().unwrap()],
                origin: RuleOrigin::Local,
            }],
            &[],
        );
        handle.update_snapshot(updated);
        handle.flush_os_reconcile();

        let cmds = ops.cmds.lock().unwrap().clone();
        assert!(
            cmds.iter().any(|(prog, args)| {
                prog == "resolvectl" && args.iter().any(|a| a == "~corp.example")
            }),
            "expected reconciled resolvectl domain with ~corp.example, got {cmds:?}"
        );

        // Shutdown reverts systemd-resolved link and resets backend to "none".
        handle.shutdown();
        assert_eq!(handle.os_backend(), "none");
        let last = ops.cmds.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            last,
            (
                "resolvectl".to_owned(),
                vec!["revert".to_owned(), "yip0".to_owned()]
            )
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

    #[test]
    fn os_reconcile_update_peer_state_watcher_and_drop_restore() {
        use std::collections::HashMap;
        use std::io;
        use std::path::{Path, PathBuf};
        use std::time::SystemTime;

        struct WatcherOps {
            cmds: Mutex<Vec<(String, Vec<String>)>>,
            files: Mutex<HashMap<PathBuf, String>>,
            allow_resolved: Mutex<bool>,
        }

        impl os::OsDnsOps for WatcherOps {
            fn command_exists(&self, program: &str) -> bool {
                program == "resolvectl" && *self.allow_resolved.lock().unwrap()
            }
            fn run_command(
                &self,
                program: &str,
                args: &[&str],
                _stdin: Option<&str>,
            ) -> io::Result<os::CmdOutput> {
                self.cmds.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|s| (*s).to_owned()).collect(),
                ));
                Ok(os::CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
                if *self.allow_resolved.lock().unwrap() && path == Path::new("/etc/resolv.conf") {
                    Ok(PathBuf::from("/run/systemd/resolve/stub-resolv.conf"))
                } else {
                    Err(io::Error::new(io::ErrorKind::NotFound, "not a link"))
                }
            }
            fn read_to_string(&self, path: &Path) -> io::Result<String> {
                self.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
            }
            fn file_mtime(&self, path: &Path) -> io::Result<SystemTime> {
                if self.files.lock().unwrap().contains_key(path) {
                    Ok(SystemTime::UNIX_EPOCH)
                } else {
                    Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
                }
            }
            fn create_dir_0700(&self, _path: &Path) -> io::Result<()> {
                Ok(())
            }
            fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_path_buf(), content.to_owned());
                Ok(())
            }
            fn write_atomic_with_fsync(&self, path: &Path, content: &str) -> io::Result<()> {
                self.write_file_0600(path, content)
            }
            fn write_in_place_truncate(&self, path: &Path, content: &str) -> io::Result<()> {
                self.write_file_0600(path, content)
            }
            fn remove_file(&self, path: &Path) -> io::Result<()> {
                self.files.lock().unwrap().remove(path);
                Ok(())
            }
            fn path_exists(&self, path: &Path) -> bool {
                self.files.lock().unwrap().contains_key(path)
            }
        }

        // 1. ResolvConf mode populates fallback_upstreams, starts watcher, recovers external overwrite,
        //    and stops watcher when switched to SystemdResolved or None.
        let ops = Arc::new(WatcherOps {
            cmds: Mutex::new(Vec::new()),
            files: Mutex::new(HashMap::from([(
                PathBuf::from("/etc/resolv.conf"),
                "nameserver 9.9.9.9\n".to_owned(),
            )])),
            allow_resolved: Mutex::new(false),
        });
        let snap = DnsSnapshot {
            names: test_name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: sample_overlay_v6(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let handle = DnsHandle::start_with_ops(
            snap.clone(),
            DnsMode::ResolvConf,
            "yip0",
            forward::DnsForwarder::new(),
            Arc::clone(&ops) as Arc<dyn os::OsDnsOps>,
        );
        assert_eq!(handle.os_backend(), "resolv-conf");
        assert_eq!(
            handle.snapshot().fallback_upstreams,
            vec!["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );
        assert!(handle.ctx.watcher_thread.lock().unwrap().is_some());

        // Simulate external overwrite of /etc/resolv.conf; watcher must recover and refresh upstreams.
        ops.files.lock().unwrap().insert(
            PathBuf::from("/etc/resolv.conf"),
            "nameserver 8.8.4.4\n".to_owned(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if handle.snapshot().fallback_upstreams
                == vec!["8.8.4.4:53".parse::<SocketAddr>().unwrap()]
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            handle.snapshot().fallback_upstreams,
            vec!["8.8.4.4:53".parse::<SocketAddr>().unwrap()]
        );

        // Switching to SystemdResolved stops the resolv.conf watcher.
        *ops.allow_resolved.lock().unwrap() = true;
        handle.reconcile_os_dns(DnsMode::SystemdResolved);
        handle.flush_os_reconcile();
        assert_eq!(handle.os_backend(), "systemd-resolved");
        assert!(handle.ctx.watcher_thread.lock().unwrap().is_none());

        // `update_peer_state` with ONLY mesh_domain changed triggers reconcile.
        ops.cmds.lock().unwrap().clear();
        handle.update_peer_state(
            test_name_table(),
            "mesh2.internal".to_owned(),
            None,
            SplitDnsTable::default(),
            Vec::new(),
        );
        handle.flush_os_reconcile();
        assert!(ops
            .cmds
            .lock()
            .unwrap()
            .iter()
            .any(|(p, a)| p == "resolvectl" && a.iter().any(|x| x == "mesh2.internal")));

        // `update_peer_state` with ONLY split domains changed triggers reconcile.
        ops.cmds.lock().unwrap().clear();
        let split_only = SplitDnsTable::build(
            &[SplitDnsRule {
                domain: "onlysplit.example".to_owned(),
                upstreams: vec!["1.1.1.1:53".parse().unwrap()],
                origin: RuleOrigin::Local,
            }],
            &[],
        );
        handle.update_peer_state(
            test_name_table(),
            "mesh2.internal".to_owned(),
            None,
            split_only.clone(),
            Vec::new(),
        );
        handle.flush_os_reconcile();
        assert!(ops
            .cmds
            .lock()
            .unwrap()
            .iter()
            .any(|(p, a)| p == "resolvectl" && a.iter().any(|x| x == "~onlysplit.example")));

        // `update_peer_state` with NEITHER mesh_domain nor split changed does NOT reconcile.
        ops.cmds.lock().unwrap().clear();
        handle.update_peer_state(
            Arc::new(NameTable::default()),
            "mesh2.internal".to_owned(),
            None,
            split_only,
            Vec::new(),
        );
        handle.flush_os_reconcile();
        assert!(ops.cmds.lock().unwrap().is_empty());

        // `update_snapshot` with ONLY mesh_domain changed triggers reconcile.
        ops.cmds.lock().unwrap().clear();
        let mut snap2 = (*handle.snapshot()).clone();
        snap2.mesh_domain = "mesh3.internal".to_owned();
        handle.update_snapshot(snap2);
        handle.flush_os_reconcile();
        assert!(ops
            .cmds
            .lock()
            .unwrap()
            .iter()
            .any(|(p, a)| p == "resolvectl" && a.iter().any(|x| x == "mesh3.internal")));

        // Dropping `DnsHandle` without explicit `shutdown()` still restores OS DNS.
        ops.cmds.lock().unwrap().clear();
        drop(handle);
        assert!(ops
            .cmds
            .lock()
            .unwrap()
            .iter()
            .any(|(p, a)| p == "resolvectl" && a == &["revert", "yip0"]));

        // `update_peer_state` while `dns_mode == DnsMode::None` must NOT invoke OS reconcile.
        ops.cmds.lock().unwrap().clear();
        let none_handle = DnsHandle::start_with_ops(
            snap,
            DnsMode::None,
            "yip0",
            forward::DnsForwarder::new(),
            Arc::clone(&ops) as Arc<dyn os::OsDnsOps>,
        );
        none_handle.update_peer_state(
            test_name_table(),
            "changed.internal".to_owned(),
            None,
            SplitDnsTable::default(),
            Vec::new(),
        );
        none_handle.flush_os_reconcile();
        assert!(ops.cmds.lock().unwrap().is_empty());
        none_handle.shutdown();
    }
}
