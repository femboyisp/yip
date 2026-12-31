//! #386 acceptance: relay sharding end to end, in-process.
//!
//! The real `yip-ctrl` (its store, its reconciler, and the relay pull over
//! loopback HTTP, so acks and failure reports take the production path),
//! relays running the real [`RendezvousServer`] fed from that pull by
//! [`verify_manifest`] + [`apply_manifest`] (as `yip-rendezvous`'s pull loop
//! does), and two `PeerManager` nodes in one CA mesh with a derived network
//! id, which take the controller's relay lists and have no direct path to
//! each other, so all traffic relays.
//!
//! Deterministic: one fake millisecond clock drives the nodes, the relays and
//! the reconciler, and datagrams travel through an in-memory network instead
//! of UDP sockets. Wall-clock time is used only where the code under test
//! reads it itself: registration records' sequence numbers and freshness.
//! The controller's relay clock (pull stamps and the reconciler) is the
//! test's clock.

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use tokio::sync::watch;
use yip_ctrl::clock::CtrlClock;
use yip_ctrl::http::{serve_http, CtrlServerState, EnrollLimiter};
use yip_ctrl::presence::PresenceHub;
use yip_ctrl::relay_hub::RelayHub;
use yip_ctrl::relay_reconcile::MoveTimings;
use yip_ctrl::store::{now_unix, StoreHandle};
use yip_membership::cert::{cert_signing_body, rootset_signing_body};
use yip_membership::network_id::network_id_from_ca;
use yip_membership::RootSet;
use yip_proto::ctrl::{
    CreateMeshRequest, CreateRelayRequest, CreateTicketRequest, CtrlEnrollRequest,
    MeshRelaysResponse, PinMeshRelaysRequest, PutMeshRootsRequest, RelayManifest, RootsEntry,
    SignedRelayManifest,
};
use yip_rendezvous::ctrl_pull::{
    apply_manifest, load_saved, manifest_tag, save_rev, verify_manifest, Asked, Failure, PullState,
};
use yip_rendezvous::roots_dir::{hex16, ROOTS_SUFFIX};
use yip_rendezvous::server::{Limits, REG_TTL_MS as RELAY_REG_TTL_MS};
use yip_rendezvous::{Message, RendezvousServer};

use super::*;
use crate::relay_set::{SELF_LOOKUP_MISSES_DOWN, SELF_LOOKUP_TIMEOUT_MS};

const RELAY_A: &str = "relay-a";
const RELAY_B: &str = "relay-b";
/// Node tick spacing (production ticks every 10–50 ms).
const STEP_MS: u64 = 50;
/// The controller round: relays pull, the reconciler runs, nodes sync.
const ROUND_MS: u64 = 1_000;
/// The spec's bound on an unanswered probe: one registration refresh.
const MAX_PROBE_GAP_MS: u64 = REG_REFRESH_MS;
/// What the harness achieves: no probe lost at all (one ping a round).
const NO_LOSS_GAP_MS: u64 = 2 * ROUND_MS;

fn hex(b: &[u8]) -> String {
    crate::config::hex_encode(b)
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The timings the brief names, with the production health window: the
/// controller stamps pulls with the same (test) clock the reconciler runs
/// on (#454).
fn timings() -> MoveTimings {
    MoveTimings {
        dwell_secs: 3,
        hydrate_timeout_secs: 5,
        ..MoveTimings::default()
    }
}

/// A version-`version` root set listing `ca`, signed by `signer`.
fn root_set(ca: &SigningKey, signer: &SigningKey, version: u64) -> RootSet {
    let mut rs = RootSet {
        pq_keys: Default::default(),
        roots: vec![(ca.verifying_key().to_bytes(), sa("192.0.2.1:4000"))],
        version,
        ca_sig: [0u8; 64],
    };
    rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
    rs
}

fn rs_hex(rs: &RootSet) -> String {
    let mut b = Vec::new();
    rs.encode(&mut b);
    hex(&b)
}

/// The network id derived from `ca` (a self-certifying id).
fn net_of(ca: &SigningKey) -> [u8; 16] {
    network_id_from_ca(&ca.verifying_key().to_bytes())
}

/// A member of network `net` under CA `ca`, at `addr`.
fn membership(
    ca: &SigningKey,
    net: [u8; 16],
    pubkey: [u8; 32],
    sign: &SigningKey,
    addr: SocketAddr,
) -> Membership {
    let mut cert = Cert {
        version: 1,
        member_pubkey: pubkey,
        member_sign_pubkey: sign.verifying_key().to_bytes(),
        network_id: net,
        not_before: 0,
        not_after: u64::MAX,
        tags: vec![],
        ca_sig: [0u8; 64],
    };
    cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
    Membership::new(
        vec![ca.verifying_key().to_bytes()],
        net,
        cert,
        sign.to_bytes(),
        root_set(ca, ca, 1),
        vec![addr],
    )
}

/// `kp` as a static peer with no endpoint: reached only through relays.
fn peer_of(kp: &yip_crypto::Keypair) -> PeerConfig {
    let (ek, _) = yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
    PeerConfig {
        public_key: kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: Some(ek.as_bytes().to_vec()),
    }
}

/// An IPv6 probe from `src` to `dst`; payload byte 0 is 1 (ping) or 2 (pong).
fn probe(src: [u8; 32], dst: [u8; 32], kind: u8) -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[5] = 8;
    p[6] = 59;
    p[7] = 64;
    p[8..24].copy_from_slice(&node_addr(&src).octets());
    p[24..40].copy_from_slice(&node_addr(&dst).octets());
    p[40] = kind;
    p
}

/// The packets for the TUN device and the datagrams to send in `out`.
fn owned(out: DispatchOut<'_>) -> (Vec<Vec<u8>>, Vec<EgressDatagram>) {
    match out {
        DispatchOut::None => (vec![], vec![]),
        DispatchOut::Tun(t) => (vec![t.to_vec()], vec![]),
        DispatchOut::Udp(u) => (vec![], u.to_vec()),
        DispatchOut::Both(t, u) => (vec![t.to_vec()], u.to_vec()),
        DispatchOut::TunBatch(b) => (b.to_vec(), vec![]),
        DispatchOut::TunBatchThenUdp(b, u) => (b.to_vec(), u.to_vec()),
    }
}

// ── the controller ─────────────────────────────────────────────────────────

/// `yip-ctrl` in-process: its store, and its HTTP server on loopback.
struct Ctrl {
    rt: tokio::runtime::Runtime,
    store: StoreHandle,
    addr: SocketAddr,
    key: SigningKey,
    _shutdown: watch::Sender<bool>,
    /// Wall-clock seconds when the test clock read 0.
    base_secs: u64,
    /// The controller's relay clock, set from the test clock.
    clock: CtrlClock,
}

impl Ctrl {
    fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let key = SigningKey::from_bytes(&[0xC7; 32]);
        let base_secs = now_unix();
        let clock = CtrlClock::manual(base_secs);
        let (store, addr, shutdown) = rt.block_on(async {
            let clock = clock.clone();
            let store = StoreHandle::open(
                std::path::Path::new(":memory:"),
                Arc::new(PresenceHub::new()),
                Arc::new(RelayHub::new()),
            )
            .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = watch::channel(false);
            let state = CtrlServerState {
                store: store.clone(),
                admin_token: Arc::new("admin-secret".into()),
                trusted_proxies: Default::default(),
                enroll_limiter: Arc::new(EnrollLimiter::new(u32::MAX)),
                relay_key: Some(Arc::new(key.clone())),
                netmap_key: None,
                relay_hub: store.relay_hub().clone(),
                relay_nudge: Default::default(),
                // An up-to-date relay is answered at once instead of held:
                // the test paces the pulls.
                relay_poll_hold: Duration::ZERO,
                relay_clock: clock.clone(),
            };
            tokio::spawn(async move {
                let _ = serve_http(listener, state, rx).await;
            });
            (store, addr, tx)
        });
        Self {
            rt,
            store,
            addr,
            key,
            _shutdown: shutdown,
            base_secs,
            clock,
        }
    }

    fn block<F: std::future::Future>(&self, f: F) -> F::Output {
        phase("a controller store call");
        self.rt.block_on(f)
    }

    fn pubkey(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// `GET path` with a bearer token; the status and body. Every socket
    /// step has a time limit, so a stuck controller fails the test.
    fn get(&self, path: &str, token: &str) -> (u16, Vec<u8>) {
        phase(&format!("GET {path}: connect"));
        let mut s =
            std::net::TcpStream::connect_timeout(&self.addr, Duration::from_secs(10)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        phase(&format!("GET {path}: request and response"));
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
             Accept: application/json\r\nConnection: close\r\n\r\n",
            self.addr
        )
        .unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("an HTTP response head");
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (status, buf[split + 4..].to_vec())
    }

    /// A mesh in CA `ca`'s network (its derived id), with its root set.
    fn add_mesh(&self, name: &str, ca: &SigningKey) -> (String, [u8; 16]) {
        let net = net_of(ca);
        let mesh_id = self.block(async {
            let m = self
                .store
                .create_mesh(CreateMeshRequest {
                    name: name.into(),
                    ipv4_cidr: Some("10.77.0.0/16".into()),
                    ipv6_cidr: None,
                    ca_addr: None,
                    ca_pubkeys: vec![hex(&ca.verifying_key().to_bytes())],
                    allow_all: true,
                })
                .await
                .unwrap();
            self.store
                .put_mesh_roots(
                    m.mesh_id.clone(),
                    PutMeshRootsRequest {
                        network_id: hex(&net),
                        roots_hex: rs_hex(&root_set(ca, ca, 1)),
                        obf_psks_hex: Vec::new(),
                    },
                )
                .await
                .unwrap();
            m.mesh_id
        });
        (mesh_id, net)
    }

    /// Register a relay; its pull token.
    fn add_relay(&self, id: &str, addr: SocketAddr, region: &str, asn: u32) -> String {
        self.block(self.store.add_relay(CreateRelayRequest {
            id: id.into(),
            uri: addr.to_string(),
            region: region.into(),
            asn,
            weight: 1,
        }))
        .unwrap()
        .token
    }

    fn pin(&self, mesh_id: &str, ids: &[&str]) {
        self.block(self.store.pin_mesh_relays(
            mesh_id.into(),
            PinMeshRelaysRequest {
                relays: Some(ids.iter().map(|s| (*s).to_string()).collect()),
            },
        ))
        .unwrap();
    }

    fn mesh_relays(&self, mesh_id: &str) -> MeshRelaysResponse {
        self.block(self.store.mesh_relays(mesh_id.into())).unwrap()
    }

    /// Enrol a node; its controller node id.
    fn enroll(&self, mesh_id: &str, pubkey: [u8; 32], sign: &SigningKey) -> String {
        self.block(async {
            let t = self
                .store
                .create_ticket(
                    mesh_id.into(),
                    CreateTicketRequest {
                        max_uses: 1,
                        ttl_secs: 3_600,
                        bootstrap_token_hex: None,
                    },
                )
                .await
                .unwrap();
            self.store
                .enroll_node(CtrlEnrollRequest {
                    ticket: t.ticket,
                    public_key: hex(&pubkey),
                    sign_pubkey: hex(&sign.verifying_key().to_bytes()),
                    pq_public_key: None,
                    endpoint: None,
                    listen_port: None,
                    name: None,
                })
                .await
                .unwrap()
                .node_id
        })
    }
}

// ── a relay ────────────────────────────────────────────────────────────────

/// A relay: the real server, a roots directory, and the pull loop's state
/// machine ([`PullState`], which `yip-rendezvous`'s `Puller` wraps with I/O
/// and logging).
struct SimRelay {
    id: &'static str,
    addr: SocketAddr,
    token: String,
    dir: PathBuf,
    server: RendezvousServer,
    state: PullState,
    /// Every non-empty failure report sent on a pull.
    reports: Vec<String>,
    /// Drops every datagram sent to it.
    blackholed: bool,
    /// `RelaySend`s that reached it.
    relay_sends: u64,
    /// Does not pull from the controller (cut off from it).
    silent: bool,
}

impl SimRelay {
    fn new(id: &'static str, addr: SocketAddr, token: String, limits: Limits) -> Self {
        let dir = crate::ctrl_state::test_dir(&format!("relay-move-{id}-{}", unique()));
        // Another test may hold a strict umask while the pull creates the pin
        // directory (control socket binds use `yip_io::with_umask`), which
        // would leave it untraversable: make it now, with its mode outright.
        let pins = dir.join(yip_rendezvous::ctrl_pull::PINS_DIR);
        std::fs::create_dir_all(&pins).unwrap();
        std::fs::set_permissions(&pins, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        Self {
            id,
            addr,
            token,
            dir,
            server: RendezvousServer::new_multi_network(0, HashMap::new(), false)
                .with_limits(limits),
            state: PullState::new(),
            reports: Vec::new(),
            blackholed: false,
            relay_sends: 0,
            silent: false,
        }
    }

    fn roots_file(&self, net: &[u8; 16]) -> PathBuf {
        self.dir.join(format!("{}{ROOTS_SUFFIX}", hex16(net)))
    }

    /// One pull, as `Puller::pull_once` makes it: fetch (reporting
    /// failures), verify against the saved rev, write the roots directory,
    /// apply in-process, save the rev. These scenarios never replay, so a
    /// refused manifest fails the test here instead of taking
    /// [`PullState::refused_replay`].
    fn pull(&mut self, ctrl: &Ctrl) {
        let asked_tag = self.state.tag().map(str::to_string);
        let asked = Asked {
            since: self.state.since(),
            tag: asked_tag.as_deref(),
            after: None,
            snap: None,
        };
        let query = self.state.query();
        if let Some(i) = query.find("&failed=") {
            self.reports.push(query[i..].to_string());
        }
        let (status, body) = ctrl.get(&format!("/v1/relays/roots?{query}"), &self.token);
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let signed: SignedRelayManifest = serde_json::from_slice(&body).unwrap();
        let (have, have_tag) = load_saved(&self.dir, self.id);
        let m = verify_manifest(&signed, &ctrl.pubkey(), self.id, have, asked)
            .expect("the controller's manifest verifies");
        assert!(!m.more, "a handful of networks fits one snapshot page");
        phase(&format!("{}: apply_manifest", self.id));
        let applied = apply_manifest(&self.dir, m).unwrap();
        let listed: Option<HashSet<[u8; 16]>> = m.full_snapshot.then(|| {
            m.upserts
                .iter()
                .map(|e| {
                    let b = crate::config::hex_decode_vec(&e.network_id).unwrap();
                    b.try_into().unwrap()
                })
                .collect()
        });
        phase(&format!("{}: PullState::apply", self.id));
        self.state
            .apply(&mut self.server, &applied, listed.as_ref());
        let tag = manifest_tag(m);
        if (m.rev, &tag) != (have, &have_tag) {
            save_rev(&self.dir, self.id, m.rev, tag.as_deref()).unwrap();
        }
        self.state.set_since(m.rev, tag);
    }
}

/// How long one of these tests may run. They take seconds on Linux; one
/// hung for over two hours on OpenBSD (#415), and libtest has no timeout.
const WATCHDOG: Duration = Duration::from_secs(240);

/// What each test thread is doing now, for [`Watchdog`].
static PHASES: std::sync::Mutex<Vec<(std::thread::ThreadId, String)>> =
    std::sync::Mutex::new(Vec::new());

/// Record what the calling test thread is doing.
fn phase(what: &str) {
    let id = std::thread::current().id();
    let mut p = PHASES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match p.iter_mut().find(|(t, _)| *t == id) {
        Some((_, w)) => what.clone_into(w),
        None => p.push((id, what.to_owned())),
    }
}

/// Fails a hung test within minutes, by name and with what it was doing:
/// after [`WATCHDOG`] it prints both and aborts the test binary (a thread
/// stuck in a blocking call cannot be unwound).
struct Watchdog {
    done: Arc<std::sync::atomic::AtomicBool>,
}

impl Watchdog {
    fn start() -> Self {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let test = std::thread::current();
        let (id, name) = (test.id(), test.name().unwrap_or("?").to_owned());
        let flag = done.clone();
        std::thread::spawn(move || {
            let end = std::time::Instant::now() + WATCHDOG;
            while std::time::Instant::now() < end {
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let at = PHASES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|(t, _)| *t == id)
                .map(|(_, w)| w.clone())
                .unwrap_or_default();
            eprintln!("{name}: still running after {WATCHDOG:?}, at: {at}; aborting");
            std::process::abort();
        });
        Self { done }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A process-unique suffix for test directories.
fn unique() -> u64 {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

// ── a node ─────────────────────────────────────────────────────────────────

struct SimNode {
    pm: PeerManager,
    addr: SocketAddr,
    pubkey: [u8; 32],
    ctrl_id: String,
    /// The mesh revision synced so far.
    since: u64,
    /// The relay addresses this node used, each change appended.
    lists: Vec<Vec<SocketAddr>>,
    /// When a pong from the other node arrived.
    pongs: Vec<u64>,
}

// ── the world ──────────────────────────────────────────────────────────────

struct World {
    /// Aborts the test binary if this test outlives [`WATCHDOG`].
    _watchdog: Watchdog,
    ctrl: Ctrl,
    mesh_id: String,
    net: [u8; 16],
    relays: Vec<SimRelay>,
    nodes: Vec<SimNode>,
    now_ms: u64,
    /// Nodes tick, sync and send datagrams.
    online: bool,
    /// The nodes ping each other every second.
    probing: bool,
    /// Each relay list the controller published to the mesh (by relay id),
    /// as the nodes received it, each change appended.
    published: Vec<Vec<String>>,
}

impl World {
    /// The controller, relays A (`203.0.113.1`) and B (`203.0.113.2`, with
    /// `limits_b`) in different regions and ASNs, and a mesh of two nodes
    /// under CA `ca`, enrolled but offline.
    fn new(ca: &SigningKey, limits_b: Limits) -> Self {
        let watchdog = Watchdog::start();
        let ctrl = Ctrl::start();
        let (mesh_id, net) = ctrl.add_mesh("move", ca);
        let addr_a = sa("203.0.113.1:3478");
        let addr_b = sa("203.0.113.2:3478");
        let tok_a = ctrl.add_relay(RELAY_A, addr_a, "eu", 64_501);
        let tok_b = ctrl.add_relay(RELAY_B, addr_b, "us", 64_502);
        let relays = vec![
            SimRelay::new(RELAY_A, addr_a, tok_a, Limits::default()),
            SimRelay::new(RELAY_B, addr_b, tok_b, limits_b),
        ];
        let kps = [
            yip_crypto::generate_keypair(),
            yip_crypto::generate_keypair(),
        ];
        let mut nodes = Vec::new();
        for (i, kp) in kps.iter().enumerate() {
            let addr = sa(&format!("198.51.100.{}:51820", i + 1));
            let sign = SigningKey::from_bytes(&[0x51 + u8::try_from(i).unwrap(); 32]);
            let other = &kps[1 - i];
            let mut pm = PeerManager::new(
                kp.private,
                kp.public,
                &[peer_of(other)],
                TunnelMode::L3Tun,
                None,
                Some(membership(ca, net, kp.public, &sign, addr)),
                false,
            );
            pm.set_ca_keys_configured(true);
            pm.set_has_membership(true);
            pm.set_listen_port(51820);
            let ctrl_id = ctrl.enroll(&mesh_id, kp.public, &sign);
            nodes.push(SimNode {
                pm,
                addr,
                pubkey: kp.public,
                ctrl_id,
                since: 0,
                lists: Vec::new(),
                pongs: Vec::new(),
            });
        }
        Self {
            _watchdog: watchdog,
            ctrl,
            mesh_id,
            net,
            relays,
            nodes,
            now_ms: 0,
            online: false,
            probing: false,
            published: Vec::new(),
        }
    }

    fn relay(&self, id: &str) -> &SimRelay {
        self.relays.iter().find(|r| r.id == id).unwrap()
    }

    fn relay_mut(&mut self, id: &str) -> &mut SimRelay {
        self.relays.iter_mut().find(|r| r.id == id).unwrap()
    }

    fn ctrl_now(&self) -> u64 {
        self.ctrl.base_secs + self.now_ms / 1_000
    }

    fn pull_all(&mut self) {
        self.ctrl.clock.set(self.ctrl_now());
        for r in self.relays.iter_mut().filter(|r| !r.silent) {
            r.pull(&self.ctrl);
        }
    }

    /// Relays pull (twice after the reconciler: a pull acknowledges the rev
    /// the one before it applied), then nodes sync.
    fn ctrl_round(&mut self) {
        self.pull_all();
        phase("reconcile");
        let report = self
            .ctrl
            .rt
            .block_on(self.ctrl.store.reconcile(self.ctrl.clock.now(), timings()))
            .unwrap();
        assert_eq!(report.failed, 0, "reconcile errors: {report:?}");
        self.pull_all();
        self.pull_all();
        if self.online {
            self.sync_nodes();
        }
    }

    /// Each node takes the controller's deltas since its last sync
    /// (`apply_netmap_delta`, as the sync client delivers them).
    fn sync_nodes(&mut self) {
        let keys: Vec<String> = self.nodes.iter().map(|n| hex(&n.pubkey)).collect();
        for n in &mut self.nodes {
            let deltas = self
                .ctrl
                .block(self.ctrl.store.compute_sync_deltas(
                    self.mesh_id.clone(),
                    n.ctrl_id.clone(),
                    n.since,
                ))
                .unwrap();
            for mut d in deltas {
                n.since = d.rev;
                if let Some(list) = &d.relays {
                    let ids: Vec<String> = list.iter().map(|e| e.id.clone()).collect();
                    if self.published.last() != Some(&ids) {
                        self.published.push(ids);
                    }
                }
                // The mesh's nodes are each other's static peers here,
                // which the controller may not override.
                d.upsert_peers.retain(|p| !keys.contains(&p.public_key));
                n.pm.apply_netmap_delta(&d);
            }
            let addrs = n.pm.relays.addrs();
            if n.lists.last() != Some(&addrs) {
                n.lists.push(addrs);
            }
        }
    }

    /// One `STEP_MS` of time: a controller round each second, then every
    /// node ticks (and pings, each second, when probing).
    fn step(&mut self) {
        self.now_ms += STEP_MS;
        phase(&format!("step at {} ms", self.now_ms));
        let now = self.now_ms;
        let round = now.is_multiple_of(ROUND_MS);
        if round {
            self.ctrl_round();
            for r in &mut self.relays {
                r.server.sweep(now);
            }
        }
        if !self.online {
            return;
        }
        let mut q = VecDeque::new();
        for n in &mut self.nodes {
            if let Some(out) = n.pm.tick(now) {
                q.extend(out.iter().cloned().map(|d| (n.addr, d)));
            }
        }
        if self.probing && round {
            for i in 0..self.nodes.len() {
                let to = self.nodes[1 - i].pubkey;
                let n = &mut self.nodes[i];
                let ping = probe(n.pubkey, to, 1);
                let out = n.pm.on_tun(&ping, now).to_vec();
                q.extend(out.into_iter().map(|d| (n.addr, d)));
            }
        }
        self.route(q);
    }

    /// Deliver datagrams until none are left: a relay's go through its
    /// server, a node's through `on_udp`. Nodes cannot reach each other
    /// directly, and an address nobody holds swallows what is sent to it.
    fn route(&mut self, mut q: VecDeque<(SocketAddr, EgressDatagram)>) {
        let now = self.now_ms;
        let wall = now_unix();
        let mut hops = 0u32;
        while let Some((from, dg)) = q.pop_front() {
            hops += 1;
            assert!(hops < 100_000, "datagrams loop");
            if let Some(r) = self.relays.iter_mut().find(|r| r.addr == dg.dst) {
                if r.blackholed {
                    continue;
                }
                let Some(msg) = yip_rendezvous::decode(&dg.bytes) else {
                    continue;
                };
                if matches!(msg, Message::RelaySend { .. }) {
                    r.relay_sends += 1;
                }
                for (to, reply) in r.server.handle(from, msg, now, wall) {
                    let mut bytes = Vec::new();
                    yip_rendezvous::encode(&reply, &mut bytes);
                    q.push_back((
                        r.addr,
                        EgressDatagram {
                            fate: 0,
                            dst: to,
                            bytes,
                            df_clear: false,
                        },
                    ));
                }
                continue;
            }
            if self.nodes.iter().any(|n| n.addr == from) {
                continue; // no direct path between the nodes
            }
            let Some(i) = self.nodes.iter().position(|n| n.addr == dg.dst) else {
                continue;
            };
            let other = self.nodes[1 - i].pubkey;
            let n = &mut self.nodes[i];
            let (tun, udp) = owned(n.pm.on_udp(from, &dg.bytes, now));
            q.extend(udp.into_iter().map(|d| (n.addr, d)));
            for pkt in tun {
                match pkt.get(40) {
                    Some(1) => {
                        let pong = probe(n.pubkey, other, 2);
                        let out = n.pm.on_tun(&pong, now).to_vec();
                        q.extend(out.into_iter().map(|d| (n.addr, d)));
                    }
                    Some(2) => n.pongs.push(now),
                    _ => {}
                }
            }
        }
    }

    /// Step until `done`, at most `limit_ms`; panics on the limit.
    fn run_until(&mut self, limit_ms: u64, what: &str, done: impl Fn(&Self) -> bool) {
        let end = self.now_ms + limit_ms;
        while !done(self) {
            assert!(self.now_ms < end, "timed out waiting for {what}");
            self.step();
        }
    }

    fn run_for(&mut self, ms: u64) {
        let end = self.now_ms + ms;
        while self.now_ms < end {
            self.step();
        }
    }

    /// The mesh's relays are `ids` and no move is in progress.
    fn settled_on(&self, ids: &[&str]) -> bool {
        let m = self.ctrl.mesh_relays(&self.mesh_id);
        m.moving.is_none() && m.relays == ids
    }

    /// Both nodes got a pong within the last two seconds.
    fn probes_flowing(&self) -> bool {
        self.nodes
            .iter()
            .all(|n| n.pongs.last().is_some_and(|&t| self.now_ms - t <= 2_000))
    }

    /// The longest time each node went without a pong, from its first to
    /// now.
    fn worst_probe_gap(&self) -> u64 {
        self.nodes
            .iter()
            .map(|n| {
                let first = *n.pongs.first().expect("a pong");
                let mut worst = 0;
                let mut last = first;
                for &t in n.pongs.iter().chain(std::iter::once(&self.now_ms)) {
                    worst = worst.max(t - last);
                    last = t;
                }
                worst
            })
            .max()
            .unwrap()
    }

    /// Pin the mesh to `[relay-a]`, bring the nodes up, and wait until probes
    /// flow both ways.
    fn start_on_a(&mut self) {
        self.ctrl.pin(&self.mesh_id, &[RELAY_A]);
        self.run_until(30_000, "the mesh to settle on relay A", |w| {
            w.settled_on(&[RELAY_A])
        });
        self.online = true;
        self.probing = true;
        self.run_until(60_000, "probes to flow over relay A", Self::probes_flowing);
    }

    fn registrations(&mut self, id: &str) -> usize {
        let now = self.now_ms;
        let net = self.net;
        let r = self.relay_mut(id);
        r.server.sweep(now);
        r.server.registrations_in(Some(net))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        for r in &self.relays {
            let _ = std::fs::remove_dir_all(&r.dir);
        }
    }
}

// ── the move ───────────────────────────────────────────────────────────────

#[test]
fn network_moves_between_two_relays_without_losing_reachability() {
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let mut w = World::new(&ca, Limits::default());
    w.start_on_a();
    let addr_a = w.relay(RELAY_A).addr;
    let addr_b = w.relay(RELAY_B).addr;
    assert_eq!(w.registrations(RELAY_A), 2);
    w.run_for(10_000);

    w.ctrl.pin(&w.mesh_id, &[RELAY_B]);
    w.run_until(60_000, "the mesh to settle on relay B", |w| {
        w.settled_on(&[RELAY_B])
    });
    // Relay A's last registrations expire, and the nodes re-register on B.
    w.run_for(RELAY_REG_TTL_MS + 5_000);

    assert_eq!(
        w.published,
        vec![
            vec![RELAY_A.to_string()],
            vec![RELAY_B.to_string(), RELAY_A.to_string()],
            vec![RELAY_B.to_string()],
        ],
        "the controller runs [A] -> [B, A] -> [B]"
    );
    for n in &w.nodes {
        assert_eq!(
            n.lists,
            vec![vec![addr_a], vec![addr_b, addr_a], vec![addr_b]]
        );
    }
    // The spec allows one refresh interval (MAX_PROBE_GAP_MS) without an
    // answer; in fact no probe is lost.
    let gap = w.worst_probe_gap();
    assert!(
        gap <= NO_LOSS_GAP_MS,
        "a probe went unanswered for {gap} ms (no loss: {NO_LOSS_GAP_MS} ms; \
         spec bound {MAX_PROBE_GAP_MS} ms)"
    );
    assert!(w.probes_flowing());

    // Relay A no longer serves the network; relay B serves both nodes.
    let net = w.net;
    assert!(!w.relay(RELAY_A).roots_file(&net).exists());
    assert!(w.relay(RELAY_A).server.network_roots(&net).is_none());
    assert_eq!(w.registrations(RELAY_A), 0);
    assert!(w.relay(RELAY_B).roots_file(&net).exists());
    assert_eq!(w.registrations(RELAY_B), 2);
    // And B carries the traffic: A relays nothing more.
    let sends_a = w.relay(RELAY_A).relay_sends;
    let sends_b = w.relay(RELAY_B).relay_sends;
    w.run_for(5_000);
    assert_eq!(w.relay(RELAY_A).relay_sends, sends_a);
    assert!(w.relay(RELAY_B).relay_sends > sends_b);
    assert!(w.probes_flowing());
}

// ── the health gate ────────────────────────────────────────────────────────

#[test]
fn a_relay_that_stops_pulling_gets_no_new_slot_until_it_pulls_again() {
    // #454: pulls are stamped on the reconciler's clock, so the 45 s
    // health window holds in the harness too.
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let mut w = World::new(&ca, Limits::default());
    w.start_on_a();
    w.relay_mut(RELAY_B).silent = true;
    w.run_for((timings().unhealthy_after_secs + 5) * 1_000);

    w.ctrl.pin(&w.mesh_id, &[RELAY_A, RELAY_B]);
    w.run_for(20_000);
    let m = w.ctrl.mesh_relays(&w.mesh_id);
    assert_eq!(m.relays, vec![RELAY_A.to_string()], "{m:?}");
    assert!(m.moving.is_none(), "{m:?}");
    assert!(
        m.note.as_deref().is_some_and(|n| n.contains(RELAY_B)),
        "{:?}",
        m.note
    );

    // It pulls again: fresh, and the pinned slot is filled.
    w.relay_mut(RELAY_B).silent = false;
    w.run_until(60_000, "relay B to join the mesh", |w| {
        w.settled_on(&[RELAY_A, RELAY_B])
    });
    assert!(w.probes_flowing());
}

// ── a move onto a relay that refuses the network ───────────────────────────

/// Pin the mesh from `[A]` to `[B]` where B refuses or cannot load the
/// network: the refusal reaches the controller through `failed=`, the move
/// is abandoned, and the nodes are never left on B alone (spec §3).
fn a_refusing_target_never_becomes_the_only_relay(mut w: World) {
    w.start_on_a();
    let addr_b = w.relay(RELAY_B).addr;
    let net_hex = hex(&w.net);

    w.ctrl.pin(&w.mesh_id, &[RELAY_B]);
    w.run_for(timings().hydrate_timeout_secs * 1_000 + 40_000);

    assert!(
        w.relay(RELAY_B)
            .reports
            .iter()
            .any(|q| q.contains(&net_hex)),
        "relay B reported the network failed: {:?}",
        w.relay(RELAY_B).reports
    );
    assert_eq!(w.published, vec![vec![RELAY_A.to_string()]]);
    for n in &w.nodes {
        assert!(
            !n.lists.contains(&vec![addr_b]),
            "a node was left on relay B alone: {:?}",
            n.lists
        );
    }
    let m = w.ctrl.mesh_relays(&w.mesh_id);
    assert_eq!(m.relays, vec![RELAY_A.to_string()]);
    assert!(m.moving.is_none());
    assert!(
        m.note.as_deref().is_some_and(|n| n.contains(RELAY_B)),
        "{:?}",
        m.note
    );
    let gap = w.worst_probe_gap();
    assert!(
        gap <= MAX_PROBE_GAP_MS,
        "a probe went unanswered for {gap} ms"
    );
    assert!(w.probes_flowing());
    assert_eq!(w.registrations(RELAY_A), 2);
}

#[test]
fn a_move_onto_a_relay_over_max_networks_keeps_the_old_relay() {
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let mut w = World::new(
        &ca,
        Limits {
            max_networks: 1,
            ..Limits::default()
        },
    );
    // Another mesh fills relay B first.
    let (other, other_net) = w
        .ctrl
        .add_mesh("other", &SigningKey::from_bytes(&[0xCB; 32]));
    w.ctrl.pin(&other, &[RELAY_B]);
    w.run_until(30_000, "the other mesh to settle on relay B", |w| {
        let m = w.ctrl.mesh_relays(&other);
        m.moving.is_none() && m.relays == [RELAY_B]
    });
    assert!(w.relay(RELAY_B).server.network_roots(&other_net).is_some());
    a_refusing_target_never_becomes_the_only_relay(w);
}

#[test]
fn a_move_onto_a_relay_with_a_conflicting_pin_keeps_the_old_relay() {
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let w = World::new(&ca, Limits::default());
    // Relay B once served the network after a rotation to version 2 (which
    // the controller has since lost, say restored from a backup): it is
    // pinned there and refuses the controller's version-1 chain.
    let rotated = root_set(&SigningKey::from_bytes(&[0xCC; 32]), &ca, 2);
    let earlier = RelayManifest {
        relay_id: RELAY_B.into(),
        rev: 0,
        rev_tag: String::new(),
        base_rev: 0,
        base_tag: String::new(),
        full_snapshot: false,
        page_after: String::new(),
        more: false,
        upserts: vec![RootsEntry {
            network_id: hex(&w.net),
            chain_hex: vec![rs_hex(&root_set(&ca, &ca, 1)), rs_hex(&rotated)],
            obf_psks_hex: Vec::new(),
        }],
        removals: vec![],
    };
    let applied = apply_manifest(&w.relay(RELAY_B).dir, &earlier).unwrap();
    assert_eq!(applied.upserted.len(), 1, "{applied:?}");
    std::fs::remove_file(w.relay(RELAY_B).roots_file(&w.net)).unwrap();
    a_refusing_target_never_becomes_the_only_relay(w);
}

// ── a two-relay node whose primary is blackholed ───────────────────────────

#[test]
fn a_two_relay_node_reaches_its_peer_through_the_secondary_when_the_primary_is_blackholed() {
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let mut w = World::new(&ca, Limits::default());
    w.ctrl.pin(&w.mesh_id, &[RELAY_A, RELAY_B]);
    w.run_until(30_000, "the mesh to settle on both relays", |w| {
        let m = w.ctrl.mesh_relays(&w.mesh_id);
        m.moving.is_none() && m.relays.len() == 2
    });
    w.online = true;
    w.sync_nodes();
    let primary = w.nodes[0].pm.relays.addrs()[0];
    assert!(w.nodes.iter().all(|n| n.pm.relays.addrs().len() == 2));
    assert!(w.nodes.iter().all(|n| n.pm.relays.addrs()[0] == primary));
    let primary_id = w.relays.iter().find(|r| r.addr == primary).unwrap().id;
    let secondary_id = w.relays.iter().find(|r| r.addr != primary).unwrap().id;
    w.relay_mut(primary_id).blackholed = true;
    let t0 = w.now_ms;
    w.probing = true;

    let mut down_at = [None; 2];
    let end = t0 + 30_000;
    while !(w.probes_flowing() && down_at.iter().all(Option::is_some)) {
        assert!(w.now_ms < end, "no reachability through the secondary");
        w.step();
        for (i, n) in w.nodes.iter().enumerate() {
            if down_at[i].is_none() && !n.pm.relays.is_up(0) {
                down_at[i] = Some(w.now_ms);
            }
        }
    }
    // Three self-lookup misses mark the primary down; the first goes out
    // once the node relays through it.
    let detect = u64::from(SELF_LOOKUP_MISSES_DOWN) * SELF_LOOKUP_TIMEOUT_MS + ROUND_MS;
    for d in down_at {
        let d = d.unwrap() - t0;
        assert!(
            d <= detect,
            "primary marked down after {d} ms (bound {detect})"
        );
    }
    // Until then the handshake goes to the primary. The first retry after it
    // is down goes through the secondary.
    let first_pong = w.nodes.iter().map(|n| n.pongs[0]).max().unwrap() - t0;
    let down = down_at.iter().flatten().max().unwrap() - t0;
    let bound = down + HANDSHAKE_RETRY_MS + STEP_MS;
    assert!(
        first_pong <= bound,
        "first probe answered after {first_pong} ms (bound {bound})"
    );
    assert!(w.relay(secondary_id).relay_sends > 0);
    for n in &w.nodes {
        assert!(matches!(
            n.pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
        assert!(n.pm.peers[0].relay);
    }
    assert_eq!(w.registrations(secondary_id), 2);
    w.run_for(30_000);
    let gap = w.worst_probe_gap();
    assert!(gap <= 2 * ROUND_MS, "probes stalled for {gap} ms");
}

// ── a compromised controller ───────────────────────────────────────────────

/// A v0.3.0 registration for a member of `net` signed by CA `ca` against `server`.
fn registration(
    server: &yip_rendezvous::RendezvousServer,
    ca: &SigningKey,
    net: [u8; 16],
    seed: u8,
    addr: SocketAddr,
    now_ms: u64,
) -> Message {
    let kp = yip_crypto::generate_keypair();
    let sign = SigningKey::from_bytes(&[seed; 32]);
    let m = membership(ca, net, kp.public, &sign, addr);
    let Message::RegChallenge {
        relay_id,
        transport,
        nonce,
    } = server.issue_udp_challenge(addr.ip(), now_ms)
    else {
        unreachable!()
    };
    let (record, reg_sig) =
        m.sign_registration_v2(now_unix() * 1_000, &relay_id, transport, &nonce);
    Message::RegisterSignedV2 {
        record: Box::new(record),
        relay_id,
        transport,
        nonce,
        reg_sig,
    }
}

#[test]
fn a_compromised_controller_cannot_plant_a_ca_on_a_new_relay() {
    let ca = SigningKey::from_bytes(&[0xCA; 32]);
    let attacker = SigningKey::from_bytes(&[0xEE; 32]);
    let mut w = World::new(&ca, Limits::default());
    let net = w.net;
    let ctrl_key = w.ctrl.key.clone();
    let planted = |relay: &str, rev: u64| {
        let manifest = RelayManifest {
            relay_id: relay.into(),
            rev,
            rev_tag: format!("{rev:032x}"),
            base_rev: 0,
            base_tag: String::new(),
            // A full snapshot: valid as the answer to any request.
            full_snapshot: true,
            page_after: String::new(),
            more: false,
            upserts: vec![RootsEntry {
                network_id: hex(&net),
                chain_hex: vec![rs_hex(&root_set(&attacker, &attacker, 1))],
                obf_psks_hex: Vec::new(),
            }],
            removals: vec![],
        };
        yip_ctrl::relay_http::sign_manifest(&ctrl_key, manifest).unwrap()
    };

    // A relay that has never seen the network.
    let signed = planted(RELAY_B, 1);
    let b = w.relay_mut(RELAY_B);
    let fresh = Asked::default();
    let m = verify_manifest(
        &signed,
        &ctrl_key.verifying_key().to_bytes(),
        RELAY_B,
        0,
        fresh,
    )
    .expect("the controller's signature is genuine");
    let applied = apply_manifest(&b.dir, m).unwrap();
    assert!(applied.upserted.is_empty());
    assert_eq!(applied.refused.len(), 1, "{applied:?}");
    b.state.apply(&mut b.server, &applied, None);
    assert!(!b.roots_file(&net).exists());
    assert!(b.server.network_roots(&net).is_none());
    assert!(matches!(b.state.failed().get(&net), Some(Failure::Refused)));
    let wall = now_unix();
    let evil = sa("198.51.100.66:51820");
    let reg = registration(&b.server, &attacker, net, 0x66, evil, 1_000);
    let _ = b.server.handle(evil, reg, 1_000, wall);
    assert_eq!(b.server.registrations_in(Some(net)), 0);

    // A relay that already serves it under the genuine CA keeps that CA.
    w.ctrl.pin(&w.mesh_id, &[RELAY_A]);
    w.run_until(30_000, "the mesh to settle on relay A", |w| {
        w.settled_on(&[RELAY_A])
    });
    let a = w.relay_mut(RELAY_A);
    let genuine = vec![ca.verifying_key().to_bytes()];
    assert_eq!(a.server.network_roots(&net), Some(genuine.as_slice()));
    let file = std::fs::read_to_string(a.roots_file(&net)).unwrap();
    let rev = a.state.since() + 1;
    let signed = planted(RELAY_A, rev);
    let m = verify_manifest(
        &signed,
        &ctrl_key.verifying_key().to_bytes(),
        RELAY_A,
        a.state.since(),
        fresh,
    )
    .unwrap();
    let applied = apply_manifest(&a.dir, m).unwrap();
    assert_eq!(applied.refused.len(), 1, "{applied:?}");
    a.state.apply(&mut a.server, &applied, None);
    assert_eq!(a.server.network_roots(&net), Some(genuine.as_slice()));
    assert_eq!(std::fs::read_to_string(a.roots_file(&net)).unwrap(), file);
    let reg = registration(&a.server, &attacker, net, 0x67, evil, 1_000);
    let _ = a.server.handle(evil, reg, 1_000, wall);
    assert_eq!(a.server.registrations_in(Some(net)), 0);
    // A genuine member still registers.
    let member = sa("198.51.100.67:51820");
    let reg = registration(&a.server, &ca, net, 0x68, member, 1_000);
    let _ = a.server.handle(member, reg, 1_000, wall);
    assert_eq!(a.server.registrations_in(Some(net)), 1);
}
