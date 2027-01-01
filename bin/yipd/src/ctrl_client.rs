//! `yip-ctrl` HTTP/1.1 + NDJSON client and background resumable sync thread (#370).
//!
//! Runs completely off the data-plane thread (unpinned from shard 0's busy-poll
//! core via `yip_io::unpin_current_thread`), delivering parsed [`NetmapDelta`]
//! updates over a non-blocking `mpsc` channel to `PeerManager::tick`.
//!
//! If `yip-ctrl` is unreachable or killed, existing tunnels keep running
//! (until `control_max_offline`, if set) and the sync thread reconnects with `?since=<last_rev>` using
//! bounded exponential backoff (1 s -> 30 s).
//!
//! Every frame is checked against the controller's pinned key before it is
//! acted on (#464, [`crate::ctrl_verify`]); a frame that fails is logged,
//! the stream dropped, and the node keeps its current map.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, format_yip_sig_header, CtrlEnrollRequest, CtrlEnrollResponse,
    CtrlHeartbeat, CtrlUploadCertRequest, NetmapDelta, NetmapFrame,
};

use crate::ctrl_verify::NetmapTrust;

const MIN_RECONNECT_MS: u64 = 1_000;
const MAX_RECONNECT_MS: u64 = 30_000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum HTTP response body or single NDJSON frame accepted from `yip-ctrl` (16 MiB).
const MAX_CTRL_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Lifetime requested for a certificate obtained through the controller's
/// yip-ca handoff (7 days; renewal starts at 70%).
const CA_CERT_TTL_SECS: u64 = 7 * 86_400;

pub use crate::ctrl_conn::{parse_ctrl_url, CtrlEndpoint, CtrlOptions};
use crate::ctrl_conn::{read_line_bounded, read_response_head};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 128 random bits as hex: a request nonce. A sync stream's frames are
/// signed for it (#464), so it must never repeat: no randomness, no request.
fn random_nonce_hex() -> Result<String, String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|e| format!("os rng: {e}"))?;
    Ok(crate::config::hex_encode(&buf))
}

/// The `Authorization` header for a request, and its nonce.
fn sign_auth(
    node_id: &str,
    sk: &SigningKey,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<(String, String), String> {
    let ts = now_unix();
    let nonce = random_nonce_hex()?;
    let msg = ctrl_request_signing_bytes(method, target, ts, &nonce, body);
    let sig = sk.sign(&msg).to_bytes();
    Ok((format_yip_sig_header(node_id, ts, &nonce, &sig), nonce))
}

fn http_request(
    ep: &CtrlEndpoint,
    method: &str,
    path_and_query: &str,
    auth: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = ep.connect(HTTP_TIMEOUT)?;
    let full_target = format!("{}{}", ep.base_path, path_and_query);

    let mut req = format!(
        "{method} {full_target} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        ep.host_header,
        body.len()
    );
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let head = read_response_head(&mut reader)?;
    reader.get_ref().confirm();
    let resp_body = match head.header("content-length") {
        Some(v) => {
            let len = parse_content_length(v)?;
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("read body: {e}"))?;
            buf
        }
        // `Connection: close` without a length: read to EOF, bounded.
        None => {
            let mut buf = Vec::new();
            reader
                .take(MAX_CTRL_BODY_BYTES as u64 + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read body: {e}"))?;
            if buf.len() > MAX_CTRL_BODY_BYTES {
                return Err(format!(
                    "controller response body exceeds {MAX_CTRL_BODY_BYTES} bytes"
                ));
            }
            buf
        }
    };
    Ok((head.status, resp_body))
}

/// Parses a `Content-Length`, refusing junk and anything over the body cap.
fn parse_content_length(v: &str) -> Result<usize, String> {
    let len: usize = v
        .trim()
        .parse()
        .map_err(|_| format!("invalid Content-Length '{v}'"))?;
    if len > MAX_CTRL_BODY_BYTES {
        return Err(format!(
            "controller response body too large ({len} > {MAX_CTRL_BODY_BYTES})"
        ));
    }
    Ok(len)
}

/// How a node tells the controller where to reach it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Advertise {
    /// A stated endpoint (`control_endpoint=`).
    pub endpoint: Option<String>,
    /// The UDP listen port; without `endpoint` the controller pairs it with
    /// the address it sees the request come from.
    pub listen_port: Option<u16>,
    /// The UDP listen address (not sent): a controller relay list naming
    /// this node is refused (#455).
    pub listen_addr: Option<std::net::SocketAddr>,
}

impl Advertise {
    /// This node's address for the relay-list check: the listen address,
    /// else the listen port on every address.
    fn own_addr(&self) -> Option<std::net::SocketAddr> {
        self.listen_addr.or_else(|| {
            self.listen_port
                .map(|p| std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, p)))
        })
    }
}

fn send_heartbeat(
    ep: &CtrlEndpoint,
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    advertise: &Advertise,
) {
    let hb_path = format!("/v1/meshes/{mesh_id}/heartbeat");
    let hb_full = format!("{}{}", ep.base_path, hb_path);
    let hb_body = serde_json::to_vec(&CtrlHeartbeat {
        endpoint: advertise.endpoint.clone(),
        listen_port: advertise.listen_port,
    })
    .unwrap_or_default();
    let Ok((hb_auth, _)) = sign_auth(node_id, sign_key, "POST", &hb_full, &hb_body) else {
        return;
    };
    let _ = http_request(ep, "POST", &hb_path, Some(&hb_auth), &hb_body);
}

/// What a node sends to enrol with `yip-ctrl`.
pub struct EnrollParams<'a> {
    pub control_url: &'a str,
    pub opts: &'a CtrlOptions,
    pub ticket: &'a str,
    pub public_key: [u8; 32],
    pub sign_key: &'a SigningKey,
    pub pq_public_key: Option<&'a [u8]>,
    /// UDP endpoint to advertise (`ip:port`); `None` lets the controller use
    /// the address it sees the request come from.
    pub endpoint: Option<String>,
    /// This node's UDP listen port, sent with or without `endpoint`.
    pub listen_port: Option<u16>,
    pub name: Option<String>,
    /// The CA keys this node trusts, from its own configuration
    /// (`ca_public=`). The controller's list is never trusted.
    pub pinned_ca: &'a [[u8; 32]],
}

/// Enrols this node with `yip-ctrl`.
///
/// If the controller responds with `ca_addr` + `bootstrap_token_hex`, obtains a
/// FROST-signed `yip_membership::Cert` directly from `yip-ca` (the controller
/// never holds the CA signing key), verifies it against `pinned_ca`, and
/// uploads it to `yip-ctrl`. A CA-backed mesh needs `pinned_ca`: a node that
/// took the controller's CA keys would trust whoever controls the controller.
pub fn enroll_with_controller(
    p: &EnrollParams<'_>,
) -> Result<(CtrlEnrollResponse, Option<yip_membership::Cert>), String> {
    let ep = parse_ctrl_url(p.control_url, p.opts)?;
    let req = CtrlEnrollRequest {
        ticket: p.ticket.to_string(),
        public_key: crate::config::hex_encode(&p.public_key),
        sign_pubkey: crate::config::hex_encode(&p.sign_key.verifying_key().to_bytes()),
        pq_public_key: p.pq_public_key.map(crate::config::hex_encode),
        endpoint: p.endpoint.clone(),
        listen_port: p.listen_port,
        name: p.name.clone(),
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let (status, resp_bytes) = http_request(&ep, "POST", "/v1/enroll", None, &body)?;
    if status != 200 {
        return Err(format!(
            "controller enroll failed (HTTP {status}): {}",
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let resp: CtrlEnrollResponse =
        serde_json::from_slice(&resp_bytes).map_err(|e| format!("decode enroll response: {e}"))?;

    // Optional yip-ca handoff when the mesh is CA-backed.
    let mut issued_cert = None;
    if let (Some(ca_addr_str), Some(bs_hex)) = (&resp.ca_addr, &resp.bootstrap_token_hex) {
        if p.pinned_ca.is_empty() {
            return Err(
                "the controller's mesh is CA-backed, but this node pins no CA key: \
                 set ca_public=<hex> (from your CA operator, not the controller) and retry"
                    .into(),
            );
        }
        let ca_addr: std::net::SocketAddr = ca_addr_str
            .parse()
            .map_err(|e| format!("invalid ca_addr '{ca_addr_str}': {e}"))?;
        let bs_token = ticket_bootstrap_token(bs_hex)?;
        let tags = token_cert_tags(&bs_token, p.pq_public_key);
        let net_id = bs_token.network_id;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("build tokio runtime for yip-ca enroll: {e}"))?;
        let cert = rt.block_on(async {
            let stream = crate::port::dial_async(&[ca_addr])
                .await
                .map_err(|e| format!("connection error: {e}"))?;
            yip_ca::enroll::enroll_node_over(
                stream,
                p.sign_key,
                yip_ca::enroll::CertRequest {
                    member_pubkey: p.public_key,
                    network_id: net_id,
                    tags,
                    ttl_secs: CA_CERT_TTL_SECS,
                },
                yip_ca::enroll::EnrollAuth::Token(bs_token),
                p.pinned_ca,
            )
            .await
        })?;

        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        upload_cert(&ep, &resp.mesh_id, &resp.node_id, p.sign_key, &cert_bytes)?;
        issued_cert = Some(cert);
    }

    Ok((resp, issued_cert))
}

/// Uploads this node's encoded certificate to the controller.
fn upload_cert(
    ep: &CtrlEndpoint,
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    cert_bytes: &[u8],
) -> Result<(), String> {
    let upload_body = serde_json::to_vec(&CtrlUploadCertRequest {
        cert_hex: crate::config::hex_encode(cert_bytes),
    })
    .map_err(|e| e.to_string())?;
    let path = format!("/v1/meshes/{mesh_id}/cert");
    let full_target = format!("{}{}", ep.base_path, path);
    let (auth, _) = sign_auth(node_id, sign_key, "POST", &full_target, &upload_body)?;
    let (ust, uresp) = http_request(ep, "POST", &path, Some(&auth), &upload_body)?;
    if ust != 200 {
        return Err(format!(
            "controller cert upload failed (HTTP {ust}): {}",
            String::from_utf8_lossy(&uresp)
        ));
    }
    Ok(())
}

/// The tags a token-enrolled certificate carries: the token's IPv4 address
/// (which peers then route to this node) and the node's post-quantum key.
fn token_cert_tags(
    token: &yip_ca::policy::BootstrapToken,
    pq_public_key: Option<&[u8]>,
) -> Vec<(u8, Vec<u8>)> {
    let mut tags = Vec::new();
    if let Some(pq) = pq_public_key {
        tags.push((yip_membership::TAG_PQ_ENCAPS_KEY, pq.to_vec()));
    }
    if let Some((o, prefix)) = token.node_ipv4 {
        tags.push((
            yip_membership::TAG_NODE_IPV4,
            vec![o[0], o[1], o[2], o[3], prefix],
        ));
    }
    tags
}

/// The bootstrap token a controller ticket hands over
/// (`bootstrap_token_hex`): `yip-ca issue-token`'s output, `token=` optional.
pub fn ticket_bootstrap_token(hex: &str) -> Result<yip_ca::policy::BootstrapToken, String> {
    yip_ca::policy::BootstrapToken::from_hex(hex)
        .map_err(|e| format!("decode bootstrap token: {e}"))
}

/// Decodes lowercase or uppercase hex.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    if !clean.is_ascii() {
        return Err("invalid hex".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            let pair = &clean[i..i + 2];
            // from_str_radix accepts a leading '+'; hex never has one.
            if pair.starts_with('+') {
                return Err("invalid hex".to_string());
            }
            u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_string())
        })
        .collect()
}

/// The controller key a node checks its map with (#464), and the enrolment
/// to save a new one in after a key rotation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetmapPin {
    /// `None`: the map is not verified (an enrolment from before #464).
    pub key: Option<[u8; 32]>,
    /// The enrolment state file (`control_state`).
    pub state: Option<std::path::PathBuf>,
    /// With no `key`, refuse the map rather than take it unverified
    /// (`control_require_signed_map=`).
    pub require: bool,
    /// Optional maximum offline duration (`control_max_offline=`): drop
    /// controller-sourced peers if the controller has not delivered a verified
    /// sync frame within this window, and ignore a `<state>.netmap` last
    /// confirmed longer ago than this on startup. `None` keeps cached peers
    /// indefinitely.
    pub max_offline: Option<Duration>,
}

/// Handle to the background resumable sync thread (`yipd-ctrl-sync`).
pub struct CtrlSyncClient {
    rx: mpsc::Receiver<NetmapDelta>,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    /// The key frames are verified against now (it moves on a rotation).
    pin: SharedPin,
    /// `control_require_signed_map`: with no pin, the map is refused.
    require: bool,
    /// `control_max_offline`, when set.
    offline: Option<Arc<OfflineClock>>,
}

/// The `control_max_offline=` clock. The sync thread notes each verified
/// frame; the event loop drops the controller's peers once the limit passes,
/// however long a read on the sync thread blocks. Times are [`offline_now`]'s.
#[derive(Debug)]
struct OfflineClock {
    limit: Duration,
    /// No warning before this: a start from an old map first gets a chance
    /// to reach the controller.
    quiet_until: Duration,
    state: std::sync::Mutex<OfflineState>,
}

#[derive(Debug)]
struct OfflineState {
    /// When the controller's peers are dropped.
    due: Duration,
    /// They were dropped, and no full snapshot has come since.
    lapsed: bool,
    /// The operator was told, halfway, that they will be.
    warned: bool,
}

impl OfflineClock {
    /// A clock whose last verified frame came `age` before `now`.
    fn new(limit: Duration, age: Duration, now: Duration) -> Self {
        Self {
            limit,
            quiet_until: now.saturating_add(Duration::from_secs(60)),
            state: std::sync::Mutex::new(OfflineState {
                due: now.saturating_add(limit.saturating_sub(age)),
                lapsed: false,
                warned: false,
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, OfflineState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notes a verified frame. `true`: the peers were dropped and this frame
    /// does not bring them back, so a full snapshot has to be asked for.
    fn synced(&self, full_snapshot: bool, now: Duration) -> bool {
        let mut st = self.state();
        st.due = now.saturating_add(self.limit);
        st.warned = false;
        st.lapsed &= !full_snapshot;
        st.lapsed
    }

    /// Whether the limit passed just now: `true` once per outage.
    fn lapse(&self, now: Duration) -> bool {
        let mut st = self.state();
        let fires = !st.lapsed && now >= st.due;
        st.lapsed |= fires;
        fires
    }

    /// The time left, once per outage, when half the limit or less remains.
    fn warning(&self, now: Duration) -> Option<Duration> {
        let mut st = self.state();
        let left = st.due.saturating_sub(now);
        if st.warned || st.lapsed || now < self.quiet_until || left > self.limit / 2 {
            return None;
        }
        st.warned = true;
        Some(left)
    }

    fn lapsed(&self) -> bool {
        self.state().lapsed
    }
}

/// Time since this process first asked, counting time suspended: a laptop
/// that slept past `control_max_offline` was offline all the same.
fn offline_now() -> Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .saturating_add(Duration::from_millis(yip_io::clock::suspended_ms()))
}

/// The pinned key, as the sync thread holds it (#464).
type SharedPin = Arc<std::sync::Mutex<Option<[u8; 32]>>>;

impl std::fmt::Debug for CtrlSyncClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlSyncClient")
            .field("last_rev", &self.last_rev.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for CtrlSyncClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl CtrlSyncClient {
    /// Spawns the unpinned background sync thread resuming from `initial_rev`.
    #[expect(clippy::too_many_arguments)]
    pub fn start(
        control_url: &str,
        opts: &CtrlOptions,
        mesh_id: String,
        node_id: String,
        sign_key: SigningKey,
        advertise: Advertise,
        cache_file: Option<crate::ctrl_state::NetmapFile>,
        pin: NetmapPin,
    ) -> Result<Self, String> {
        Self::start_with(
            control_url,
            opts,
            mesh_id,
            node_id,
            sign_key,
            advertise,
            cache_file,
            pin,
            system_resolver(),
        )
    }

    /// [`Self::start`] with the resolver for relay hostnames injected. It
    /// runs only on the sync thread.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn start_with(
        control_url: &str,
        opts: &CtrlOptions,
        mesh_id: String,
        node_id: String,
        sign_key: SigningKey,
        advertise: Advertise,
        cache_file: Option<crate::ctrl_state::NetmapFile>,
        pin: NetmapPin,
        resolve: Resolver,
    ) -> Result<Self, String> {
        let ep = parse_ctrl_url(control_url, opts)?;
        crate::known::need(crate::known::Role::Controller, ep.host());
        let trust = NetmapTrust {
            mesh_id: mesh_id.clone(),
            node_id: node_id.clone(),
            pin: pin
                .key
                .map(|k| VerifyingKey::from_bytes(&k))
                .transpose()
                .map_err(|_| {
                    "the controller's network map key is not an Ed25519 key".to_string()
                })?,
            require_signed: pin.require,
        };
        let (tx, rx) = mpsc::channel();
        // Start from the saved map: peers are up before (or without) the
        // controller, and the stream resumes after its revision. Its frames
        // are verified again under the pinned key (#464). If
        // `control_max_offline=` is set, a map last confirmed before that
        // window is ignored, and a younger one starts the clock at its age.
        let max_offline = pin.max_offline;
        let (cache, cache_age) = cache_file
            .as_ref()
            .map(|f| {
                crate::ctrl_state::NetmapCache::load_with_max_age(
                    &f.path,
                    &f.seal,
                    &trust,
                    max_offline,
                )
            })
            .unwrap_or_default();
        if !cache.peers.is_empty() || cache.relays.is_some() {
            // The relay list as last resolved, with no DNS lookup here
            // (#455): a slow or failing resolver must not hold up startup
            // or leave the node without the controller's relays. The sync
            // thread resolves the hostnames again and sends any change.
            let mut snapshot = cache.as_snapshot();
            let own = advertise.own_addr();
            let local_ips = crate::relay_set::own_ips(own, crate::relay_set::interface_ips);
            snapshot.relays = cached_relays(&cache, own, &local_ips);
            let _ = tx.send(snapshot);
        }
        let last_rev = Arc::new(AtomicU64::new(cache.rev));
        let stop = Arc::new(AtomicBool::new(false));
        let shown: SharedPin = Arc::new(std::sync::Mutex::new(pin.key));
        let pin_require = pin.require;
        let shown_bg = Arc::clone(&shown);
        let rev_bg = Arc::clone(&last_rev);
        let stop_bg = Arc::clone(&stop);
        let offline = max_offline.map(|limit| {
            Arc::new(OfflineClock::new(
                limit,
                cache_age.unwrap_or_default(),
                offline_now(),
            ))
        });
        let offline_bg = offline.clone();
        // What the saved map's date goes back to if it is written again
        // before the controller answers.
        let confirmed = max_offline.map(|_| {
            SystemTime::now()
                .checked_sub(cache_age.unwrap_or_default())
                .unwrap_or(UNIX_EPOCH)
        });

        std::thread::Builder::new()
            .name("yipd-ctrl-sync".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let own = advertise.own_addr();
                let mut saver = CacheSaver::new(cache_file, cache, resolve, own);
                saver.confirmed = confirmed;
                let mut sync = SyncState {
                    trust,
                    state: pin.state,
                    resync: false,
                    shown: shown_bg,
                    offline: offline_bg,
                };
                sync_loop(
                    ep, node_id, sign_key, advertise, rev_bg, stop_bg, tx, &mut saver, &mut sync,
                );
                saver.flush();
            })
            .map_err(|e| format!("spawn yipd-ctrl-sync thread: {e}"))?;

        Ok(Self {
            rx,
            last_rev,
            stop,
            pin: shown,
            require: pin_require,
            offline,
        })
    }

    /// The controller key the map is verified against (#464): pinned at
    /// enrolment or by `control_public=`, moved by a rotation. `None`: the
    /// map is not verified (an enrolment from before #464).
    pub fn netmap_key(&self) -> Option<[u8; 32]> {
        *self.pin.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `control_require_signed_map`: with no [`Self::netmap_key`], the
    /// controller's map is refused rather than taken unverified.
    pub fn requires_signed_map(&self) -> bool {
        self.require
    }

    /// Last revision received from the controller.
    pub fn last_rev(&self) -> u64 {
        self.last_rev.load(Ordering::Relaxed)
    }

    /// Non-blocking drain of all pending [`NetmapDelta`] updates. Past
    /// `control_max_offline`, an empty snapshot drops the controller's peers.
    pub fn poll_deltas(&mut self) -> Vec<NetmapDelta> {
        self.poll_deltas_at(offline_now())
    }

    fn poll_deltas_at(&mut self, now: Duration) -> Vec<NetmapDelta> {
        let mut out = Vec::new();
        while let Ok(mut d) = self.rx.try_recv() {
            // Read after receiving: a snapshot ends the lapse before it is
            // sent. Anything else from before or during it brings no peer back.
            if self.offline.as_ref().is_some_and(|c| c.lapsed()) {
                d.upsert_peers.clear();
            }
            out.push(d);
        }
        if let Some(c) = self.offline.as_ref().filter(|c| c.lapse(now)) {
            eprintln!(
                "yipd: nothing from the controller for {}s (control_max_offline); \
                 dropping its peers until it answers",
                c.limit.as_secs()
            );
            out.push(NetmapDelta {
                rev: self.last_rev(),
                full_snapshot: true,
                self_ipv4: None,
                self_ipv6: None,
                upsert_peers: Vec::new(),
                remove_peers: Vec::new(),
                keepalive: false,
                relays: None,
                dns: None,
            });
        } else if let Some(left) = self.offline.as_ref().and_then(|c| c.warning(now)) {
            eprintln!(
                "yipd: nothing from the controller for a while; its peers will be dropped in \
                 {}s unless it answers (control_max_offline)",
                left.as_secs()
            );
        }
        out
    }
}

/// Resolves a relay `host:port` (its first address; `None`: no address).
pub(crate) type Resolver = Arc<dyn Fn(&str, u16) -> Option<std::net::SocketAddr> + Send + Sync>;

/// The system resolver, as a [`Resolver`].
fn system_resolver() -> Resolver {
    Arc::new(|host: &str, port: u16| {
        use std::net::ToSocketAddrs as _;
        let found = (host, port).to_socket_addrs().map(Iterator::collect);
        let addrs = crate::known::or_last_known(host, port, found).ok()?;
        addrs.into_iter().next()
    })
}

/// How often the sync thread resolves the controller's relay hostnames
/// again (#455), so a relay that moves (or a name that did not resolve at
/// start) reaches the event loop without a new list from the controller.
const RELAY_RESOLVE_EVERY: Duration = Duration::from_secs(60);

/// Keeps the controller's map on disk, at most once a second, and readies
/// its relay list for the event loop (resolved on this thread).
struct CacheSaver {
    file: Option<crate::ctrl_state::NetmapFile>,
    cache: crate::ctrl_state::NetmapCache,
    dirty: bool,
    last_save: Option<std::time::Instant>,
    resolve: Resolver,
    /// This node's UDP listen address, which a relay list may not name.
    own: Option<std::net::SocketAddr>,
    /// The host's interface addresses, read for each relay list it vets
    /// when `own` is a wildcard (#467); a seam for tests.
    local_ips: fn() -> Vec<std::net::IpAddr>,
    /// When the relay hostnames were last resolved again.
    last_resolve: Option<std::time::Instant>,
    /// With `control_max_offline=`: when the controller last confirmed the
    /// map. The saved file carries it as its modification time, whatever
    /// else causes a write, so a restart knows the map's real age.
    confirmed: Option<SystemTime>,
    /// Dating the file failed, which is logged once.
    date_failed: bool,
    /// The last save failed: logged once until one works again.
    save_failed: bool,
}

/// Sets `flag`; whether it was unset: an error to log only once.
fn first(flag: &mut bool) -> bool {
    !std::mem::replace(flag, true)
}

impl CacheSaver {
    const EVERY: Duration = Duration::from_secs(1);

    fn new(
        file: Option<crate::ctrl_state::NetmapFile>,
        cache: crate::ctrl_state::NetmapCache,
        resolve: Resolver,
        own: Option<std::net::SocketAddr>,
    ) -> Self {
        Self {
            file,
            cache,
            dirty: false,
            last_save: None,
            resolve,
            own,
            local_ips: crate::relay_set::interface_ips,
            last_resolve: None,
            confirmed: None,
            date_failed: false,
            save_failed: false,
        }
    }

    /// Notes that the controller has just confirmed the map.
    fn confirm(&mut self) {
        if let Some(t) = &mut self.confirmed {
            *t = SystemTime::now();
        }
    }

    /// Dates the saved map with [`Self::confirmed`], unless the file is behind
    /// the map: what is in it was not confirmed. A map not saved yet has
    /// nothing to date.
    fn date_file(&mut self) {
        let (Some(t), Some(f), false) = (self.confirmed, &self.file, self.dirty) else {
            return;
        };
        let dated = std::fs::OpenOptions::new()
            .write(true)
            .open(&f.path)
            .and_then(|file| file.set_modified(t));
        if let Err(e) = dated {
            if e.kind() != std::io::ErrorKind::NotFound && first(&mut self.date_failed) {
                eprintln!("yipd: dating the saved map {}: {e}", f.path.display());
            }
        }
    }

    /// Readies one verified frame from the stream opened with `nonce`:
    /// caches it as received (its relay list as sent, hostnames and all),
    /// with that list's resolved copy, and returns its delta with the
    /// resolved list for the event loop ([`vet_relays_with`]). `false`: the
    /// saved log is full; ask for a fresh snapshot.
    fn take_frame(&mut self, nonce: &str, frame: NetmapFrame) -> (NetmapDelta, bool) {
        let mut d = frame.delta.clone();
        let local_ips = crate::relay_set::own_ips(self.own, self.local_ips);
        let resolved = vet_relays_with(&mut d, &*self.resolve, self.own, &local_ips);
        let fits = self.note_frame_at(
            nonce,
            frame,
            d.relays.is_some(),
            resolved.clone(),
            std::time::Instant::now(),
        );
        d.relays = resolved;
        (d, fits)
    }

    /// [`Self::take_frame`] for an unsigned delta.
    #[cfg(test)]
    fn take(&mut self, d: NetmapDelta) -> NetmapDelta {
        self.take_frame("", unsigned(d)).0
    }

    /// Resolves the cached relay hostnames again, at most once per
    /// [`RELAY_RESOLVE_EVERY`]. Returns a relays-only delta for the event
    /// loop when they now resolve to other addresses than it was last
    /// given; `None` when nothing is due, nothing names a host, a name does
    /// not resolve (the last addresses stay), nothing changed, or the list
    /// is refused once resolved (it is then dropped from the cache for the
    /// addresses in use).
    fn refresh_relays_at(&mut self, now: std::time::Instant) -> Option<NetmapDelta> {
        if self
            .last_resolve
            .is_some_and(|t| now.saturating_duration_since(t) < RELAY_RESOLVE_EVERY)
        {
            return None;
        }
        let list = self.cache.relays.clone()?;
        if !list.iter().any(|e| crate::ctrl_state::names_a_host(&e.uri)) {
            return None;
        }
        self.last_resolve = Some(now);
        let mut d = relays_only(self.cache.rev, list);
        let local_ips = crate::relay_set::own_ips(self.own, self.local_ips);
        let Some(resolved) = vet_relays_with(&mut d, &*self.resolve, self.own, &local_ips) else {
            if d.relays.is_none() {
                // Refused once resolved (it names this node, or a relay
                // twice): drop it for the relays in use, so it is neither
                // resolved nor warned about again while yipd runs (a
                // restart, which trusts only a list a frame carried, goes
                // back to the frames' list).
                self.cache.relays = self.cache.relay_addrs.clone();
                self.dirty = true;
            }
            return None;
        };
        if self.cache.relay_addrs.as_ref() == Some(&resolved) {
            return None;
        }
        self.cache.relay_addrs = Some(resolved.clone());
        self.dirty = true;
        Some(relays_only(self.cache.rev, resolved))
    }

    /// [`Self::refresh_relays_at`] now, sending any update to the event
    /// loop (a closed channel is noticed by `stop`, as for deltas).
    fn refresh_relays(&mut self, tx: &mpsc::Sender<NetmapDelta>) {
        if let Some(d) = self.refresh_relays_at(std::time::Instant::now()) {
            let _ = tx.send(d);
        }
    }

    #[cfg(test)]
    fn note(&mut self, d: &NetmapDelta) {
        self.note_at(d, std::time::Instant::now());
    }

    #[cfg(test)]
    fn note_at(&mut self, d: &NetmapDelta, now: std::time::Instant) {
        self.note_frame_at("", unsigned(d.clone()), true, None, now);
    }

    /// Records `frame` in the map; `keep_relays`: take its relay list
    /// (`false`: the list was refused, and the map keeps its last good
    /// one); `addrs`: the resolved copy of the list, `None` if it has none
    /// yet (a list waiting for DNS), in which case the addresses in use
    /// stay recorded. Without a `control_state` path the map is kept in
    /// memory only (its relay names are still resolved again from it) and
    /// never written. Returns [`crate::ctrl_state::NetmapCache::record`]'s
    /// answer.
    fn note_frame_at(
        &mut self,
        nonce: &str,
        frame: NetmapFrame,
        keep_relays: bool,
        addrs: Option<Vec<yip_proto::ctrl::RelayEndpoint>>,
        now: std::time::Instant,
    ) -> bool {
        if frame.delta.keepalive {
            return true;
        }
        let before = self.cache.relays.clone();
        let fits = self.cache.record(nonce, frame);
        if !keep_relays {
            self.cache.relays = before;
        }
        if addrs.is_some() {
            self.cache.relay_addrs = addrs;
        }
        self.dirty = true;
        if self
            .last_save
            .is_none_or(|t| now.saturating_duration_since(t) >= Self::EVERY)
        {
            self.flush_at(now);
        }
        fits
    }

    fn flush(&mut self) {
        self.flush_at(std::time::Instant::now());
    }

    fn flush_at(&mut self, now: std::time::Instant) {
        if !self.dirty {
            return;
        }
        let mut failed = false;
        if let Some(f) = &self.file {
            if let Err(e) = self.cache.save_dated(&f.path, &f.seal, self.confirmed) {
                failed = true;
                if first(&mut self.save_failed) {
                    eprintln!(
                        "yipd: saving the controller's map to {}: {e}",
                        f.path.display()
                    );
                }
            }
        }
        self.save_failed = failed;
        // With `control_max_offline=`, the old file must not pass for the new
        // map: it stays behind, and undated, until a save works.
        self.dirty = failed && self.confirmed.is_some();
        self.last_save = Some(now);
    }
}

#[cfg(test)]
use crate::ctrl_verify::testkit::unsigned;

/// The line an unpinned node logs on each connection, taking the map
/// unverified; `None` when frames are verified, or refused for want of a
/// pin (`control_require_signed_map=true`, which says so itself).
fn unverified_warning(trust: &NetmapTrust) -> Option<&'static str> {
    (trust.pin.is_none() && !trust.require_signed).then_some(
        "yipd: warning: the controller's network map is not verified: this enrolment \
         pinned no controller key; set control_public= to the key yip-ctrl serve prints at \
         startup (`netmap signing key: <hex>`). From 0.4.0 an unverified map is refused by \
         default (control_require_signed_map=true)",
    )
}

/// What the sync thread checks frames against, and what it learnt.
struct SyncState {
    trust: NetmapTrust,
    /// The enrolment, to save a rotated key in.
    state: Option<std::path::PathBuf>,
    /// Ask for a full snapshot (`since=0`) next: after a key rotation (the
    /// saved frames are the old key's) or when the saved log is full.
    resync: bool,
    /// The pinned key, for status ([`CtrlSyncClient::netmap_key`]).
    shown: SharedPin,
    /// `control_max_offline`, when set ([`CtrlSyncClient::poll_deltas`]).
    offline: Option<Arc<OfflineClock>>,
}

impl SyncState {
    /// Tells the `control_max_offline` clock of a verified frame, and asks for
    /// a snapshot if the peers were dropped and the frame is not one.
    fn note_synced(&mut self, full_snapshot: bool) {
        if self
            .offline
            .as_ref()
            .is_some_and(|c| c.synced(full_snapshot, offline_now()))
        {
            self.resync = true;
        }
    }

    /// Pins `key`, which the pinned key handed over to, and saves it in
    /// the enrolment (a failure to save is logged; the node pins it again
    /// from the controller's next stream).
    fn repin(&mut self, key: VerifyingKey) {
        let hex = crate::config::hex_encode(key.as_bytes());
        let from = self
            .trust
            .pin
            .replace(key)
            .map(|k| crate::config::hex_encode(k.as_bytes()));
        *self.shown.lock().unwrap_or_else(|e| e.into_inner()) = Some(key.to_bytes());
        eprintln!(
            "yipd: the controller moved its network map key to {hex}; pinned \
             (update control_public= if it is set)"
        );
        let Some(path) = &self.state else {
            eprintln!(
                "yipd: warning: no control_state to save the new key in; pinned until restart"
            );
            return;
        };
        let saved = crate::ctrl_state::load_identity(path).and_then(|id| match id {
            Some(mut id) => {
                id.ctrl_public = Some(hex);
                id.ctrl_rotated_from = from;
                crate::ctrl_state::save_identity(path, &id)
            }
            None => {
                eprintln!(
                    "yipd: warning: {} holds no enrolment to save the new key in; pinned \
                     until restart",
                    path.display()
                );
                Ok(())
            }
        });
        if let Err(e) = saved {
            eprintln!(
                "yipd: warning: saving the controller's new key in {}: {e}",
                path.display()
            );
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn sync_loop(
    ep: CtrlEndpoint,
    node_id: String,
    sign_key: SigningKey,
    advertise: Advertise,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<NetmapDelta>,
    saver: &mut CacheSaver,
    sync: &mut SyncState,
) {
    let mut backoff_ms = MIN_RECONNECT_MS;
    let mesh_id = sync.trust.mesh_id.clone();
    while !stop.load(Ordering::Relaxed) {
        // The relay hostnames, again (due at once on the first pass): this
        // runs while the controller is unreachable, too.
        saver.refresh_relays(&tx);
        // Best-effort heartbeat before opening the sync stream.
        send_heartbeat(&ep, &mesh_id, &node_id, &sign_key, &advertise);

        let lapsed = sync.offline.as_ref().is_some_and(|c| c.lapsed());
        let since = if sync.resync || lapsed {
            0
        } else {
            last_rev.load(Ordering::Relaxed)
        };
        match stream_sync_once(
            &ep, &node_id, &sign_key, &advertise, since, &last_rev, &stop, &tx, saver, sync,
        ) {
            // The server ended the stream cleanly: reconnect after the
            // minimum wait, never in a tight loop.
            Ok(()) => {
                backoff_ms = MIN_RECONNECT_MS;
                sleep_unless_stopped(&stop, MIN_RECONNECT_MS);
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                eprintln!(
                    "yipd: ctrl sync disconnected (retrying in {} ms): {e}",
                    backoff_ms
                );
                sleep_unless_stopped(&stop, backoff_ms);
                backoff_ms = next_backoff(backoff_ms);
            }
        }
    }
}

/// The reconnect delay after `ms`: doubled, at most [`MAX_RECONNECT_MS`].
fn next_backoff(ms: u64) -> u64 {
    (ms * 2).min(MAX_RECONNECT_MS)
}

fn sleep_unless_stopped(stop: &AtomicBool, ms: u64) {
    sleep_in_steps(stop, ms, &mut std::thread::sleep);
}

/// Sleeps `ms` in 100 ms steps through `sleep`, stopping early once `stop`
/// is set.
fn sleep_in_steps(stop: &AtomicBool, ms: u64, sleep: &mut dyn FnMut(Duration)) {
    let mut slept = 0u64;
    while slept < ms && !stop.load(Ordering::Relaxed) {
        sleep(Duration::from_millis(100));
        slept += 100;
    }
}

/// The revision to resume from after `delta`. A full snapshot sets it
/// outright: after a controller restore it may go backwards, and resuming
/// from the old, higher one would skip everything in between (revocations
/// included).
fn next_rev(current: u64, delta: &NetmapDelta) -> u64 {
    if delta.full_snapshot {
        delta.rev
    } else {
        current.max(delta.rev)
    }
}

/// Reads HTTP/1.1 chunked NDJSON frames from `reader`, buffering across chunk
/// boundaries so reverse proxies that split or coalesce chunks never break JSON
/// decoding. Calls `on_delta` for each decoded [`NetmapFrame`]; returning
/// `Ok(false)` from `on_delta` stops reading cleanly.
fn read_chunked_ndjson<R: BufRead, F>(
    reader: &mut R,
    stop: &AtomicBool,
    mut on_delta: F,
) -> Result<(), String>
where
    F: FnMut(NetmapFrame) -> bool,
{
    let mut line_buf: Vec<u8> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let size_line = read_line_bounded(reader)
            .map_err(|e| format!("read chunk size: {e}"))?
            .ok_or_else(|| "sync stream closed by server".to_string())?;
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        // Chunk data is followed by exactly one CRLF (checked below), so a
        // blank size line is malformed, not something to skip forever.
        if size_str.is_empty() {
            return Err("malformed chunk: empty size line".into());
        }
        if size_str.len() > 8 {
            return Err(format!("chunk size '{size_str}' is too long"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("invalid chunk size '{size_str}': {e}"))?;
        if chunk_len == 0 {
            if line_buf.iter().any(|b| !b.is_ascii_whitespace()) {
                let delta: NetmapFrame = serde_json::from_slice(&line_buf)
                    .map_err(|e| format!("decode trailing NetmapDelta: {e}"))?;
                let _ = on_delta(delta);
            }
            return Ok(());
        }
        // Saturating: 8 hex digits can overflow a 32-bit usize sum.
        if line_buf.len().saturating_add(chunk_len) > MAX_CTRL_BODY_BYTES {
            return Err(format!(
                "sync chunk/frame exceeds {MAX_CTRL_BODY_BYTES} byte limit"
            ));
        }
        let start = line_buf.len();
        line_buf.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut line_buf[start..])
            .map_err(|e| format!("read chunk body: {e}"))?;
        // Each chunk's data ends with CRLF.
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("read chunk end: {e}"))?;
        if &crlf != b"\r\n" {
            return Err("malformed chunk: data not followed by CRLF".into());
        }

        while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = line_buf.drain(..=nl).collect();
            if !line.iter().any(|b| !b.is_ascii_whitespace()) {
                continue;
            }
            let delta: NetmapFrame =
                serde_json::from_slice(&line).map_err(|e| format!("decode NetmapDelta: {e}"))?;
            if !on_delta(delta) {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn stream_sync_once(
    ep: &CtrlEndpoint,
    node_id: &str,
    sign_key: &SigningKey,
    advertise: &Advertise,
    since_rev: u64,
    last_rev: &Arc<AtomicU64>,
    stop: &Arc<AtomicBool>,
    tx: &mpsc::Sender<NetmapDelta>,
    saver: &mut CacheSaver,
    sync: &mut SyncState,
) -> Result<(), String> {
    let mesh_id = sync.trust.mesh_id.clone();
    let path = format!("/v1/meshes/{mesh_id}/sync?since={since_rev}");
    let full_target = format!("{}{}", ep.base_path, path);
    // The controller signs this stream's frames for this nonce (#464).
    let (auth, nonce) = sign_auth(node_id, sign_key, "GET", &full_target, b"")?;
    let mut stream = ep.connect(HTTP_TIMEOUT)?;
    let req = format!(
        "GET {full_target} HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: {auth}\r\n\r\n",
        ep.host_header
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write sync request: {e}"))?;
    stream.set_read_timeout(SYNC_READ_TIMEOUT);

    let mut reader = BufReader::new(stream);
    let head = read_response_head(&mut reader).map_err(|e| format!("sync response: {e}"))?;
    if head.status != 200 {
        return Err(format!("sync HTTP error: {}", head.status));
    }
    if !head
        .header("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        return Err("sync response is not chunked".into());
    }
    reader.get_ref().confirm();

    if let Some(warning) = unverified_warning(&sync.trust) {
        eprintln!("{warning}");
    }

    // Read HTTP/1.1 chunked NDJSON frames until EOF or stop. Each is
    // checked before anything is done with it, the revision included.
    let mut seq = 0u64;
    let mut rev = since_rev;
    let mut refused = None;
    read_chunked_ndjson(&mut reader, stop, |frame| {
        let rotated = match sync.trust.check(&nonce, seq, rev, &frame) {
            Ok(r) => r,
            Err(why) => {
                refused = Some(why);
                return false;
            }
        };
        seq += 1;
        saver.confirm();
        rev = next_rev(rev, &frame.delta);
        last_rev.store(rev, Ordering::Relaxed);
        if frame.delta.full_snapshot {
            sync.resync = false;
        }
        if let Some(key) = rotated {
            sync.repin(key);
            // The saved frames are the old key's: start them again, unless
            // this frame is a snapshot, which does.
            sync.resync = !frame.delta.full_snapshot;
        }
        sync.note_synced(frame.delta.full_snapshot);
        if frame.delta.keepalive {
            // Refresh controller presence lease on every 25 s server keepalive
            // (well inside the 90 s presence TTL).
            send_heartbeat(ep, &mesh_id, node_id, sign_key, advertise);
            saver.refresh_relays(tx);
            saver.flush();
            saver.date_file();
            // Again: resolving relay names can outlast the limit.
            sync.note_synced(false);
            return !sync.resync;
        }
        // Cache the frame as sent (relay hostnames), use it resolved.
        let (delta, fits) = saver.take_frame(&nonce, frame);
        if !fits {
            sync.resync = true;
        }
        // Again: if resolving its relay names outlasted the limit, a snapshot
        // would arrive as lapsed and bring no peer back.
        sync.note_synced(delta.full_snapshot);
        tx.send(delta).is_ok() && !sync.resync
    })?;
    match refused {
        Some(why) => {
            eprintln!(
                "yipd: refusing the controller's network map: {why}; keeping the current map"
            );
            Err(format!("refused a frame: {why}"))
        }
        None => Ok(()),
    }
}

/// Readies `delta`'s relay list (#386) here on the sync thread, before it is
/// cached or handed to the event loop. Returns the list for the event loop:
/// each `host:port` replaced by the `ip:port` it resolves to (the event
/// loop never waits on DNS); it must pass
/// [`crate::relay_set::check_relay_list`]. `delta` keeps the list as the
/// controller sent it, hostnames included, for the cache (#455).
///
/// A list the node would refuse is dropped from `delta` too (with a
/// warning), so the node and the saved map keep the last good one. A list
/// with a name that does not resolve yet returns `None` (the node stays on
/// its current relays) but stays in `delta`, so it is cached as the current
/// list and resolved again later ([`CacheSaver::refresh_relays_at`]) — if
/// the rest of it would pass: one or two entries, each UDP, the `ip:port`
/// ones acceptable. `own`: this node's UDP listen address; `local_ips`:
/// the host's interface addresses ([`crate::relay_set::own_ips`]).
fn vet_relays(
    delta: &mut NetmapDelta,
    own: Option<std::net::SocketAddr>,
    local_ips: &[std::net::IpAddr],
) -> Option<Vec<yip_proto::ctrl::RelayEndpoint>> {
    vet_relays_with(delta, &*system_resolver(), own, local_ips)
}

fn vet_relays_with(
    delta: &mut NetmapDelta,
    resolve: &dyn Fn(&str, u16) -> Option<std::net::SocketAddr>,
    own: Option<std::net::SocketAddr>,
    local_ips: &[std::net::IpAddr],
) -> Option<Vec<yip_proto::ctrl::RelayEndpoint>> {
    let mut list = delta.relays.clone()?;
    let mut unresolved: Option<String> = None;
    let mut known = Vec::new();
    for entry in &mut list {
        match crate::config::parse_rendezvous(&entry.uri) {
            Ok(crate::config::Rendezvous::HostUdp { host, port }) => match resolve(&host, port) {
                Some(addr) => entry.uri = addr.to_string(),
                None => {
                    unresolved.get_or_insert_with(|| format!("{} ({})", entry.id, entry.uri));
                    continue;
                }
            },
            _ => known.push(entry.clone()),
        }
    }
    if let Some(name) = unresolved {
        // Check what can be checked without the missing addresses.
        let fits = (1..=crate::relay_set::MAX_RELAYS).contains(&list.len())
            && (known.is_empty()
                || crate::relay_set::check_relay_list(&known, own, local_ips).is_ok());
        if fits {
            eprintln!(
                "yipd: the controller's relay {name} does not resolve yet; keeping the current relays and trying again"
            );
        } else {
            eprintln!("yipd: refusing the controller's relay list: it would be refused once {name} resolves; keeping the current relays");
            delta.relays = None;
        }
        return None;
    }
    if let Err(why) = crate::relay_set::check_relay_list(&list, own, local_ips) {
        eprintln!("yipd: refusing the controller's relay list: {why}; keeping the current relays");
        delta.relays = None;
        return None;
    }
    Some(list)
}

/// A delta that changes only the relay list.
fn relays_only(rev: u64, relays: Vec<yip_proto::ctrl::RelayEndpoint>) -> NetmapDelta {
    NetmapDelta {
        rev,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: Vec::new(),
        remove_peers: Vec::new(),
        keepalive: false,
        relays: Some(relays),
        dns: None,
    }
}

/// The saved relay list to start on, with no DNS lookup (#455): its last
/// resolved copy, else the list itself if it names no host (a cache from
/// before #455). It must pass [`crate::relay_set::check_relay_list`].
fn cached_relays(
    cache: &crate::ctrl_state::NetmapCache,
    own: Option<std::net::SocketAddr>,
    local_ips: &[std::net::IpAddr],
) -> Option<Vec<yip_proto::ctrl::RelayEndpoint>> {
    let list = cache.relay_addrs.clone().or_else(|| cache.relays.clone())?;
    vet_relays_with(
        &mut relays_only(cache.rev, list),
        &|_, _| None,
        own,
        local_ips,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(wire: &[u8]) -> Result<Vec<NetmapDelta>, String> {
        let mut cursor = std::io::Cursor::new(wire.to_vec());
        let stop = AtomicBool::new(false);
        let mut got = Vec::new();
        read_chunked_ndjson(&mut cursor, &stop, |f| {
            got.push(f.delta);
            true
        })
        .map(|()| got)
    }

    fn chunk(data: &str) -> String {
        format!("{:x}\r\n{data}\r\n", data.len())
    }

    #[test]
    fn blank_lines_are_skipped_and_a_last_line_needs_no_newline() {
        let d1 = serde_json::to_string(&delta(1, true)).unwrap();
        let d2 = serde_json::to_string(&delta(2, false)).unwrap();
        // A blank line between, and the last delta cut off without a newline.
        let wire = format!(
            "{}{}{}0\r\n\r\n",
            chunk(&format!("{d1}\n")),
            chunk("  \r\n"),
            chunk(&d2)
        );
        let got = read_all(wire.as_bytes()).unwrap();
        assert_eq!(got.iter().map(|d| d.rev).collect::<Vec<_>>(), vec![1, 2]);
        // Trailing whitespace without a newline is nothing.
        let wire = format!("{}{}0\r\n\r\n", chunk(&format!("{d1}\n")), chunk(" \t"));
        assert_eq!(read_all(wire.as_bytes()).unwrap().len(), 1);
    }

    #[test]
    fn chunk_framing_is_checked_and_bounded() {
        // Missing CRLF after the data.
        let err = read_all(b"3\r\n{}\nXX0\r\n\r\n").unwrap_err();
        assert!(err.contains("CRLF"), "{err}");
        // A size line longer than 8 hex digits, even with leading zeros.
        let err = read_all(b"000000003\r\n{}\n\r\n").unwrap_err();
        assert!(err.contains("too long"), "{err}");
        // A size over the frame cap is refused before any allocation.
        let err = read_all(b"ffffffff\r\n").unwrap_err();
        assert!(err.contains("byte limit"), "{err}");
        // An unterminated, endless size line.
        let mut endless = vec![b'1'; crate::ctrl_conn::MAX_LINE_BYTES + 10];
        endless.extend_from_slice(b"\r\n");
        let err = read_all(&endless).unwrap_err();
        assert!(err.contains("longer than"), "{err}");
        // A stream that ends without the terminal chunk is an error.
        assert!(read_all(b"").is_err());
        // So is a blank size line.
        let err = read_all(b"\r\n\r\n").unwrap_err();
        assert!(err.contains("empty size line"), "{err}");
    }

    /// Serves one HTTPS request with a certificate for `localhost`.
    fn one_shot_tls_server(
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let cfg = Arc::new(cfg);
        let h = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut reader = BufReader::new(&mut tls);
            // Read the request head; the client's failed handshake ends it.
            while let Ok(Some(line)) = read_line_bounded(&mut reader) {
                if line.is_empty() {
                    let _ = reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    let _ = reader.get_mut().flush();
                    break;
                }
            }
        });
        (port, h)
    }

    #[test]
    fn https_verifies_the_controller_against_the_pinned_ca() {
        use crate::ctrl_conn::test_support;
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let ca = test_support::file("pinned.pem", &test_support::pem(cert.der()));
        let (port, h) = one_shot_tls_server(key, cert);
        let opts = CtrlOptions {
            ca_file: Some(ca.clone()),
            insecure: false,
            listen: None,
        };
        let ep = parse_ctrl_url(&format!("https://localhost:{port}"), &opts).unwrap();
        let (status, body) = http_request(&ep, "GET", "/healthz", None, b"").unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        h.join().unwrap();

        // A controller whose certificate the pinned CA did not sign is refused.
        let other_key = rcgen::KeyPair::generate().unwrap();
        let other = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&other_key)
            .unwrap();
        let (port, h) = one_shot_tls_server(other_key, other);
        let ep = parse_ctrl_url(&format!("https://localhost:{port}"), &opts).unwrap();
        let err = http_request(&ep, "GET", "/healthz", None, b"").unwrap_err();
        assert!(err.to_lowercase().contains("certificate"), "{err}");
        h.join().unwrap();
        let _ = std::fs::remove_file(ca);
    }

    #[test]
    fn a_saved_map_comes_up_while_the_controller_is_down() {
        use crate::ctrl_state::NetmapCache;
        // A port nothing listens on.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let path = crate::ctrl_conn::test_support::file("netmap", "");
        let mut cache = NetmapCache::default();
        let mut d = NetmapDelta {
            rev: 41,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
            dns: None,
        };
        let peer: yip_proto::ctrl::CtrlPeer = serde_json::from_str(&format!(
            r#"{{"node_id":"n","public_key":"{}","sign_pubkey":"{}","ipv6":"fd00::2/128"}}"#,
            "ab".repeat(32),
            "cd".repeat(32)
        ))
        .unwrap();
        d.upsert_peers.push(peer);
        cache.record("x", unsigned(d));
        let seal = || crate::ctrl_state::NetmapSeal::new(&[2; 32], "m", "n");
        cache.save(&path, &seal()).unwrap();

        let mut client = CtrlSyncClient::start(
            &format!("http://127.0.0.1:{port}"),
            &CtrlOptions::default(),
            "m".into(),
            "n".into(),
            SigningKey::from_bytes(&[1; 32]),
            Advertise::default(),
            Some(crate::ctrl_state::NetmapFile {
                path: path.clone(),
                seal: seal(),
            }),
            NetmapPin::default(),
        )
        .unwrap();
        assert_eq!(client.last_rev(), 41, "resumes after the saved revision");
        let got = client.poll_deltas();
        assert_eq!(got.len(), 1);
        assert!(got[0].full_snapshot);
        assert_eq!(got[0].upsert_peers[0].public_key, "ab".repeat(32));
        drop(client);
        let _ = std::fs::remove_file(path);
    }

    /// Serves one plain-HTTP request on loopback with `response`; the handle
    /// returns the request it received (head and body).
    #[test]
    fn the_clock_and_nonces_are_real() {
        let now = now_unix();
        assert!(now > 1_700_000_000, "{now}");
        let a = random_nonce_hex().unwrap();
        let b = random_nonce_hex().unwrap();
        assert_eq!(a.len(), 32, "128 bits");
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert_ne!(a, b);
    }

    fn one_shot_http(response: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            // Give up (empty request) if no client comes, so a test whose
            // client never connects fails instead of hanging in accept.
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut tcp = loop {
                match listener.accept() {
                    Ok((t, _)) => break t,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return Vec::new();
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            tcp.set_nonblocking(false).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = tcp.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if req.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            tcp.write_all(&response).unwrap();
            req
        });
        (url, h)
    }

    fn endpoint(url: &str) -> CtrlEndpoint {
        parse_ctrl_url(url, &CtrlOptions::default()).unwrap()
    }

    /// A node that pinned no key, in mesh `m` as node `n`.
    fn unpinned() -> NetmapTrust {
        NetmapTrust {
            mesh_id: "m".into(),
            node_id: "n".into(),
            pin: None,
            require_signed: false,
        }
    }

    fn delta(rev: u64, full: bool) -> NetmapDelta {
        NetmapDelta {
            rev,
            full_snapshot: full,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
            dns: None,
        }
    }

    #[test]
    fn the_limits_have_their_documented_values() {
        assert_eq!(MAX_CTRL_BODY_BYTES, 16_777_216);
        assert_eq!(CA_CERT_TTL_SECS, 604_800);
        assert_eq!((MIN_RECONNECT_MS, MAX_RECONNECT_MS), (1_000, 30_000));
    }

    #[test]
    fn a_body_without_a_length_is_read_to_the_cap_and_no_further() {
        let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        let mut exact = head.clone();
        exact.resize(head.len() + MAX_CTRL_BODY_BYTES, b'x');
        let (url, h) = one_shot_http(exact);
        let (st, body) = http_request(&endpoint(&url), "GET", "/x", None, b"").unwrap();
        h.join().unwrap();
        assert_eq!((st, body.len()), (200, MAX_CTRL_BODY_BYTES));

        let mut over = head;
        over.resize(over.len() + MAX_CTRL_BODY_BYTES + 1, b'x');
        let (url, h) = one_shot_http(over);
        let err = http_request(&endpoint(&url), "GET", "/x", None, b"").unwrap_err();
        let _ = h.join();
        assert!(err.contains("exceeds"), "{err}");
    }

    #[test]
    fn a_heartbeat_carries_the_endpoint_and_listen_port() {
        let (url, h) = one_shot_http(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
        let adv = Advertise {
            endpoint: Some("198.51.100.1:443".into()),
            listen_port: Some(41000),
            listen_addr: None,
        };
        send_heartbeat(
            &endpoint(&url),
            "m1",
            "n1",
            &SigningKey::from_bytes(&[3; 32]),
            &adv,
        );
        let req = String::from_utf8(h.join().unwrap()).unwrap();
        assert!(
            req.starts_with("POST /v1/meshes/m1/heartbeat HTTP/1.1"),
            "{req}"
        );
        assert!(req.contains("Authorization: YipSig"), "{req}");
        assert!(req.contains(r#""listen_port":41000"#), "{req}");
        assert!(req.contains(r#""endpoint":"198.51.100.1:443""#), "{req}");
    }

    #[test]
    fn a_refused_cert_upload_is_an_error() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let (url, h) =
            one_shot_http(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope".to_vec());
        let err = upload_cert(&endpoint(&url), "m1", "n1", &sk, &[1, 2]).unwrap_err();
        assert!(err.contains("403") && err.contains("nope"), "{err}");
        let req = String::from_utf8(h.join().unwrap()).unwrap();
        assert!(req.starts_with("POST /v1/meshes/m1/cert "), "{req}");
        assert!(req.contains(r#""cert_hex":"0102""#), "{req}");

        let (url, h) = one_shot_http(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
        upload_cert(&endpoint(&url), "m1", "n1", &sk, &[1]).unwrap();
        h.join().unwrap();
    }

    /// A ticket carries `yip-ca issue-token`'s `token=<hex>` line (pasted
    /// into `yip-ctrl ticket create --bootstrap-token`), or the bare hex.
    #[test]
    fn a_ticket_token_is_read_as_issue_token_prints_it() {
        let admin = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let mut tok = yip_ca::policy::BootstrapToken {
            token_id: [1; 16],
            network_id: [2; 16],
            node_id: [3; 32],
            node_sign_pubkey: [4; 32],
            node_ipv4: Some(([10, 42, 0, 7], 16)),
            issued_at_unix: 1_700_000_000,
            not_after_unix: 1_700_086_400,
            admin_signature: [0; 64],
        };
        tok.sign(&admin);
        // Byte for byte what `issue-token` prints (it hex-encodes `encode()`).
        let line = format!("token={}", crate::config::hex_encode(&tok.encode()));
        assert_eq!(ticket_bootstrap_token(&line), Ok(tok.clone()));
        assert_eq!(
            ticket_bootstrap_token(&line["token=".len()..]),
            Ok(tok.clone())
        );
        // A JSON token, as yipd used to expect, is refused with the hint.
        let json = crate::config::hex_encode(serde_json::to_string(&tok).unwrap().as_bytes());
        let err = ticket_bootstrap_token(&json).unwrap_err();
        assert!(
            err.starts_with("decode bootstrap token: ") && err.contains("re-issue it"),
            "{err}"
        );
    }

    #[test]
    fn token_tags_carry_the_pq_key_and_the_tokens_ipv4() {
        let mut tok = yip_ca::policy::BootstrapToken {
            token_id: [0; 16],
            network_id: [0; 16],
            node_id: [0; 32],
            node_sign_pubkey: [0; 32],
            node_ipv4: Some(([10, 42, 0, 7], 16)),
            issued_at_unix: 0,
            not_after_unix: 0,
            admin_signature: [0; 64],
        };
        assert_eq!(
            token_cert_tags(&tok, Some(&[9, 8])),
            vec![
                (yip_membership::TAG_PQ_ENCAPS_KEY, vec![9, 8]),
                (yip_membership::TAG_NODE_IPV4, vec![10, 42, 0, 7, 16]),
            ]
        );
        tok.node_ipv4 = None;
        assert!(token_cert_tags(&tok, None).is_empty());
    }

    #[test]
    fn hex_decodes_both_cases_and_refuses_junk() {
        assert_eq!(decode_hex("00ff7A").unwrap(), vec![0x00, 0xff, 0x7a]);
        assert_eq!(decode_hex(" a5 ").unwrap(), vec![0xa5]);
        assert_eq!(decode_hex("3c").unwrap(), vec![0x3c]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("+1").is_err());
        assert!(decode_hex("é0").is_err());
    }

    #[test]
    fn the_revision_follows_increments_and_resets_on_a_snapshot() {
        assert_eq!(next_rev(5, &delta(7, false)), 7);
        assert_eq!(next_rev(5, &delta(5, false)), 5);
        assert_eq!(next_rev(5, &delta(3, false)), 5, "a stale increment");
        assert_eq!(
            next_rev(500, &delta(100, true)),
            100,
            "a restored controller"
        );
        assert_eq!(next_rev(5, &delta(9, true)), 9);
    }

    #[test]
    fn reconnects_back_off_to_a_cap() {
        assert_eq!(next_backoff(1_000), 2_000);
        assert_eq!(next_backoff(16_000), 30_000);
        assert_eq!(next_backoff(30_000), 30_000);
    }

    #[test]
    fn sleeps_are_stepped_and_stop_early() {
        let stop = AtomicBool::new(false);
        let mut steps = 0;
        sleep_in_steps(&stop, 300, &mut |d| {
            assert_eq!(d, Duration::from_millis(100));
            steps += 1;
        });
        assert_eq!(steps, 3);
        let mut steps = 0;
        sleep_in_steps(&stop, 250, &mut |_| steps += 1);
        assert_eq!(steps, 3, "a partial step still sleeps");
        let mut steps = 0;
        sleep_in_steps(&stop, 0, &mut |_| steps += 1);
        assert_eq!(steps, 0);
        let mut steps = 0;
        sleep_in_steps(&stop, 1_000, &mut |_| {
            steps += 1;
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(steps, 1, "stops once asked");
        let t = std::time::Instant::now();
        sleep_unless_stopped(&AtomicBool::new(false), 200);
        assert!(t.elapsed() >= Duration::from_millis(200));
    }

    #[test]
    fn the_map_is_saved_at_most_once_a_second_and_flushed() {
        let dir = crate::ctrl_state::test_dir("cache-saver");
        let path = dir.join("m.netmap");
        let file = |p: &std::path::Path| crate::ctrl_state::NetmapFile {
            path: p.to_path_buf(),
            seal: crate::ctrl_state::NetmapSeal::new(&[3; 32], "m", "n"),
        };
        let mut saver = CacheSaver::new(Some(file(&path)), Default::default(), no_resolver(), None);
        // Nothing to save: no file.
        saver.flush();
        let mut ka = delta(9, false);
        ka.keepalive = true;
        saver.note(&ka);
        assert!(!path.exists(), "keepalives and clean flushes write nothing");

        let t0 = std::time::Instant::now();
        let ms = Duration::from_millis;
        saver.note_at(&delta(1, true), t0);
        let saved = |p: &std::path::Path| {
            let f = file(p);
            crate::ctrl_state::NetmapCache::load(&f.path, &f.seal, &unpinned()).rev
        };
        assert_eq!(saved(&path), 1, "the first change is saved at once");
        saver.note_at(&delta(2, false), t0 + ms(999));
        assert_eq!(saved(&path), 1, "the next waits for the second to pass");
        saver.note_at(&delta(3, false), t0 + ms(1000));
        assert_eq!(saved(&path), 3, "a second later it is saved");
        saver.note_at(&delta(4, false), t0 + ms(1500));
        assert_eq!(saved(&path), 3);
        saver.flush();
        assert_eq!(saved(&path), 4, "a flush saves what waits");

        // note() uses the clock: a fresh saver writes its first change at once.
        let path2 = dir.join("n.netmap");
        let mut fresh =
            CacheSaver::new(Some(file(&path2)), Default::default(), no_resolver(), None);
        fresh.note(&delta(7, true));
        assert_eq!(saved(&path2), 7);

        // No path: the map is kept in memory only (its relay names are
        // resolved again from it), and nothing is written.
        let mut none = CacheSaver::new(None, Default::default(), no_resolver(), None);
        none.note(&delta(3, true));
        assert_eq!(none.cache.rev, 3);
        assert!(!dir.join("none.netmap").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dropping_the_client_stops_its_thread_and_it_debugs_its_revision() {
        let client = CtrlSyncClient::start(
            "http://127.0.0.1:1",
            &CtrlOptions::default(),
            "m".into(),
            "n".into(),
            SigningKey::from_bytes(&[5; 32]),
            Advertise::default(),
            None,
            NetmapPin::default(),
        )
        .unwrap();
        assert_eq!(format!("{client:?}"), "CtrlSyncClient { last_rev: 0 }");
        let stop = Arc::clone(&client.stop);
        assert!(!stop.load(Ordering::Relaxed));
        drop(client);
        assert!(stop.load(Ordering::Relaxed));
    }

    #[test]
    fn chunk_sizes_and_frame_totals_are_bounded_exactly() {
        // Eight hex digits are allowed.
        let got = read_all(b"00000003\r\n{}\n\r\n0\r\n\r\n");
        assert!(
            got.is_err(),
            "{{}} is not a delta, but the size was accepted"
        );
        assert!(got.unwrap_err().contains("decode"));
        // A partial frame plus a chunk that takes the total past the cap.
        let mut wire = b"5\r\n{\"rev\r\n".to_vec();
        wire.extend_from_slice(format!("{:x}\r\n", MAX_CTRL_BODY_BYTES - 4).as_bytes());
        let err = read_all(&wire).unwrap_err();
        assert!(err.contains("byte limit"), "{err}");
        // Exactly at the cap is fine (the read then fails for lack of data).
        let mut wire = b"5\r\n{\"rev\r\n".to_vec();
        wire.extend_from_slice(format!("{:x}\r\n", MAX_CTRL_BODY_BYTES - 5).as_bytes());
        let err = read_all(&wire).unwrap_err();
        assert!(err.contains("read chunk body"), "{err}");
    }

    #[test]
    fn a_consumer_that_stops_ends_the_read() {
        let one = serde_json::to_string(&delta(1, false)).unwrap();
        let two = serde_json::to_string(&delta(2, false)).unwrap();
        let body = format!("{one}\n{two}\n");
        let wire = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        let mut cursor = std::io::Cursor::new(wire.into_bytes());
        let mut got = Vec::new();
        read_chunked_ndjson(&mut cursor, &AtomicBool::new(false), |f| {
            got.push(f.delta.rev);
            false
        })
        .unwrap();
        assert_eq!(got, vec![1]);

        // A stop requested before reading reads nothing.
        let mut cursor = std::io::Cursor::new(b"garbage".to_vec());
        read_chunked_ndjson(&mut cursor, &AtomicBool::new(true), |_| true).unwrap();
        // ... and a running reader reads.
        let wire = format!("{:x}\r\n{one}\n\r\n0\r\n\r\n", one.len() + 1);
        let mut n = 0;
        read_chunked_ndjson(
            &mut std::io::Cursor::new(wire.into_bytes()),
            &AtomicBool::new(false),
            |_| {
                n += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn content_length_is_parsed_strictly() {
        assert_eq!(parse_content_length(" 42 ").unwrap(), 42);
        assert_eq!(
            parse_content_length(&MAX_CTRL_BODY_BYTES.to_string()).unwrap(),
            MAX_CTRL_BODY_BYTES
        );
        assert!(parse_content_length(&(MAX_CTRL_BODY_BYTES + 1).to_string()).is_err());
        assert!(parse_content_length("ffffffffff").is_err());
        assert!(parse_content_length("-1").is_err());
    }

    #[test]
    fn chunked_ndjson_handles_proxy_split_and_coalesced_chunks() {
        let d1 = NetmapDelta {
            rev: 1,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
            dns: None,
        };
        let d2 = NetmapDelta {
            rev: 2,
            full_snapshot: false,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: vec!["aa".repeat(32)],
            keepalive: false,
            relays: None,
            dns: None,
        };
        let s1 = format!("{}\n", serde_json::to_string(&d1).unwrap());
        let s2 = format!("{}\n", serde_json::to_string(&d2).unwrap());

        // Chunk 1: first half of d1
        // Chunk 2: second half of d1 + all of d2 (coalesced)
        // Chunk 3: terminal 0-length chunk
        let split = s1.len() / 2;
        let part1 = &s1[..split];
        let part2 = format!("{}{}", &s1[split..], s2);
        let wire = format!(
            "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            part1.len(),
            part1,
            part2.len(),
            part2
        );
        let mut cursor = std::io::Cursor::new(wire.into_bytes());
        let stop = AtomicBool::new(false);
        let mut got = Vec::new();
        read_chunked_ndjson(&mut cursor, &stop, |f| {
            got.push(f.delta);
            true
        })
        .unwrap();
        assert_eq!(got, vec![d1, d2]);
    }

    #[test]
    fn vet_relays_drops_a_list_the_node_would_refuse() {
        use yip_proto::ctrl::RelayEndpoint;
        let mut d = delta(1, false);
        d.relays = Some(vec![RelayEndpoint {
            id: "m".into(),
            uri: "224.0.0.1:7000".into(),
        }]);
        assert_eq!(vet_relays(&mut d, None, &[]), None);
        assert_eq!(d.relays, None, "multicast is refused, and not cached");
        let mut d = delta(2, false);
        let good = vec![RelayEndpoint {
            id: "g".into(),
            uri: "198.51.100.1:7000".into(),
        }];
        d.relays = Some(good.clone());
        assert_eq!(vet_relays(&mut d, None, &[]), Some(good.clone()));
        assert_eq!(d.relays, Some(good));
        // No list: nothing to vet.
        let mut d = delta(3, false);
        assert_eq!(vet_relays(&mut d, None, &[]), None);
        assert_eq!(d.relays, None);
    }

    #[test]
    fn ctrl_relay_hostnames_are_resolved_for_use_and_kept_for_the_cache() {
        use yip_proto::ctrl::RelayEndpoint;
        let ep = |id: &str, uri: &str| RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        };
        let resolver = |host: &str, port: u16| -> Option<std::net::SocketAddr> {
            (host == "relay.example").then(|| std::net::SocketAddr::from(([198, 51, 100, 9], port)))
        };
        let mut d = delta(1, false);
        let sent = vec![
            ep("r-a", "relay.example:7000"),
            ep("r-b", "198.51.100.1:7000"),
        ];
        d.relays = Some(sent.clone());
        let used = vet_relays_with(&mut d, &resolver, None, &[]);
        assert_eq!(
            used,
            Some(vec![
                ep("r-a", "198.51.100.9:7000"),
                ep("r-b", "198.51.100.1:7000")
            ]),
            "the event loop gets addresses"
        );
        assert_eq!(d.relays, Some(sent), "the cache keeps the hostname");

        // A name that does not resolve yet: the node keeps its relays, and
        // the list stays in the delta, to be cached and tried again.
        let mut d = delta(2, false);
        let pending = vec![ep("r", "198.51.100.1:7000"), ep("r2", "relay.invalid:7000")];
        d.relays = Some(pending.clone());
        assert_eq!(vet_relays_with(&mut d, &resolver, None, &[]), None);
        assert_eq!(d.relays, Some(pending));

        // A list the node would refuse is dropped here too, so it is never
        // cached.
        let mut d = delta(3, false);
        d.relays = Some(vec![ep("r", "tls://relay.example:443")]);
        assert_eq!(vet_relays_with(&mut d, &resolver, None, &[]), None);
        assert_eq!(d.relays, None);
    }

    /// A resolver that resolves nothing.
    fn no_resolver() -> Resolver {
        Arc::new(|_: &str, _: u16| None)
    }

    fn rep(id: &str, uri: &str) -> yip_proto::ctrl::RelayEndpoint {
        yip_proto::ctrl::RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        }
    }

    /// A saved map whose relay list names `relay.example`, last resolved to
    /// `resolved` (`None`: never).
    fn hostname_cache(path: &std::path::Path, resolved: Option<&str>) {
        let mut cache = crate::ctrl_state::NetmapCache::default();
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay.example:7000")]);
        cache.record("x", unsigned(d));
        cache.relay_addrs = resolved.map(|a| vec![rep("r-a", a)]);
        cache.save(path, &offline_seal()).unwrap();
    }

    /// The seal of the maps [`start_offline`] loads.
    fn offline_seal() -> crate::ctrl_state::NetmapSeal {
        crate::ctrl_state::NetmapSeal::new(&[7; 32], "m", "n")
    }

    /// Starts an offline sync client (the controller is unreachable) on
    /// the map at `path`, resolving with `resolve`.
    fn start_offline(path: &std::path::Path, resolve: Resolver) -> CtrlSyncClient {
        CtrlSyncClient::start_with(
            "http://127.0.0.1:1",
            &CtrlOptions::default(),
            "m".into(),
            "n".into(),
            SigningKey::from_bytes(&[7; 32]),
            Advertise::default(),
            Some(crate::ctrl_state::NetmapFile {
                path: path.to_path_buf(),
                seal: offline_seal(),
            }),
            NetmapPin::default(),
            resolve,
        )
        .unwrap()
    }

    /// The relay lists `client` hands the event loop within `ms`, until one
    /// satisfies `done`.
    fn relay_lists_until(
        client: &mut CtrlSyncClient,
        ms: u64,
        done: impl Fn(&[yip_proto::ctrl::RelayEndpoint]) -> bool,
    ) -> Vec<Vec<yip_proto::ctrl::RelayEndpoint>> {
        let mut got = Vec::new();
        let until = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < until {
            for d in client.poll_deltas() {
                if let Some(r) = d.relays {
                    let stop = done(&r);
                    got.push(r);
                    if stop {
                        return got;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        got
    }

    #[test]
    fn ctrl_an_offline_start_uses_the_cached_addresses_without_dns() {
        let dir = crate::ctrl_state::test_dir("ctrl-offline-start");
        let path = dir.join("n.netmap");
        hostname_cache(&path, Some("198.51.100.9:7000"));
        let caller = std::thread::current().id();
        let threads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&threads);
        let resolve: Resolver = Arc::new(move |_: &str, _: u16| {
            seen.lock().unwrap().push(std::thread::current().id());
            None // DNS is down
        });
        let mut client = start_offline(&path, resolve);
        // The snapshot is ready when `start_with` returns, from the cache.
        let first = client.poll_deltas().into_iter().next().expect("snapshot");
        assert_eq!(first.relays, Some(vec![rep("r-a", "198.51.100.9:7000")]));
        // The sync thread tries the name; the caller never does.
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while threads.lock().unwrap().is_empty() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        let calls = threads.lock().unwrap().clone();
        assert!(!calls.is_empty(), "the sync thread re-resolves");
        assert!(
            calls.iter().all(|t| *t != caller),
            "no lookup on the caller's thread"
        );
        drop(client);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_new_address_for_a_cached_hostname_replaces_the_relays() {
        let dir = crate::ctrl_state::test_dir("ctrl-new-relay-ip");
        let path = dir.join("n.netmap");
        hostname_cache(&path, Some("198.51.100.9:7000"));
        let resolve: Resolver = Arc::new(|host: &str, port: u16| {
            (host == "relay.example")
                .then(|| std::net::SocketAddr::from(([198, 51, 100, 10], port)))
        });
        let mut client = start_offline(&path, resolve);
        let moved = vec![rep("r-a", "198.51.100.10:7000")];
        let lists = relay_lists_until(&mut client, 5_000, |r| r == moved.as_slice());
        assert_eq!(
            lists,
            vec![vec![rep("r-a", "198.51.100.9:7000")], moved.clone()],
            "the cached address at once, then the new one"
        );
        drop(client);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_cache_of_addresses_only_starts_as_before() {
        // A list of `ip:port` entries with no resolved copy (as #386 saved
        // it): nothing to resolve, so the node starts on it.
        let dir = crate::ctrl_state::test_dir("ctrl-ip-cache");
        let path = dir.join("n.netmap");
        let mut cache = crate::ctrl_state::NetmapCache::default();
        let mut d = delta(9, true);
        d.relays = Some(vec![rep("r1", "198.51.100.3:7000")]);
        cache.record("x", unsigned(d));
        cache.save(&path, &offline_seal()).unwrap();
        let mut client = start_offline(&path, no_resolver());
        let first = client.poll_deltas().into_iter().next().expect("snapshot");
        assert_eq!(first.relays, Some(vec![rep("r1", "198.51.100.3:7000")]));
        drop(client);
        // A hostname cache never resolved has nothing to start on yet.
        hostname_cache(&path, None);
        let mut client = start_offline(&path, no_resolver());
        let first = client.poll_deltas().into_iter().next().expect("snapshot");
        assert_eq!(first.relays, None);
        drop(client);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_start_never_uses_saved_addresses_no_frame_vouches_for() {
        let dir = crate::ctrl_state::test_dir("ctrl-fabricated-addrs");
        let path = dir.join("n.netmap");
        let good = vec![rep("r1", "198.51.100.3:7000")];
        let made_up = vec![rep("r1", "203.0.113.66:7000")];
        let mut cache = crate::ctrl_state::NetmapCache::default();
        let mut d = delta(9, true);
        d.relays = Some(good.clone());
        cache.record("x", unsigned(d));
        cache.relay_addrs = Some(made_up.clone());
        cache.save(&path, &offline_seal()).unwrap();
        let back = crate::ctrl_state::NetmapCache::load(&path, &offline_seal(), &unpinned());
        assert_eq!(cached_relays(&back, None, &[]), Some(good.clone()));
        // Nor a list in use that only vouches for itself: the frames' list
        // is used.
        cache.relays = Some(made_up.clone());
        cache.save(&path, &offline_seal()).unwrap();
        let back = crate::ctrl_state::NetmapCache::load(&path, &offline_seal(), &unpinned());
        assert_eq!(cached_relays(&back, None, &[]), Some(good));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_relays_are_resolved_again_once_a_minute_and_sent_when_they_change() {
        assert_eq!(RELAY_RESOLVE_EVERY, Duration::from_secs(60));
        let answer = Arc::new(std::sync::Mutex::new(None::<[u8; 4]>));
        let a = Arc::clone(&answer);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let resolve: Resolver = Arc::new(move |_: &str, port: u16| {
            c.fetch_add(1, Ordering::Relaxed);
            a.lock()
                .unwrap()
                .map(|ip| std::net::SocketAddr::from((ip, port)))
        });
        let mut cache = crate::ctrl_state::NetmapCache::default();
        let mut d = delta(4, true);
        d.relays = Some(vec![rep("r-a", "relay.example:7000")]);
        cache.merge(&d);
        cache.relay_addrs = Some(vec![rep("r-a", "198.51.100.9:7000")]);
        let mut saver = CacheSaver::new(None, cache, resolve, None);
        let t0 = std::time::Instant::now();
        // DNS down: nothing to send, the cached addresses stay.
        assert_eq!(saver.refresh_relays_at(t0), None);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // Back up, same address: nothing to send.
        *answer.lock().unwrap() = Some([198, 51, 100, 9]);
        let every = RELAY_RESOLVE_EVERY;
        assert_eq!(
            saver.refresh_relays_at(t0 + every - Duration::from_millis(1)),
            None
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1, "not due yet");
        assert_eq!(saver.refresh_relays_at(t0 + every), None);
        assert_eq!(calls.load(Ordering::Relaxed), 2, "due after a minute");
        // A new address: a relays-only update, and the cache follows.
        *answer.lock().unwrap() = Some([198, 51, 100, 10]);
        let got = saver.refresh_relays_at(t0 + every * 2).expect("an update");
        assert_eq!(got.relays, Some(vec![rep("r-a", "198.51.100.10:7000")]));
        assert_eq!(got.rev, 4);
        assert!(!got.full_snapshot && !got.keepalive);
        assert!(got.upsert_peers.is_empty() && got.remove_peers.is_empty());
        assert_eq!(
            saver.cache.relay_addrs,
            Some(vec![rep("r-a", "198.51.100.10:7000")])
        );
        assert!(saver.dirty);
        // A list of addresses only has nothing to resolve.
        let mut d = delta(5, false);
        d.relays = Some(vec![rep("r-b", "198.51.100.1:7000")]);
        saver.cache.merge(&d);
        assert_eq!(saver.refresh_relays_at(t0 + every * 3), None);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    /// A resolver for `relay-a.example` (198.51.100.9) and
    /// `relay-b.example` (198.51.100.20) while `up` is set.
    fn switchable(up: &Arc<std::sync::atomic::AtomicBool>) -> Resolver {
        let up = Arc::clone(up);
        Arc::new(move |host: &str, port: u16| {
            if !up.load(Ordering::Relaxed) {
                return None;
            }
            match host {
                "relay-a.example" => Some(std::net::SocketAddr::from(([198, 51, 100, 9], port))),
                "relay-b.example" => Some(std::net::SocketAddr::from(([198, 51, 100, 20], port))),
                _ => None,
            }
        })
    }

    #[test]
    fn ctrl_a_new_list_that_does_not_resolve_yet_is_kept_and_tried_again() {
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut saver = CacheSaver::new(None, Default::default(), switchable(&up), None);
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        let used = saver.take(d);
        let on_a = vec![rep("r-a", "198.51.100.9:7000")];
        assert_eq!(used.relays, Some(on_a.clone()));

        // The controller moves the network to relay B while DNS is down.
        up.store(false, Ordering::Relaxed);
        let t0 = std::time::Instant::now();
        let mut d = delta(2, false);
        let to_b = vec![rep("r-b", "relay-b.example:7000")];
        d.relays = Some(to_b.clone());
        assert_eq!(saver.take(d).relays, None, "the event loop stays on A");
        assert_eq!(
            saver.cache.relays,
            Some(to_b.clone()),
            "B is the current list"
        );
        assert_eq!(
            saver.cache.relay_addrs,
            Some(on_a.clone()),
            "A's addresses stay in use"
        );
        assert_eq!(saver.refresh_relays_at(t0), None, "still down");
        // DNS is back: the next refresh applies B.
        up.store(true, Ordering::Relaxed);
        let got = saver
            .refresh_relays_at(t0 + RELAY_RESOLVE_EVERY)
            .expect("B, resolved");
        let on_b = vec![rep("r-b", "198.51.100.20:7000")];
        assert_eq!(got.relays, Some(on_b.clone()));
        assert_eq!(saver.cache.relay_addrs, Some(on_b));
        assert_eq!(saver.cache.relays, Some(to_b));
    }

    #[test]
    fn ctrl_a_list_waiting_for_dns_is_saved_without_the_old_addresses() {
        let dir = crate::ctrl_state::test_dir("ctrl-waiting-saved");
        let path = dir.join("n.netmap");
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut saver = CacheSaver::new(None, Default::default(), switchable(&up), None);
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        let _ = saver.take(d);
        up.store(false, Ordering::Relaxed);
        let mut d = delta(2, false);
        let to_b = vec![rep("r-b", "relay-b.example:7000")];
        d.relays = Some(to_b.clone());
        let _ = saver.take(d);
        // A's addresses stay in use while yipd runs, but are not saved as
        // B's.
        assert_eq!(
            saver.cache.relay_addrs,
            Some(vec![rep("r-a", "198.51.100.9:7000")])
        );
        saver.cache.save(&path, &offline_seal()).unwrap();
        let back = crate::ctrl_state::NetmapCache::load(&path, &offline_seal(), &unpinned());
        assert_eq!((back.relays, back.relay_addrs), (Some(to_b), None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_waiting_list_refused_once_resolved_is_dropped_and_logged_once() {
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut saver = CacheSaver::new(
            None,
            Default::default(),
            switchable(&up),
            Some("198.51.100.20:7000".parse().unwrap()),
        );
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        let _ = saver.take(d);
        let on_a = vec![rep("r-a", "198.51.100.9:7000")];
        // A list naming this node (relay-b resolves to our own address)
        // arrives while DNS is down: it waits.
        up.store(false, Ordering::Relaxed);
        let mut d = delta(2, false);
        d.relays = Some(vec![rep("r-b", "relay-b.example:7000")]);
        let _ = saver.take(d);
        assert_eq!(
            saver.cache.relays,
            Some(vec![rep("r-b", "relay-b.example:7000")])
        );
        // It resolves, and is refused: dropped, the relays in use stay and
        // become the cached list, so it is not resolved (or logged) again.
        up.store(true, Ordering::Relaxed);
        let t0 = std::time::Instant::now();
        assert_eq!(saver.refresh_relays_at(t0), None);
        assert_eq!(saver.cache.relays, Some(on_a.clone()));
        assert_eq!(saver.cache.relay_addrs, Some(on_a));
        assert!(saver.dirty);
        assert_eq!(saver.refresh_relays_at(t0 + RELAY_RESOLVE_EVERY), None);
        assert_eq!(saver.last_resolve, Some(t0), "nothing left to resolve");
    }

    #[test]
    fn ctrl_a_wildcard_bound_node_refuses_a_list_at_its_interface_address() {
        fn ifaces() -> Vec<std::net::IpAddr> {
            vec!["198.51.100.9".parse().unwrap()]
        }
        fn no_ifaces() -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut saver = CacheSaver::new(
            None,
            Default::default(),
            switchable(&up),
            Some("[::]:7000".parse().unwrap()),
        );
        saver.local_ips = ifaces;
        // relay-a.example resolves to 198.51.100.9:7000, this host.
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        assert_eq!(saver.take(d).relays, None, "it names this node");
        assert_eq!(saver.cache.relays, None, "and is not cached");
        // Once the address has left the host, the same list is taken.
        saver.local_ips = no_ifaces;
        let mut d = delta(2, false);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        assert_eq!(
            saver.take(d).relays,
            Some(vec![rep("r-a", "198.51.100.9:7000")])
        );
        // The re-resolve reads the interfaces again: the address is back,
        // so the list is dropped for the relays in use.
        saver.local_ips = ifaces;
        let t0 = std::time::Instant::now();
        assert_eq!(saver.refresh_relays_at(t0), None);
        assert_eq!(
            saver.cache.relays,
            Some(vec![rep("r-a", "198.51.100.9:7000")])
        );
    }

    #[test]
    fn ctrl_a_list_refused_on_its_known_entries_is_never_cached() {
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut saver = CacheSaver::new(None, Default::default(), switchable(&up), None);
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay-a.example:7000")]);
        let _ = saver.take(d);
        let current = saver.cache.relays.clone();
        up.store(false, Ordering::Relaxed);
        for bad in [
            // Not UDP, beside a name that does not resolve.
            vec![
                rep("x", "tls://relay.example:443"),
                rep("b", "relay-b.example:7000"),
            ],
            // Three relays.
            vec![
                rep("b", "relay-b.example:7000"),
                rep("c", "relay-c.example:7000"),
                rep("d", "relay-d.example:7000"),
            ],
            // A multicast address beside the name.
            vec![rep("m", "224.0.0.1:7000"), rep("b", "relay-b.example:7000")],
        ] {
            let mut d = delta(2, false);
            d.relays = Some(bad.clone());
            assert_eq!(saver.take(d).relays, None);
            assert_eq!(saver.cache.relays, current, "{bad:?} is not cached");
        }
        // Two names, or a name beside a good address, wait for DNS.
        for pending in [
            vec![
                rep("b", "relay-b.example:7000"),
                rep("c", "relay-c.example:7000"),
            ],
            vec![
                rep("g", "198.51.100.1:7000"),
                rep("b", "relay-b.example:7000"),
            ],
        ] {
            let mut d = delta(3, false);
            d.relays = Some(pending.clone());
            assert_eq!(saver.take(d).relays, None);
            assert_eq!(saver.cache.relays, Some(pending));
        }
    }

    #[test]
    fn ctrl_a_delta_is_cached_with_hostnames_and_resolved_addresses() {
        let dir = crate::ctrl_state::test_dir("ctrl-take-delta");
        let path = dir.join("n.netmap");
        let resolve: Resolver = Arc::new(|host: &str, port: u16| {
            (host == "relay.example").then(|| std::net::SocketAddr::from(([198, 51, 100, 9], port)))
        });
        let file = crate::ctrl_state::NetmapFile {
            path: path.clone(),
            seal: offline_seal(),
        };
        let mut saver = CacheSaver::new(Some(file), Default::default(), resolve, None);
        let mut d = delta(1, true);
        d.relays = Some(vec![rep("r-a", "relay.example:7000")]);
        let used = saver.take(d);
        assert_eq!(used.relays, Some(vec![rep("r-a", "198.51.100.9:7000")]));
        assert_eq!(
            saver.cache.relays,
            Some(vec![rep("r-a", "relay.example:7000")])
        );
        assert_eq!(
            saver.cache.relay_addrs,
            Some(vec![rep("r-a", "198.51.100.9:7000")])
        );
        // A refused list changes neither.
        let mut d = delta(2, false);
        d.relays = Some(vec![rep("r-x", "224.0.0.1:7000")]);
        assert_eq!(saver.take(d).relays, None);
        assert_eq!(
            saver.cache.relays,
            Some(vec![rep("r-a", "relay.example:7000")])
        );
        assert_eq!(
            saver.cache.relay_addrs,
            Some(vec![rep("r-a", "198.51.100.9:7000")])
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_own_address_is_the_listen_address_else_the_port() {
        let a = Advertise {
            listen_addr: Some("192.0.2.5:4000".parse().unwrap()),
            listen_port: Some(4000),
            ..Advertise::default()
        };
        assert_eq!(a.own_addr(), Some("192.0.2.5:4000".parse().unwrap()));
        let a = Advertise {
            listen_port: Some(4000),
            ..Advertise::default()
        };
        assert_eq!(a.own_addr(), Some("0.0.0.0:4000".parse().unwrap()));
        assert_eq!(Advertise::default().own_addr(), None);
    }

    #[test]
    fn ctrl_a_refused_relay_list_taken_from_the_stream_is_not_restored_on_restart() {
        // Through `take_frame`, as the sync thread does: the frame is kept
        // as signed, but the list in use stays the last good one, on disk
        // too, so a restart neither resurrects the refused list nor loses
        // the good one (hostnames and all).
        use yip_proto::ctrl::RelayEndpoint;
        let ep = |id: &str, uri: &str| RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        };
        let dir = crate::ctrl_state::test_dir("ctrl-refused-restart");
        let path = dir.join("n.netmap");
        let seal = || crate::ctrl_state::NetmapSeal::new(&[4; 32], "m", "n");
        let resolve: Resolver = Arc::new(|host: &str, port: u16| {
            (host == "relay.example").then(|| std::net::SocketAddr::from(([198, 51, 100, 9], port)))
        });
        let mut saver = CacheSaver::new(
            Some(crate::ctrl_state::NetmapFile {
                path: path.clone(),
                seal: seal(),
            }),
            crate::ctrl_state::NetmapCache::default(),
            resolve,
            None,
        );
        let good = vec![ep("r1", "relay.example:7000")];
        let mut snap = delta(1, true);
        snap.relays = Some(good.clone());
        let (d, _) = saver.take_frame("s", unsigned(snap));
        assert_eq!(d.relays, Some(vec![ep("r1", "198.51.100.9:7000")]));
        // Three relays: refused.
        let bad = vec![
            ep("r1", "198.51.100.1:7000"),
            ep("r2", "198.51.100.2:7000"),
            ep("r3", "198.51.100.3:7000"),
        ];
        let mut next = delta(2, false);
        next.relays = Some(bad);
        let mut f = unsigned(next);
        f.base_rev = 1;
        let (d, _) = saver.take_frame("s", f);
        assert_eq!(d.relays, None, "refused");
        assert_eq!(saver.cache.relays, Some(good.clone()));
        assert_eq!(saver.cache.frames.len(), 2, "the frame is kept as signed");
        saver.flush();

        let back = crate::ctrl_state::NetmapCache::load(&path, &seal(), &unpinned());
        assert_eq!(
            back.relays,
            Some(good),
            "the last good list, hostnames and all"
        );
        assert_eq!(back.relay_addrs, Some(vec![ep("r1", "198.51.100.9:7000")]));
        assert_eq!(back.frames.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_refused_relay_list_is_not_cached() {
        use yip_proto::ctrl::RelayEndpoint;
        let ep = |uri: &str| RelayEndpoint {
            id: "r".into(),
            uri: uri.into(),
        };
        let no_dns = |_: &str, _: u16| -> Option<std::net::SocketAddr> { None };
        let dir = crate::ctrl_state::test_dir("ctrl-refused-relays");
        let path = dir.join("n.netmap");
        let seal = || crate::ctrl_state::NetmapSeal::new(&[4; 32], "m", "n");
        let mut saver = CacheSaver::new(
            Some(crate::ctrl_state::NetmapFile {
                path: path.clone(),
                seal: seal(),
            }),
            crate::ctrl_state::NetmapCache::default(),
            no_resolver(),
            None,
        );
        let good = vec![ep("198.51.100.1:7000")];
        let mut d = delta(1, true);
        d.relays = Some(good.clone());
        let _ = vet_relays_with(&mut d, &no_dns, Some("0.0.0.0:51820".parse().unwrap()), &[]);
        assert_eq!(d.relays.as_ref(), Some(&good));
        saver.note(&d);
        for bad in [
            vec![],
            vec![
                ep("198.51.100.1:7000"),
                ep("198.51.100.2:7000"),
                ep("198.51.100.3:7000"),
            ],
            vec![ep("tls://relay.example:443")],
            vec![ep("198.51.100.1:7000"), ep("198.51.100.1:7000")],
            vec![ep("0.0.0.0:7000")],
            vec![ep("127.0.0.1:51820")],
        ] {
            let mut d = delta(2, false);
            d.relays = Some(bad.clone());
            assert_eq!(
                vet_relays_with(&mut d, &no_dns, Some("0.0.0.0:51820".parse().unwrap()), &[]),
                None
            );
            assert_eq!(d.relays, None, "{bad:?}");
            saver.note(&d);
        }
        saver.flush();
        // A restart uses the last good list.
        let back = crate::ctrl_state::NetmapCache::load(&path, &seal(), &unpinned());
        assert_eq!(back.as_snapshot().relays, Some(good));
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── #464: frames are checked before they are acted on ──────────────

    use crate::ctrl_verify::testkit::{key, rotation, sign, signed};

    /// A controller answering one sync request with `frames(since, nonce)`
    /// as chunked NDJSON; the handle returns the `since` it was asked.
    fn fake_ctrl(
        frames: impl FnOnce(u64, &str) -> Vec<NetmapFrame> + Send + 'static,
    ) -> (String, std::thread::JoinHandle<u64>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            // Heartbeats are answered; the sync request is served. With no
            // sync request in 10 s, `u64::MAX`: the test fails, not hangs.
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let (tcp, head) = loop {
                let mut tcp = match listener.accept() {
                    Ok((t, _)) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return u64::MAX;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                tcp.set_nonblocking(false).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return u64::MAX;
                    }
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    head.push_str(&line);
                }
                if head.contains("/sync?") {
                    break (tcp, head);
                }
                let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            };
            let since: u64 = head
                .split("since=")
                .nth(1)
                .and_then(|r| r.split(' ').next())
                .unwrap()
                .parse()
                .unwrap();
            let auth = head
                .lines()
                .find_map(|l| l.strip_prefix("Authorization: "))
                .unwrap();
            let nonce = yip_proto::ctrl::parse_yip_sig_header(auth)
                .unwrap()
                .nonce_hex;
            let mut out = tcp;
            let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for f in frames(since, &nonce) {
                let line = format!("{}\n", serde_json::to_string(&f).unwrap());
                wire.extend_from_slice(format!("{:x}\r\n{line}\r\n", line.len()).as_bytes());
            }
            wire.extend_from_slice(b"0\r\n\r\n");
            let _ = out.write_all(&wire);
            since
        });
        (url, h)
    }

    struct Run {
        result: Result<(), String>,
        delivered: Vec<NetmapDelta>,
        last_rev: u64,
        since: u64,
        saver: CacheSaver,
        sync: SyncState,
    }

    /// One stream from a controller serving `frames`, for a node at `rev`
    /// that pinned `pin` (key number), with its enrolment at `state`.
    fn run_stream(
        pin: Option<u8>,
        rev: u64,
        state: Option<std::path::PathBuf>,
        frames: impl FnOnce(u64, &str) -> Vec<NetmapFrame> + Send + 'static,
    ) -> Run {
        run_stream_with(pin, false, rev, state, frames)
    }

    /// [`run_stream`], with `control_require_signed_map` as `require`.
    fn run_stream_with(
        pin: Option<u8>,
        require: bool,
        rev: u64,
        state: Option<std::path::PathBuf>,
        frames: impl FnOnce(u64, &str) -> Vec<NetmapFrame> + Send + 'static,
    ) -> Run {
        let (url, h) = fake_ctrl(frames);
        let ep = parse_ctrl_url(&url, &CtrlOptions::default()).unwrap();
        let (tx, rx) = mpsc::channel();
        let last_rev = Arc::new(AtomicU64::new(rev));
        let mut saver = CacheSaver::new(None, Default::default(), no_resolver(), None);
        let mut sync = SyncState {
            trust: NetmapTrust {
                pin: pin.map(|n| key(n).verifying_key()),
                require_signed: require,
                ..unpinned()
            },
            state,
            resync: false,
            shown: Default::default(),
            offline: None,
        };
        let result = stream_sync_once(
            &ep,
            "n",
            &SigningKey::from_bytes(&[1; 32]),
            &Advertise::default(),
            rev,
            &last_rev,
            &Arc::new(AtomicBool::new(false)),
            &tx,
            &mut saver,
            &mut sync,
        );
        let since = h.join().unwrap();
        Run {
            result,
            delivered: rx.try_iter().collect(),
            last_rev: last_rev.load(Ordering::Relaxed),
            since,
            saver,
            sync,
        }
    }

    fn with_peer(mut d: NetmapDelta, pk: &str) -> NetmapDelta {
        d.upsert_peers.push(
            serde_json::from_str(&format!(
                r#"{{"node_id":"{pk}","public_key":"{pk}","sign_pubkey":"","ipv6":""}}"#
            ))
            .unwrap(),
        );
        d
    }

    #[test]
    fn ctrl_signed_frames_are_acted_on_in_order() {
        let r = run_stream(Some(1), 0, None, |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut ka = delta(3, false);
            ka.keepalive = true;
            vec![
                signed(&key(1), ids, 0, since, with_peer(delta(3, true), "a")),
                signed(&key(1), ids, 1, 3, with_peer(delta(3, false), "b")),
                signed(&key(1), ids, 2, 3, ka),
                signed(&key(1), ids, 3, 3, with_peer(delta(4, false), "c")),
            ]
        });
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.since, 0);
        assert_eq!(r.delivered.len(), 3, "the keepalive is not delivered");
        assert_eq!(r.last_rev, 4);
        assert_eq!(r.saver.cache.frames.len(), 3);
        assert_eq!(r.saver.cache.peers.len(), 3);
        assert!(!r.sync.resync);
    }

    #[test]
    fn ctrl_a_forged_frame_ends_the_stream_and_the_map_stays() {
        let r = run_stream(Some(1), 0, None, |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut forged = signed(&key(1), ids, 1, 3, with_peer(delta(4, false), "evil"));
            forged.delta.upsert_peers[0].public_key = "evil2".into();
            vec![
                signed(&key(1), ids, 0, since, with_peer(delta(3, true), "a")),
                forged,
                signed(&key(1), ids, 2, 4, with_peer(delta(5, false), "c")),
            ]
        });
        let err = r.result.unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        assert_eq!(r.delivered.len(), 1, "nothing after the forged frame");
        assert_eq!(r.last_rev, 3, "the node stays on the last good revision");
        assert_eq!(r.saver.cache.peers.keys().collect::<Vec<_>>(), vec!["a"]);
    }

    #[test]
    fn ctrl_unsigned_or_foreign_frames_are_refused_by_a_pinned_node() {
        // A controller older than #464.
        let r = run_stream(Some(1), 7, None, |since, _| {
            let mut f = unsigned(delta(8, false));
            f.base_rev = since;
            vec![f]
        });
        assert!(r.result.unwrap_err().contains("unsigned"));
        assert!(r.delivered.is_empty());
        assert_eq!(r.last_rev, 7);
        // Signed by another key, for another node, or for another request.
        for (k, ids) in [
            (2, ("m", "n", None)),
            (1, ("m", "other", None)),
            (1, ("other", "n", None)),
            (1, ("m", "n", Some("an-older-request"))),
        ] {
            let r = run_stream(Some(1), 7, None, move |since, nonce| {
                let ids = (ids.0, ids.1, ids.2.unwrap_or(nonce));
                vec![signed(
                    &key(k),
                    ids,
                    0,
                    since,
                    with_peer(delta(8, false), "x"),
                )]
            });
            assert!(
                r.result.unwrap_err().contains("does not verify"),
                "{k} {ids:?}"
            );
            assert!(r.delivered.is_empty());
            assert_eq!(r.last_rev, 7);
        }
        // Built on another revision; and frame 1 first.
        let r = run_stream(Some(1), 7, None, |_, nonce| {
            vec![signed(&key(1), ("m", "n", nonce), 0, 6, delta(8, false))]
        });
        assert!(r.result.unwrap_err().contains("built on revision 6"));
        let r = run_stream(Some(1), 7, None, |since, nonce| {
            vec![signed(
                &key(1),
                ("m", "n", nonce),
                1,
                since,
                delta(8, false),
            )]
        });
        assert!(r.result.unwrap_err().contains("out of order"));
    }

    #[test]
    fn ctrl_with_require_signed_an_unpinned_node_refuses_the_map_and_keeps_its_own() {
        let r = run_stream_with(None, true, 7, None, |_, _| {
            vec![unsigned(with_peer(delta(8, true), "evil"))]
        });
        let err = r.result.unwrap_err();
        assert!(err.contains("control_require_signed_map"), "{err}");
        assert!(r.delivered.is_empty());
        assert_eq!(r.last_rev, 7, "state unchanged");
        assert!(r.saver.cache.frames.is_empty());
        // A pinned node is unaffected by the switch.
        let r = run_stream_with(Some(1), true, 0, None, |since, nonce| {
            vec![signed(
                &key(1),
                ("m", "n", nonce),
                0,
                since,
                with_peer(delta(3, true), "a"),
            )]
        });
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.delivered.len(), 1);
        assert_eq!(r.last_rev, 3);
    }

    #[test]
    fn ctrl_only_a_node_taking_the_map_unverified_is_warned() {
        let w = unverified_warning(&unpinned()).expect("unpinned: warned");
        assert!(w.contains("control_public="), "{w}");
        assert!(w.contains("0.4.0"), "{w}");
        let strict = NetmapTrust {
            require_signed: true,
            ..unpinned()
        };
        assert_eq!(unverified_warning(&strict), None, "refused, not warned");
        let pinned = NetmapTrust {
            pin: Some(key(1).verifying_key()),
            ..unpinned()
        };
        assert_eq!(unverified_warning(&pinned), None);
    }

    #[test]
    fn ctrl_an_unpinned_node_takes_unsigned_frames_as_before() {
        let r = run_stream(None, 0, None, |_, _| {
            let mut ka = delta(3, false);
            ka.keepalive = true;
            vec![unsigned(with_peer(delta(3, true), "a")), unsigned(ka)]
        });
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.delivered.len(), 1);
        assert_eq!(r.last_rev, 3);
    }

    #[test]
    fn ctrl_a_key_rotation_repins_saves_and_asks_for_a_fresh_snapshot() {
        let dir = crate::ctrl_state::test_dir("ctrl-rotation");
        let state = dir.join("n.ctrl");
        let id = crate::ctrl_state::CtrlIdentity {
            version: 1,
            control_url: "http://127.0.0.1:1".into(),
            mesh_id: "m".into(),
            node_id: "n".into(),
            local_public: String::new(),
            local_private: None,
            local_pq_seed: None,
            pq_public: None,
            sign_private: crate::config::hex_encode(&[3; 32]).into(),
            ipv4: None,
            ca_addr: None,
            ctrl_public: Some(crate::config::hex_encode(key(1).verifying_key().as_bytes())),
            ctrl_rotated_from: None,
        };
        crate::ctrl_state::save_identity(&state, &id).unwrap();
        let r = run_stream(Some(1), 5, Some(state.clone()), |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut first = signed(&key(2), ids, 0, since, with_peer(delta(6, false), "a"));
            first.rotate = Some(rotation(&key(1), &key(2)));
            sign(&key(2), ids, &mut first);
            // Never read: the stream ends after the rotation.
            vec![
                first,
                signed(&key(2), ids, 1, 6, with_peer(delta(7, false), "b")),
            ]
        });
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.sync.trust.pin, Some(key(2).verifying_key()));
        assert!(r.sync.resync, "the saved frames are the old key's");
        assert_eq!(r.delivered.len(), 1);
        let saved = crate::ctrl_state::load_identity(&state).unwrap().unwrap();
        assert_eq!(
            saved.ctrl_public,
            Some(crate::config::hex_encode(key(2).verifying_key().as_bytes()))
        );
        assert_eq!(
            saved.ctrl_rotated_from,
            Some(crate::config::hex_encode(key(1).verifying_key().as_bytes())),
            "a control_public= still naming the old key is known stale"
        );
        // A fresh snapshot (since=0) clears the flag.
        let mut sync = r.sync;
        let ep_frames = |since: u64, nonce: &str| {
            vec![signed(&key(2), ("m", "n", nonce), 0, since, delta(7, true))]
        };
        let (url, h) = fake_ctrl(ep_frames);
        let ep = parse_ctrl_url(&url, &CtrlOptions::default()).unwrap();
        let (tx, _rx) = mpsc::channel();
        let mut saver = r.saver;
        stream_sync_once(
            &ep,
            "n",
            &SigningKey::from_bytes(&[1; 32]),
            &Advertise::default(),
            0,
            &Arc::new(AtomicU64::new(6)),
            &Arc::new(AtomicBool::new(false)),
            &tx,
            &mut saver,
            &mut sync,
        )
        .unwrap();
        assert_eq!(h.join().unwrap(), 0);
        assert!(!sync.resync);
        // Without an enrolment file the pin still moves.
        let r = run_stream(Some(1), 5, Some(dir.join("none.ctrl")), |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut first = signed(&key(2), ids, 0, since, delta(6, false));
            first.rotate = Some(rotation(&key(1), &key(2)));
            sign(&key(2), ids, &mut first);
            vec![first]
        });
        assert_eq!(r.sync.trust.pin, Some(key(2).verifying_key()));
        assert!(!dir.join("none.ctrl").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ctrl_a_rotation_on_a_snapshot_needs_no_second_snapshot() {
        let r = run_stream(Some(1), 5, None, |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut first = signed(&key(2), ids, 0, since, with_peer(delta(6, true), "a"));
            first.rotate = Some(rotation(&key(1), &key(2)));
            sign(&key(2), ids, &mut first);
            vec![
                first,
                signed(&key(2), ids, 1, 6, with_peer(delta(7, false), "b")),
            ]
        });
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.sync.trust.pin, Some(key(2).verifying_key()));
        assert!(!r.sync.resync, "the snapshot is under the new key already");
        assert_eq!(r.delivered.len(), 2, "the stream goes on");
        assert_eq!(r.last_rev, 7);
    }

    #[test]
    fn ctrl_a_rotation_on_a_keepalive_ends_the_stream_too() {
        let r = run_stream(Some(1), 5, None, |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut ka = delta(5, false);
            ka.keepalive = true;
            let mut first = signed(&key(2), ids, 0, since, ka);
            first.rotate = Some(rotation(&key(1), &key(2)));
            sign(&key(2), ids, &mut first);
            vec![
                first,
                signed(&key(2), ids, 1, 5, with_peer(delta(6, false), "b")),
            ]
        });
        assert_eq!(r.result, Ok(()));
        // The hand-over counts on a keepalive: yip-ctrl sends one at once
        // to a node with nothing new while rotating (#478).
        assert_eq!(r.sync.trust.pin, Some(key(2).verifying_key()));
        assert!(r.sync.resync);
        assert!(r.delivered.is_empty(), "the frame after it is not read");
    }

    #[test]
    fn ctrl_a_full_saved_log_asks_for_a_fresh_snapshot() {
        let n = crate::ctrl_state::MAX_LOG_FRAMES;
        let r = run_stream(Some(1), 0, None, move |since, nonce| {
            let ids = ("m", "n", nonce);
            let mut v = vec![signed(&key(1), ids, 0, since, delta(1, true))];
            for i in 1..=n as u64 + 1 {
                v.push(signed(&key(1), ids, i, 1, delta(1, false)));
            }
            v
        });
        assert_eq!(r.result, Ok(()));
        assert!(r.sync.resync);
        assert_eq!(
            r.delivered.len(),
            n + 1,
            "the stream ends at the frame that fills it"
        );
    }

    #[test]
    fn ctrl_a_resync_asks_since_zero() {
        // sync_loop asks `since=0` while `resync` is set.
        let (url, h) = fake_ctrl(|_, _| Vec::new());
        let ep = parse_ctrl_url(&url, &CtrlOptions::default()).unwrap();
        let (tx, _rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let mut saver = CacheSaver::new(None, Default::default(), no_resolver(), None);
        let mut sync = SyncState {
            trust: unpinned(),
            state: None,
            resync: true,
            shown: Default::default(),
            offline: None,
        };
        let stopper = Arc::clone(&stop);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            stopper.store(true, Ordering::Relaxed);
        });
        sync_loop(
            ep,
            "n".into(),
            SigningKey::from_bytes(&[1; 32]),
            Advertise::default(),
            Arc::new(AtomicU64::new(9)),
            stop,
            tx,
            &mut saver,
            &mut sync,
        );
        t.join().unwrap();
        assert_eq!(h.join().unwrap(), 0);
    }

    const LIMIT: Duration = Duration::from_secs(60);

    #[test]
    fn the_offline_clock_lapses_once_and_only_a_snapshot_ends_it() {
        let at = Duration::from_secs;
        // The saved map was 20 s old.
        let c = OfflineClock::new(LIMIT, at(20), at(100));
        assert!(!c.lapse(at(139)));
        assert!(!c.lapsed());
        assert!(c.lapse(at(140)));
        assert!(c.lapsed());
        assert!(!c.lapse(at(500)), "once per outage");
        // Frames that carry no whole map don't end it.
        assert!(c.synced(false, at(500)));
        assert!(c.lapsed());
        assert!(!c.synced(true, at(510)));
        assert!(!c.lapsed());
        // Every later frame restarts the limit.
        assert!(!c.synced(false, at(560)));
        assert!(!c.lapse(at(619)));
        assert!(c.lapse(at(620)));
        // A map as old as the limit, or older, is due at once.
        assert!(OfflineClock::new(LIMIT, at(60), at(7)).lapse(at(7)));
        assert!(OfflineClock::new(LIMIT, at(61), at(7)).lapse(at(7)));
        // An enormous limit is never due, and doesn't overflow.
        let c = OfflineClock::new(Duration::MAX, at(0), at(1));
        assert!(!c.synced(false, at(2)));
        assert!(!c.lapse(at(u64::from(u32::MAX))));
    }

    #[test]
    fn the_offline_clock_warns_once_halfway() {
        let at = Duration::from_secs;
        let c = OfflineClock::new(at(200), at(0), at(0));
        assert_eq!(c.warning(at(99)), None);
        assert_eq!(c.warning(at(100)), Some(at(100)));
        assert_eq!(c.warning(at(101)), None, "once per outage");
        // A frame ends the outage; the next one is warned of again.
        assert!(!c.synced(false, at(110)));
        assert_eq!(c.warning(at(209)), None);
        assert_eq!(c.warning(at(215)), Some(at(95)));
        // Once dropped there is nothing left to warn of.
        assert!(!c.synced(false, at(220)));
        assert!(c.lapse(at(420)));
        assert_eq!(c.warning(at(421)), None);
        // A start from an old map waits a minute for the controller first.
        let c = OfflineClock::new(at(200), at(120), at(10));
        assert_eq!(c.warning(at(69)), None);
        assert_eq!(c.warning(at(70)), Some(at(20)));
    }

    #[test]
    fn the_offline_time_runs() {
        let a = offline_now();
        std::thread::sleep(Duration::from_millis(20));
        let passed = offline_now() - a;
        assert!(passed >= Duration::from_millis(20), "{passed:?}");
    }

    /// A client fed by hand, its limit counted from 0.
    fn client_with_limit(limit: Option<Duration>) -> (CtrlSyncClient, mpsc::Sender<NetmapDelta>) {
        let (tx, rx) = mpsc::channel();
        let client = CtrlSyncClient {
            rx,
            last_rev: Arc::new(AtomicU64::new(7)),
            stop: Default::default(),
            pin: Default::default(),
            require: false,
            offline: limit.map(|l| Arc::new(OfflineClock::new(l, Duration::ZERO, Duration::ZERO))),
        };
        (client, tx)
    }

    #[test]
    fn past_the_limit_the_controllers_peers_are_dropped_until_a_snapshot() {
        let (mut client, tx) = client_with_limit(Some(LIMIT));
        let before = Duration::from_secs(59);
        tx.send(with_peer(delta(7, true), "a")).unwrap();
        assert_eq!(client.poll_deltas_at(before)[0].upsert_peers.len(), 1);
        assert!(client.poll_deltas_at(before).is_empty());

        let dropped = client.poll_deltas_at(LIMIT);
        assert_eq!(dropped, vec![delta(7, true)], "an empty snapshot");
        assert!(client.poll_deltas_at(LIMIT * 2).is_empty(), "once");

        // What was on its way from before the lapse brings no peer back, but
        // what it takes away still goes.
        let mut late = with_peer(delta(8, false), "b");
        late.remove_peers.push("c".into());
        tx.send(late).unwrap();
        let got = client.poll_deltas_at(LIMIT * 2);
        assert!(got[0].upsert_peers.is_empty());
        assert_eq!(got[0].remove_peers, ["c"]);

        // A fresh snapshot does.
        let clock = client.offline.clone().unwrap();
        assert!(!clock.synced(true, LIMIT * 2));
        tx.send(with_peer(delta(9, true), "b")).unwrap();
        let got = client.poll_deltas_at(LIMIT * 2);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].upsert_peers.len(), 1);
    }

    #[test]
    fn without_a_limit_nothing_is_ever_dropped() {
        let (mut client, _tx) = client_with_limit(None);
        assert!(client.poll_deltas_at(Duration::MAX).is_empty());
    }

    /// The connection is up but silent, so the sync thread sits in a read.
    #[test]
    fn a_stalled_connection_does_not_hold_up_the_limit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let started = std::time::Instant::now();
        let mut client = CtrlSyncClient::start(
            &url,
            &CtrlOptions::default(),
            "m".into(),
            "n".into(),
            SigningKey::from_bytes(&[1; 32]),
            Advertise::default(),
            None,
            NetmapPin {
                max_offline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
        )
        .unwrap();
        let dropped = loop {
            let got = client.poll_deltas();
            if !got.is_empty() || started.elapsed() > Duration::from_secs(10) {
                break got;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(dropped, vec![delta(0, true)]);
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    /// Runs one stream of `frames` into a saved map dated an hour ago, with
    /// a lapsed clock. Returns the state after it and the file's new age.
    fn stream_after_a_lapse(
        name: &str,
        resolve: impl FnOnce(Arc<OfflineClock>) -> Resolver,
        frames: impl FnOnce(u64, &str) -> Vec<NetmapFrame> + Send + 'static,
    ) -> (SyncState, Duration) {
        let dir = crate::ctrl_state::test_dir(name);
        let path = dir.join("n.netmap");
        hostname_cache(&path, None);
        let hour_ago = SystemTime::now() - Duration::from_secs(3_600);
        let mut saver = dated_saver(&path, hour_ago);
        saver.date_file();
        let clock = Arc::new(OfflineClock::new(LIMIT, LIMIT, offline_now()));
        assert!(clock.lapse(offline_now()));
        saver.resolve = resolve(Arc::clone(&clock));
        let mut sync = SyncState {
            trust: unpinned(),
            state: None,
            resync: false,
            shown: Default::default(),
            offline: Some(clock),
        };
        let (url, h) = fake_ctrl(frames);
        let (tx, _rx) = mpsc::channel();
        stream_sync_once(
            &parse_ctrl_url(&url, &CtrlOptions::default()).unwrap(),
            "n",
            &SigningKey::from_bytes(&[1; 32]),
            &Advertise::default(),
            1,
            &Arc::new(AtomicU64::new(1)),
            &Arc::new(AtomicBool::new(false)),
            &tx,
            &mut saver,
            &mut sync,
        )
        .unwrap();
        h.join().unwrap();
        let age = file_age(&path);
        let _ = std::fs::remove_dir_all(dir);
        (sync, age)
    }

    fn dated_saver(path: &std::path::Path, confirmed: SystemTime) -> CacheSaver {
        let cache = crate::ctrl_state::NetmapCache::load(path, &offline_seal(), &unpinned());
        let file = crate::ctrl_state::NetmapFile {
            path: path.to_path_buf(),
            seal: offline_seal(),
        };
        let mut saver = CacheSaver::new(Some(file), cache, no_resolver(), None);
        saver.confirmed = Some(confirmed);
        saver
    }

    fn file_age(path: &std::path::Path) -> Duration {
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default()
    }

    #[test]
    fn a_keepalive_after_a_lapse_asks_for_a_snapshot_and_confirms_the_saved_map() {
        let (sync, age) = stream_after_a_lapse(
            "lapse-keepalive",
            |_| no_resolver(),
            |_, _| {
                let mut ka = delta(1, false);
                ka.keepalive = true;
                vec![unsigned(ka)]
            },
        );
        assert!(sync.resync);
        assert!(sync.offline.unwrap().lapsed());
        assert!(age < Duration::from_secs(600), "{age:?}");
    }

    #[test]
    fn a_snapshot_after_a_lapse_ends_it() {
        let (sync, age) = stream_after_a_lapse(
            "lapse-snapshot",
            |_| no_resolver(),
            |_, _| vec![unsigned(delta(2, true))],
        );
        assert!(!sync.resync);
        assert!(!sync.offline.unwrap().lapsed());
        assert!(age < Duration::from_secs(600), "{age:?}");
    }

    /// Resolves nothing, and takes so long that the limit passes.
    fn slow_resolver(clock: Arc<OfflineClock>) -> Resolver {
        Arc::new(move |_: &str, _: u16| {
            clock.lapse(Duration::MAX);
            None
        })
    }

    #[test]
    fn a_slow_relay_lookup_does_not_waste_the_snapshot() {
        let (sync, _) = stream_after_a_lapse("lapse-slow-snapshot", slow_resolver, |_, _| {
            let mut d = delta(2, true);
            d.relays = Some(vec![rep("r-a", "relay.example:7000")]);
            vec![unsigned(d)]
        });
        assert!(!sync.offline.unwrap().lapsed(), "its peers are taken");
        assert!(!sync.resync);
    }

    #[test]
    fn a_lapse_during_a_keepalives_lookup_asks_for_a_snapshot_at_once() {
        // The snapshot names no relay; the saved one is looked up again by the
        // keepalive after it.
        let (sync, _) = stream_after_a_lapse("lapse-slow-keepalive", slow_resolver, |_, _| {
            let mut ka = delta(2, false);
            ka.keepalive = true;
            vec![unsigned(delta(2, true)), unsigned(ka)]
        });
        assert!(sync.offline.unwrap().lapsed());
        assert!(sync.resync);
    }

    #[test]
    fn a_lapsed_node_reconnects_from_zero() {
        let (url, h) = fake_ctrl(|_, _| Vec::new());
        let clock = Arc::new(OfflineClock::new(LIMIT, LIMIT, offline_now()));
        assert!(clock.lapse(offline_now()));
        let mut sync = SyncState {
            trust: unpinned(),
            state: None,
            resync: false,
            shown: Default::default(),
            offline: Some(clock),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = Arc::clone(&stop);
        let t = std::thread::spawn(move || {
            let since = h.join().unwrap();
            stopper.store(true, Ordering::Relaxed);
            since
        });
        let (tx, _rx) = mpsc::channel();
        sync_loop(
            parse_ctrl_url(&url, &CtrlOptions::default()).unwrap(),
            "n".into(),
            SigningKey::from_bytes(&[1; 32]),
            Advertise::default(),
            Arc::new(AtomicU64::new(9)),
            stop,
            tx,
            &mut CacheSaver::new(None, Default::default(), no_resolver(), None),
            &mut sync,
        );
        assert_eq!(t.join().unwrap(), 0);
    }

    #[test]
    fn an_undatable_map_is_noted_once_and_a_missing_one_not_at_all() {
        let mut flag = false;
        assert!(first(&mut flag));
        assert!(!first(&mut flag), "only once");
        assert!(flag);

        let dir = crate::ctrl_state::test_dir("date-failed");
        let path = dir.join("n.netmap");
        let mut saver = dated_saver(&path, SystemTime::now());
        saver.date_file();
        assert!(!saver.date_failed, "not saved yet");
        std::fs::write(&path, b"x").unwrap();
        saver.file.as_mut().unwrap().path = path.join("below-a-file");
        saver.date_file();
        assert!(saver.date_failed);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The disk is full when the controller removes a node: the file still
    /// lists it, so it must not be dated as confirmed.
    #[test]
    fn a_map_that_could_not_be_saved_is_not_confirmed() {
        let dir = crate::ctrl_state::test_dir("failed-save-age");
        let path = dir.join("n.netmap");
        hostname_cache(&path, None);
        let mut saver = dated_saver(&path, SystemTime::now() - Duration::from_secs(3_600));
        saver.date_file();
        // A path that cannot be written stands in for the full disk.
        let file = saver.file.replace(crate::ctrl_state::NetmapFile {
            path: dir.join("n.netmap").join("below-a-file"),
            seal: offline_seal(),
        });
        saver.confirm();
        saver.dirty = true;
        saver.flush();
        assert!(saver.dirty, "tried again at the next keepalive");
        assert!(saver.save_failed);
        saver.file = file;
        saver.date_file();
        let age = file_age(&path);
        assert!(age >= Duration::from_secs(3_599), "{age:?}");
        // Once a save works, the file is the confirmed map again.
        saver.flush();
        assert!(!saver.dirty && !saver.save_failed);
        assert!(file_age(&path) < Duration::from_secs(600));
        // Without the option a failed save waits for the next change, as ever.
        saver.confirmed = None;
        saver.file = Some(crate::ctrl_state::NetmapFile {
            path: path.join("below-a-file"),
            seal: offline_seal(),
        });
        saver.dirty = true;
        saver.flush();
        assert!(!saver.dirty);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A relay that moved is saved while the controller is away. That must
    /// not make the map look fresh to the next start.
    #[test]
    fn saving_while_offline_keeps_the_maps_age() {
        let dir = crate::ctrl_state::test_dir("offline-save-age");
        let path = dir.join("n.netmap");
        hostname_cache(&path, None);
        let mut saver = dated_saver(&path, SystemTime::now() - Duration::from_secs(3_600));
        saver.dirty = true;
        saver.flush();
        assert!(!saver.dirty);
        let age = file_age(&path);
        assert!(age >= Duration::from_secs(3_599), "{age:?}");
        // Without the option the file's date is left alone.
        saver.confirmed = None;
        saver.confirm();
        assert_eq!(saver.confirmed, None);
        saver.dirty = true;
        saver.flush();
        assert!(file_age(&path) < Duration::from_secs(600));
        let _ = std::fs::remove_dir_all(dir);
    }
}
