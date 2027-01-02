//! Lightweight HTTP/1.1 server with chunked NDJSON streaming for `yip-ctrl` (#370).
//!
//! Works directly behind standard HTTPS reverse proxies (Caddy, Nginx, Traefik,
//! Cloudflare) or on loopback/LAN. Authenticates nodes with Ed25519 `YipSig`
//! headers and admin endpoints with a constant-time Bearer token check.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, parse_yip_sig_header, CreateMeshRequest, CreateTicketRequest,
    CtrlDnsConfig, CtrlEnrollRequest, CtrlHeartbeat, CtrlUploadCertRequest, NetmapDelta,
    NetmapFrame, UpdateRoutesRequest, UpdateVisibilityRequest, CTRL_AUTH_SKEW_SECS,
};

use crate::netmap_sign::{NetmapSigner, StreamSigner};
use crate::presence::MeshEvent;
use crate::relay_http;
use crate::relay_hub::RelayHub;
use crate::store::{now_unix, StoreError, StoreHandle};

/// Maximum HTTP request header block size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP request body size (1 MiB).
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum number of concurrent HTTP connections (streaming + short-lived).
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;
/// Read timeout for non-streaming HTTP requests.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// How long shutdown waits for in-flight requests before dropping them.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Periodic keepalive interval on open `/sync` NDJSON streams.
const SYNC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Shared runtime configuration for the HTTP server.
#[derive(Clone)]
pub struct CtrlServerState {
    pub store: StoreHandle,
    pub admin_token: Arc<String>,
    /// Reverse proxies whose `X-Forwarded-For` names the real client
    /// (`--trusted-proxy`); from anyone else the header is ignored.
    pub trusted_proxies: Arc<Vec<IpAddr>>,
    /// Caps enrolment attempts per client address.
    pub enroll_limiter: Arc<EnrollLimiter>,
    /// Signs relay roots manifests (`--relay-signing-key`); `None` turns
    /// the relay API off (its routes answer 404).
    pub relay_key: Option<Arc<SigningKey>>,
    /// Signs every frame of a node's sync stream (#464); its public key is
    /// in every enrolment response. `yip-ctrl serve` always sets it; `None`
    /// sends unsigned frames, as a controller from before #464 did.
    pub netmap_key: Option<Arc<NetmapSigner>>,
    /// The store's relay manifest notifications (`StoreHandle::relay_hub`).
    pub relay_hub: Arc<RelayHub>,
    /// Wakes the relay reconciler after a relay, roots or pin change.
    pub relay_nudge: Arc<Notify>,
    /// Longest an up-to-date relay's pull is held open
    /// ([`crate::relay_http::RELAY_LONG_POLL_TIMEOUT`]).
    pub relay_poll_hold: Duration,
    /// Stamps relay pulls; the reconciler reads the same clock (#454).
    pub relay_clock: crate::clock::CtrlClock,
}

/// Enrolment attempts allowed per client address per window.
pub const ENROLL_ATTEMPTS_PER_WINDOW: u32 = 20;
/// Length of an enrolment rate window, in seconds.
pub const ENROLL_WINDOW_SECS: u64 = 60;
/// Addresses tracked at once; past this, stale windows are dropped, and if
/// none are stale an entry is evicted (never a refusal: a flood of
/// addresses must not lock out every new node).
const ENROLL_LIMITER_MAX_ADDRS: usize = 65_536;

/// The bucket an address counts against: IPv4 as is, IPv6 by its /64 (one
/// host usually holds a whole /64). IPv4-mapped IPv6 counts as IPv4.
fn enroll_bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & !((1u128 << 64) - 1),
            )),
        },
    }
}

/// A fixed-window counter of enrolment attempts per client address (IPv6
/// per /64), so ticket guessing and hash work from one source stay bounded.
pub struct EnrollLimiter {
    per_window: u32,
    max_addrs: usize,
    inner: std::sync::Mutex<LimiterInner>,
}

#[derive(Default)]
struct LimiterInner {
    /// Bucket -> (window, attempts in it).
    windows: HashMap<IpAddr, (u64, u32)>,
    /// Every key of `windows` once, oldest first.
    order: std::collections::VecDeque<IpAddr>,
    /// The window stale buckets were last dropped in.
    swept: Option<u64>,
}

/// Oldest buckets looked at, when full, for one that is not throttled.
const EVICT_PROBES: usize = 8;

impl Default for EnrollLimiter {
    fn default() -> Self {
        Self::new(ENROLL_ATTEMPTS_PER_WINDOW)
    }
}

impl EnrollLimiter {
    /// A limiter allowing `per_window` attempts per address per window.
    pub fn new(per_window: u32) -> Self {
        Self::with_capacity(per_window, ENROLL_LIMITER_MAX_ADDRS)
    }

    fn with_capacity(per_window: u32, max_addrs: usize) -> Self {
        Self {
            per_window,
            max_addrs: max_addrs.max(1),
            inner: Default::default(),
        }
    }

    /// Records an attempt from `ip` at `now`; false if it is over the limit.
    ///
    /// When the table is full, a new bucket first drops stale windows (at
    /// most once per window, so a flood of new addresses costs O(1) each),
    /// then evicts the oldest bucket that is not throttled among the first
    /// [`EVICT_PROBES`], or the oldest outright.
    pub fn allow(&self, ip: IpAddr, now: u64) -> bool {
        let ip = enroll_bucket(ip);
        let window = now / ENROLL_WINDOW_SECS;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner = &mut *g;
        if !inner.windows.contains_key(&ip) {
            if inner.windows.len() >= self.max_addrs && inner.swept != Some(window) {
                inner.swept = Some(window);
                inner.windows.retain(|_, (w, _)| *w == window);
                let windows = &inner.windows;
                inner.order.retain(|k| windows.contains_key(k));
            }
            if inner.windows.len() >= self.max_addrs {
                self.evict_one(inner, window);
            }
            inner.windows.insert(ip, (window, 0));
            inner.order.push_back(ip);
        }
        let Some(entry) = inner.windows.get_mut(&ip) else {
            return false;
        };
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= self.per_window {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn evict_one(&self, inner: &mut LimiterInner, window: u64) {
        for _ in 0..EVICT_PROBES.min(inner.order.len()) {
            let Some(k) = inner.order.pop_front() else {
                return;
            };
            let throttled = inner
                .windows
                .get(&k)
                .is_some_and(|(w, n)| *w == window && *n >= self.per_window);
            if throttled {
                inner.order.push_back(k);
            } else {
                inner.windows.remove(&k);
                return;
            }
        }
        if let Some(k) = inner.order.pop_front() {
            inner.windows.remove(&k);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        let g = self.inner.lock().unwrap();
        assert_eq!(g.windows.len(), g.order.len());
        g.windows.len()
    }
}

/// Shortest admin token accepted.
pub const MIN_ADMIN_TOKEN_LEN: usize = 16;

/// Picks the admin token: `--admin-token-file` (preferred: not visible in
/// `ps`), else `--admin-token`, else `YIP_CTRL_ADMIN_TOKEN`. A flag given
/// without a value arrives as `"true"` and is refused, as is a token
/// shorter than [`MIN_ADMIN_TOKEN_LEN`].
pub fn load_admin_token(
    flag: Option<&str>,
    file: Option<&str>,
    env: Option<String>,
) -> Result<String, String> {
    let token = if let Some(path) = file {
        if path == "true" {
            return Err("--admin-token-file needs a path".into());
        }
        std::fs::read_to_string(path)
            .map_err(|e| format!("read --admin-token-file {path}: {e}"))?
            .trim()
            .to_string()
    } else if let Some(t) = flag {
        if t == "true" {
            return Err("--admin-token needs a value".into());
        }
        t.trim().to_string()
    } else {
        env.map(|t| t.trim().to_string()).unwrap_or_default()
    };
    if token.is_empty() {
        return Err(
            "an admin token is required: --admin-token-file, --admin-token or YIP_CTRL_ADMIN_TOKEN"
                .into(),
        );
    }
    if token.len() < MIN_ADMIN_TOKEN_LEN {
        return Err(format!(
            "the admin token must be at least {MIN_ADMIN_TOKEN_LEN} characters"
        ));
    }
    Ok(token)
}

/// The address a request really came from: the TCP peer, or, from a
/// trusted proxy, the last `X-Forwarded-For` entry that proxy appended.
pub fn client_ip(peer: IpAddr, forwarded_for: Option<&str>, trusted: &[IpAddr]) -> IpAddr {
    if !trusted.contains(&peer) {
        return peer;
    }
    forwarded_for
        .and_then(|v| v.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

/// The endpoint to record for a node: the one it states, if valid; else
/// its listen port at the address it connected from; else none.
pub fn effective_endpoint(
    stated: Option<String>,
    listen_port: Option<u16>,
    observed: IpAddr,
) -> Option<String> {
    if let Some(ep) = stated.and_then(|s| s.parse::<SocketAddr>().ok()) {
        return Some(ep.to_string());
    }
    listen_port
        .filter(|&p| p != 0)
        .map(|p| SocketAddr::new(observed, p).to_string())
}

/// Runs the `yip-ctrl` HTTP/1.1 server until `shutdown` fires, then gives
/// in-flight connections up to [`SHUTDOWN_DRAIN_TIMEOUT`] to finish (they
/// see `shutdown` too, so streaming ones end at once) and drops the rest.
pub async fn serve_http(
    listener: TcpListener,
    state: CtrlServerState,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            // Reap finished connections so the set stays small.
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        // Transient OS accept errors (EMFILE/ENFILE/ECONNABORTED)
                        // must not bring down the controller process.
                        eprintln!("yip-ctrl: accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let st = state.clone();
                let sd = shutdown.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = handle_connection(stream, peer, st, sd).await;
                });
            }
        }
    }
    drop(listener);
    let drained = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        eprintln!(
            "yip-ctrl: {} connection(s) still open after {}s; closing them",
            conns.len(),
            SHUTDOWN_DRAIN_TIMEOUT.as_secs()
        );
    }
    conns.shutdown().await;
    Ok(())
}

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

/// Reads a single `\n`-terminated line without allocating more than `max_bytes + 1` bytes.
async fn read_bounded_line(
    reader: &mut BufReader<&mut TcpStream>,
    max_bytes: usize,
    timeout_msg: &'static str,
) -> Result<(usize, String), (u16, String)> {
    let mut line = String::new();
    let limit = (max_bytes + 1) as u64;
    let n = tokio::time::timeout(
        REQUEST_READ_TIMEOUT,
        reader.take(limit).read_line(&mut line),
    )
    .await
    .map_err(|_| (408, timeout_msg.into()))?
    .map_err(|e| (400, format!("read error: {e}")))?;
    if n > max_bytes {
        return Err((431, "headers too large".into()));
    }
    Ok((n, line))
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, String)> {
    let mut reader = BufReader::new(stream);
    let (n, first_line) =
        read_bounded_line(&mut reader, MAX_HEADER_BYTES, "request timeout").await?;
    if n == 0 {
        return Err((400, "empty request".into()));
    }
    let mut parts = first_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing method".into()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing path".into()))?
        .to_string();

    let mut headers = HashMap::new();
    let mut total_hdr = n;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_hdr);
        if remaining == 0 {
            return Err((431, "headers too large".into()));
        }
        let (read, line) = read_bounded_line(&mut reader, remaining, "header timeout").await?;
        if read == 0 {
            break;
        }
        total_hdr += read;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| (400, "invalid content-length".into()))?
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err((413, "body too large".into()));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        tokio::time::timeout(REQUEST_READ_TIMEOUT, reader.read_exact(&mut body))
            .await
            .map_err(|_| (408, "body timeout".into()))?
            .map_err(|e| (400, format!("read body: {e}")))?;
    }

    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

pub(crate) async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

/// A `204 No Content` reply: no body, so no `Content-Length` or `Content-Type`.
pub(crate) async fn write_no_content(stream: &mut TcpStream) -> std::io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await?;
    stream.flush().await
}

pub(crate) async fn write_error(
    stream: &mut TcpStream,
    status: u16,
    msg: &str,
) -> std::io::Result<()> {
    let json = serde_json::json!({ "error": msg }).to_string();
    write_json(stream, status, &json).await
}

pub(crate) fn map_store_error(err: StoreError) -> (u16, String) {
    match err {
        StoreError::BadRequest(s) => (400, s),
        StoreError::Unauthorized(s) => (401, s),
        StoreError::NotFound(s) => (404, s),
        StoreError::Conflict(s) => (409, s),
        StoreError::Internal(s) => (500, s),
    }
}

pub(crate) fn check_admin_auth(
    headers: &HashMap<String, String>,
    expected: &str,
) -> Result<(), (u16, String)> {
    if expected.trim().is_empty() {
        return Err((403, "admin API disabled: empty admin token".into()));
    }
    let Some(hdr) = headers.get("authorization") else {
        return Err((401, "missing Authorization header".into()));
    };
    let Some(token) = hdr.strip_prefix("Bearer ") else {
        return Err((401, "expected Bearer token".into()));
    };
    // `blake3::Hash::eq` performs a constant-time comparison over the 32-byte digest.
    let a = blake3::hash(token.trim().as_bytes());
    let b = blake3::hash(expected.as_bytes());
    if a != b {
        return Err((403, "invalid admin token".into()));
    }
    Ok(())
}

/// Checks a node's `YipSig`; returns its node id and the request nonce.
async fn verify_node_auth(
    state: &CtrlServerState,
    mesh_id: &str,
    req: &HttpRequest,
) -> Result<(String, String), (u16, String)> {
    let hdr = req
        .headers
        .get("authorization")
        .ok_or_else(|| (401, "missing Authorization header".into()))?;
    let parsed = parse_yip_sig_header(hdr).map_err(|e| (401, e.to_string()))?;

    let now = now_unix();
    let skew = now.abs_diff(parsed.unix_secs);
    if skew > CTRL_AUTH_SKEW_SECS {
        return Err((401, "request timestamp outside allowed skew window".into()));
    }

    let auth = state
        .store
        .get_node_auth(mesh_id.to_string(), parsed.node_id.clone())
        .await
        .map_err(map_store_error)?;

    let vk = VerifyingKey::from_bytes(&auth.sign_pubkey)
        .map_err(|_| (500, "stored sign_pubkey invalid".into()))?;
    let sig = Signature::from_bytes(&parsed.sig_bytes);
    let msg = ctrl_request_signing_bytes(
        &req.method,
        &req.target,
        parsed.unix_secs,
        &parsed.nonce_hex,
        &req.body,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| (401, "invalid YipSig signature".into()))?;

    state
        .store
        .presence()
        .check_and_record_nonce(&parsed.node_id, &parsed.nonce_hex, now, CTRL_AUTH_SKEW_SECS)
        .map_err(|e| (401, e.to_string()))?;

    Ok((auth.node_id, parsed.nonce_hex))
}

pub(crate) fn parse_since_query(query: &str) -> Result<u64, (u16, String)> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "since" {
                return v
                    .parse::<u64>()
                    .map_err(|_| (400, format!("invalid since revision '{v}'")));
            }
        }
    }
    Ok(0)
}

async fn write_ndjson_chunk<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    frame: &NetmapFrame,
) -> std::io::Result<()> {
    let mut line = serde_json::to_string(frame)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    let chunk_hdr = format!("{:x}\r\n", line.len());
    stream.write_all(chunk_hdr.as_bytes()).await?;
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

/// Signs `delta` as the stream's next frame and writes it. Only once a
/// stream's first frame, carrying a key rotation's hand-over, is written
/// is the node counted as having received it (#478).
async fn send_frame<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    signer: &mut StreamSigner<'_>,
    delta: NetmapDelta,
) -> std::io::Result<()> {
    let frame = signer.frame(delta);
    write_ndjson_chunk(stream, &frame).await?;
    if let Some(line) = signer.sent(&frame) {
        eprintln!("{line}");
    }
    Ok(())
}

/// A keepalive frame at `rev`.
fn keepalive_delta(rev: u64) -> NetmapDelta {
    NetmapDelta {
        rev,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: Vec::new(),
        remove_peers: Vec::new(),
        keepalive: true,
        relays: None,
        dns: None,
    }
}

/// A request path is canonical when it starts with `/` and has no empty
/// segment (no `//`, no trailing `/`, and not the bare root).
fn is_canonical_path(path: &str) -> bool {
    path.strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|seg| !seg.is_empty()))
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: CtrlServerState,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err((status, msg)) => return write_error(&mut stream, status, &msg).await,
    };
    let observed = client_ip(
        peer.ip(),
        req.headers.get("x-forwarded-for").map(String::as_str),
        &state.trusted_proxies,
    );

    let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
    // GHSA-vjxm-8jjg-mm9m: reject non-canonical paths containing empty segments
    // (such as `//v1/admin/...`, `/v1//admin/...`, or trailing empty segments)
    // so reverse-proxy path-prefix ACLs on `/v1/admin` cannot be bypassed via
    // repeated slashes.
    if !is_canonical_path(path) {
        return write_error(&mut stream, 404, "not found").await;
    }
    let segments: Vec<&str> = path.split('/').skip(1).collect();

    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["healthz"]) => {
            if state.store.is_healthy() {
                write_json(&mut stream, 200, r#"{"ok":true}"#).await
            } else {
                write_json(
                    &mut stream,
                    503,
                    r#"{"ok":false,"error":"store writer stopped"}"#,
                )
                .await
            }
        }

        ("POST", ["v1", "enroll"]) => {
            if !state.enroll_limiter.allow(observed, now_unix()) {
                return write_error(&mut stream, 429, "too many enrolment attempts").await;
            }
            let mut enroll_req: CtrlEnrollRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            enroll_req.endpoint =
                effective_endpoint(enroll_req.endpoint.take(), enroll_req.listen_port, observed);
            match state.store.enroll_node(enroll_req).await {
                Ok(mut resp) => {
                    resp.netmap_pubkey = state.netmap_key.as_deref().map(NetmapSigner::public_hex);
                    let body = serde_json::to_string(&resp).unwrap_or_default();
                    write_json(&mut stream, 200, &body).await
                }
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("POST", ["v1", "meshes", mesh_id, "cert"]) => {
            let (node_id, _) = match verify_node_auth(&state, mesh_id, &req).await {
                Ok(id) => id,
                Err((st, m)) => return write_error(&mut stream, st, &m).await,
            };
            let upload: CtrlUploadCertRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            match state
                .store
                .upload_cert((*mesh_id).to_string(), node_id, upload.cert_hex)
                .await
            {
                Ok(rev) => write_json(&mut stream, 200, &format!(r#"{{"revision":{rev}}}"#)).await,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("POST", ["v1", "meshes", mesh_id, "heartbeat"]) => {
            let (node_id, _) = match verify_node_auth(&state, mesh_id, &req).await {
                Ok(id) => id,
                Err((st, m)) => return write_error(&mut stream, st, &m).await,
            };
            let mut hb: CtrlHeartbeat = if req.body.is_empty() {
                CtrlHeartbeat {
                    endpoint: None,
                    listen_port: None,
                }
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return write_error(&mut stream, 400, &format!("invalid json: {e}")).await;
                    }
                }
            };
            hb.endpoint = effective_endpoint(hb.endpoint.take(), hb.listen_port, observed);
            let changed =
                state
                    .store
                    .presence()
                    .record_heartbeat(mesh_id, &node_id, hb.endpoint, now_unix());
            if changed {
                state
                    .store
                    .presence()
                    .notify_presence_endpoint(mesh_id, node_id);
            }
            write_json(&mut stream, 200, r#"{"ok":true}"#).await
        }

        ("GET", ["v1", "meshes", mesh_id, "sync"]) => {
            let (node_id, nonce) = match verify_node_auth(&state, mesh_id, &req).await {
                Ok(id) => id,
                Err((st, m)) => return write_error(&mut stream, st, &m).await,
            };
            let mut last_rev = match parse_since_query(query) {
                Ok(r) => r,
                Err((st, m)) => return write_error(&mut stream, st, &m).await,
            };
            // Every frame is signed for this node and this request (#464).
            let mut signer = StreamSigner::new(
                state.netmap_key.as_deref(),
                mesh_id,
                &node_id,
                &nonce,
                last_rev,
            );
            // Subscribe BEFORE reading initial deltas so no revision is missed in between.
            let mut rx = state.store.presence().subscribe(mesh_id);

            let initial = match state
                .store
                .compute_sync_deltas((*mesh_id).to_string(), node_id.clone(), last_rev)
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    return write_error(&mut stream, st, &m).await;
                }
            };

            let hdr = "HTTP/1.1 200 OK\r\n\
                       Content-Type: application/x-ndjson\r\n\
                       Transfer-Encoding: chunked\r\n\
                       Cache-Control: no-cache\r\n\r\n";
            stream.write_all(hdr.as_bytes()).await?;
            stream.flush().await?;

            // While a key rotation is served, its hand-over goes out at
            // once, on a keepalive when there is nothing new (#478).
            let rotating = state
                .netmap_key
                .as_deref()
                .is_some_and(NetmapSigner::is_rotating);
            let initial = if initial.is_empty() && rotating {
                vec![keepalive_delta(last_rev)]
            } else {
                initial
            };
            for delta in initial {
                last_rev = delta.rev;
                send_frame(&mut stream, &mut signer, delta).await?;
            }

            let mut keepalive = tokio::time::interval(SYNC_KEEPALIVE_INTERVAL);
            keepalive.tick().await; // consume immediate first tick

            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = keepalive.tick() => {
                        if send_frame(&mut stream, &mut signer, keepalive_delta(last_rev)).await.is_err() {
                            break;
                        }
                    }
                    notified = rx.recv() => {
                        match notified {
                            Ok(MeshEvent::PresenceEndpoint { node_id: target }) => {
                                match state
                                    .store
                                    .build_presence_delta(
                                        (*mesh_id).to_string(),
                                        node_id.clone(),
                                        target,
                                        last_rev,
                                    )
                                    .await
                                {
                                    Ok(Some(delta)) => {
                                        if send_frame(&mut stream, &mut signer, delta).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(_) => break,
                                }
                            }
                            Ok(MeshEvent::Revision(_))
                            | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                match state
                                    .store
                                    .compute_sync_deltas((*mesh_id).to_string(), node_id.clone(), last_rev)
                                    .await
                                {
                                    Ok(deltas) => {
                                        for delta in deltas {
                                            last_rev = delta.rev;
                                            if send_frame(&mut stream, &mut signer, delta).await.is_err() {
                                                return Ok(());
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            Ok(())
        }

        // ── Admin API ─────────────────────────────────────────────────────────
        ("POST", ["v1", "admin", "meshes"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            let create: CreateMeshRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            match state.store.create_mesh(create).await {
                Ok(resp) => {
                    let body = serde_json::to_string(&resp).unwrap_or_default();
                    write_json(&mut stream, 201, &body).await
                }
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("POST", ["v1", "admin", "meshes", mesh_id, "tickets"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            let body = if req.body.is_empty() {
                &b"{}"[..]
            } else {
                &req.body
            };
            let create: CreateTicketRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await;
                }
            };
            match state
                .store
                .create_ticket((*mesh_id).to_string(), create)
                .await
            {
                Ok(resp) => {
                    let body = serde_json::to_string(&resp).unwrap_or_default();
                    write_json(&mut stream, 201, &body).await
                }
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("GET", ["v1", "admin", "meshes", mesh_id, "nodes"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            match state.store.list_nodes((*mesh_id).to_string()).await {
                Ok(nodes) => {
                    let body = serde_json::to_string(&nodes).unwrap_or_default();
                    write_json(&mut stream, 200, &body).await
                }
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("DELETE", ["v1", "admin", "meshes", mesh_id, "nodes", node_id]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            match state
                .store
                .delete_node((*mesh_id).to_string(), (*node_id).to_string())
                .await
            {
                Ok(rev) => write_json(&mut stream, 200, &format!(r#"{{"revision":{rev}}}"#)).await,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("PUT", ["v1", "admin", "meshes", mesh_id, "nodes", node_id, "routes"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            let upd: UpdateRoutesRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            match state
                .store
                .update_routes((*mesh_id).to_string(), (*node_id).to_string(), upd)
                .await
            {
                Ok(rev) => write_json(&mut stream, 200, &format!(r#"{{"revision":{rev}}}"#)).await,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("PUT", ["v1", "admin", "meshes", mesh_id, "visibility"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            let upd: UpdateVisibilityRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            match state
                .store
                .update_visibility((*mesh_id).to_string(), upd)
                .await
            {
                Ok(rev) => write_json(&mut stream, 200, &format!(r#"{{"revision":{rev}}}"#)).await,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("PUT", ["v1", "admin", "meshes", mesh_id, "dns"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            let dns: CtrlDnsConfig = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_error(&mut stream, 400, &format!("invalid json: {e}")).await
                }
            };
            match state
                .store
                .update_mesh_dns((*mesh_id).to_string(), dns)
                .await
            {
                Ok(rev) => write_json(&mut stream, 200, &format!(r#"{{"revision":{rev}}}"#)).await,
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        ("GET", ["v1", "admin", "meshes", mesh_id, "dns"]) => {
            if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
                return write_error(&mut stream, st, &m).await;
            }
            match state.store.get_mesh_dns((*mesh_id).to_string()).await {
                Ok(dns) => {
                    let body = serde_json::to_string(&dns).unwrap_or_else(|_| "null".into());
                    write_json(&mut stream, 200, &body).await
                }
                Err(e) => {
                    let (st, m) = map_store_error(e);
                    write_error(&mut stream, st, &m).await
                }
            }
        }

        // ── Relays (#386); 404 unless `--relay-signing-key` is set ──────────
        ("POST", ["v1", "admin", "relays"]) => {
            relay_http::create_relay(&mut stream, &state, &req).await
        }
        ("PATCH", ["v1", "admin", "relays", relay_id]) => {
            relay_http::update_relay(&mut stream, &state, &req, relay_id).await
        }
        ("PUT", ["v1", "admin", "meshes", mesh_id, "roots"]) => {
            relay_http::put_mesh_roots(&mut stream, &state, &req, mesh_id).await
        }
        ("PUT", ["v1", "admin", "meshes", mesh_id, "relays"]) => {
            relay_http::pin_mesh_relays(&mut stream, &state, &req, mesh_id).await
        }
        ("GET", ["v1", "admin", "meshes", mesh_id, "relays"]) => {
            relay_http::mesh_relays(&mut stream, &state, &req, mesh_id).await
        }
        ("GET", ["v1", "admin", "relay-key"]) => {
            relay_http::relay_key(&mut stream, &state, &req).await
        }
        ("GET", ["v1", "relays", "roots"]) => {
            relay_http::relay_roots(&mut stream, &state, &req, query, shutdown).await
        }

        _ => write_error(&mut stream, 404, "not found").await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection that fails every write.
    struct Broken;

    impl tokio::io::AsyncWrite for Broken {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A stream that fails before its first frame is written does not
    /// count its node as having received a key rotation (#478).
    #[tokio::test]
    async fn a_node_counts_for_a_rotation_only_once_its_first_frame_is_written() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let key = NetmapSigner::new(SigningKey::from_bytes(&[2; 32]), Some(&old)).unwrap();
        key.set_enrolled([("m".to_string(), "n".to_string())]);
        let mut failed = StreamSigner::new(Some(&key), "m", "n", "x", 0);
        assert!(send_frame(&mut Broken, &mut failed, keepalive_delta(0))
            .await
            .is_err());
        assert!(key.rotation_summary().unwrap().contains("1 of 1"));

        let mut ok = StreamSigner::new(Some(&key), "m", "n", "y", 0);
        let mut out = Vec::new();
        send_frame(&mut out, &mut ok, keepalive_delta(3))
            .await
            .unwrap();
        let line = String::from_utf8(out).unwrap();
        let json = line.split("\r\n").nth(1).unwrap();
        let frame: NetmapFrame = serde_json::from_str(json.trim_end()).unwrap();
        assert_eq!(
            (frame.seq, frame.delta.rev, frame.delta.keepalive),
            (0, 3, true)
        );
        assert!(frame.rotate.is_some());
        assert!(key
            .rotation_summary()
            .unwrap()
            .contains("every enrolled node (1)"));
    }

    #[test]
    fn the_admin_token_is_checked() {
        let good = "0123456789abcdef".to_string();
        assert_eq!(load_admin_token(Some(&good), None, None).unwrap(), good);
        assert_eq!(
            load_admin_token(None, None, Some(format!(" {good}\n"))).unwrap(),
            good
        );
        assert!(load_admin_token(Some("true"), None, None).is_err());
        assert!(
            load_admin_token(Some("0123456789abcde"), None, None).is_err(),
            "15 chars"
        );
        assert!(load_admin_token(None, None, None).is_err());
        assert!(load_admin_token(None, None, Some("   ".into())).is_err());

        let path = std::env::temp_dir().join(format!("yip-ctrl-token-{}", std::process::id()));
        std::fs::write(&path, format!("{good}\n")).unwrap();
        let p = path.to_str().unwrap();
        // The file wins over the flag and the environment.
        assert_eq!(
            load_admin_token(Some("ignored-ignored-ignored"), Some(p), Some("x".into())).unwrap(),
            good
        );
        assert!(load_admin_token(None, Some("true"), None).is_err());
        assert!(load_admin_token(None, Some("/nonexistent/token"), None).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn enrolment_attempts_are_limited_per_address() {
        let lim = EnrollLimiter::default();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let t = 10 * ENROLL_WINDOW_SECS;
        for _ in 0..ENROLL_ATTEMPTS_PER_WINDOW {
            assert!(lim.allow(a, t));
        }
        assert!(!lim.allow(a, t + 1), "over the limit");
        assert!(lim.allow(b, t + 1), "other addresses unaffected");
        assert!(lim.allow(a, t + ENROLL_WINDOW_SECS), "next window");

        // One IPv6 /64 is one bucket.
        let lim = EnrollLimiter::new(2);
        assert!(lim.allow("2001:db8:1:2::1".parse().unwrap(), t));
        assert!(lim.allow("2001:db8:1:2::ffff".parse().unwrap(), t));
        assert!(!lim.allow("2001:db8:1:2:abcd::9".parse().unwrap(), t));
        assert!(lim.allow("2001:db8:1:3::1".parse().unwrap(), t));
        // IPv4-mapped counts as the IPv4 address.
        let lim = EnrollLimiter::new(1);
        assert!(lim.allow("192.0.2.9".parse().unwrap(), t));
        assert!(!lim.allow("::ffff:192.0.2.9".parse().unwrap(), t));
    }

    #[test]
    fn a_full_limiter_evicts_rather_than_refusing_new_addresses() {
        let lim = EnrollLimiter::new(1);
        let t = 100 * ENROLL_WINDOW_SECS;
        for i in 0..ENROLL_LIMITER_MAX_ADDRS as u32 {
            assert!(lim.allow(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)), t));
        }
        let fresh: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(lim.allow(fresh, t), "a new node is not locked out");
        assert!(!lim.allow(fresh, t), "and is still limited");
    }

    fn v4n(i: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i))
    }

    #[test]
    fn a_full_limiter_drops_stale_windows_then_the_oldest_unthrottled() {
        let t = 100 * ENROLL_WINDOW_SECS;
        // Stale buckets go first.
        let lim = EnrollLimiter::with_capacity(1, 4);
        for i in 0..4 {
            assert!(lim.allow(v4n(i), t));
        }
        let next = t + ENROLL_WINDOW_SECS;
        assert!(lim.allow(v4n(10), next));
        assert_eq!(lim.len(), 1, "the old window's buckets are gone");

        // Within a window, throttled buckets stay and the oldest other goes.
        let lim = EnrollLimiter::with_capacity(2, 4);
        for i in 0..4 {
            assert!(lim.allow(v4n(i), t));
        }
        assert!(lim.allow(v4n(0), t)); // 0 is now at its limit
        assert!(!lim.allow(v4n(0), t));
        assert!(lim.allow(v4n(20), t)); // evicts 1, not 0
        assert_eq!(lim.len(), 4);
        assert!(!lim.allow(v4n(0), t), "the throttled bucket kept its count");
        assert!(lim.allow(v4n(1), t), "1 was evicted and starts over");

        // All throttled: the oldest goes anyway; the table never grows.
        let lim = EnrollLimiter::with_capacity(1, 3);
        for i in 0..3 {
            assert!(lim.allow(v4n(i), t));
        }
        assert!(lim.allow(v4n(30), t));
        assert_eq!(lim.len(), 3);
        assert!(lim.allow(v4n(0), t), "0 was the oldest");
        assert_eq!(lim.len(), 3);
    }

    #[test]
    fn forwarded_for_counts_only_from_a_trusted_proxy() {
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "198.51.100.7".parse().unwrap();
        let trusted = [proxy];
        let xff = Some("203.0.113.9, 192.0.2.4");
        // The proxy appended the last entry; anything before it is the client's claim.
        assert_eq!(
            client_ip(proxy, xff, &trusted),
            "192.0.2.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(other, xff, &trusted), other);
        assert_eq!(client_ip(proxy, Some("junk"), &trusted), proxy);
        assert_eq!(client_ip(proxy, None, &trusted), proxy);
        assert_eq!(client_ip(proxy, xff, &[]), proxy);
    }

    #[test]
    fn a_stated_endpoint_wins_else_the_observed_address_and_port() {
        let seen: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            effective_endpoint(Some("198.51.100.1:443".into()), Some(51820), seen).as_deref(),
            Some("198.51.100.1:443")
        );
        assert_eq!(
            effective_endpoint(Some("not an endpoint".into()), Some(51820), seen).as_deref(),
            Some("203.0.113.9:51820")
        );
        assert_eq!(
            effective_endpoint(None, Some(51820), "2001:db8::9".parse().unwrap()).as_deref(),
            Some("[2001:db8::9]:51820")
        );
        assert_eq!(effective_endpoint(None, Some(0), seen), None);
        assert_eq!(effective_endpoint(None, None, seen), None);
    }

    #[test]
    fn only_paths_without_empty_segments_are_canonical() {
        for ok in ["/healthz", "/v1/enroll", "/v1/admin/meshes/abc"] {
            assert!(is_canonical_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/",
            "healthz",
            "v1/admin",
            "//healthz",
            "//v1/admin",
            "/v1//admin",
            "/v1/admin/",
            "/v1/admin//",
        ] {
            assert!(!is_canonical_path(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn empty_path_segments_are_rejected_with_404() {
        let dir = std::env::temp_dir().join(format!(
            "yip-ctrl-http-path-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("ctrl.db");
        let presence = Arc::new(crate::presence::PresenceHub::new());
        let relay_hub = Arc::new(RelayHub::new());
        let store =
            crate::store::StoreHandle::open(&db, presence, Arc::clone(&relay_hub)).expect("store");
        let state = CtrlServerState {
            store,
            admin_token: Arc::new("test-admin-token-0123456789".to_string()),
            enroll_limiter: Arc::new(EnrollLimiter::default()),
            trusted_proxies: Arc::new(Vec::new()),
            netmap_key: None,
            relay_key: None,
            relay_hub,
            relay_nudge: Arc::new(Notify::new()),
            relay_poll_hold: Duration::from_secs(1),
            relay_clock: crate::clock::CtrlClock::monotonic(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, peer) = listener.accept().await.expect("accept");
                let st = state.clone();
                let r = rx.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, peer, st, r).await;
                });
            }
        });

        async fn send_get(addr: SocketAddr, target: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let req = format!(
                "GET {target} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin-token-0123456789\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.expect("write");
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.expect("read");
            resp
        }

        // Canonical path succeeds.
        assert!(send_get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        // Non-canonical paths with empty segments must be rejected with 404.
        for bad in [
            "//healthz",
            "//v1/admin/meshes",
            "/v1//admin/meshes",
            "/v1/admin/meshes/",
        ] {
            let resp = send_get(addr, bad).await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "expected 404 for {bad:?}, got {resp:?}"
            );
        }
        let _ = tx.send(true);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
