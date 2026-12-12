//! `yip-ctrl` HTTP/1.1 + NDJSON client and background resumable sync thread (#370).
//!
//! Runs completely off the data-plane thread (unpinned from shard 0's busy-poll
//! core via `yip_io::unpin_current_thread`), delivering parsed [`NetmapDelta`]
//! updates over a non-blocking `mpsc` channel to `PeerManager::tick`.
//!
//! If `yip-ctrl` is unreachable or killed, existing tunnels keep running
//! undisturbed and the sync thread reconnects with `?since=<last_rev>` using
//! bounded exponential backoff (1 s -> 30 s).

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, format_yip_sig_header, CtrlEnrollRequest, CtrlEnrollResponse,
    CtrlHeartbeat, CtrlUploadCertRequest, NetmapDelta,
};

const MIN_RECONNECT_MS: u64 = 1_000;
const MAX_RECONNECT_MS: u64 = 30_000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum HTTP response body or single NDJSON frame accepted from `yip-ctrl` (16 MiB).
const MAX_CTRL_BODY_BYTES: usize = 16 * 1024 * 1024;

pub use crate::ctrl_conn::{parse_ctrl_url, CtrlEndpoint, CtrlOptions};
use crate::ctrl_conn::{read_line_bounded, read_response_head};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_nonce_hex() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::fill(&mut buf);
    crate::config::hex_encode(&buf)
}

fn sign_auth(node_id: &str, sk: &SigningKey, method: &str, target: &str, body: &[u8]) -> String {
    let ts = now_unix();
    let nonce = random_nonce_hex();
    let msg = ctrl_request_signing_bytes(method, target, ts, &nonce, body);
    let sig = sk.sign(&msg).to_bytes();
    format_yip_sig_header(node_id, ts, &nonce, &sig)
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
    let hb_auth = sign_auth(node_id, sign_key, "POST", &hb_full, &hb_body);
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
        let bs_bytes = decode_hex(bs_hex)?;
        let bs_token: yip_ca::policy::BootstrapToken = serde_json::from_slice(&bs_bytes)
            .map_err(|e| format!("decode bootstrap token: {e}"))?;
        let tags = token_cert_tags(&bs_token, p.pq_public_key);
        let net_id = bs_token.network_id;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("build tokio runtime for yip-ca enroll: {e}"))?;
        let cert = rt.block_on(yip_ca::enroll::enroll_node_for_ca(
            ca_addr,
            p.sign_key,
            yip_ca::enroll::CertRequest {
                member_pubkey: p.public_key,
                network_id: net_id,
                tags,
                ttl_secs: 7 * 86_400,
            },
            yip_ca::enroll::EnrollAuth::Token(bs_token),
            p.pinned_ca,
        ))?;

        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        let upload_body = serde_json::to_vec(&CtrlUploadCertRequest {
            cert_hex: crate::config::hex_encode(&cert_bytes),
        })
        .map_err(|e| e.to_string())?;
        let path = format!("/v1/meshes/{}/cert", resp.mesh_id);
        let full_target = format!("{}{}", ep.base_path, path);
        let auth = sign_auth(
            &resp.node_id,
            p.sign_key,
            "POST",
            &full_target,
            &upload_body,
        );
        let (ust, uresp) = http_request(&ep, "POST", &path, Some(&auth), &upload_body)?;
        if ust != 200 {
            return Err(format!(
                "controller cert upload failed (HTTP {ust}): {}",
                String::from_utf8_lossy(&uresp)
            ));
        }
        issued_cert = Some(cert);
    }

    Ok((resp, issued_cert))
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

/// Decodes lowercase or uppercase hex.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Handle to the background resumable sync thread (`yipd-ctrl-sync`).
pub struct CtrlSyncClient {
    rx: mpsc::Receiver<NetmapDelta>,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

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
    pub fn start(
        control_url: &str,
        opts: &CtrlOptions,
        mesh_id: String,
        node_id: String,
        sign_key: SigningKey,
        advertise: Advertise,
        cache_path: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let ep = parse_ctrl_url(control_url, opts)?;
        let (tx, rx) = mpsc::channel();
        // Start from the saved map: peers are up before (or without) the
        // controller, and the stream resumes after its revision.
        let cache = cache_path
            .as_deref()
            .map(crate::ctrl_state::NetmapCache::load)
            .unwrap_or_default();
        if !cache.peers.is_empty() {
            let _ = tx.send(cache.as_snapshot());
        }
        let last_rev = Arc::new(AtomicU64::new(cache.rev));
        let stop = Arc::new(AtomicBool::new(false));
        let rev_bg = Arc::clone(&last_rev);
        let stop_bg = Arc::clone(&stop);

        std::thread::Builder::new()
            .name("yipd-ctrl-sync".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut saver = CacheSaver {
                    path: cache_path,
                    cache,
                    dirty: false,
                    last_save: None,
                };
                sync_loop(
                    ep, mesh_id, node_id, sign_key, advertise, rev_bg, stop_bg, tx, &mut saver,
                );
                saver.flush();
            })
            .map_err(|e| format!("spawn yipd-ctrl-sync thread: {e}"))?;

        Ok(Self { rx, last_rev, stop })
    }

    /// Last revision received from the controller.
    pub fn last_rev(&self) -> u64 {
        self.last_rev.load(Ordering::Relaxed)
    }

    /// Non-blocking drain of all pending [`NetmapDelta`] updates.
    pub fn poll_deltas(&mut self) -> Vec<NetmapDelta> {
        let mut out = Vec::new();
        while let Ok(d) = self.rx.try_recv() {
            out.push(d);
        }
        out
    }
}

/// Keeps the controller's map on disk, at most once a second.
struct CacheSaver {
    path: Option<std::path::PathBuf>,
    cache: crate::ctrl_state::NetmapCache,
    dirty: bool,
    last_save: Option<std::time::Instant>,
}

impl CacheSaver {
    const EVERY: Duration = Duration::from_secs(1);

    fn note(&mut self, d: &NetmapDelta) {
        if self.path.is_none() || d.keepalive {
            return;
        }
        self.cache.merge(d);
        self.dirty = true;
        if self.last_save.is_none_or(|t| t.elapsed() >= Self::EVERY) {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(p) = &self.path {
            if let Err(e) = self.cache.save(p) {
                eprintln!("yipd: saving the controller's map to {}: {e}", p.display());
            }
        }
        self.dirty = false;
        self.last_save = Some(std::time::Instant::now());
    }
}

#[expect(clippy::too_many_arguments)]
fn sync_loop(
    ep: CtrlEndpoint,
    mesh_id: String,
    node_id: String,
    sign_key: SigningKey,
    advertise: Advertise,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<NetmapDelta>,
    saver: &mut CacheSaver,
) {
    let mut backoff_ms = MIN_RECONNECT_MS;
    while !stop.load(Ordering::Relaxed) {
        // Best-effort heartbeat before opening the sync stream.
        send_heartbeat(&ep, &mesh_id, &node_id, &sign_key, &advertise);

        let since = last_rev.load(Ordering::Relaxed);
        match stream_sync_once(
            &ep, &mesh_id, &node_id, &sign_key, &advertise, since, &last_rev, &stop, &tx, saver,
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
                backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_MS);
            }
        }
    }
}

fn sleep_unless_stopped(stop: &AtomicBool, ms: u64) {
    let mut slept = 0u64;
    while slept < ms && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
        slept += 100;
    }
}

/// Reads HTTP/1.1 chunked NDJSON frames from `reader`, buffering across chunk
/// boundaries so reverse proxies that split or coalesce chunks never break JSON
/// decoding. Calls `on_delta` for each decoded [`NetmapDelta`]; returning
/// `Ok(false)` from `on_delta` stops reading cleanly.
fn read_chunked_ndjson<R: BufRead, F>(
    reader: &mut R,
    stop: &AtomicBool,
    mut on_delta: F,
) -> Result<(), String>
where
    F: FnMut(NetmapDelta) -> bool,
{
    let mut line_buf: Vec<u8> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let size_line = read_line_bounded(reader)
            .map_err(|e| format!("read chunk size: {e}"))?
            .ok_or_else(|| "sync stream closed by server".to_string())?;
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        if size_str.is_empty() {
            continue;
        }
        if size_str.len() > 8 {
            return Err(format!("chunk size '{size_str}' is too long"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("invalid chunk size '{size_str}': {e}"))?;
        if chunk_len == 0 {
            if line_buf.iter().any(|b| !b.is_ascii_whitespace()) {
                let delta: NetmapDelta = serde_json::from_slice(&line_buf)
                    .map_err(|e| format!("decode trailing NetmapDelta: {e}"))?;
                let _ = on_delta(delta);
            }
            return Ok(());
        }
        if chunk_len > MAX_CTRL_BODY_BYTES
            || line_buf.len().saturating_add(chunk_len) > MAX_CTRL_BODY_BYTES
        {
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
            let delta: NetmapDelta =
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
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    advertise: &Advertise,
    since_rev: u64,
    last_rev: &Arc<AtomicU64>,
    stop: &Arc<AtomicBool>,
    tx: &mpsc::Sender<NetmapDelta>,
    saver: &mut CacheSaver,
) -> Result<(), String> {
    let mut stream = ep.connect(HTTP_TIMEOUT)?;

    let path = format!("/v1/meshes/{mesh_id}/sync?since={since_rev}");
    let full_target = format!("{}{}", ep.base_path, path);
    let auth = sign_auth(node_id, sign_key, "GET", &full_target, b"");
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

    // Read HTTP/1.1 chunked NDJSON frames until EOF or stop.
    read_chunked_ndjson(&mut reader, stop, |delta| {
        // A full snapshot sets the revision outright: after a controller
        // restore it may go backwards, and resuming from the old, higher one
        // would skip everything in between (revocations included).
        if delta.full_snapshot || delta.rev > last_rev.load(Ordering::Relaxed) {
            last_rev.store(delta.rev, Ordering::Relaxed);
        }
        if delta.keepalive {
            // Refresh controller presence lease on every 25 s server keepalive
            // (well inside the 90 s presence TTL).
            send_heartbeat(ep, mesh_id, node_id, sign_key, advertise);
            saver.flush();
            return true;
        }
        saver.note(&delta);
        tx.send(delta).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(wire: &[u8]) -> Result<Vec<NetmapDelta>, String> {
        let mut cursor = std::io::Cursor::new(wire.to_vec());
        let stop = AtomicBool::new(false);
        let mut got = Vec::new();
        read_chunked_ndjson(&mut cursor, &stop, |d| {
            got.push(d);
            true
        })
        .map(|()| got)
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
        };
        let peer: yip_proto::ctrl::CtrlPeer = serde_json::from_str(&format!(
            r#"{{"node_id":"n","public_key":"{}","sign_pubkey":"{}","ipv6":"fd00::2/128"}}"#,
            "ab".repeat(32),
            "cd".repeat(32)
        ))
        .unwrap();
        d.upsert_peers.push(peer);
        cache.merge(&d);
        cache.save(&path).unwrap();

        let mut client = CtrlSyncClient::start(
            &format!("http://127.0.0.1:{port}"),
            &CtrlOptions::default(),
            "m".into(),
            "n".into(),
            SigningKey::from_bytes(&[1; 32]),
            Advertise::default(),
            Some(path.clone()),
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
        };
        let d2 = NetmapDelta {
            rev: 2,
            full_snapshot: false,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: vec!["aa".repeat(32)],
            keepalive: false,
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
        read_chunked_ndjson(&mut cursor, &stop, |d| {
            got.push(d);
            true
        })
        .unwrap();
        assert_eq!(got, vec![d1, d2]);
    }
}
