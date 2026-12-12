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
use std::net::TcpStream;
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

/// Parsed controller HTTP endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtrlEndpoint {
    pub host_port: String,
    pub host_header: String,
    pub base_path: String,
}

/// Parses a controller URL (`http://host:port[/prefix]` or bare `host:port`).
pub fn parse_ctrl_url(raw: &str) -> Result<CtrlEndpoint, String> {
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(
            "https:// direct TLS requires a local TLS terminator or http:// upstream; \
             use http://host:port"
                .into(),
        );
    } else {
        trimmed
    };
    let rest = rest.trim_end_matches('/');
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(format!("invalid control URL '{raw}': missing host"));
    }
    let host_port =
        if authority.contains(':') && (!authority.starts_with('[') || authority.contains("]:")) {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
    Ok(CtrlEndpoint {
        host_port,
        host_header: authority.to_string(),
        base_path,
    })
}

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
    let mut stream =
        TcpStream::connect(&ep.host_port).map_err(|e| format!("connect {}: {e}", ep.host_port))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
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
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {status_line}"))?;

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_len > MAX_CTRL_BODY_BYTES {
        return Err(format!(
            "controller response body too large ({content_len} > {MAX_CTRL_BODY_BYTES})"
        ));
    }
    let mut resp_body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("read body: {e}"))?;
    }
    Ok((status, resp_body))
}

fn send_heartbeat(
    ep: &CtrlEndpoint,
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    advertised_endpoint: Option<&str>,
) {
    let hb_path = format!("/v1/meshes/{mesh_id}/heartbeat");
    let hb_full = format!("{}{}", ep.base_path, hb_path);
    let hb_body = serde_json::to_vec(&CtrlHeartbeat {
        endpoint: advertised_endpoint.map(ToOwned::to_owned),
    })
    .unwrap_or_default();
    let hb_auth = sign_auth(node_id, sign_key, "POST", &hb_full, &hb_body);
    let _ = http_request(ep, "POST", &hb_path, Some(&hb_auth), &hb_body);
}

/// Enrols this node with `yip-ctrl` using `ticket`.
///
/// If the controller responds with `ca_addr` + `bootstrap_token_hex`, obtains a
/// FROST-signed `yip_membership::Cert` directly from `yip-ca` (the controller
/// never holds the CA signing key) and uploads it to `yip-ctrl`.
pub fn enroll_with_controller(
    control_url: &str,
    ticket: &str,
    public_key: [u8; 32],
    sign_key: &SigningKey,
    pq_public_key: Option<&[u8]>,
    endpoint: Option<String>,
    name: Option<String>,
) -> Result<(CtrlEnrollResponse, Option<yip_membership::Cert>), String> {
    let ep = parse_ctrl_url(control_url)?;
    let req = CtrlEnrollRequest {
        ticket: ticket.to_string(),
        public_key: crate::config::hex_encode(&public_key),
        sign_pubkey: crate::config::hex_encode(&sign_key.verifying_key().to_bytes()),
        pq_public_key: pq_public_key.map(crate::config::hex_encode),
        endpoint,
        name,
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
        let ca_addr: std::net::SocketAddr = ca_addr_str
            .parse()
            .map_err(|e| format!("invalid ca_addr '{ca_addr_str}': {e}"))?;
        let bs_bytes = decode_hex_bytes(bs_hex)?;
        let bs_token: yip_ca::policy::BootstrapToken = serde_json::from_slice(&bs_bytes)
            .map_err(|e| format!("decode bootstrap token: {e}"))?;
        let ca_pks: Vec<[u8; 32]> = resp
            .ca_pubkeys
            .iter()
            .filter_map(|h| crate::config::hex_to_32(h).ok())
            .collect();
        let net_id = bs_token.network_id;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("build tokio runtime for yip-ca enroll: {e}"))?;
        let cert = rt.block_on(yip_ca::enroll::enroll_node_for_ca(
            ca_addr,
            sign_key,
            yip_ca::enroll::CertRequest {
                member_pubkey: public_key,
                network_id: net_id,
                tags: Vec::new(),
                ttl_secs: 7 * 86_400,
            },
            yip_ca::enroll::EnrollAuth::Token(bs_token),
            &ca_pks,
        ))?;

        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        let upload_body = serde_json::to_vec(&CtrlUploadCertRequest {
            cert_hex: crate::config::hex_encode(&cert_bytes),
        })
        .map_err(|e| e.to_string())?;
        let path = format!("/v1/meshes/{}/cert", resp.mesh_id);
        let full_target = format!("{}{}", ep.base_path, path);
        let auth = sign_auth(&resp.node_id, sign_key, "POST", &full_target, &upload_body);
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

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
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
        control_url: String,
        mesh_id: String,
        node_id: String,
        sign_key: SigningKey,
        initial_rev: u64,
        advertised_endpoint: Option<String>,
    ) -> Result<Self, String> {
        let ep = parse_ctrl_url(&control_url)?;
        let (tx, rx) = mpsc::channel();
        let last_rev = Arc::new(AtomicU64::new(initial_rev));
        let stop = Arc::new(AtomicBool::new(false));
        let rev_bg = Arc::clone(&last_rev);
        let stop_bg = Arc::clone(&stop);

        std::thread::Builder::new()
            .name("yipd-ctrl-sync".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                sync_loop(
                    ep,
                    mesh_id,
                    node_id,
                    sign_key,
                    advertised_endpoint,
                    rev_bg,
                    stop_bg,
                    tx,
                );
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

#[expect(clippy::too_many_arguments)]
fn sync_loop(
    ep: CtrlEndpoint,
    mesh_id: String,
    node_id: String,
    sign_key: SigningKey,
    advertised_endpoint: Option<String>,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<NetmapDelta>,
) {
    let mut backoff_ms = MIN_RECONNECT_MS;
    while !stop.load(Ordering::Relaxed) {
        // Best-effort heartbeat before opening the sync stream.
        send_heartbeat(
            &ep,
            &mesh_id,
            &node_id,
            &sign_key,
            advertised_endpoint.as_deref(),
        );

        let since = last_rev.load(Ordering::Relaxed);
        match stream_sync_once(
            &ep,
            &mesh_id,
            &node_id,
            &sign_key,
            advertised_endpoint.as_deref(),
            since,
            &last_rev,
            &stop,
            &tx,
        ) {
            Ok(()) => {
                backoff_ms = MIN_RECONNECT_MS;
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                eprintln!(
                    "yipd: ctrl sync disconnected (retrying in {} ms): {e}",
                    backoff_ms
                );
                let sleep_step = Duration::from_millis(100);
                let mut slept = 0u64;
                while slept < backoff_ms && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(sleep_step);
                    slept += 100;
                }
                backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_MS);
            }
        }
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
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size: {e}"))?;
        if n == 0 {
            return Err("sync stream closed by server".into());
        }
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        if size_str.is_empty() {
            continue;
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
        // Consume trailing CRLF after chunk data.
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);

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
    advertised_endpoint: Option<&str>,
    since_rev: u64,
    last_rev: &Arc<AtomicU64>,
    stop: &Arc<AtomicBool>,
    tx: &mpsc::Sender<NetmapDelta>,
) -> Result<(), String> {
    let mut stream =
        TcpStream::connect(&ep.host_port).map_err(|e| format!("connect {}: {e}", ep.host_port))?;
    let _ = stream.set_read_timeout(Some(SYNC_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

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

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read sync status: {e}"))?;
    if !status_line.contains(" 200 ") {
        return Err(format!("sync HTTP error: {}", status_line.trim()));
    }
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read sync header: {e}"))?;
        if n == 0 || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }

    // Read HTTP/1.1 chunked NDJSON frames until EOF or stop.
    read_chunked_ndjson(&mut reader, stop, |delta| {
        if delta.rev > last_rev.load(Ordering::Relaxed) {
            last_rev.store(delta.rev, Ordering::Relaxed);
        }
        if delta.keepalive {
            // Refresh controller presence lease on every 25 s server keepalive
            // (well inside the 90 s presence TTL).
            send_heartbeat(ep, mesh_id, node_id, sign_key, advertised_endpoint);
            return true;
        }
        tx.send(delta).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ctrl_url_handles_http_ports_and_paths() {
        let ep = parse_ctrl_url("http://127.0.0.1:8080").unwrap();
        assert_eq!(ep.host_port, "127.0.0.1:8080");
        assert_eq!(ep.base_path, "");

        let ep2 = parse_ctrl_url("http://ctrl.example.com/api/").unwrap();
        assert_eq!(ep2.host_port, "ctrl.example.com:80");
        assert_eq!(ep2.base_path, "/api");

        assert!(parse_ctrl_url("http://").is_err());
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
