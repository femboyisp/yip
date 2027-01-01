//! Pull this relay's roots from `yip-ctrl` (#386).
//!
//! [`Puller::run`] long-polls `GET /v1/relays/roots?since=N&tag=T` (bearer
//! token; the controller holds a request up to 15 s and answers at once
//! when the relay is behind or `since == 0`). `T` is the tag the controller
//! drew for rev `N`: a controller restored from a backup never drew it, so
//! it answers with a full snapshot instead of taking `N` as an
//! acknowledgement of its own rev `N`. Each answer is verified
//! ([`ctrl_pull::verify_manifest`], against the rev saved on disk), written
//! to the roots directory ([`ctrl_pull::apply_manifest`]), applied to the
//! running server, and only then are its rev and tag saved. The first request after
//! every start asks from 0, so a restarted relay always gets a full snapshot.
//!
//! Networks the relay refused (pin conflict, bad chain) or could not load
//! (`--max-networks`) are reported on the next request
//! (`&failed=<id>,…`, at most [`yip_proto::ctrl::MAX_REPORTED_FAILURES`];
//! [`PullState`] keeps the books), which also
//! acknowledges the rev they failed at, until they apply or leave the
//! manifest: the controller must not count the ack as serving them.
//!
//! The `--roots-dir` rescan reads the same files, so it agrees with the
//! pull. Both hold one gate while they touch the directory and the server,
//! so a rescan that read the directory before a pull cannot apply its stale
//! view after it.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boring::ssl::{SslConnector, SslMethod};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use yip_proto::ctrl::SignedRelayManifest;
use yip_rendezvous::ctrl_pull::{self, Applied, PullError, PullState, PINS_DIR};
use yip_rendezvous::roots_dir::hex16;
use yip_rendezvous::RendezvousServer;

use crate::tls_front;

/// Largest manifest body accepted; a larger one is an error (and backs off).
pub(crate) const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Longest wait for any single read from the controller. Above the
/// controller's 15 s hold, so an idle long-poll is not cut short.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(25);
/// Longest a whole request may take (connect, handshake, head and body),
/// on top of the per-read [`READ_TIMEOUT`].
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(120);
/// Longest wait for the TCP connect and, separately, the TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// First retry delay after an error; doubles up to [`BACKOFF_MAX`].
pub(crate) const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Each distinct error is logged at most this often.
const ERROR_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Longest response head (status line and headers).
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Longest token file read (the token is far shorter).
const MAX_TOKEN_FILE_BYTES: u64 = 4096;
/// Failed requests in a row for one snapshot page before the snapshot
/// starts over from its first page.
const PAGE_RETRIES: u32 = 3;
/// Distinct refused entries remembered so each is logged once.
const MAX_LOGGED_REFUSALS: usize = 10_000;
/// System CA bundles tried for `https://` without `--ctrl-ca-file`
/// (`SSL_CERT_FILE` first), as yipd does.
const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The pull flags as given on the command line.
#[derive(Debug, Clone, Default)]
pub(crate) struct PullFlags {
    pub ctrl_url: Option<String>,
    pub relay_id: Option<String>,
    pub token_file: Option<String>,
    pub ctrl_pubkey: Option<String>,
    pub ctrl_ca_file: Option<String>,
}

/// Validated pull flags.
#[derive(Debug, Clone)]
pub(crate) struct PullSettings {
    pub url: CtrlUrl,
    pub relay_id: String,
    pub token_file: PathBuf,
    pub ctrl_pub: [u8; 32],
    pub ca_file: Option<PathBuf>,
}

/// Check the pull flags: `--ctrl-url`, `--relay-id`, `--relay-token-file`
/// and `--ctrl-pubkey` come together, need `--roots-dir` and exclude
/// `--roots`; `--ctrl-ca-file` needs an `https://` URL. `Ok(None)`: no
/// pulling. Pure, so it is unit-tested; the token file is read later.
pub(crate) fn validate_pull_flags(
    f: PullFlags,
    roots_dir: bool,
    single_roots: bool,
) -> Result<Option<PullSettings>, String> {
    let PullFlags {
        ctrl_url,
        relay_id,
        token_file,
        ctrl_pubkey,
        ctrl_ca_file,
    } = f;
    let (url, relay_id, token_file, pubkey) = match (ctrl_url, relay_id, token_file, ctrl_pubkey) {
        (None, None, None, None) if ctrl_ca_file.is_none() => return Ok(None),
        (None, None, None, None) => return Err("--ctrl-ca-file requires --ctrl-url".to_string()),
        (Some(u), Some(r), Some(t), Some(k)) => (u, r, t, k),
        _ => {
            return Err(
                "--ctrl-url, --relay-id, --relay-token-file and --ctrl-pubkey come together"
                    .to_string(),
            )
        }
    };
    if single_roots {
        return Err(
            "--ctrl-url pulls into --roots-dir; it cannot be used with --roots".to_string(),
        );
    }
    if !roots_dir {
        return Err(
            "--ctrl-url requires --roots-dir (the pulled roots are kept there)".to_string(),
        );
    }
    let url = parse_ctrl_url(&url).map_err(|e| format!("invalid --ctrl-url: {e}"))?;
    if relay_id.is_empty() || !relay_id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("--relay-id must be non-empty printable ASCII without spaces".to_string());
    }
    let ctrl_pub = crate::hex_to_32(&pubkey).map_err(|e| format!("invalid --ctrl-pubkey: {e}"))?;
    if ctrl_ca_file.is_some() && !url.tls {
        return Err("--ctrl-ca-file applies only to an https:// --ctrl-url".to_string());
    }
    Ok(Some(PullSettings {
        url,
        relay_id,
        token_file: PathBuf::from(token_file),
        ctrl_pub,
        ca_file: ctrl_ca_file.map(PathBuf::from),
    }))
}

/// Where the controller is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CtrlUrl {
    pub tls: bool,
    /// Host name or IP address (an IPv6 address without brackets).
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing `/` (empty for none).
    pub base_path: String,
}

impl CtrlUrl {
    /// The `Host` header value.
    pub(crate) fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A startup warning for an `http://` controller that is not on loopback:
/// the relay token then crosses the network in cleartext.
pub(crate) fn cleartext_warning(url: &CtrlUrl) -> Option<String> {
    let loopback = url.host.eq_ignore_ascii_case("localhost")
        || url
            .host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    (!url.tls && !loopback).then(|| {
        format!(
            "warning: --ctrl-url is http:// to {}: the relay token is sent in cleartext; use \
             https:// unless the path is otherwise protected",
            url.host_header()
        )
    })
}

/// RFC 7230 `tchar`: the bytes a header field name may contain.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parse `http(s)://host[:port][/path]`. No user info, query or fragment;
/// an IPv6 host needs brackets.
pub(crate) fn parse_ctrl_url(s: &str) -> Result<CtrlUrl, String> {
    let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("the scheme must be http:// or https://".to_string());
    };
    if rest.contains(['?', '#', '@']) || rest.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err("no user info, query, fragment or spaces allowed".to_string());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| "unclosed [ in host".to_string())?;
        let port = match after {
            "" => default_port,
            p => p
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .ok_or_else(|| "invalid port".to_string())?,
        };
        (h.to_string(), port)
    } else {
        match authority.split_once(':') {
            Some((_, p)) if p.contains(':') => {
                return Err("an IPv6 host needs brackets".to_string())
            }
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| "invalid port".to_string())?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err("no host".to_string());
    }
    Ok(CtrlUrl {
        tls,
        host,
        port,
        base_path: path.trim_end_matches('/').to_string(),
    })
}

/// Read the relay token: a regular file not accessible to group or others,
/// trimmed, non-empty, printable ASCII without spaces (it goes into a
/// header). The token itself is never logged.
pub(crate) fn read_token_file(path: &Path) -> Result<String, String> {
    let shown = path.display();
    // Checked before opening too: opening a FIFO for reading blocks until
    // a writer comes, which would hang startup (#456).
    let pre = std::fs::metadata(path).map_err(|e| format!("stat relay token {shown}: {e}"))?;
    if !pre.is_file() {
        return Err(format!("relay token {shown} is not a regular file"));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("open relay token {shown}: {e}"))?;
    // Checked on the opened file, so it is the file that is read.
    let meta = f
        .metadata()
        .map_err(|e| format!("stat relay token {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("relay token {shown} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "relay token {shown} has mode {mode:03o}; it must not be accessible to group \
                 or others (chmod 600)"
            ));
        }
    }
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(f, MAX_TOKEN_FILE_BYTES), &mut buf)
        .map_err(|e| format!("read relay token {shown}: {e}"))?;
    let token = std::str::from_utf8(&buf)
        .map(str::trim)
        .map_err(|_| format!("relay token {shown} is not text"))?;
    if token.is_empty() {
        return Err(format!("relay token {shown} is empty"));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "relay token {shown} must be one word of printable ASCII"
        ));
    }
    Ok(token.to_string())
}

/// A TLS connector trusting only the certificates in `ca_file`, or else
/// the system bundle (`SSL_CERT_FILE`, then the standard paths). Built once
/// at startup so a bad CA file fails fast.
pub(crate) fn build_connector(ca_file: Option<&Path>) -> Result<SslConnector, String> {
    let path = match ca_file {
        Some(p) => Some(p.to_path_buf()),
        None => std::env::var_os("SSL_CERT_FILE")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                SYSTEM_CA_BUNDLES
                    .iter()
                    .map(PathBuf::from)
                    .find(|p| p.is_file())
            }),
    };
    let mut b = SslConnector::builder(SslMethod::tls()).map_err(|e| format!("TLS setup: {e}"))?;
    match path {
        Some(path) => {
            let pem = std::fs::read(&path)
                .map_err(|e| format!("read CA file {}: {e}", path.display()))?;
            let certs = boring::x509::X509::stack_from_pem(&pem)
                .map_err(|e| format!("parse CA file {}: {e}", path.display()))?;
            if certs.is_empty() {
                return Err(format!("no CA certificates in {}", path.display()));
            }
            let mut store = boring::x509::store::X509StoreBuilder::new()
                .map_err(|e| format!("TLS setup: {e}"))?;
            for c in certs {
                store
                    .add_cert(c)
                    .map_err(|e| format!("CA file {}: {e}", path.display()))?;
            }
            // Replaces the default store: only these certificates are trusted.
            b.set_cert_store_builder(store);
        }
        // No bundle found: BoringSSL's own default paths (already loaded).
        None => eprintln!(
            "warning: no system CA bundle found for https:// --ctrl-url; pass --ctrl-ca-file"
        ),
    }
    Ok(b.build())
}

/// Whether `name` is a temp file left by `ctrl_pull`'s writer:
/// `.<name>.<16 lowercase hex>.tmp` with a non-empty `<name>`.
pub(crate) fn is_orphan_temp(name: &str) -> bool {
    let Some(inner) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) else {
        return false;
    };
    let Some((stem, suffix)) = inner.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && suffix.len() == 16
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Remove orphan temp files ([`is_orphan_temp`]) from `dir` and its
/// `.pins`. Returns how many were removed. Best effort.
pub(crate) fn sweep_orphan_temps(dir: &Path) -> usize {
    let mut removed = 0;
    for d in [dir.to_path_buf(), dir.join(PINS_DIR)] {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let is_file = e.file_type().is_ok_and(|t| t.is_file());
            if is_file
                && e.file_name().to_str().is_some_and(is_orphan_temp)
                && std::fs::remove_file(e.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// The next retry delay after `d`.
pub(crate) fn next_backoff(d: Duration) -> Duration {
    d.saturating_mul(2).min(BACKOFF_MAX)
}

/// The pause before the next request after a successful answer to
/// `sent_since` that carried `got_rev`. The controller holds a request only
/// when the relay is up to date and `since != 0`, and not while it shuts
/// down; a relay with nothing assigned yet (rev 0) is answered at once on
/// every `since=0`. An answer that does not advance `since` therefore waits
/// [`BACKOFF_MIN`] rather than asking again at once.
pub(crate) fn pause_after(sent_since: u64, got_rev: u64) -> Option<Duration> {
    (got_rev == sent_since).then_some(BACKOFF_MIN)
}

/// Rate limit for error logs: each distinct message at most once per
/// [`ERROR_LOG_INTERVAL`].
#[derive(Default)]
pub(crate) struct ErrorLog {
    last: HashMap<String, Instant>,
}

impl ErrorLog {
    pub(crate) fn should_log(&mut self, msg: &str, now: Instant) -> bool {
        self.last
            .retain(|_, t| now.saturating_duration_since(*t) < ERROR_LOG_INTERVAL);
        if self.last.contains_key(msg) {
            return false;
        }
        self.last.insert(msg.to_string(), now);
        true
    }
}

async fn read_some<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut [u8],
    timeout: Duration,
) -> Result<usize, String> {
    match tokio::time::timeout(timeout, s.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(e)) => Err(format!("read from controller: {e}")),
        Err(_) => Err("read from controller timed out".to_string()),
    }
}

/// Send `request` and return the body of a `200` answer. Each read waits
/// at most `read_timeout`; the body is capped at [`MAX_MANIFEST_BYTES`].
pub(crate) async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    request: &[u8],
    read_timeout: Duration,
) -> Result<Vec<u8>, String> {
    s.write_all(request)
        .await
        .map_err(|e| format!("write to controller: {e}"))?;
    s.flush()
        .await
        .map_err(|e| format!("write to controller: {e}"))?;

    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err("controller response head is too long".to_string());
        }
        let n = read_some(s, &mut chunk, read_timeout).await?;
        if n == 0 {
            return Err("controller closed the connection before answering".to_string());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or_default())
        .map_err(|_| "controller response head is not text".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .strip_prefix("HTTP/1.")
        .and_then(|r| r.get(2..5))
        .filter(|_| status_line.get(8..9) == Some(" "))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "malformed controller status line".to_string())?;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed controller response header".to_string());
        };
        // A non-empty token: no leading whitespace (obs-fold), no spaces.
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err("malformed controller response header name".to_string());
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("controller response uses a transfer encoding; not supported".to_string());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid Content-Length {value:?}"));
            }
            let len = value
                .parse::<usize>()
                .ok()
                .filter(|l| *l <= MAX_MANIFEST_BYTES)
                .ok_or_else(|| {
                    format!("controller response too large (over {MAX_MANIFEST_BYTES} bytes)")
                })?;
            if content_length.is_some_and(|l| l != len) {
                return Err("conflicting Content-Length headers".to_string());
            }
            content_length = Some(len);
        }
    }
    if status != 200 {
        return Err(format!("controller answered {status}"));
    }
    let mut body = buf.split_off(head_end + 4);
    let limit = content_length.unwrap_or(MAX_MANIFEST_BYTES);
    loop {
        if body.len() > limit {
            return match content_length {
                Some(_) => Err("controller response is longer than its Content-Length".to_string()),
                None => Err(format!(
                    "controller response too large (over {MAX_MANIFEST_BYTES} bytes)"
                )),
            };
        }
        if content_length == Some(body.len()) {
            return Ok(body);
        }
        let n = read_some(s, &mut chunk, read_timeout).await?;
        if n == 0 {
            return match content_length {
                Some(_) => Err("controller response ended early".to_string()),
                None => Ok(body),
            };
        }
        body.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

/// What one relay pulls, from where.
pub(crate) struct PullTarget {
    pub url: CtrlUrl,
    pub relay_id: String,
    pub token: String,
    pub ctrl_pub: [u8; 32],
    pub roots_dir: PathBuf,
    /// For `https://`.
    pub connector: Option<Arc<SslConnector>>,
}

/// The pull loop's state.
pub(crate) struct Puller {
    target: PullTarget,
    server: Arc<Mutex<RendezvousServer>>,
    routes: tls_front::Routes,
    obf_keys: tls_front::SharedObfKeys,
    /// Held while the roots directory and the server are being changed;
    /// shared with the `--roots-dir` rescan.
    gate: Arc<Mutex<()>>,
    /// The rev to ask from and the networks to report failed.
    state: PullState,
    read_timeout: Duration,
    /// Limit on a whole request ([`REQUEST_DEADLINE`]).
    pub(crate) request_deadline: Duration,
    logged_refusals: HashSet<(String, String)>,
    /// Failed requests in a row for the current snapshot page.
    page_errors: u32,
}

/// Why a fetched manifest was not applied.
enum Refusal {
    /// Older than the rev this relay already applied: the message, and
    /// the rev and tag saved on disk.
    Replay(String, u64, Option<String>),
    /// A delta not built on what this relay asked from: ask for a full
    /// snapshot next.
    Resync(String),
    Other(String),
}

impl Puller {
    pub(crate) fn new(
        target: PullTarget,
        server: Arc<Mutex<RendezvousServer>>,
        routes: tls_front::Routes,
        gate: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            target,
            server,
            routes,
            obf_keys: tls_front::shared_obf_keys(None),
            gate,
            state: PullState::new(),
            read_timeout: READ_TIMEOUT,
            request_deadline: REQUEST_DEADLINE,
            logged_refusals: HashSet::new(),
            page_errors: 0,
        }
    }

    pub(crate) fn with_obf_keys(mut self, obf_keys: tls_front::SharedObfKeys) -> Self {
        self.obf_keys = obf_keys;
        self
    }

    #[cfg(test)]
    pub(crate) fn since(&self) -> u64 {
        self.state.since()
    }

    #[cfg(test)]
    pub(crate) fn tag(&self) -> Option<&str> {
        self.state.tag()
    }

    /// Sweep orphan temp files, then pull forever. Errors back off from
    /// 1 s, doubling to 30 s; a success resets the backoff and the next
    /// request goes out at once (the controller's hold paces the loop),
    /// unless it did not advance `since` ([`pause_after`]).
    pub(crate) async fn run(mut self) {
        {
            let _gate = self.gate.lock().await;
            let dir = self.target.roots_dir.clone();
            if let Ok(n) = tokio::task::spawn_blocking(move || sweep_orphan_temps(&dir)).await {
                if n > 0 {
                    eprintln!("yip-rendezvous: removed {n} orphan temp file(s) from --roots-dir");
                }
            }
        }
        let mut backoff = BACKOFF_MIN;
        let mut errors = ErrorLog::default();
        loop {
            let sent = self.state.since();
            match self.pull_once().await {
                Ok(()) => {
                    backoff = BACKOFF_MIN;
                    // The next page of a snapshot is asked for at once.
                    if self.state.paging() {
                        continue;
                    }
                    if let Some(pause) = pause_after(sent, self.state.since()) {
                        tokio::time::sleep(pause).await;
                    }
                }
                Err(e) => {
                    if errors.should_log(&e, Instant::now()) {
                        eprintln!("warning: yip-ctrl roots pull: {e}; retrying");
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = next_backoff(backoff);
                }
            }
        }
    }

    /// Fetch the manifest after `since`; `query` is the request's query
    /// string ([`PullState::query`]: `since`, its tag, the failure report).
    async fn fetch(&self, query: &str) -> Result<SignedRelayManifest, String> {
        tokio::time::timeout(self.request_deadline, self.fetch_inner(query))
            .await
            .map_err(|_| {
                format!(
                    "controller request exceeded its {} s deadline",
                    self.request_deadline.as_secs_f32()
                )
            })?
    }

    async fn fetch_inner(&self, query: &str) -> Result<SignedRelayManifest, String> {
        let t = &self.target;
        let request = format!(
            "GET {}/v1/relays/roots?{} HTTP/1.1\r\nHost: {}\r\n\
             Authorization: Bearer {}\r\nAccept: application/json\r\n\
             Connection: close\r\n\r\n",
            t.url.base_path,
            query,
            t.url.host_header(),
            t.token
        );
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect((t.url.host.as_str(), t.url.port)),
        )
        .await
        .map_err(|_| "connect to controller timed out".to_string())?
        .map_err(|e| format!("connect to controller: {e}"))?;
        let body = match &t.connector {
            Some(connector) => {
                let cfg = connector
                    .configure()
                    .map_err(|e| format!("TLS setup: {e}"))?;
                let mut tls = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio_boring::connect(cfg, &t.url.host, tcp),
                )
                .await
                .map_err(|_| "TLS handshake with controller timed out".to_string())?
                .map_err(|e| format!("TLS handshake with controller: {e}"))?;
                exchange(&mut tls, request.as_bytes(), self.read_timeout).await?
            }
            None => {
                let mut tcp = tcp;
                exchange(&mut tcp, request.as_bytes(), self.read_timeout).await?
            }
        };
        serde_json::from_slice(&body).map_err(|e| format!("controller sent a bad manifest: {e}"))
    }

    /// One request: fetch, verify against the saved rev, write to the roots
    /// directory, apply in-process, then save the rev and ask from it next.
    /// On any error nothing is saved and the next request repeats `since`
    /// (a failed write may be partial; the next answer repairs it), except
    /// a refused replay, after which requests ask from 0 (full snapshots)
    /// until one applies.
    pub(crate) async fn pull_once(&mut self) -> Result<(), String> {
        let query = self.state.query();
        // What this request asks from: a delta must be built on exactly it,
        // a snapshot page must continue exactly the cursor.
        let asked = self.state.asked();
        let (asked_since, asked_tag, asked_after, asked_snap) = (
            asked.since,
            asked.tag.map(str::to_string),
            asked.after.map(str::to_string),
            asked.snap.map(|(rev, tag)| (rev, tag.to_string())),
        );
        let page_floor = self.state.page_floor();
        let earlier = self.state.earlier_pages();
        let signed = match self.fetch(&query).await {
            Ok(s) => s,
            Err(e) if self.state.paging() => {
                // A cursor the controller refuses (4xx) never gets better,
                // and a page that keeps failing may not either: start the
                // snapshot over rather than stay stuck mid-way.
                self.page_errors += 1;
                if e.starts_with("controller answered 4") || self.page_errors >= PAGE_RETRIES {
                    self.page_errors = 0;
                    self.state.restart_snapshot();
                    return Err(format!("{e}; starting the snapshot over"));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let gate = Arc::clone(&self.gate);
        let _gate = gate.lock().await;
        let dir = self.target.roots_dir.clone();
        let relay_id = self.target.relay_id.clone();
        let ctrl_pub = self.target.ctrl_pub;
        let verdict = tokio::task::spawn_blocking(move || {
            let (have, have_tag) = ctrl_pull::load_saved(&dir, &relay_id);
            let asked = ctrl_pull::Asked {
                since: asked_since,
                tag: asked_tag.as_deref(),
                after: asked_after.as_deref(),
                snap: asked_snap.as_ref().map(|(rev, tag)| (*rev, tag.as_str())),
            };
            let m = ctrl_pull::verify_manifest(&signed, &ctrl_pub, &relay_id, have, asked)
                .map_err(|e| match e {
                    PullError::BaseMismatch => Refusal::Resync(format!(
                        "refused manifest: {}; asking for a full snapshot",
                        PullError::BaseMismatch
                    )),
                    PullError::Replay { got, have } => Refusal::Replay(
                        format!(
                            "yip-ctrl sent rev {got} but this relay already applied rev {have}; \
                             refusing it as a replay and asking from rev {have} (a controller \
                             restored from a backup then raises its rev to it). To force a \
                             full resync, delete {}/{} and restart.",
                            dir.display(),
                            ctrl_pull::REV_FILE
                        ),
                        have,
                        have_tag.clone(),
                    ),
                    e => Refusal::Other(format!("refused manifest: {e}")),
                })?;
            // A later page of a snapshot is never older than its first.
            if page_floor.is_some_and(|floor| m.rev < floor) {
                return Err(Refusal::Resync(format!(
                    "refused snapshot page: rev {} is older than its first page; \
                     starting the snapshot over",
                    m.rev
                )));
            }
            let applied = ctrl_pull::apply_manifest_page(&dir, m, &earlier).map_err(|e| {
                Refusal::Other(format!(
                    "writing manifest rev {} to --roots-dir: {e}",
                    m.rev
                ))
            })?;
            Ok::<_, Refusal>((signed.manifest, (have, have_tag), applied))
        })
        .await
        .map_err(|e| format!("manifest apply task failed: {e}"))?;
        let (m, saved, applied) = match verdict {
            Ok(v) => v,
            Err(Refusal::Replay(e, saved, saved_tag)) => {
                self.state.refused_replay(saved, saved_tag);
                return Err(e);
            }
            Err(Refusal::Resync(e)) => {
                self.state.set_since(0, None);
                return Err(e);
            }
            Err(Refusal::Other(e)) => {
                // A page that keeps failing verification or its write counts
                // toward starting the snapshot over, like a failing fetch.
                if self.state.paging() {
                    self.page_errors += 1;
                    if self.page_errors >= PAGE_RETRIES {
                        self.page_errors = 0;
                        self.state.restart_snapshot();
                        return Err(format!("{e}; starting the snapshot over"));
                    }
                }
                return Err(e);
            }
        };

        // The page applied: failures toward a restart start over.
        self.page_errors = 0;
        let (rev, tag) = if m.full_snapshot {
            match self.state.snapshot_page(&m) {
                // More pages follow: nothing is saved until the last.
                None => {
                    self.apply_in_process(&applied, None).await;
                    return Ok(());
                }
                // A full snapshot lists every network this relay should
                // serve.
                Some(done) => {
                    self.apply_in_process(&applied, Some(&done.listed)).await;
                    (done.rev, done.tag)
                }
            }
        } else {
            self.apply_in_process(&applied, None).await;
            (m.rev, ctrl_pull::manifest_tag(&m))
        };

        // An equal rev with a new tag is a restored controller's revision
        // (a full snapshot): save the tag even though the rev is unchanged.
        if (rev, &tag) != (saved.0, &saved.1) {
            let dir = self.target.roots_dir.clone();
            let relay_id = self.target.relay_id.clone();
            let save_tag = tag.clone();
            tokio::task::spawn_blocking(move || {
                ctrl_pull::save_rev(&dir, &relay_id, rev, save_tag.as_deref())
            })
            .await
            .map_err(|e| format!("rev save task failed: {e}"))?
            .map_err(|e| format!("saving rev {rev}: {e}"))?;
        }
        self.state.set_since(rev, tag);
        Ok(())
    }

    /// Apply what `apply_manifest` changed to the running server
    /// ([`PullState::apply`], which also tracks what failed for the next
    /// request's report), close removed networks' TLS tunnels, and log the
    /// changes and each refused entry (once).
    async fn apply_in_process(&mut self, applied: &Applied, listed: Option<&HashSet<[u8; 16]>>) {
        {
            let mut srv = self.server.lock().await;
            let changes = self.state.apply(&mut srv, applied, listed);
            for id in &changes.added {
                eprintln!("yip-rendezvous: added network {} (yip-ctrl)", hex16(id));
            }
            for id in &changes.updated {
                eprintln!("yip-rendezvous: updated network {} (yip-ctrl)", hex16(id));
            }
            for (id, evicted) in &changes.removed {
                eprintln!(
                    "yip-rendezvous: removed network {} (yip-ctrl; {evicted} registration{} evicted)",
                    hex16(id),
                    if *evicted == 1 { "" } else { "s" }
                );
            }
            if changes.over_limit > 0 {
                eprintln!(
                    "warning: --max-networks ({}) reached: {} pulled network{} not \
                     loaded; the --roots-dir rescan retries",
                    srv.limits().max_networks,
                    changes.over_limit,
                    if changes.over_limit == 1 { "" } else { "s" }
                );
            }
        }
        if !applied.obf_upserted.is_empty() || !applied.obf_removed.is_empty() {
            let srv = self.server.lock().await;
            let mut ring = self
                .obf_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (id, keys) in &applied.obf_upserted {
                if srv.network_roots(id).is_some() {
                    ring.set_network_keys(*id, keys.clone());
                }
            }
            for id in &applied.obf_removed {
                ring.remove_network_keys(id);
            }
        }
        if !applied.removed.is_empty()
            || !applied.obf_upserted.is_empty()
            || !applied.obf_removed.is_empty()
        {
            let mut routes = self.routes.lock().await;
            if !applied.removed.is_empty() {
                routes.retain(|key, _| key.0.is_none_or(|n| !applied.removed.contains(&n)));
            }
            if !applied.obf_upserted.is_empty() || !applied.obf_removed.is_empty() {
                let ring = self
                    .obf_keys
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                routes.retain(|key, route| {
                    key.0
                        .is_none_or(|net| ring.key_allowed_for_network(&net, Some(&route.obf_key)))
                });
            }
        }
        for refusal in &applied.refused {
            if self.logged_refusals.contains(refusal) {
                continue;
            }
            if self.logged_refusals.len() >= MAX_LOGGED_REFUSALS {
                self.logged_refusals.clear();
            }
            eprintln!(
                "warning: yip-ctrl: refused roots for network {}: {}",
                refusal.0, refusal.1
            );
            self.logged_refusals.insert(refusal.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use yip_membership::cert::rootset_signing_body;
    use yip_membership::RootSet;
    use yip_proto::ctrl::{manifest_signing_bytes, RelayManifest, RootsEntry};
    use yip_rendezvous::roots_dir::RootsDir;

    const RELAY: &str = "relay-a";
    const TOKEN: &str = "tok-123";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn pk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A root set at `version` listing `keys`, signed by `signer`.
    fn signed_set(signer: &SigningKey, version: u64, keys: &[[u8; 32]]) -> RootSet {
        let addr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: keys.iter().map(|k| (*k, addr)).collect(),
            version,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
        rs
    }

    fn entry(id: &[u8; 16], chain: &[RootSet]) -> RootsEntry {
        RootsEntry {
            network_id: hex16(id),
            chain_hex: chain
                .iter()
                .map(|rs| {
                    let mut out = Vec::new();
                    rs.encode(&mut out);
                    hex(&out)
                })
                .collect(),
            obf_psks_hex: Vec::new(),
        }
    }

    fn signed_manifest(
        ctrl: &SigningKey,
        rev: u64,
        full: bool,
        upserts: Vec<RootsEntry>,
    ) -> String {
        signed_manifest_with(ctrl, rev, full, upserts, Vec::new())
    }

    /// A well-formed rev tag, distinct per rev (empty at rev 0).
    fn tag_of(rev: u64) -> String {
        if rev == 0 {
            String::new()
        } else {
            format!("{rev:032x}")
        }
    }

    fn signed_manifest_with(
        ctrl: &SigningKey,
        rev: u64,
        full: bool,
        upserts: Vec<RootsEntry>,
        removals: Vec<String>,
    ) -> String {
        signed_manifest_tagged(ctrl, rev, &tag_of(rev), full, upserts, removals)
    }

    /// The answer to `since=rev&tag=tag` when nothing changed: a delta at
    /// `rev`, built on `(rev, tag)`.
    fn signed_unchanged(ctrl: &SigningKey, rev: u64, tag: &str) -> String {
        let m = RelayManifest {
            relay_id: RELAY.into(),
            rev,
            rev_tag: tag.into(),
            base_rev: rev,
            base_tag: tag.into(),
            full_snapshot: false,
            page_after: String::new(),
            more: false,
            upserts: Vec::new(),
            removals: Vec::new(),
        };
        let sig = ctrl.sign(&manifest_signing_bytes(&m)).to_bytes();
        serde_json::to_string(&SignedRelayManifest {
            manifest: m,
            sig_hex: hex(&sig),
        })
        .unwrap()
    }

    fn signed_manifest_tagged(
        ctrl: &SigningKey,
        rev: u64,
        tag: &str,
        full: bool,
        upserts: Vec<RootsEntry>,
        removals: Vec<String>,
    ) -> String {
        // A delta is built on the rev before it, with that rev's tag.
        let base_rev = if full { 0 } else { rev.saturating_sub(1) };
        let m = RelayManifest {
            relay_id: RELAY.into(),
            rev,
            rev_tag: tag.into(),
            base_rev,
            base_tag: tag_of(base_rev),
            full_snapshot: full,
            page_after: String::new(),
            more: false,
            upserts,
            removals,
        };
        let sig = ctrl.sign(&manifest_signing_bytes(&m)).to_bytes();
        serde_json::to_string(&SignedRelayManifest {
            manifest: m,
            sig_hex: hex(&sig),
        })
        .unwrap()
    }

    /// A test directory, removed when dropped, so a failing test leaves
    /// nothing behind either (#456).
    struct TestDir(std::path::PathBuf);

    impl std::ops::Deref for TestDir {
        type Target = std::path::PathBuf;
        fn deref(&self) -> &std::path::PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TestDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> TestDir {
        let dir = std::env::temp_dir().join(format!(
            "yip-rdv-pull-loop-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }

    fn http_ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// A fake controller: answers each connection with the next queued
    /// response (then 503s) and reports each request head.
    async fn fake_ctrl(
        responses: Vec<Vec<u8>>,
    ) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut queue = responses.into_iter();
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let head = read_head_for_test(&mut s).await;
                let _ = tx.send(head);
                let resp = queue.next().unwrap_or_else(|| {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec()
                });
                let _ = s.write_all(&resp).await;
                let _ = s.shutdown().await;
            }
        });
        (port, rx)
    }

    async fn read_head_for_test<S: AsyncRead + Unpin>(s: &mut S) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut b).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&b[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn new_server() -> Arc<Mutex<RendezvousServer>> {
        Arc::new(Mutex::new(RendezvousServer::new_multi_network(
            0,
            HashMap::new(),
            false,
        )))
    }

    fn new_routes() -> tls_front::Routes {
        Arc::new(Mutex::new(HashMap::new()))
    }

    fn puller(
        port: u16,
        dir: &Path,
        ctrl: &SigningKey,
        server: &Arc<Mutex<RendezvousServer>>,
    ) -> Puller {
        Puller::new(
            PullTarget {
                url: parse_ctrl_url(&format!("http://127.0.0.1:{port}")).unwrap(),
                relay_id: RELAY.into(),
                token: TOKEN.into(),
                ctrl_pub: pk(ctrl),
                roots_dir: dir.to_path_buf(),
                connector: None,
            },
            Arc::clone(server),
            new_routes(),
            Arc::new(Mutex::new(())),
        )
    }

    fn request_line(head: &str) -> &str {
        head.lines().next().unwrap_or_default()
    }

    // --- flags -----------------------------------------------------------

    fn all_flags() -> PullFlags {
        PullFlags {
            ctrl_url: Some("https://ctrl.example:8443".into()),
            relay_id: Some(RELAY.into()),
            token_file: Some("/etc/yip/relay.token".into()),
            ctrl_pubkey: Some("ab".repeat(32)),
            ctrl_ca_file: None,
        }
    }

    #[test]
    fn pull_flags_must_come_together_and_need_roots_dir() {
        // None given: no pulling.
        assert!(validate_pull_flags(PullFlags::default(), true, false)
            .unwrap()
            .is_none());
        // All four with --roots-dir: on.
        let s = validate_pull_flags(all_flags(), true, false)
            .unwrap()
            .unwrap();
        assert_eq!(s.relay_id, RELAY);
        assert_eq!(s.ctrl_pub, [0xab; 32]);
        assert_eq!(
            s.url,
            CtrlUrl {
                tls: true,
                host: "ctrl.example".into(),
                port: 8443,
                base_path: String::new(),
            }
        );
        // Any one missing: refused.
        for drop in 0..4 {
            let mut f = all_flags();
            match drop {
                0 => f.ctrl_url = None,
                1 => f.relay_id = None,
                2 => f.token_file = None,
                _ => f.ctrl_pubkey = None,
            }
            let err = validate_pull_flags(f, true, false).unwrap_err();
            assert!(err.contains("come together"), "{err}");
        }
        // --ctrl-ca-file alone is refused too.
        let f = PullFlags {
            ctrl_ca_file: Some("/ca.pem".into()),
            ..PullFlags::default()
        };
        assert!(validate_pull_flags(f, true, false).is_err());
        // Without --roots-dir, or with --roots: refused.
        let err = validate_pull_flags(all_flags(), false, false).unwrap_err();
        assert!(err.contains("--roots-dir"), "{err}");
        let err = validate_pull_flags(all_flags(), false, true).unwrap_err();
        assert!(err.contains("--roots"), "{err}");
        // Malformed values.
        let mut f = all_flags();
        f.ctrl_pubkey = Some("ab".repeat(31));
        assert!(validate_pull_flags(f, true, false).is_err());
        let mut f = all_flags();
        f.ctrl_pubkey = Some("zz".repeat(32));
        assert!(validate_pull_flags(f, true, false).is_err());
        let mut f = all_flags();
        f.ctrl_url = Some("ftp://ctrl.example".into());
        assert!(validate_pull_flags(f, true, false).is_err());
        for bad_id in ["", "relay a", "relay\n"] {
            let mut f = all_flags();
            f.relay_id = Some(bad_id.into());
            assert!(validate_pull_flags(f, true, false).is_err(), "{bad_id:?}");
        }
        // A CA file is for https:// only.
        let mut f = all_flags();
        f.ctrl_url = Some("http://127.0.0.1:8080".into());
        f.ctrl_ca_file = Some("/ca.pem".into());
        assert!(validate_pull_flags(f, true, false).is_err());
        let mut f = all_flags();
        f.ctrl_ca_file = Some("/ca.pem".into());
        let s = validate_pull_flags(f, true, false).unwrap().unwrap();
        assert_eq!(s.ca_file.as_deref(), Some(Path::new("/ca.pem")));
    }

    #[test]
    fn ctrl_urls_parse_strictly() {
        let u = parse_ctrl_url("http://127.0.0.1:8080/ctl/").unwrap();
        assert_eq!(
            u,
            CtrlUrl {
                tls: false,
                host: "127.0.0.1".into(),
                port: 8080,
                base_path: "/ctl".into(),
            }
        );
        assert_eq!(parse_ctrl_url("https://ctrl.example").unwrap().port, 443);
        assert_eq!(parse_ctrl_url("http://ctrl.example").unwrap().port, 80);
        let v6 = parse_ctrl_url("http://[::1]:9000").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 9000));
        assert_eq!(v6.host_header(), "[::1]:9000");
        for bad in [
            "ctrl.example:80",
            "tcp://ctrl.example",
            "http://",
            "http://user@ctrl.example",
            "http://ctrl.example:99999",
            "http://ctrl.example/?x=1",
            "http://ctrl.example/#f",
            "http://::1:80",
            "http://ctrl example",
        ] {
            assert!(parse_ctrl_url(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_token_file_is_trimmed_private_and_not_empty() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("token");
        let path = dir.join("relay.token");
        std::fs::write(&path, "  tok-123\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(&path).unwrap(), "tok-123");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let err = read_token_file(&path).unwrap_err();
        assert!(err.contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604)).unwrap();
        assert!(read_token_file(&path).is_err());

        for bad in [" \n", "two words", "tab\there"] {
            std::fs::write(&path, bad).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_token_file(&path).is_err(), "{bad:?}");
        }
        assert!(read_token_file(&dir.join("missing")).is_err());
        assert!(read_token_file(&dir).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- loop pieces -----------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_fifo_token_file_is_refused_without_blocking() {
        // #456: opening a FIFO for reading would wait for a writer.
        let dir = temp_dir("fifo");
        let fifo = dir.join("token");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            return; // no mkfifo here
        }
        let err = read_token_file(&fifo).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn backoff_doubles_from_one_second_to_thirty() {
        let mut d = BACKOFF_MIN;
        let mut seen = vec![d];
        for _ in 0..7 {
            d = next_backoff(d);
            seen.push(d);
        }
        let secs: Vec<u64> = seen.iter().map(Duration::as_secs).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(MAX_MANIFEST_BYTES, 64 * 1024 * 1024);
        assert_eq!(READ_TIMEOUT, Duration::from_secs(25));
    }

    /// The controller answers `since=0` at once even when the relay's rev is
    /// still 0 (no assignment yet), and skips its hold while shutting down:
    /// an answer that does not advance `since` must not be re-asked at once.
    #[test]
    fn an_answer_that_does_not_advance_pauses_the_loop() {
        assert_eq!(pause_after(0, 0), Some(BACKOFF_MIN));
        assert_eq!(pause_after(7, 7), Some(BACKOFF_MIN));
        assert_eq!(pause_after(0, 3), None);
        assert_eq!(pause_after(3, 4), None);
    }

    #[test]
    fn each_distinct_error_is_logged_at_most_once_a_minute() {
        let mut log = ErrorLog::default();
        let t0 = Instant::now();
        assert!(log.should_log("a", t0));
        assert!(!log.should_log("a", t0 + Duration::from_secs(59)));
        assert!(log.should_log("b", t0 + Duration::from_secs(59)));
        assert!(log.should_log("a", t0 + Duration::from_secs(60)));
        assert!(!log.should_log("b", t0 + Duration::from_secs(60)));
    }

    #[test]
    fn only_orphan_temp_names_are_swept() {
        for ok in [
            ".0123456789abcdef0123456789abcdef.roots.0123456789abcdef.tmp",
            "..ctrl-rev.0123456789abcdef.tmp",
            ".0123456789abcdef0123456789abcdef.fedcba9876543210.tmp",
        ] {
            assert!(is_orphan_temp(ok), "{ok}");
        }
        for keep in [
            "0123456789abcdef0123456789abcdef.roots",
            ".ctrl-rev",
            ".pins",
            ".foo.tmp",
            ".x.0123456789abcde.tmp",
            ".x.0123456789ABCDEF.tmp",
            ".x.0123456789abcdef0.tmp",
            "x.0123456789abcdef.tmp",
            ".x.0123456789abcdef.tmp.bak",
            "..0123456789abcdef.tmp",
        ] {
            assert!(!is_orphan_temp(keep), "{keep}");
        }

        let dir = temp_dir("sweep");
        let pins = dir.join(PINS_DIR);
        std::fs::create_dir_all(&pins).unwrap();
        let roots_tmp = dir.join(".aa.roots.0123456789abcdef.tmp");
        let rev_tmp = dir.join("..ctrl-rev.fedcba9876543210.tmp");
        let pin_tmp = pins.join(".aa.0011223344556677.tmp");
        let keep = dir.join(".foo.tmp");
        let pin_keep = pins.join("0123456789abcdef0123456789abcdef");
        for p in [&roots_tmp, &rev_tmp, &pin_tmp, &keep, &pin_keep] {
            std::fs::write(p, "x").unwrap();
        }
        assert_eq!(sweep_orphan_temps(&dir), 3);
        assert!(!roots_tmp.exists() && !rev_tmp.exists() && !pin_tmp.exists());
        assert!(keep.exists() && pin_keep.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn responses_are_bounded_and_must_be_200() {
        async fn run(resp: &[u8]) -> Result<Vec<u8>, String> {
            let (mut client, mut server) = tokio::io::duplex(1 << 16);
            let resp = resp.to_vec();
            let srv = tokio::spawn(async move {
                let _ = read_head_for_test(&mut server).await;
                let _ = server.write_all(&resp).await;
            });
            let out = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n", READ_TIMEOUT).await;
            srv.await.unwrap();
            out
        }
        assert_eq!(run(&http_ok("{}")).await.unwrap(), b"{}");
        // Over the cap, by Content-Length: refused before reading.
        let too_big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_MANIFEST_BYTES + 1
        );
        let err = run(too_big.as_bytes()).await.unwrap_err();
        assert!(err.contains("too large"), "{err}");
        // Not 200.
        let err = run(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap_err();
        assert!(err.contains("401"), "{err}");
        // Chunked is refused, junk lengths too.
        assert!(
            run(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                .await
                .is_err()
        );
        assert!(run(b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}")
            .await
            .is_err());
        // A short body is an error.
        assert!(run(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}")
            .await
            .is_err());
        // No length: read to EOF.
        assert_eq!(
            run(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap(),
            b"{}"
        );
    }

    #[tokio::test]
    async fn a_silent_controller_times_out() {
        let (mut client, _server) = tokio::io::duplex(1024);
        let err = exchange(
            &mut client,
            b"GET / HTTP/1.1\r\n\r\n",
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    // --- the loop --------------------------------------------------------

    #[tokio::test]
    async fn a_replay_names_the_ctrl_rev_remedy() {
        let dir = temp_dir("replay");
        let ctrl = key(1);
        ctrl_pull::save_rev(&dir, RELAY, 9, None).unwrap();
        let (port, _heads) =
            fake_ctrl(vec![http_ok(&signed_manifest(&ctrl, 4, true, Vec::new()))]).await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("sent rev 4"), "{err}");
        assert!(err.contains("already applied rev 9"), "{err}");
        assert!(
            err.contains(&format!("delete {}/.ctrl-rev", dir.display())),
            "{err}"
        );
        assert_eq!(ctrl_pull::load_rev(&dir, RELAY), 9);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_relay_ahead_of_a_restored_controller_asks_from_its_saved_rev() {
        let dir = temp_dir("restored");
        let ctrl = key(1);
        let ca = key(2);
        let (old_net, new_net) = ([0x21u8; 16], [0x22u8; 16]);
        let old = entry(&old_net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let new = entry(&new_net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let (port, mut heads) = fake_ctrl(vec![
            // The original timeline: rev 9.
            http_ok(&signed_manifest(&ctrl, 9, true, vec![old])),
            // Restored from a backup at rev 4 (an older controller that
            // does not raise its rev): refused, twice.
            http_ok(&signed_manifest(&ctrl, 4, true, vec![new.clone()])),
            http_ok(&signed_manifest(&ctrl, 6, true, vec![new.clone()])),
            // Raised to the relay's rev 9, with a fresh tag: applies.
            http_ok(&signed_manifest_tagged(
                &ctrl,
                9,
                &"ab".repeat(16),
                true,
                vec![new],
                Vec::new(),
            )),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert_eq!(p.since(), 9);

        // A refused replay asks from the saved rev and tag next (#457), so
        // a controller behind it raises its rev and answers at that rev.
        for _ in 0..2 {
            let err = p.pull_once().await.unwrap_err();
            assert!(err.contains("already applied rev 9"), "{err}");
            assert!(err.contains("asking from rev 9"), "{err}");
            heads.recv().await.unwrap();
            assert_eq!((p.since(), p.tag()), (9, Some(tag_of(9).as_str())));
            assert_eq!(ctrl_pull::load_rev(&dir, RELAY), 9);
        }
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=9&tag={} HTTP/1.1", tag_of(9))
        );
        assert_eq!((p.since(), p.tag()), (9, Some("ab".repeat(16).as_str())));
        assert_eq!(
            ctrl_pull::load_saved(&dir, RELAY),
            (9, Some("ab".repeat(16)))
        );
        let srv = server.lock().await;
        assert!(srv.network_roots(&new_net).is_some());
        assert!(
            srv.network_roots(&old_net).is_none(),
            "the full snapshot drops what the restored controller lost"
        );
        drop(srv);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A controller restored from a backup whose rev for this relay is
    /// back at exactly the relay's rev, on another timeline: its tag for
    /// that rev differs, so it answered `since=9&tag=A` with a full
    /// snapshot at rev 9. The equal rev is accepted (a re-delivery), applies
    /// whole, and its tag is saved and sent from then on.
    #[tokio::test]
    async fn a_full_snapshot_at_the_same_rev_with_a_new_tag_is_saved() {
        let dir = temp_dir("retag");
        let ctrl = key(1);
        let ca = key(2);
        let (old_net, new_net) = ([0x31u8; 16], [0x32u8; 16]);
        let old = entry(&old_net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let new = entry(&new_net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let restored_tag = "ffeeddccbbaa99887766554433221100";
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 9, true, vec![old])),
            http_ok(&signed_manifest_tagged(
                &ctrl,
                9,
                restored_tag,
                true,
                vec![new],
                Vec::new(),
            )),
            http_ok(&signed_unchanged(&ctrl, 9, restored_tag)),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert_eq!(ctrl_pull::load_saved(&dir, RELAY), (9, Some(tag_of(9))));

        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=9&tag={} HTTP/1.1", tag_of(9))
        );
        assert_eq!(
            ctrl_pull::load_saved(&dir, RELAY),
            (9, Some(restored_tag.to_string())),
            "the new tag is saved although the rev did not change"
        );
        {
            let srv = server.lock().await;
            assert!(srv.network_roots(&new_net).is_some());
            assert!(srv.network_roots(&old_net).is_none());
        }
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=9&tag={restored_tag} HTTP/1.1")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A snapshot page at `rev`; a later page (`after` set) names the
    /// snapshot's first page, at rev `first`, as its base.
    fn signed_page(
        ctrl: &SigningKey,
        rev: u64,
        first: u64,
        after: &str,
        more: bool,
        upserts: Vec<RootsEntry>,
    ) -> String {
        let (base_rev, base_tag) = if after.is_empty() {
            (0, String::new())
        } else {
            (first, tag_of(first))
        };
        let m = RelayManifest {
            relay_id: RELAY.into(),
            rev,
            rev_tag: tag_of(rev),
            base_rev,
            base_tag,
            full_snapshot: true,
            page_after: after.into(),
            more,
            upserts,
            removals: Vec::new(),
        };
        let sig = ctrl.sign(&manifest_signing_bytes(&m)).to_bytes();
        serde_json::to_string(&SignedRelayManifest {
            manifest: m,
            sig_hex: hex(&sig),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_paged_snapshot_is_fetched_page_by_page_and_saved_at_its_first_rev() {
        // #453: pages at rising revs; the rev saved is the first page's, so
        // the next request asks for every change after it.
        let dir = temp_dir("paged");
        let ctrl = key(1);
        let ca = key(2);
        let (a, b, stale) = ([0x0au8; 16], [0x0bu8; 16], [0x0cu8; 16]);
        let e = |id: &[u8; 16]| entry(id, &[signed_set(&ca, 1, &[pk(&ca)])]);
        std::fs::write(dir.join(format!("{}.roots", hex16(&stale))), "00\n").unwrap();
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_page(&ctrl, 5, 5, "", true, vec![e(&a)])),
            // A page older than the first: start over.
            http_ok(&signed_page(&ctrl, 4, 5, &hex16(&a), false, vec![e(&b)])),
            http_ok(&signed_page(&ctrl, 6, 6, "", true, vec![e(&a)])),
            http_ok(&signed_page(&ctrl, 7, 6, &hex16(&a), false, vec![e(&b)])),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert!(p.state.paging());
        assert_eq!(
            ctrl_pull::load_rev(&dir, RELAY),
            0,
            "nothing saved mid-snapshot"
        );
        assert!(server.lock().await.network_roots(&a).is_some());
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("older than its first page"), "{err}");
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!(
                "GET /v1/relays/roots?since=0&after={}&snap=5&tag={} HTTP/1.1",
                hex16(&a),
                tag_of(5)
            )
        );
        assert!(!p.state.paging());
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            "GET /v1/relays/roots?since=0 HTTP/1.1"
        );
        assert!(dir.join(format!("{}.roots", hex16(&stale))).exists());
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert!(!p.state.paging());
        assert_eq!(ctrl_pull::load_saved(&dir, RELAY), (6, Some(tag_of(6))));
        assert_eq!((p.since(), p.tag()), (6, Some(tag_of(6).as_str())));
        assert!(!dir.join(format!("{}.roots", hex16(&stale))).exists());
        let srv = server.lock().await;
        assert!(srv.network_roots(&a).is_some() && srv.network_roots(&b).is_some());
        drop(srv);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_snapshot_page_the_controller_refuses_starts_the_snapshot_over() {
        // Security review: a 4xx while paging (a cursor the controller
        // will never take) starts over at once; other errors after
        // PAGE_RETRIES in a row.
        let dir = temp_dir("page-errors");
        let ctrl = key(1);
        let ca = key(2);
        let a = [0x0au8; 16];
        let e = entry(&a, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let refused = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec();
        let failing = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec();
        let mut answers = vec![
            http_ok(&signed_page(&ctrl, 5, 5, "", true, vec![e.clone()])),
            refused,
            http_ok(&signed_page(&ctrl, 5, 5, "", true, vec![e])),
        ];
        for _ in 0..PAGE_RETRIES {
            answers.push(failing.clone());
        }
        let (port, mut heads) = fake_ctrl(answers).await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert!(p.state.paging());
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("starting the snapshot over"), "{err}");
        heads.recv().await.unwrap();
        assert!(!p.state.paging());
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            "GET /v1/relays/roots?since=0 HTTP/1.1"
        );
        assert!(p.state.paging());
        for i in 1..=PAGE_RETRIES {
            let err = p.pull_once().await.unwrap_err();
            heads.recv().await.unwrap();
            assert_eq!(p.state.paging(), i < PAGE_RETRIES, "{i}: {err}");
        }
    }

    #[tokio::test]
    async fn a_page_of_another_snapshot_or_a_failing_page_restarts_the_snapshot() {
        // Review of #463: a later page must name this snapshot's first page
        // as its base; a page of another snapshot (same cursor) is refused
        // and the snapshot starts over at once. A page that fails
        // verification otherwise (here: signed by another key) counts
        // toward PAGE_RETRIES, like a failing fetch.
        let dir = temp_dir("page-other");
        let ctrl = key(1);
        let stranger = key(9);
        let ca = key(2);
        let (a, b) = ([0x0au8; 16], [0x0bu8; 16]);
        let e = |id: &[u8; 16]| entry(id, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let first = http_ok(&signed_page(&ctrl, 5, 5, "", true, vec![e(&a)]));
        let mut answers = vec![
            first.clone(),
            // Continues the snapshot whose first page was at rev 4.
            http_ok(&signed_page(&ctrl, 6, 4, &hex16(&a), false, vec![e(&b)])),
            first,
        ];
        for _ in 0..PAGE_RETRIES {
            answers.push(http_ok(&signed_page(
                &stranger,
                6,
                5,
                &hex16(&a),
                false,
                vec![e(&b)],
            )));
        }
        let (port, mut heads) = fake_ctrl(answers).await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("built on another revision"), "{err}");
        heads.recv().await.unwrap();
        assert!(!p.state.paging(), "started over at once");
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            "GET /v1/relays/roots?since=0 HTTP/1.1"
        );
        for i in 1..=PAGE_RETRIES {
            let err = p.pull_once().await.unwrap_err();
            heads.recv().await.unwrap();
            assert_eq!(p.state.paging(), i < PAGE_RETRIES, "{i}: {err}");
        }
        assert!(server.lock().await.network_roots(&b).is_none());
        assert_eq!(ctrl_pull::load_rev(&dir, RELAY), 0);
    }

    #[tokio::test]
    async fn a_delta_built_on_another_state_is_refused_and_resyncs() {
        // #457: a delta captured on another timeline (built on rev 5 with
        // another tag) changes nothing, and the relay asks for a full
        // snapshot next.
        let dir = temp_dir("base");
        let ctrl = key(1);
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 5, true, Vec::new())),
            http_ok(&signed_unchanged(&ctrl, 5, &"cd".repeat(16))),
            http_ok(&signed_manifest(&ctrl, 6, true, Vec::new())),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("built on another revision"), "{err}");
        heads.recv().await.unwrap();
        assert_eq!(ctrl_pull::load_saved(&dir, RELAY), (5, Some(tag_of(5))));
        assert_eq!(p.since(), 0, "a full snapshot next");
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            "GET /v1/relays/roots?since=0 HTTP/1.1"
        );
        assert_eq!(p.since(), 6);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unchanged_rev_is_not_saved_again() {
        let dir = temp_dir("samerev");
        let ctrl = key(1);
        let (port, _heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 6, true, Vec::new())),
            http_ok(&signed_unchanged(&ctrl, 6, &tag_of(6))),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        let rev_file = dir.join(ctrl_pull::REV_FILE);
        let ino = |p: &Path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(p).unwrap().ino()
        };
        let before = ino(&rev_file);
        p.pull_once().await.unwrap();
        assert_eq!(ino(&rev_file), before, "the rev file was rewritten");
        assert_eq!(p.since(), 6);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_whole_request_has_a_deadline() {
        // A controller that trickles its head forever, each byte well inside
        // the per-read timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_head_for_test(&mut s).await;
            loop {
                if s.write_all(b"X").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let dir = temp_dir("deadline");
        let server = new_server();
        let mut p = puller(port, &dir, &key(1), &server);
        p.request_deadline = Duration::from_millis(300);
        let started = Instant::now();
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("deadline"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(REQUEST_DEADLINE, Duration::from_secs(120));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cleartext_to_a_remote_controller_warns() {
        for quiet in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
            "https://ctrl.example",
        ] {
            assert!(
                cleartext_warning(&parse_ctrl_url(quiet).unwrap()).is_none(),
                "{quiet}"
            );
        }
        let w = cleartext_warning(&parse_ctrl_url("http://ctrl.example:8080").unwrap()).unwrap();
        assert!(w.contains("cleartext"), "{w}");
        assert!(cleartext_warning(&parse_ctrl_url("http://192.0.2.1").unwrap()).is_some());
    }

    #[tokio::test]
    async fn malformed_header_lines_are_refused() {
        async fn run(resp: &[u8]) -> Result<Vec<u8>, String> {
            let (mut client, mut server) = tokio::io::duplex(1 << 16);
            let resp = resp.to_vec();
            let srv = tokio::spawn(async move {
                let _ = read_head_for_test(&mut server).await;
                let _ = server.write_all(&resp).await;
            });
            let out = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n", READ_TIMEOUT).await;
            srv.await.unwrap();
            out
        }
        assert!(
            run(b"HTTP/1.1 200 OK\r\nX-Ok_1: a\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .is_ok()
        );
        for bad in [
            &b"HTTP/1.1 200 OK\r\n: empty\r\nContent-Length: 2\r\n\r\n{}"[..],
            b"HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nBad(name): x\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nX-A: a\r\n folded\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n\tX-A: a\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\n{}",
        ] {
            assert!(run(bad).await.is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[tokio::test]
    async fn first_request_after_start_is_a_full_snapshot() {
        let dir = temp_dir("first");
        let ctrl = key(1);
        // A previous run applied rev 5; this start still asks from 0.
        ctrl_pull::save_rev(&dir, RELAY, 5, None).unwrap();
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 7, true, Vec::new())),
            http_ok(&signed_unchanged(&ctrl, 7, &tag_of(7))),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        assert_eq!(p.since(), 0);
        p.pull_once().await.unwrap();
        let head = heads.recv().await.unwrap();
        assert_eq!(request_line(&head), "GET /v1/relays/roots?since=0 HTTP/1.1");
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        assert!(
            head.contains(&format!("Host: 127.0.0.1:{port}\r\n")),
            "{head}"
        );
        assert_eq!(p.since(), 7);
        assert_eq!(ctrl_pull::load_rev(&dir, RELAY), 7);
        // Afterwards it asks from the applied rev.
        p.pull_once().await.unwrap();
        let head = heads.recv().await.unwrap();
        assert_eq!(
            request_line(&head),
            format!("GET /v1/relays/roots?since=7&tag={} HTTP/1.1", tag_of(7))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rev_is_saved_only_after_apply() {
        let dir = temp_dir("rev");
        let ctrl = key(1);
        let ca = key(2);
        let net = [0x11u8; 16];
        let e = entry(&net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 3, true, vec![e.clone()])),
            http_ok(&signed_manifest(&ctrl, 4, true, vec![e.clone()])),
            http_ok(&signed_manifest(&ctrl, 4, true, vec![e])),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert_eq!((p.since(), ctrl_pull::load_rev(&dir, RELAY)), (3, 3));

        // The roots dir cannot take writes (`.pins` is a file): the apply
        // fails, the rev is not saved and the next request repeats `since`.
        let pins = dir.join(PINS_DIR);
        std::fs::rename(&pins, dir.join("pins.bak")).unwrap();
        std::fs::write(&pins, "not a dir").unwrap();
        assert!(p.pull_once().await.is_err());
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=3&tag={} HTTP/1.1", tag_of(3))
        );
        assert_eq!((p.since(), ctrl_pull::load_rev(&dir, RELAY)), (3, 3));

        std::fs::remove_file(&pins).unwrap();
        std::fs::rename(dir.join("pins.bak"), &pins).unwrap();
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=3&tag={} HTTP/1.1", tag_of(3))
        );
        assert_eq!((p.since(), ctrl_pull::load_rev(&dir, RELAY)), (4, 4));
        assert!(server.lock().await.network_roots(&net).is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_refused_network_is_reported_until_it_applies() {
        let dir = temp_dir("report-refused");
        let ctrl = key(1);
        let (a, b) = (key(2), key(3));
        let net = [0x21u8; 16];
        let good = entry(&net, &[signed_set(&a, 1, &[pk(&a)])]);
        // An earlier pull pinned the network to CA a.
        ctrl_pull::apply_manifest(
            &dir,
            &RelayManifest {
                relay_id: RELAY.into(),
                rev: 1,
                rev_tag: tag_of(1),
                base_rev: 0,
                base_tag: String::new(),
                full_snapshot: false,
                page_after: String::new(),
                more: false,
                upserts: vec![good.clone()],
                removals: Vec::new(),
            },
        )
        .unwrap();
        let conflict = entry(&net, &[signed_set(&b, 1, &[pk(&b)])]);
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 3, true, vec![conflict])),
            http_ok(&signed_manifest(&ctrl, 4, false, vec![good])),
            http_ok(&signed_unchanged(&ctrl, 4, &tag_of(4))),
        ])
        .await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            "GET /v1/relays/roots?since=0 HTTP/1.1"
        );
        // The refused network is reported with the rev that refused it.
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!(
                "GET /v1/relays/roots?since=3&tag={}&failed={} HTTP/1.1",
                tag_of(3),
                hex16(&net)
            )
        );
        assert!(server.lock().await.network_roots(&net).is_some());
        // Applied: no longer reported.
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=4&tag={} HTTP/1.1", tag_of(4))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_network_over_max_networks_is_reported_until_it_loads() {
        let dir = temp_dir("report-full");
        let ctrl = key(1);
        let (a, b) = (key(2), key(3));
        let (n1, n2) = ([0x31u8; 16], [0x32u8; 16]);
        let (e1, e2) = (
            entry(&n1, &[signed_set(&a, 1, &[pk(&a)])]),
            entry(&n2, &[signed_set(&b, 1, &[pk(&b)])]),
        );
        let (port, mut heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(&ctrl, 1, true, vec![e1, e2])),
            http_ok(&signed_manifest_with(
                &ctrl,
                2,
                false,
                Vec::new(),
                vec![hex16(&n1)],
            )),
            http_ok(&signed_unchanged(&ctrl, 2, &tag_of(2))),
        ])
        .await;
        let server = Arc::new(Mutex::new(
            RendezvousServer::new_multi_network(0, HashMap::new(), false).with_limits(
                yip_rendezvous::server::Limits {
                    max_networks: 1,
                    ..Default::default()
                },
            ),
        ));
        let mut p = puller(port, &dir, &ctrl, &server);
        p.pull_once().await.unwrap();
        heads.recv().await.unwrap();
        assert!(server.lock().await.network_roots(&n2).is_none());
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!(
                "GET /v1/relays/roots?since=1&tag={}&failed={} HTTP/1.1",
                tag_of(1),
                hex16(&n2)
            )
        );
        // n1's removal made room: n2 loads at once and is no longer reported.
        assert!(server.lock().await.network_roots(&n2).is_some());
        p.pull_once().await.unwrap();
        assert_eq!(
            request_line(&heads.recv().await.unwrap()),
            format!("GET /v1/relays/roots?since=2&tag={} HTTP/1.1", tag_of(2))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_refused_manifest_changes_nothing() {
        let dir = temp_dir("refused");
        let ctrl = key(1);
        let ca = key(2);
        let net = [0x12u8; 16];
        let e = entry(&net, &[signed_set(&ca, 1, &[pk(&ca)])]);
        // Signed by another key.
        let (port, _heads) =
            fake_ctrl(vec![http_ok(&signed_manifest(&key(9), 3, true, vec![e]))]).await;
        let server = new_server();
        let mut p = puller(port, &dir, &ctrl, &server);
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("signature"), "{err}");
        assert_eq!((p.since(), ctrl_pull::load_rev(&dir, RELAY)), (0, 0));
        assert!(server.lock().await.network_roots(&net).is_none());
        assert!(!dir.join(format!("{}.roots", hex16(&net))).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn loop_applies_a_manifest_served_by_a_fake_controller() {
        let dir = temp_dir("loop");
        let ctrl = key(1);
        let ca = key(2);
        let net = [0x13u8; 16];
        let gone = [0x14u8; 16];
        // A network from an earlier run that the snapshot no longer lists.
        let server = new_server();
        assert!(server.lock().await.set_network_roots(gone, vec![pk(&ca)]));
        std::fs::write(dir.join(format!("{}.roots", hex16(&gone))), "00\n").unwrap();
        // An orphan temp file from a crashed writer.
        let orphan = dir.join(".aa.roots.0123456789abcdef.tmp");
        std::fs::write(&orphan, "x").unwrap();
        let (port, _heads) = fake_ctrl(vec![http_ok(&signed_manifest(
            &ctrl,
            2,
            true,
            vec![entry(&net, &[signed_set(&ca, 1, &[pk(&ca)])])],
        ))])
        .await;
        let task = tokio::spawn(puller(port, &dir, &ctrl, &server).run());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            {
                let s = server.lock().await;
                // The puller saves the revision after it applies the
                // roots: wait for both, or a slow runner reads the old rev.
                if s.network_roots(&net).is_some() && ctrl_pull::load_rev(&dir, RELAY) == 2 {
                    assert_eq!(s.network_roots(&net), Some(&[pk(&ca)][..]));
                    assert!(s.network_roots(&gone).is_none());
                    break;
                }
            }
            assert!(Instant::now() < deadline, "the pull never applied");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        task.abort();
        assert!(dir.join(format!("{}.roots", hex16(&net))).exists());
        assert!(!orphan.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Ruling 5: the `--roots-dir` rescan reads the files the pull wrote,
    /// so after a pull applies a rotated set (a link signed only by the old
    /// key, loadable only through its pin) a rescan keeps it.
    #[tokio::test]
    async fn a_rescan_keeps_a_pulled_rotation() {
        let dir = temp_dir("rotate");
        let ctrl = key(1);
        let old = key(2);
        let new = key(3);
        let net = [0x15u8; 16];
        let v1 = signed_set(&old, 1, &[pk(&old)]);
        // v2 lists only the new key and is signed by the old one.
        let v2 = signed_set(&old, 2, &[pk(&new)]);
        let (port, _heads) = fake_ctrl(vec![
            http_ok(&signed_manifest(
                &ctrl,
                1,
                true,
                vec![entry(&net, std::slice::from_ref(&v1))],
            )),
            http_ok(&signed_manifest(
                &ctrl,
                2,
                true,
                vec![entry(&net, &[v1, v2])],
            )),
        ])
        .await;
        let server = new_server();
        let routes = new_routes();
        let gate = Arc::new(Mutex::new(()));
        let mut p = Puller::new(
            PullTarget {
                url: parse_ctrl_url(&format!("http://127.0.0.1:{port}")).unwrap(),
                relay_id: RELAY.into(),
                token: TOKEN.into(),
                ctrl_pub: pk(&ctrl),
                roots_dir: dir.clone(),
                connector: None,
            },
            Arc::clone(&server),
            Arc::clone(&routes),
            Arc::clone(&gate),
        );
        let mut rd = RootsDir::new(dir.as_path());
        rd.full_every = 1;
        let mut last_errors = Vec::new();

        p.pull_once().await.unwrap();
        rd = crate::rescan_once(rd, &server, &routes, &gate, &mut last_errors)
            .await
            .unwrap();
        assert_eq!(rd.applied().get(&net), Some(&vec![pk(&old)]));

        p.pull_once().await.unwrap();
        assert_eq!(
            server.lock().await.network_roots(&net),
            Some(&[pk(&new)][..])
        );
        rd = crate::rescan_once(rd, &server, &routes, &gate, &mut last_errors)
            .await
            .unwrap();
        assert_eq!(
            server.lock().await.network_roots(&net),
            Some(&[pk(&new)][..])
        );
        assert_eq!(rd.applied().get(&net), Some(&vec![pk(&new)]));
        assert!(last_errors.is_empty(), "{last_errors:?}");
        // And again, with nothing changed.
        rd = crate::rescan_once(rd, &server, &routes, &gate, &mut last_errors)
            .await
            .unwrap();
        assert_eq!(
            server.lock().await.network_roots(&net),
            Some(&[pk(&new)][..])
        );
        drop(rd);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A rescan waits for the gate a pull holds while it applies.
    #[tokio::test]
    async fn a_rescan_waits_for_the_gate() {
        let dir = temp_dir("gate");
        let server = new_server();
        let routes = new_routes();
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().await;
        let task = {
            let (server, routes, gate) =
                (Arc::clone(&server), Arc::clone(&routes), Arc::clone(&gate));
            let dir = dir.clone();
            tokio::spawn(async move {
                crate::rescan_once(RootsDir::new(dir), &server, &routes, &gate, &mut Vec::new())
                    .await
                    .is_some()
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished());
        drop(held);
        assert!(task.await.unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- https -----------------------------------------------------------

    /// Serves one HTTPS request with a certificate for `localhost`.
    async fn one_shot_tls(cert: &rcgen::CertifiedKey<rcgen::KeyPair>, body: String) -> u16 {
        use boring::ssl::{SslAcceptor, SslMethod};
        let x509 = boring::x509::X509::from_der(cert.cert.der()).unwrap();
        let pkey =
            boring::pkey::PKey::private_key_from_der(&cert.signing_key.serialize_der()).unwrap();
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_certificate(&x509).unwrap();
        b.set_private_key(&pkey).unwrap();
        let acceptor = b.build();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                return;
            };
            let _ = read_head_for_test(&mut tls).await;
            let _ = tls.write_all(&http_ok(&body)).await;
            let _ = tls.shutdown().await;
        });
        port
    }

    #[tokio::test]
    async fn https_verifies_the_controller_against_the_pinned_ca() {
        let dir = temp_dir("https");
        let ctrl = key(1);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        let connector = Arc::new(build_connector(Some(&ca)).unwrap());
        let server = new_server();
        let make = |port: u16| {
            Puller::new(
                PullTarget {
                    url: parse_ctrl_url(&format!("https://localhost:{port}")).unwrap(),
                    relay_id: RELAY.into(),
                    token: TOKEN.into(),
                    ctrl_pub: pk(&ctrl),
                    roots_dir: dir.clone(),
                    connector: Some(Arc::clone(&connector)),
                },
                Arc::clone(&server),
                new_routes(),
                Arc::new(Mutex::new(())),
            )
        };
        let port = one_shot_tls(&cert, signed_manifest(&ctrl, 1, true, Vec::new())).await;
        let mut p = make(port);
        p.pull_once().await.unwrap();
        assert_eq!(p.since(), 1);

        // A controller whose certificate the pinned CA did not sign.
        let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let port = one_shot_tls(&other, signed_manifest(&ctrl, 1, true, Vec::new())).await;
        let mut p = make(port);
        let err = p.pull_once().await.unwrap_err();
        assert!(err.to_lowercase().contains("certificate"), "{err}");

        // A certificate the pinned CA did sign, but for another host name
        // (#456): refused too.
        let elsewhere =
            rcgen::generate_simple_self_signed(vec!["ctrl.example".to_owned()]).unwrap();
        let ca2 = dir.join("ca2.pem");
        std::fs::write(&ca2, elsewhere.cert.pem()).unwrap();
        let pinned_elsewhere = Arc::new(build_connector(Some(&ca2)).unwrap());
        let port = one_shot_tls(&elsewhere, signed_manifest(&ctrl, 1, true, Vec::new())).await;
        let mut p = Puller::new(
            PullTarget {
                url: parse_ctrl_url(&format!("https://localhost:{port}")).unwrap(),
                relay_id: RELAY.into(),
                token: TOKEN.into(),
                ctrl_pub: pk(&ctrl),
                roots_dir: dir.to_path_buf(),
                connector: Some(pinned_elsewhere),
            },
            Arc::clone(&server),
            new_routes(),
            Arc::new(Mutex::new(())),
        );
        let err = p.pull_once().await.unwrap_err();
        assert!(err.contains("TLS handshake"), "{err}");
        assert_eq!(p.since(), 0, "nothing was applied");

        // A CA file without certificates is refused up front.
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        assert!(build_connector(Some(&empty)).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
