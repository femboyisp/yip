//! Connections to `yip-ctrl` (#370): URL parsing, TLS, and bounded reads.
//!
//! The control channel tells a node which peers to trust and which prefixes
//! to route, so it is authenticated: `https://` verifies the server against a
//! pinned CA (`control_ca=`) or the system trust store, and plain `http://`
//! is refused unless every address the host resolves to is loopback (a local
//! TLS terminator) or the operator opts in with `control_insecure=true`.

use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Longest status or header line, or chunk-size line, accepted from the controller.
pub const MAX_LINE_BYTES: usize = 8 * 1024;
/// Most header lines accepted in one controller response.
pub const MAX_HEADER_LINES: usize = 100;

/// CA bundles tried, in order, when `control_ca=` is not set.
const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// How a node reaches `yip-ctrl`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtrlOptions {
    /// PEM file of CA certificates to trust for `https://` (`control_ca=`).
    /// Without it, the system bundle (`SSL_CERT_FILE` or a standard path).
    pub ca_file: Option<PathBuf>,
    /// Allow plain `http://` to a host that is not loopback (`control_insecure=true`).
    pub insecure: bool,
    /// The node's UDP listen address. The controller records the address a
    /// request comes from as the node's endpoint, so connections try this
    /// family first: a node listening on `0.0.0.0` must not be advertised
    /// at the IPv6 address a dual-stack resolver happened to pick.
    pub listen: Option<SocketAddr>,
}

/// Orders `addrs` so those of `listen`'s family come first (stable); an
/// unspecified IPv6 listen address (`[::]`, usually dual-stack) keeps the
/// resolver's order.
pub fn order_for_listen(addrs: &mut [SocketAddr], listen: Option<SocketAddr>) {
    if let Some(want_v4) = listen_wants_v4(listen) {
        addrs.sort_by_key(|a| a.is_ipv4() != want_v4);
    }
}

/// `Some(true)` for an IPv4 listen address, `Some(false)` for a specific
/// IPv6 one, `None` when either family will do.
fn listen_wants_v4(listen: Option<SocketAddr>) -> Option<bool> {
    let ip = listen?.ip();
    match ip.to_canonical() {
        IpAddr::V4(_) => Some(true),
        IpAddr::V6(_) if !ip.is_unspecified() => Some(false),
        IpAddr::V6(_) => None,
    }
}

/// A warning when the controller was reached over the other family than
/// the node listens on: the address the controller observes then is not
/// one peers can reach.
pub fn family_mismatch_warning(listen: Option<SocketAddr>, used: SocketAddr) -> Option<String> {
    let want_v4 = listen_wants_v4(listen)?;
    (used.is_ipv4() != want_v4).then(|| {
        format!(
            "yipd: ctrl: reached the controller over {} ({used}) but listening on {}; \
             peers may get an unreachable endpoint - set control_endpoint= to the \
             address peers should use",
            if used.is_ipv4() { "IPv4" } else { "IPv6" },
            listen.map(|l| l.to_string()).unwrap_or_default(),
        )
    })
}

/// A parsed controller URL, ready to connect.
#[derive(Clone)]
pub struct CtrlEndpoint {
    /// Host name or address, without brackets (TLS server name, resolution).
    pub host: String,
    pub port: u16,
    /// `Host:` header value.
    pub host_header: String,
    /// Path prefix (`/api` for `https://ctrl.example/api`), signed with each request.
    pub base_path: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    insecure: bool,
    listen: Option<SocketAddr>,
    /// Set once the family-mismatch warning has been printed.
    warned_family: Arc<std::sync::atomic::AtomicBool>,
    /// The controller's addresses as last resolved, shared by clones.
    resolved: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

impl std::fmt::Debug for CtrlEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("base_path", &self.base_path)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

impl CtrlEndpoint {
    /// Whether this endpoint uses TLS.
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Opens a connection with `timeout` on connect, read and write.
    /// A handle to the controller's addresses as last resolved by this
    /// endpoint or a clone, before connecting: an exit route pins them
    /// outside the tunnel, so they must be known even if the attempt fails.
    pub fn resolved_handle(&self) -> Arc<std::sync::Mutex<Vec<SocketAddr>>> {
        Arc::clone(&self.resolved)
    }

    /// [`family_mismatch_warning`] for `used`, the first time only.
    fn family_warning_once(&self, used: SocketAddr) -> Option<String> {
        let w = family_mismatch_warning(self.listen, used)?;
        let first = !self
            .warned_family
            .swap(true, std::sync::atomic::Ordering::Relaxed);
        first.then_some(w)
    }

    pub fn connect(&self, timeout: Duration) -> Result<CtrlConn, String> {
        let mut addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {}: {e}", self.host))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("resolve {}: no addresses", self.host));
        }
        if self.tls.is_none() && !self.insecure {
            check_plaintext_allowed(&self.host, &addrs)?;
        }
        order_for_listen(&mut addrs, self.listen);
        self.resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone_from(&addrs);
        let mut last_err = None;
        let mut tcp = None;
        for a in &addrs {
            match TcpStream::connect_timeout(a, timeout) {
                Ok(s) => {
                    if let Some(w) = self.family_warning_once(*a) {
                        eprintln!("{w}");
                    }
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            format!(
                "connect {}:{}: {}",
                self.host,
                self.port,
                last_err.map(|e| e.to_string()).unwrap_or_default()
            )
        })?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(CtrlConn::Plain(tcp)),
            Some(cfg) => {
                let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                    .map_err(|e| format!("invalid TLS server name '{}': {e}", self.host))?;
                let conn = rustls::ClientConnection::new(Arc::clone(cfg), name)
                    .map_err(|e| format!("TLS setup: {e}"))?;
                Ok(CtrlConn::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
            }
        }
    }
}

/// Refuses plain HTTP unless every resolved address is loopback.
pub fn check_plaintext_allowed(host: &str, addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.iter().all(|a| a.ip().is_loopback()) {
        return Ok(());
    }
    Err(format!(
        "refusing plain http:// to {host}: the controller decides which peers and routes \
         this node trusts; use https:// (control_ca= to pin its CA), or set \
         control_insecure=true / --control-insecure to accept the risk"
    ))
}

/// An open connection to the controller.
pub enum CtrlConn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl CtrlConn {
    /// Changes the read timeout.
    pub fn set_read_timeout(&self, timeout: Duration) {
        let tcp = match self {
            CtrlConn::Plain(s) => s,
            CtrlConn::Tls(s) => s.get_ref(),
        };
        let _ = tcp.set_read_timeout(Some(timeout));
    }
}

impl Read for CtrlConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            CtrlConn::Plain(s) => s.read(buf),
            CtrlConn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for CtrlConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            CtrlConn::Plain(s) => s.write(buf),
            CtrlConn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            CtrlConn::Plain(s) => s.flush(),
            CtrlConn::Tls(s) => s.flush(),
        }
    }
}

/// Parses `https://host[:port][/prefix]`, `http://...` or bare `host:port`
/// (plain HTTP), building the TLS configuration for `https://`.
pub fn parse_ctrl_url(raw: &str, opts: &CtrlOptions) -> Result<CtrlEndpoint, String> {
    let trimmed = raw.trim();
    let (rest, tls) = if let Some(r) = trimmed.strip_prefix("https://") {
        (r, true)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (r, false)
    } else if trimmed.contains("://") {
        return Err(format!("unsupported control URL scheme in '{raw}'"));
    } else {
        (trimmed, false)
    };
    let rest = rest.trim_end_matches('/');
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(format!("invalid control URL '{raw}': missing host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "invalid control URL '{raw}': credentials are not supported"
        ));
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = split_host_port(authority, default_port)
        .ok_or_else(|| format!("invalid control URL '{raw}': bad host or port"))?;
    let tls_cfg = if tls {
        Some(Arc::new(client_config(opts.ca_file.as_deref())?))
    } else {
        None
    };
    Ok(CtrlEndpoint {
        host,
        port,
        host_header: authority.to_string(),
        base_path,
        tls: tls_cfg,
        insecure: opts.insecure,
        listen: opts.listen,
        warned_family: Default::default(),
        resolved: Default::default(),
    })
}

/// Splits `host`, `host:port`, `[v6]` or `[v6]:port`.
fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = match after {
            "" => default_port,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        // A bare IPv6 address without brackets is ambiguous; require brackets.
        Some((h, _)) if h.contains(':') => None,
        Some((h, p)) if !h.is_empty() => Some((h.to_string(), p.parse().ok()?)),
        Some(_) => None,
        None => Some((authority.to_string(), default_port)),
    }
}

/// TLS client configuration trusting `ca_file`, or the system bundle.
fn client_config(ca_file: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let path: PathBuf = match ca_file {
        Some(p) => p.to_path_buf(),
        None => system_ca_bundle().ok_or(
            "https:// needs CA certificates: set control_ca=<pem file> \
             (no system bundle found; SSL_CERT_FILE is also honoured)",
        )?,
    };
    let mut roots = rustls::RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(&path)
        .map_err(|e| format!("read CA file {}: {e}", path.display()))?;
    for c in certs {
        let c = c.map_err(|e| format!("parse CA file {}: {e}", path.display()))?;
        // Skip certificates rustls cannot use; at least one must load.
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(format!("no usable CA certificates in {}", path.display()));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn system_ca_bundle() -> Option<PathBuf> {
    first_bundle(std::env::var_os("SSL_CERT_FILE"), SYSTEM_CA_BUNDLES)
}

/// `SSL_CERT_FILE` if it names a file, else the first of `candidates` that
/// exists.
fn first_bundle(env: Option<std::ffi::OsString>, candidates: &[&str]) -> Option<PathBuf> {
    if let Some(p) = env.map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Reads one CRLF/LF-terminated line of at most [`MAX_LINE_BYTES`].
/// Returns `Ok(None)` at end of stream before any byte.
pub fn read_line_bounded<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read line: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > MAX_LINE_BYTES {
            return Err(format!("line longer than {MAX_LINE_BYTES} bytes"));
        }
        return Err("stream ended mid-line".into());
    }
    let s = String::from_utf8(buf).map_err(|_| "line is not UTF-8".to_string())?;
    Ok(Some(s.trim_end_matches(['\r', '\n']).to_string()))
}

/// A response's status code and headers (names lower-cased).
#[derive(Debug, Default)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl ResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Reads a status line and headers, bounded in line length and count.
pub fn read_response_head<R: BufRead>(reader: &mut R) -> Result<ResponseHead, String> {
    let status_line =
        read_line_bounded(reader)?.ok_or_else(|| "connection closed before status".to_string())?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("malformed HTTP status line: {status_line}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;
    let mut headers = Vec::new();
    loop {
        let line =
            read_line_bounded(reader)?.ok_or_else(|| "connection closed in headers".to_string())?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_LINES {
            return Err(format!("more than {MAX_HEADER_LINES} response headers"));
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok(ResponseHead { status, headers })
}

/// Test helpers shared with `ctrl_client`'s TLS tests.
#[cfg(test)]
pub(crate) mod test_support {
    /// PEM-encodes one DER certificate.
    pub fn pem(der: &[u8]) -> String {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let n = chunk.len();
            let v = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= n {
                    b64.push(B64[((v >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    b64.push('=');
                }
            }
        }
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    /// Writes `contents` to a fresh file in the temp directory.
    pub fn file(name: &str, contents: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "yipd-ctrl-conn-{}-{}-{name}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&p, contents).unwrap();
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain() -> CtrlOptions {
        CtrlOptions::default()
    }

    #[test]
    fn parses_hosts_ports_and_prefixes() {
        let ep = parse_ctrl_url("http://127.0.0.1:8080", &plain()).unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("127.0.0.1", 8080));
        assert_eq!(ep.base_path, "");
        assert!(!ep.is_tls());

        let ep = parse_ctrl_url("http://ctrl.example.com/api/", &plain()).unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("ctrl.example.com", 80));
        assert_eq!(ep.host_header, "ctrl.example.com");
        assert_eq!(ep.base_path, "/api");

        let ep = parse_ctrl_url("[::1]:9000", &plain()).unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("::1", 9000));
        assert_eq!(ep.host_header, "[::1]:9000");

        let ep = parse_ctrl_url("http://[fd00::1]", &plain()).unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("fd00::1", 80));
    }

    #[test]
    fn rejects_bad_urls() {
        for bad in [
            "http://",
            "ftp://x",
            "http://u:p@host",
            "http://host:notaport",
            "http://fd00::1:80",
            "http://[]:80",
            "http://:80",
            "http://[::1]x",
        ] {
            assert!(parse_ctrl_url(bad, &plain()).is_err(), "{bad}");
        }
    }

    #[test]
    fn https_uses_port_443_and_a_pinned_ca() {
        let cert = rcgen::generate_simple_self_signed(vec!["ca.test".into()]).unwrap();
        let ca = test_support::file("ca.pem", &test_support::pem(cert.cert.der()));
        let opts = CtrlOptions {
            ca_file: Some(ca.clone()),
            insecure: false,
            listen: None,
        };
        let ep = parse_ctrl_url("https://ctrl.example.com/v", &opts).unwrap();
        assert!(ep.is_tls());
        assert_eq!(ep.port, 443);
        assert_eq!(ep.base_path, "/v");
        let _ = std::fs::remove_file(ca);
    }

    #[test]
    fn https_refuses_a_ca_file_without_certificates() {
        let ca = test_support::file("empty.pem", "not a certificate\n");
        let opts = CtrlOptions {
            ca_file: Some(ca.clone()),
            insecure: false,
            listen: None,
        };
        let err = parse_ctrl_url("https://ctrl.example.com", &opts).unwrap_err();
        assert!(err.contains("no usable CA"), "{err}");
        let _ = std::fs::remove_file(ca);
    }

    #[test]
    fn plaintext_only_to_loopback() {
        let lo: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let lo6: SocketAddr = "[::1]:80".parse().unwrap();
        let pub4: SocketAddr = "203.0.113.5:80".parse().unwrap();
        assert!(check_plaintext_allowed("h", &[lo, lo6]).is_ok());
        assert!(check_plaintext_allowed("h", &[lo, pub4]).is_err());
        assert!(check_plaintext_allowed("h", &[pub4]).is_err());
    }

    #[test]
    fn connections_try_the_listen_family_first() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut a = vec![v6, v4];
        order_for_listen(&mut a, Some("0.0.0.0:443".parse().unwrap()));
        assert_eq!(a, vec![v4, v6]);
        order_for_listen(&mut a, Some("[2001:db8::9]:443".parse().unwrap()));
        assert_eq!(a, vec![v6, v4]);
        let mut b = vec![v4, v6];
        order_for_listen(&mut b, Some("[::]:443".parse().unwrap()));
        assert_eq!(b, vec![v4, v6], "dual-stack keeps the resolver's order");
        order_for_listen(&mut b, None);
        assert_eq!(b, vec![v4, v6]);
    }

    #[test]
    fn the_family_warning_is_given_once() {
        let opts = CtrlOptions {
            listen: Some("0.0.0.0:51820".parse().unwrap()),
            ..plain()
        };
        let ep = parse_ctrl_url("http://127.0.0.1:1", &opts).unwrap();
        let v4: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let v6: SocketAddr = "[::1]:1".parse().unwrap();
        assert_eq!(ep.family_warning_once(v4), None, "same family");
        assert!(ep.family_warning_once(v6).is_some());
        assert_eq!(ep.family_warning_once(v6), None, "already warned");
        assert_eq!(ep.clone().family_warning_once(v6), None, "clones share it");
    }

    #[test]
    fn reaching_the_controller_over_the_other_family_is_flagged() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let l4: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        let l6: SocketAddr = "[2001:db8::9]:51820".parse().unwrap();
        let w = family_mismatch_warning(Some(l4), v6).unwrap();
        assert!(
            w.contains("over IPv6") && w.contains("0.0.0.0:51820"),
            "{w}"
        );
        assert!(w.contains("control_endpoint="), "{w}");
        assert!(family_mismatch_warning(Some(l6), v4)
            .unwrap()
            .contains("over IPv4"));
        assert_eq!(family_mismatch_warning(Some(l4), v4), None);
        assert_eq!(family_mismatch_warning(Some(l6), v6), None);
        assert_eq!(
            family_mismatch_warning(Some("[::]:1".parse().unwrap()), v4),
            None
        );
        assert_eq!(family_mismatch_warning(None, v6), None);
        let mapped: SocketAddr = "[::ffff:192.0.2.9]:51820".parse().unwrap();
        assert_eq!(
            family_mismatch_warning(Some(mapped), v4),
            None,
            "a mapped listen is IPv4"
        );
    }

    #[test]
    fn lines_are_bounded_exactly() {
        let read = |b: &[u8]| read_line_bounded(&mut std::io::Cursor::new(b.to_vec()));
        assert_eq!(read(b"abc\r\nrest").unwrap().as_deref(), Some("abc"));
        assert_eq!(read(b"x\n").unwrap().as_deref(), Some("x"));
        assert_eq!(read(b"").unwrap(), None);
        let mut max = vec![b'a'; MAX_LINE_BYTES - 1];
        max.push(b'\n');
        assert_eq!(read(&max).unwrap().unwrap().len(), MAX_LINE_BYTES - 1);
        // Exactly the limit without a newline: the stream ended, not too long.
        let err = read(&vec![b'a'; MAX_LINE_BYTES]).unwrap_err();
        assert!(err.contains("mid-line"), "{err}");
        let err = read(&vec![b'a'; MAX_LINE_BYTES + 1]).unwrap_err();
        assert!(err.contains("longer than"), "{err}");
        assert_eq!(MAX_LINE_BYTES, 8_192);
    }

    #[test]
    fn the_ca_bundle_is_ssl_cert_file_or_the_first_that_exists() {
        let dir = std::env::temp_dir().join(format!("yipd-ca-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.pem");
        let b = dir.join("b.pem");
        std::fs::write(&b, b"x").unwrap();
        let (a_s, b_s) = (a.to_str().unwrap(), b.to_str().unwrap());
        assert_eq!(first_bundle(None, &[a_s, b_s]), Some(b.clone()));
        std::fs::write(&a, b"x").unwrap();
        assert_eq!(first_bundle(None, &[a_s, b_s]), Some(a.clone()));
        assert_eq!(
            first_bundle(Some(b.clone().into()), &[a_s]),
            Some(b.clone())
        );
        assert_eq!(
            first_bundle(Some(dir.join("missing").into()), &[a_s]),
            Some(a.clone()),
            "an SSL_CERT_FILE that does not exist is skipped"
        );
        assert_eq!(
            first_bundle(None, &[dir.join("none").to_str().unwrap()]),
            None
        );
        assert_eq!(
            system_ca_bundle(),
            first_bundle(std::env::var_os("SSL_CERT_FILE"), SYSTEM_CA_BUNDLES)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_endpoint_debugs_without_its_tls_config() {
        let ep = parse_ctrl_url("http://127.0.0.1:8080/ctl", &plain()).unwrap();
        assert_eq!(
            format!("{ep:?}"),
            r#"CtrlEndpoint { host: "127.0.0.1", port: 8080, base_path: "/ctl", tls: false }"#
        );
    }

    #[test]
    fn the_read_timeout_can_be_shortened() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let ep = parse_ctrl_url(&url, &plain()).unwrap();
        assert!(ep.resolved_handle().lock().unwrap().is_empty());
        let mut conn = ep.connect(Duration::from_secs(20)).unwrap();
        let _held = listener.accept().unwrap();
        assert_eq!(
            *ep.clone().resolved_handle().lock().unwrap(),
            vec![listener.local_addr().unwrap()],
            "the resolved addresses are recorded and shared with clones"
        );
        conn.set_read_timeout(Duration::from_millis(100));
        let t = std::time::Instant::now();
        let mut b = [0u8; 1];
        assert!(conn.read(&mut b).is_err(), "nothing was sent");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }

    #[test]
    fn connect_refuses_plaintext_to_a_public_address_unless_insecure() {
        let ep = parse_ctrl_url("http://192.0.2.1:9", &plain()).unwrap();
        let err = ep.connect(Duration::from_millis(50)).err().unwrap();
        assert!(err.contains("refusing plain http://"), "{err}");

        let insecure = CtrlOptions {
            ca_file: None,
            insecure: true,
            listen: None,
        };
        let ep = parse_ctrl_url("http://192.0.2.1:9", &insecure).unwrap();
        let err = ep.connect(Duration::from_millis(50)).err().unwrap();
        assert!(!err.contains("refusing"), "{err}");
    }

    #[test]
    fn lines_are_bounded() {
        let mut ok = io::Cursor::new(b"HTTP/1.1 200 OK\r\nrest".to_vec());
        assert_eq!(
            read_line_bounded(&mut ok).unwrap().as_deref(),
            Some("HTTP/1.1 200 OK")
        );
        assert!(read_line_bounded(&mut ok).is_err(), "unterminated line");

        let exact = format!("{}\n", "a".repeat(MAX_LINE_BYTES));
        let mut c = io::Cursor::new(exact.into_bytes());
        assert_eq!(
            read_line_bounded(&mut c).unwrap().unwrap().len(),
            MAX_LINE_BYTES
        );

        let long = format!("{}\n", "a".repeat(MAX_LINE_BYTES + 1));
        let mut c = io::Cursor::new(long.into_bytes());
        let err = read_line_bounded(&mut c).unwrap_err();
        assert!(err.contains("longer than"), "{err}");

        let mut empty = io::Cursor::new(Vec::new());
        assert_eq!(read_line_bounded(&mut empty).unwrap(), None);
    }

    #[test]
    fn response_heads_are_bounded() {
        let mut c = io::Cursor::new(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nX: y\r\n\r\nabc".to_vec(),
        );
        let head = read_response_head(&mut c).unwrap();
        assert_eq!(head.status, 404);
        assert_eq!(head.header("content-length"), Some("3"));
        assert_eq!(head.header("x"), Some("y"));

        let mut many = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..=MAX_HEADER_LINES {
            many.push_str(&format!("h{i}: v\r\n"));
        }
        many.push_str("\r\n");
        let err = read_response_head(&mut io::Cursor::new(many.into_bytes())).unwrap_err();
        assert!(err.contains("response headers"), "{err}");

        let mut at_cap = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..MAX_HEADER_LINES {
            at_cap.push_str(&format!("h{i}: v\r\n"));
        }
        at_cap.push_str("\r\n");
        assert!(read_response_head(&mut io::Cursor::new(at_cap.into_bytes())).is_ok());

        assert!(read_response_head(&mut io::Cursor::new(b"SSH-2.0\r\n\r\n".to_vec())).is_err());
    }
}
