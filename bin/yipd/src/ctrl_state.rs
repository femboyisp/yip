//! A node's `yip-ctrl` enrolment, kept on disk (#370).
//!
//! A node enrols once: the ticket is used, and the identity the controller
//! knows it by (mesh, node id, signing key, address lease, CA certificate)
//! is saved. Later starts read it back, so a restart is the same node, uses
//! no ticket, and runs (with the last network map) while the controller is
//! down.
//!
//! Files, all mode 0600, written atomically:
//! - `<state>`: [`CtrlIdentity`] as JSON;
//! - `<state>.cert`: the CA certificate in the `cert=` format, which
//!   certificate renewal keeps up to date;
//! - `<state>.netmap`: the controller's last network map ([`NetmapCache`]),
//!   as the signed frames it was built from (#464), sealed to the node's
//!   static key, mesh and node id ([`NetmapSeal`]).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yip_proto::ctrl::{
    CtrlDnsConfig, CtrlEnrollResponse, CtrlPeer, NetmapDelta, NetmapFrame, RelayEndpoint,
};

use crate::config::{hex_encode, hex_to_32, hex_to_64, Config};
use crate::ctrl_client::{CtrlOptions, EnrollParams};
use crate::ctrl_verify::{follows, NetmapTrust, Refusal};

const STATE_VERSION: u32 = 1;

/// A private key in hex, wiped when dropped (#478).
pub type SecretHex = zeroize::Zeroizing<String>;

/// Shown by `Debug` in place of a private key.
const REDACTED: &str = "<redacted>";

/// What the controller knows this node by.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlIdentity {
    pub version: u32,
    pub control_url: String,
    pub mesh_id: String,
    pub node_id: String,
    /// The node's X25519 public key (hex).
    pub local_public: String,
    /// The X25519 private key (hex), only for keys `yipd --control` made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_private: Option<SecretHex>,
    /// Independent 64-byte ML-KEM static seed (128 hex chars), for keys `yipd --control` made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pq_seed: Option<SecretHex>,
    /// The ML-KEM key the controller was given (hex) and hands to peers.
    /// Absent from enrolments made before this was saved: that key came from
    /// `local_private`, unless `local_pq_seed` is saved too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public: Option<String>,
    /// The Ed25519 key requests to the controller are signed with (hex).
    pub sign_private: SecretHex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_addr: Option<String>,
    /// The controller's network map key (hex, #464), pinned at enrolment
    /// or by `control_public=`. Absent from enrolments made before #464.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctrl_public: Option<String>,
    /// The key the controller rotated away from (hex), when `ctrl_public`
    /// came from a signed rotation: a `control_public=` still naming it is
    /// stale and does not undo the rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctrl_rotated_from: Option<String>,
}

impl std::fmt::Debug for CtrlIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlIdentity")
            .field("version", &self.version)
            .field("control_url", &self.control_url)
            .field("mesh_id", &self.mesh_id)
            .field("node_id", &self.node_id)
            .field("local_public", &self.local_public)
            .field(
                "local_private",
                &self.local_private.as_ref().map(|_| REDACTED),
            )
            .field(
                "local_pq_seed",
                &self.local_pq_seed.as_ref().map(|_| REDACTED),
            )
            .field("sign_private", &REDACTED)
            .field("ipv4", &self.ipv4)
            .field("ca_addr", &self.ca_addr)
            .field("ctrl_public", &self.ctrl_public)
            .field("ctrl_rotated_from", &self.ctrl_rotated_from)
            .finish()
    }
}

/// Where a node keeps its enrolment: `control_state=`, else beside the
/// config file (`<config>.ctrl`).
pub fn state_path(config: &Config) -> io::Result<PathBuf> {
    if let Some(p) = &config.control_state {
        return Ok(p.clone());
    }
    match &config.config_path {
        Some(c) => Ok(with_suffix(c, ".ctrl")),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control_url needs control_state=<path> to keep the enrolment",
        )),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// The certificate file beside `state`.
pub fn cert_path(state: &Path) -> PathBuf {
    with_suffix(state, ".cert")
}

/// The network map cache beside `state`.
pub fn netmap_path(state: &Path) -> PathBuf {
    with_suffix(state, ".netmap")
}

/// The controller's and the relays' addresses, beside `state` (#573).
pub fn addrs_path(state: &Path) -> PathBuf {
    with_suffix(state, ".addrs")
}

/// Keys of an enrolment in progress, beside `state`.
pub fn pending_path(state: &Path) -> PathBuf {
    with_suffix(state, ".pending")
}

/// The keys a node presents while it enrols, saved before any request so a
/// retry after a failure (CA unreachable, no `ca_public`, unwritable state)
/// is the same node: the controller answers it idempotently instead of
/// refusing a new signing key or spending another ticket use.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingEnrolment {
    pub control_url: String,
    pub local_public: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_private: Option<SecretHex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pq_seed: Option<SecretHex>,
    pub sign_private: SecretHex,
}

impl std::fmt::Debug for PendingEnrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingEnrolment")
            .field("control_url", &self.control_url)
            .field("local_public", &self.local_public)
            .field(
                "local_private",
                &self.local_private.as_ref().map(|_| REDACTED),
            )
            .field(
                "local_pq_seed",
                &self.local_pq_seed.as_ref().map(|_| REDACTED),
            )
            .field("sign_private", &REDACTED)
            .finish()
    }
}

/// Reads the pending enrolment, `None` if there is none.
pub fn load_pending(state: &Path) -> io::Result<Option<PendingEnrolment>> {
    match std::fs::read(pending_path(state)).map(zeroize::Zeroizing::new) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads the saved identity, `None` if there is none.
pub fn load_identity(path: &Path) -> io::Result<Option<CtrlIdentity>> {
    // Read into a buffer wiped when dropped: it holds the private keys.
    let text = match std::fs::read(path) {
        Ok(t) => zeroize::Zeroizing::new(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let id: CtrlIdentity = serde_json::from_slice(&text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {e}", path.display()),
        )
    })?;
    if id.version != STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: state version {} is not {STATE_VERSION}",
                path.display(),
                id.version
            ),
        ));
    }
    Ok(Some(id))
}

/// Saves the identity (mode 0600, atomically), creating its directory.
pub fn save_identity(path: &Path, id: &CtrlIdentity) -> io::Result<()> {
    ensure_parent(path)?;
    crate::peer_manager::write_private_atomic(path, &identity_json(id)?)
}

/// The identity's JSON, in a buffer wiped when dropped: it holds the
/// private keys (#478, as #469 for the saved map).
fn identity_json(id: &CtrlIdentity) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    to_json_wiped(id)
}

/// The pending enrolment's JSON, the same way: it holds the private keys.
fn pending_json(pend: &PendingEnrolment) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    to_json_wiped(pend)
}

/// Creates `path`'s missing parent directories, each `0700` whatever the
/// umask (a umask like `0177` would otherwise leave them unsearchable).
fn ensure_parent(path: &Path) -> io::Result<()> {
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|d| !d.exists())
        .filter(|d| !d.as_os_str().is_empty())
        .collect();
    for d in missing.into_iter().rev() {
        match std::fs::create_dir(d) {
            Ok(()) => private_dir(d)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Sets `dir` to `0700`.
fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// A fresh, empty, private test directory unique to this process and `tag`.
#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yipd-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    private_dir(&d).unwrap();
    d
}

/// The enrolment call; [`crate::ctrl_client::enroll_with_controller`] in the daemon.
pub type EnrollFn<'a> =
    &'a dyn Fn(
        &EnrollParams<'_>,
    ) -> Result<(CtrlEnrollResponse, Option<yip_membership::Cert>), String>;

/// Readies `config` for controller sync: reads the saved enrolment, or, if
/// there is none, enrols once with `control_ticket` and saves it. Does
/// nothing without `control_url`. `save_private` keeps the X25519 private
/// key in the state (keys `yipd --control` made, with no config file).
pub fn prepare(
    config: &mut Config,
    name: Option<String>,
    save_private: bool,
    enroll: EnrollFn<'_>,
) -> io::Result<()> {
    let Some(url) = config.control_url.clone() else {
        return Ok(());
    };
    let path = state_path(config)?;
    let local_public = hex_encode(&config.local_public);

    if let Some(id) = load_identity(&path)? {
        check_saved(&id, &url, &local_public, &path)?;
        if let Some(note) = other_pq_key_note(&id, config, &path) {
            eprintln!("yipd: warning: {note}");
        }
        return apply_identity(config, &id, &path);
    }

    let ticket = config.control_ticket.clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "no saved enrolment at {} and no control_ticket to enrol with",
                path.display()
            ),
        )
    })?;
    // A pre-generated signing key (member_sign_private) is what a yip-ca
    // bootstrap token attached to the ticket is bound to. Otherwise reuse the
    // key of an earlier attempt, or make one.
    let pending = load_pending(&path)?.filter(|p| {
        p.control_url.trim_end_matches('/') == url.trim_end_matches('/')
            && p.local_public == local_public
    });
    let sign_priv = match config.member_sign_private.or(config.control_sign_private) {
        Some(k) => k,
        None => match &pending {
            Some(p) => hex_to_32(&p.sign_private)?,
            None => {
                let mut k = [0u8; 32];
                getrandom::fill(&mut k).map_err(|e| io::Error::other(format!("os rng: {e}")))?;
                k
            }
        },
    };
    // Saving first also proves the state directory is writable before the
    // ticket is spent.
    let pend = PendingEnrolment {
        control_url: url.clone(),
        local_public: local_public.clone(),
        local_private: save_private.then(|| hex_encode(&config.local_private).into()),
        local_pq_seed: save_private
            .then(|| config.local_pq_seed.map(|s| hex_encode(&s).into()))
            .flatten(),
        sign_private: hex_encode(&sign_priv).into(),
    };
    ensure_parent(&path)?;
    crate::peer_manager::write_private_atomic(&pending_path(&path), &pending_json(&pend)?)?;
    let sign_key = ed25519_dalek::SigningKey::from_bytes(&sign_priv);
    let (pq_ek, _) = config.local_pq_keypair(config.kem);
    let opts = CtrlOptions {
        ca_file: config.control_ca.clone(),
        insecure: config.control_insecure,
        listen: Some(config.listen),
    };
    let (enrolled, cert) = enroll(&EnrollParams {
        control_url: &url,
        opts: &opts,
        ticket: &ticket,
        public_key: config.local_public,
        sign_key: &sign_key,
        pq_public_key: Some(pq_ek.as_bytes()),
        endpoint: config.control_endpoint.clone(),
        listen_port: Some(config.listen.port()),
        name,
        pinned_ca: &config.ca_public,
    })
    .map_err(io::Error::other)?;

    if config.node_ipv4.is_none() {
        if let Some(ip4) = &enrolled.ipv4 {
            check_lease(ip4)?;
        }
    }
    let pin = enrolment_pin(config, enrolled.netmap_pubkey.as_deref()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{e}. The ticket may be used, but this node's keys are kept in {}: a retry \
                 with the same ticket enrols as this same node",
                pending_path(&path).display()
            ),
        )
    })?;
    ensure_parent(&path)?;
    if let Some(c) = &cert {
        crate::peer_manager::save_cert(&cert_path(&path), c)?;
    }
    let id = CtrlIdentity {
        version: STATE_VERSION,
        control_url: url,
        mesh_id: enrolled.mesh_id,
        node_id: enrolled.node_id,
        local_public,
        local_private: save_private.then(|| hex_encode(&config.local_private).into()),
        local_pq_seed: save_private
            .then(|| config.local_pq_seed.map(|s| hex_encode(&s).into()))
            .flatten(),
        pq_public: Some(hex_encode(pq_ek.as_bytes())),
        sign_private: hex_encode(&sign_priv).into(),
        ipv4: enrolled.ipv4,
        ca_addr: enrolled.ca_addr,
        ctrl_public: pin.map(|k| hex_encode(&k)),
        ctrl_rotated_from: None,
    };
    save_identity(&path, &id)?;
    let _ = std::fs::remove_file(pending_path(&path));
    eprintln!(
        "yipd: enrolled with the controller as node {} in mesh {}; saved to {}",
        id.node_id,
        id.mesh_id,
        path.display()
    );
    apply_identity(config, &id, &path)
}

/// The controller key to pin from an enrolment response (#464): the one it
/// offers, which must be `control_public=` if that is set. A controller
/// that offers none (older than #464) is refused unless
/// `control_allow_unsigned_map=true`: enrolment is the one moment a key can
/// be pinned, and a node without one never verifies its map.
fn enrolment_pin(config: &Config, offered: Option<&str>) -> io::Result<Option<[u8; 32]>> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let offered = offered.map(hex_to_32).transpose().map_err(|e| {
        invalid(format!(
            "the controller's network map key is malformed: {e}"
        ))
    })?;
    match (config.control_public, offered) {
        (Some(want), Some(got)) if want != got => Err(invalid(format!(
            "the controller's network map key {} is not control_public={}; refusing to enrol",
            hex_encode(&got),
            hex_encode(&want)
        ))),
        (Some(_), None) => Err(invalid(
            "control_public= is set, but the controller does not sign its network map; \
             upgrade yip-ctrl"
                .into(),
        )),
        (_, Some(got)) => Ok(Some(got)),
        (None, None) if config.control_require_signed_map => Err(invalid(
            "the controller does not sign its network map, and \
             control_require_signed_map=true: upgrade yip-ctrl"
                .into(),
        )),
        (None, None) if config.control_allow_unsigned_map => {
            eprintln!(
                "yipd: warning: the controller does not sign its network map; enrolling \
                 without verifying it (control_allow_unsigned_map=true)"
            );
            Ok(None)
        }
        (None, None) => Err(invalid(
            "the controller does not sign its network map (yip-ctrl is older than this \
             yipd): upgrade it, or set control_allow_unsigned_map=true to enrol without \
             verifying the map"
                .into(),
        )),
    }
}

/// Refuses a saved enrolment made with another controller or for another key.
fn check_saved(id: &CtrlIdentity, url: &str, local_public: &str, path: &Path) -> io::Result<()> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    if id.control_url.trim_end_matches('/') != url.trim_end_matches('/') {
        return Err(invalid(format!(
            "{} is an enrolment with {}, not {url}; remove it to enrol again",
            path.display(),
            id.control_url
        )));
    }
    if id.local_public != local_public {
        return Err(invalid(format!(
            "{} is an enrolment for another key; remove it to enrol again",
            path.display()
        )));
    }
    Ok(())
}

/// What to say at start if the controller hands peers another ML-KEM key.
fn other_pq_key_note(id: &CtrlIdentity, config: &Config, path: &Path) -> Option<String> {
    (!enrolled_with_this_pq_key(id, config)).then(|| {
        format!(
            "the controller has another ML-KEM key for this node than the one it runs with \
             (local_pq_seed= and kem=): peers cannot start a session with it. To enrol again as \
             the same node with this key, set member_sign_private= to the sign_private in {0} \
             and control_public= to its ctrl_public, move {0} away and restart with a new \
             control_ticket=",
            path.display()
        )
    })
}

/// Whether the ML-KEM key `id` was enrolled with is the one `config` runs with.
fn enrolled_with_this_pq_key(id: &CtrlIdentity, config: &Config) -> bool {
    let own = config.local_pq_keypair(config.kem).0;
    match &id.pq_public {
        Some(enrolled) => *enrolled == hex_encode(own.as_bytes()),
        None => {
            let from_private = yip_crypto::derive_pq_keypair(&config.local_private, config.kem).0;
            from_private.as_bytes() == own.as_bytes()
        }
    }
}

/// What [`prepare`] does to a config read again (`reload`): applies the
/// saved enrolment, so the certificate file and CA address come out as at
/// startup. Never enrols; a node with no saved enrolment is left as parsed.
pub fn reapply(config: &mut Config) -> io::Result<()> {
    let Some(url) = config.control_url.clone() else {
        return Ok(());
    };
    let path = state_path(config)?;
    match load_identity(&path)? {
        Some(id) => {
            check_saved(&id, &url, &hex_encode(&config.local_public), &path)?;
            apply_identity(config, &id, &path)
        }
        None => Ok(()),
    }
}

/// Checks the IPv4 lease (`ip/prefix`) the controller assigned. Its prefix
/// becomes the mesh pool, which bounds the routes this node accepts and is
/// put on the interface, so it must lie inside a private range (10/8,
/// 172.16/12, 192.168/16, 100.64/10): a controller compromised before this
/// node enrolled cannot hand out `128.0.0.5/1` to widen it.
pub fn check_lease(lease: &str) -> io::Result<(std::net::Ipv4Addr, u8)> {
    use crate::ctrl_policy::v4_covers;
    let (ip, prefix) = crate::config::parse_ipv4_cidr(lease)?;
    const PRIVATE: [((u8, u8, u8, u8), u8); 4] = [
        ((10, 0, 0, 0), 8),
        ((172, 16, 0, 0), 12),
        ((192, 168, 0, 0), 16),
        ((100, 64, 0, 0), 10),
    ];
    let inside = PRIVATE.iter().any(|&((a, b, c, d), p)| {
        v4_covers((std::net::Ipv4Addr::new(a, b, c, d), p), (ip, prefix))
    });
    if !inside {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the controller assigned {lease}, which is not inside a private range \
                 (10/8, 172.16/12, 192.168/16, 100.64/10); refusing it"
            ),
        ));
    }
    Ok((ip, prefix))
}

/// Fills `config` from a saved enrolment.
///
/// The controller key (#464): `control_public=` pins it, and is saved if
/// the enrolment holds another key or none (an enrolment from before #464,
/// or one that missed a key rotation); otherwise the saved one is used.
pub fn apply_identity(config: &mut Config, id: &CtrlIdentity, state: &Path) -> io::Result<()> {
    let sign_priv = hex_to_32(&id.sign_private)?;
    let saved = id.ctrl_public.as_deref().map(hex_to_32).transpose()?;
    match config.control_public {
        Some(set) if saved.is_some() && id.ctrl_rotated_from == Some(hex_encode(&set)) => {
            // The configured key handed over to the saved one: keep that.
            let now = saved.map(|k| hex_encode(&k)).unwrap_or_default();
            eprintln!(
                "yipd: warning: control_public={} is the key the controller rotated away from; \
                 keeping the rotated key {now}. Confirm it is the key yip-ctrl serve prints \
                 (`netmap signing key: <hex>`). If it is not, the old key may be compromised: \
                 set control_public= to the controller's current key",
                hex_encode(&set)
            );
            config.control_public = saved;
        }
        Some(set) if saved != Some(set) => {
            eprintln!(
                "yipd: pinning the controller's network map key {} from control_public={}",
                hex_encode(&set),
                saved
                    .map(|k| format!(" (replacing {})", hex_encode(&k)))
                    .unwrap_or_default()
            );
            let mut pinned = id.clone();
            pinned.ctrl_public = Some(hex_encode(&set));
            pinned.ctrl_rotated_from = None;
            save_identity(state, &pinned)?;
        }
        Some(_) => {}
        None => config.control_public = saved,
    }
    if config.node_ipv4.is_none() {
        if let Some(ip4) = &id.ipv4 {
            config.node_ipv4 = Some(check_lease(ip4)?);
        }
    }
    let cert_file = cert_path(state);
    if config.cert.is_none() && cert_file.exists() {
        let cert = crate::config::load_cert_path(&cert_file)?;
        config.network_id = Some(cert.network_id);
        config.cert = Some(cert);
        config.cert_path = Some(cert_file);
        config.member_sign_private = Some(sign_priv);
        if config.threshold_ca_server.is_none() {
            config.threshold_ca_server = id
                .ca_addr
                .as_deref()
                .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
        }
    }
    config.control_state = Some(state.to_path_buf());
    config.control_mesh_id = Some(id.mesh_id.clone());
    config.control_node_id = Some(id.node_id.clone());
    config.control_sign_private = Some(sign_priv);
    Ok(())
}

/// `yipd --control <url> [options]`: a node run from the controller alone,
/// with no config file.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CliControl {
    pub url: String,
    pub ticket: Option<String>,
    pub device: String,
    pub listen: String,
    pub name: Option<String>,
    /// Default `/etc/yip/<device>.ctrl`.
    pub state: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    pub insecure: bool,
    /// CA keys (hex) to pin for a CA-backed mesh.
    pub ca_public: Vec<String>,
    /// The controller's network map key (hex) to pin (#464).
    pub control_public: Option<String>,
    /// Enrol with a controller that does not sign its map.
    pub allow_unsigned_map: bool,
    /// Refuse a map that is not verified, with no key pinned too.
    pub require_signed_map: bool,
    pub endpoint: Option<String>,
    pub allow_exit: bool,
    /// `control_accept_routes=` (comma-separated CIDRs).
    pub accept_routes: Option<String>,
    /// `control_accept_split_dns=` (comma-separated domains).
    pub accept_split_dns: Option<String>,
    /// `control_max_offline=` (seconds, 0 for no limit).
    pub max_offline: Option<String>,
    /// Configure host OS DNS automatically (`--accept-dns` -> `dns_mode=auto`).
    pub accept_dns: bool,
}

impl std::fmt::Debug for CliControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliControl")
            .field("url", &self.url)
            .field("ticket", &self.ticket.as_ref().map(|_| REDACTED))
            .field("device", &self.device)
            .field("listen", &self.listen)
            .field("name", &self.name)
            .field("state", &self.state)
            .field("ca_file", &self.ca_file)
            .field("insecure", &self.insecure)
            .field("ca_public", &self.ca_public)
            .field("control_public", &self.control_public)
            .field("allow_unsigned_map", &self.allow_unsigned_map)
            .field("require_signed_map", &self.require_signed_map)
            .field("endpoint", &self.endpoint)
            .field("allow_exit", &self.allow_exit)
            .field("accept_routes", &self.accept_routes)
            .field("accept_split_dns", &self.accept_split_dns)
            .field("max_offline", &self.max_offline)
            .field("accept_dns", &self.accept_dns)
            .finish()
    }
}

/// Parses the options after `yipd --control <url>`.
pub fn parse_cli_control(
    url: String,
    args: &mut dyn Iterator<Item = String>,
) -> io::Result<CliControl> {
    let mut cli = CliControl {
        url,
        device: "yip0".into(),
        listen: "0.0.0.0:443".into(),
        ..CliControl::default()
    };
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("{flag} needs a value"))
            })
        };
        match flag.as_str() {
            "--ticket" => cli.ticket = Some(value()?),
            "--device" => cli.device = value()?,
            "--listen" => cli.listen = value()?,
            "--name" => cli.name = Some(value()?),
            "--state" => cli.state = Some(PathBuf::from(value()?)),
            "--control-ca" => cli.ca_file = Some(PathBuf::from(value()?)),
            "--ca-public" => cli.ca_public.push(value()?),
            "--control-public" => cli.control_public = Some(value()?),
            "--control-allow-unsigned-map" => cli.allow_unsigned_map = true,
            "--control-require-signed-map" => cli.require_signed_map = true,
            "--endpoint" => cli.endpoint = Some(value()?),
            "--control-insecure" => cli.insecure = true,
            "--allow-exit" => cli.allow_exit = true,
            "--accept-routes" => cli.accept_routes = Some(value()?),
            "--accept-split-dns" => cli.accept_split_dns = Some(value()?),
            "--control-max-offline" => cli.max_offline = Some(value()?),
            "--accept-dns" => cli.accept_dns = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown option '{other}' for --control"),
                ))
            }
        }
    }
    Ok(cli)
}

/// `key=value` lines as config text, in one buffer of exactly their size,
/// wiped when dropped: one of them is the private key (#478).
fn config_text(lines: &[(&str, &str)]) -> zeroize::Zeroizing<String> {
    let len = lines.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
    let mut text = zeroize::Zeroizing::new(String::with_capacity(len));
    for (k, v) in lines {
        for part in [k, "=", v, "\n"] {
            text.push_str(part);
        }
    }
    text
}

/// Resolved `(local_private, local_public, local_pq_seed)` for `yipd --control`.
type CliKeyMaterial = ([u8; 32], [u8; 32], Option<zeroize::Zeroizing<[u8; 64]>>);

/// Loads the saved or pending CLI key material for `state`, or generates a
/// fresh X25519 keypair + independent ML-KEM seed while keeping the PQ seed
/// inside `Zeroizing`.
fn resolve_cli_keys(state: &Path, control_url: &str) -> io::Result<CliKeyMaterial> {
    match load_identity(state)? {
        Some(id) => {
            let hex = id.local_private.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} belongs to a node with a config file; run that config instead",
                        state.display()
                    ),
                )
            })?;
            let pq_seed = id
                .local_pq_seed
                .as_deref()
                .map(|s| hex_to_64(s))
                .transpose()?;
            Ok((hex_to_32(&hex)?, hex_to_32(&id.local_public)?, pq_seed))
        }
        None => match load_pending(state)?
            .filter(|p| p.control_url.trim_end_matches('/') == control_url.trim_end_matches('/'))
            .and_then(|p| Some((p.local_private?, p.local_public, p.local_pq_seed)))
        {
            // An earlier attempt failed after it was sent: be that node again.
            Some((private, public, pq_seed_hex)) => {
                let pq_seed = pq_seed_hex.as_deref().map(|s| hex_to_64(s)).transpose()?;
                Ok((hex_to_32(&private)?, hex_to_32(&public)?, pq_seed))
            }
            None => {
                let kp = yip_crypto::generate_keypair();
                let seed = yip_crypto::generate_pq_seed();
                Ok((kp.private, kp.public, Some(seed)))
            }
        },
    }
}

/// Builds the daemon config for `yipd --control`: the saved key and
/// enrolment if there are any, else a new key and one enrolment.
pub fn cli_config(cli: &CliControl, enroll: EnrollFn<'_>) -> io::Result<Config> {
    let state = cli
        .state
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("/etc/yip/{}.ctrl", cli.device)));
    let (private, public, pq_seed) = resolve_cli_keys(&state, &cli.url)?;
    let (private, public): (SecretHex, _) = (hex_encode(&private).into(), hex_encode(&public));
    let pq_seed_hex: Option<SecretHex> = pq_seed.as_ref().map(|s| hex_encode(s.as_slice()).into());
    let ca_file = cli.ca_file.as_ref().map(|ca| ca.display().to_string());
    let mut lines = vec![
        ("device", cli.device.as_str()),
        ("listen", &cli.listen),
        ("local_private", &private),
        ("local_public", &public),
        ("control_url", &cli.url),
    ];
    if let Some(s) = pq_seed_hex.as_deref() {
        lines.push(("local_pq_seed", s));
    }
    if let Some(t) = &cli.ticket {
        lines.push(("control_ticket", t));
    }
    if let Some(ca) = &ca_file {
        lines.push(("control_ca", ca));
    }
    if let Some(ep) = &cli.endpoint {
        lines.push(("control_endpoint", ep));
    }
    for k in &cli.ca_public {
        lines.push(("ca_public", k));
    }
    if cli.insecure {
        lines.push(("control_insecure", "true"));
    }
    if let Some(k) = &cli.control_public {
        lines.push(("control_public", k));
    }
    if cli.allow_unsigned_map {
        lines.push(("control_allow_unsigned_map", "true"));
    }
    if cli.require_signed_map {
        lines.push(("control_require_signed_map", "true"));
    }
    if cli.allow_exit {
        lines.push(("control_allow_exit", "true"));
    }
    if let Some(r) = &cli.accept_routes {
        lines.push(("control_accept_routes", r));
    }
    if let Some(d) = &cli.accept_split_dns {
        lines.push(("control_accept_split_dns", d));
    }
    if let Some(s) = &cli.max_offline {
        lines.push(("control_max_offline", s));
    }
    let mut config = Config::parse(&config_text(&lines))?;
    if cli.accept_dns {
        config.set_accept_dns()?;
    }
    config.control_state = Some(state);
    prepare(&mut config, cli.name.clone(), true, enroll)?;
    Ok(config)
}

/// One frame as received from the controller and verified, with the nonce
/// of the stream it came on (#464).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFrame {
    pub nonce: String,
    pub frame: NetmapFrame,
}

/// Most frames kept, the last snapshot included. Past it (or past
/// [`MAX_LOG_BYTES`]), the sync client asks for a fresh snapshot
/// (`since=0`), which starts the log again.
pub const MAX_LOG_FRAMES: usize = 1024;

/// Most JSON bytes of frames kept, the last snapshot included (see
/// [`MAX_LOG_FRAMES`]).
pub const MAX_LOG_BYTES: usize = 32 << 20;

/// What a saved map holds (#464): the frames, so they are verified again
/// when loaded, and the node's own view of the relay list: the list in use
/// (`relays`: a refused list is kept in its frame, as signed, but never
/// used) and its resolution. Both are the node's own data, under the seal
/// like the frames, and each is used only if the frames vouch for it (see
/// [`NetmapCache::read`]). The resolution is saved only if it is `relays`'
/// own (not the last list's, kept in use while a new one waits for DNS).
#[derive(Serialize)]
struct NetmapLogOut<'a> {
    frames: &'a [CachedFrame],
    #[serde(skip_serializing_if = "Option::is_none")]
    relays: &'a Option<Vec<RelayEndpoint>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_addrs: Option<&'a Vec<RelayEndpoint>>,
}

#[derive(Deserialize)]
struct NetmapLogIn {
    frames: Vec<CachedFrame>,
    #[serde(default)]
    relays: Option<Vec<RelayEndpoint>>,
    #[serde(default)]
    relay_addrs: Option<Vec<RelayEndpoint>>,
}

/// A map saved before #464: merged, so it cannot be verified.
#[derive(Deserialize)]
#[expect(dead_code, reason = "only recognised, never used")]
struct LegacyMap {
    rev: u64,
    peers: BTreeMap<String, CtrlPeer>,
}

/// The controller's network map as last received, merged from its deltas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetmapCache {
    pub rev: u64,
    pub self_ipv4: Option<String>,
    pub self_ipv6: Option<String>,
    /// By public key (hex).
    pub peers: BTreeMap<String, CtrlPeer>,
    /// The controller's latest relay list (#386), as the controller sent
    /// it (hostnames kept, #455; caches from before that hold `ip:port`
    /// entries, which load the same): a restart without the controller
    /// resolves and uses it, not a `rendezvous=` from before a move.
    pub relays: Option<Vec<RelayEndpoint>>,
    /// The controller's latest DNS / split-DNS configuration (#375).
    pub dns: Option<CtrlDnsConfig>,
    /// The relays in use (`ip:port` entries): the last list that resolved
    /// and passed the checks, so a restart starts on them without waiting
    /// on DNS (#455). It lags `relays` while a new list waits for DNS, and
    /// [`Self::merge`] leaves it alone (the sync client sets it). `None`:
    /// no list resolved yet; a cache without it loads as `None`.
    pub relay_addrs: Option<Vec<RelayEndpoint>>,
    /// The last full snapshot and every frame since (keepalives aside), as
    /// verified (#464). They are what is saved, and they are verified again
    /// when loaded: the merged map above is rebuilt from them.
    pub frames: Vec<CachedFrame>,
    /// The JSON size of `frames`, for [`MAX_LOG_BYTES`].
    pub log_bytes: usize,
}

impl NetmapCache {
    /// Merges one raw delta from the controller.
    pub fn merge(&mut self, d: &NetmapDelta) {
        if d.keepalive {
            return;
        }
        if d.full_snapshot {
            self.peers.clear();
        }
        for pk in &d.remove_peers {
            self.peers.remove(pk);
        }
        for p in &d.upsert_peers {
            self.peers.insert(p.public_key.clone(), p.clone());
        }
        if d.self_ipv4.is_some() {
            self.self_ipv4 = d.self_ipv4.clone();
        }
        if d.self_ipv6.is_some() {
            self.self_ipv6 = d.self_ipv6.clone();
        }
        // `None` leaves the list as it was, on a snapshot too.
        if d.relays.is_some() {
            self.relays = d.relays.clone();
        }
        // `None` leaves the DNS config as it was, on a snapshot too.
        if d.dns.is_some() {
            self.dns = d.dns.clone();
        }
        // A snapshot sets the revision outright (see the sync client).
        self.rev = if d.full_snapshot {
            d.rev
        } else {
            self.rev.max(d.rev)
        };
    }

    /// Merges one frame verified on the stream opened with `nonce`, and
    /// keeps it for the saved map. `false`: the log holds more than
    /// [`MAX_LOG_FRAMES`] frames or [`MAX_LOG_BYTES`], the last snapshot
    /// included; the caller asks for a new one.
    pub fn record(&mut self, nonce: &str, frame: NetmapFrame) -> bool {
        if frame.delta.keepalive {
            return true;
        }
        self.push(CachedFrame {
            nonce: nonce.to_string(),
            frame,
        });
        self.frames.len() <= MAX_LOG_FRAMES && self.log_bytes <= MAX_LOG_BYTES
    }

    /// Merges and keeps one frame; a snapshot starts the log again.
    fn push(&mut self, cf: CachedFrame) {
        if cf.frame.delta.full_snapshot {
            self.frames.clear();
            self.log_bytes = 0;
        }
        self.merge(&cf.frame.delta);
        let mut len = ByteCount(0);
        // A frame that read from JSON writes as JSON.
        let _ = serde_json::to_writer(&mut len, &cf);
        self.log_bytes += len.0;
        self.frames.push(cf);
    }

    /// Rebuilds a map from saved frames, verifying each under `trust`: the
    /// first must be a full snapshot, and (with a pinned key) each must be
    /// signed by it and follow on from the one before.
    fn replay(frames: Vec<CachedFrame>, trust: &NetmapTrust) -> Result<Self, NetmapReject> {
        let mut m = Self::default();
        for (i, cf) in frames.into_iter().enumerate() {
            let f = &cf.frame;
            if i == 0 && !f.delta.full_snapshot {
                return Err(NetmapReject::Refused(Refusal::NoSnapshot));
            }
            // A rotation in the log is honoured only from the key pinned
            // now, which signed it after the rotation: so a log saved under
            // the old key fails closed here (and the node, which resynced
            // after the rotation, replaced it).
            trust.verify(&cf.nonce, f).map_err(NetmapReject::Refused)?;
            if i > 0 && trust.pin.is_some() {
                follows(m.rev, f).map_err(NetmapReject::Refused)?;
            }
            m.push(cf);
        }
        Ok(m)
    }

    /// What is saved: the frames, the relay list in use, and its
    /// resolution only if it is that list's.
    fn log_out(&self) -> NetmapLogOut<'_> {
        NetmapLogOut {
            frames: &self.frames,
            relays: &self.relays,
            relay_addrs: self
                .relay_addrs
                .as_ref()
                .filter(|a| self.relays.as_ref().is_some_and(|l| resolves_to(l, a))),
        }
    }

    /// The JSON that is sealed and saved.
    fn to_json(&self) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        to_json_wiped(&self.log_out())
    }

    /// The whole map as one full-snapshot delta.
    pub fn as_snapshot(&self) -> NetmapDelta {
        NetmapDelta {
            rev: self.rev,
            full_snapshot: true,
            self_ipv4: self.self_ipv4.clone(),
            self_ipv6: self.self_ipv6.clone(),
            upsert_peers: self.peers.values().cloned().collect(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: self.relays.clone(),
            dns: self.dns.clone(),
        }
    }

    /// Reads a saved map. One that is missing, unreadable, unsealed, not
    /// sealed by this node for this mesh, or whose frames do not verify
    /// under `trust` is an empty map (the controller sends everything again
    /// from rev 0), and the next save replaces it. Every case but a missing
    /// file is logged once.
    pub fn load(path: &Path, seal: &NetmapSeal, trust: &NetmapTrust) -> Self {
        Self::load_with_max_age(path, seal, trust, None).0
    }

    /// True iff `observed` strictly exceeds `limit` (`control_max_offline=`
    /// expiry boundary: a map whose age equals the limit is still kept).
    fn exceeds_max_age(observed: std::time::Duration, limit: std::time::Duration) -> bool {
        observed > limit
    }

    /// How old a map dated `modified` is at `now`. `None`: it is dated more
    /// than a minute ahead (a clock that was set back, or is not set yet).
    fn age_at(
        modified: std::time::SystemTime,
        now: std::time::SystemTime,
    ) -> Option<std::time::Duration> {
        const SKEW: std::time::Duration = std::time::Duration::from_secs(60);
        match now.duration_since(modified) {
            Ok(age) => Some(age),
            Err(ahead) => (ahead.duration() <= SKEW).then_some(std::time::Duration::ZERO),
        }
    }

    /// [`Self::load`] with an optional `max_age` ceiling (`control_max_offline=`).
    /// The file's modification time is when the controller last confirmed the
    /// map. If that is longer ago than `max_age`, or cannot be told, logs once
    /// and returns an empty map so stale cached peers are not loaded after a
    /// long outage. Also returns the file's age, so the sync client can carry
    /// the remaining offline budget across restarts.
    pub fn load_with_max_age(
        path: &Path,
        seal: &NetmapSeal,
        trust: &NetmapTrust,
        max_age: Option<std::time::Duration>,
    ) -> (Self, Option<std::time::Duration>) {
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let age = modified.and_then(|t| Self::age_at(t, std::time::SystemTime::now()));
        if max_age.is_some() && modified.is_some() && age.is_none() {
            eprintln!(
                "yipd: ignoring cached controller map {} (it is dated in the future, so \
                 control_max_offline cannot be checked)",
                path.display()
            );
            return (Self::default(), None);
        }
        if let (Some(limit), Some(observed)) = (max_age, age) {
            if Self::exceeds_max_age(observed, limit) {
                eprintln!(
                    "yipd: ignoring cached controller map {} (age {}s exceeds control_max_offline={}s)",
                    path.display(),
                    observed.as_secs(),
                    limit.as_secs()
                );
                return (Self::default(), None);
            }
        }
        let cache = Self::read(path, seal, trust).unwrap_or_else(|why| {
            if let Some(line) = why.message(path) {
                eprintln!("{line}");
            }
            Self::default()
        });
        (cache, age)
    }

    /// Reads, opens and verifies a saved map, saying why one is not used.
    pub fn read(path: &Path, seal: &NetmapSeal, trust: &NetmapTrust) -> Result<Self, NetmapReject> {
        let file = std::fs::read(path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => NetmapReject::Missing,
            k => NetmapReject::Unreadable(k),
        })?;
        if trust.pin.is_none() && trust.require_signed {
            // Nothing in it could be verified, an empty log included.
            return Err(NetmapReject::Refused(Refusal::NoPin));
        }
        let json = seal.open(&file)?;
        // The opened JSON is wiped when dropped. The map parsed from it is
        // not: it is the node's live state, kept and used for as long as
        // yipd runs, and it holds peers' public keys and addresses, not
        // secrets.
        let log: NetmapLogIn = serde_json::from_slice(&json).map_err(|_| {
            if serde_json::from_slice::<LegacyMap>(&json).is_ok() {
                NetmapReject::Unverified
            } else {
                NetmapReject::BadContents
            }
        })?;
        let mut m = Self::replay(log.frames, trust)?;
        // The relay list in use, not one a later frame sent and the node
        // refused: only a list a verified frame carried. Any other is
        // ignored, and the frames' own list stands, with no addresses: the
        // node resolves it afresh or waits for the controller. Its resolved
        // copy is kept only beside a list so carried, and only if it can be
        // that list's (see [`resolves_to`]).
        let carried = |l: &Vec<RelayEndpoint>| {
            m.frames
                .iter()
                .any(|cf| cf.frame.delta.relays.as_ref() == Some(l))
        };
        match log.relays {
            Some(l) if !carried(&l) => {}
            Some(l) => {
                m.relay_addrs = log.relay_addrs.filter(|a| resolves_to(&l, a));
                m.relays = Some(l);
            }
            None => m.relays = None,
        }
        Ok(m)
    }

    /// Saves the map sealed (mode 0600, atomically).
    pub fn save(&self, path: &Path, seal: &NetmapSeal) -> io::Result<()> {
        self.save_dated(path, seal, None)
    }

    /// [`Self::save`], dating the file `confirmed`: when the controller last
    /// confirmed the map (`control_max_offline=`).
    pub fn save_dated(
        &self,
        path: &Path,
        seal: &NetmapSeal,
        confirmed: Option<std::time::SystemTime>,
    ) -> io::Result<()> {
        let sealed = seal.seal(&self.to_json()?)?;
        crate::peer_manager::write_private_atomic_dated(path, &sealed, confirmed)
    }
}

/// Whether a relay entry names a host to resolve (a UDP `host:port`), not
/// an address the entry already is.
pub(crate) fn names_a_host(uri: &str) -> bool {
    matches!(
        crate::config::parse_rendezvous(uri),
        Ok(crate::config::Rendezvous::HostUdp { .. })
    )
}

/// Whether `addrs` can be `list` as resolved (the sync client's
/// `vet_relays_with`, which keeps order and ids and rewrites only entries
/// naming a host): entry for entry, with the same id, each entry naming an
/// address identical, and each naming a host now an address. Which address
/// a host resolved to cannot be checked without DNS.
fn resolves_to(list: &[RelayEndpoint], addrs: &[RelayEndpoint]) -> bool {
    list.len() == addrs.len()
        && list.iter().zip(addrs).all(|(l, a)| {
            l.id == a.id
                && if names_a_host(&l.uri) {
                    a.uri.parse::<std::net::SocketAddr>().is_ok()
                } else {
                    l.uri == a.uri
                }
        })
}

/// Serialises `value` as JSON into one buffer, wiped when dropped, that
/// never reallocates (#469): `serde_json::to_vec` grows its buffer as it
/// goes, and each buffer it outgrows is freed holding part of the
/// plaintext. Here the JSON is first only counted, then written into a
/// buffer allocated at exactly that size, which refuses to grow.
fn to_json_wiped<T: Serialize>(value: &T) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut len = ByteCount(0);
    serde_json::to_writer(&mut len, value).map_err(io::Error::other)?;
    let mut json = zeroize::Zeroizing::new(Vec::with_capacity(len.0));
    serde_json::to_writer(FixedBuf(&mut json), value).map_err(io::Error::other)?;
    Ok(json)
}

/// A writer that only counts the bytes written to it.
struct ByteCount(usize);

impl io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that appends to a `Vec` within its capacity, and fails rather
/// than let it reallocate.
struct FixedBuf<'a>(&'a mut Vec<u8>);

impl io::Write for FixedBuf<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() + buf.len() > self.0.capacity() {
            return Err(io::Error::other("JSON outgrew its buffer"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The saved map's file and the key it is sealed under (#371).
#[derive(Debug)]
pub struct NetmapFile {
    pub path: PathBuf,
    pub seal: NetmapSeal,
}

const NETMAP_MAGIC: &[u8; 8] = b"YIPNMC1\0";
const NETMAP_NONCE_LEN: usize = 12;
const NETMAP_TAG_LEN: usize = 16;
const NETMAP_KEY_INFO: &[u8] = b"yipd netmap cache v1";

/// Seals the saved network map to one node of one mesh (#371), so a map
/// written or edited by anyone without the node's static key, or copied
/// from another node or mesh, is not used.
///
/// File: `"YIPNMC1\0"`, a random 12-byte nonce, then the map's JSON under
/// ChaCha20-Poly1305. The key is HKDF-SHA256 (empty salt, info
/// `"yipd netmap cache v1"`) of the node's X25519 private key; the AAD is
/// the magic, then the mesh id and the node id, each after its length as a
/// big-endian `u32`. The key stays inside `ring`: it is never logged or
/// saved.
pub struct NetmapSeal {
    key: ring::aead::LessSafeKey,
    aad: Vec<u8>,
}

impl std::fmt::Debug for NetmapSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NetmapSeal(..)")
    }
}

/// Why a saved map was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetmapReject {
    Missing,
    Unreadable(io::ErrorKind),
    Unsealed,
    BadMagic,
    TooShort,
    AuthFailed,
    BadContents,
    /// A merged map from before #464, with no frames to verify.
    Unverified,
    /// A frame that does not verify under the controller's key (#464).
    Refused(Refusal),
}

impl NetmapReject {
    /// The line logged for a map that is not used (`None`: say nothing).
    /// It names the file and the class of failure, never its contents.
    pub fn message(&self, path: &Path) -> Option<String> {
        let class = match self {
            Self::Missing => return None,
            // An older yipd wrote these, but so can anyone who can write
            // the file: not trusted, and said so.
            Self::Unsealed => "unsealed: written by an older yipd or edited".into(),
            Self::Unreadable(k) => format!("unreadable: {k}"),
            Self::BadMagic => "bad magic".into(),
            Self::TooShort => "too short".into(),
            Self::AuthFailed => "failed authentication".into(),
            Self::BadContents => "not a network map".into(),
            Self::Unverified => "not verified: written by an older yipd".into(),
            Self::Refused(why) => format!("a frame is refused: {why}"),
        };
        Some(format!(
            "yipd: warning: {}: saved network map rejected ({class}); starting without it",
            path.display()
        ))
    }
}

impl NetmapSeal {
    pub fn new(local_private: &[u8; 32], mesh_id: &str, node_id: &str) -> Self {
        use ring::{aead, hkdf};
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(local_private);
        #[expect(
            clippy::expect_used,
            reason = "32-byte key is a valid HKDF-SHA256 output length"
        )]
        let okm = prk
            .expand(&[NETMAP_KEY_INFO], &aead::CHACHA20_POLY1305)
            .expect("a 32-byte key is a valid HKDF-SHA256 output length");
        let mut aad = NETMAP_MAGIC.to_vec();
        for id in [mesh_id, node_id] {
            aad.extend_from_slice(&(id.len() as u32).to_be_bytes());
            aad.extend_from_slice(id.as_bytes());
        }
        Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::from(okm)),
            aad,
        }
    }

    /// Seals `plain` under a fresh random nonce.
    pub fn seal(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0u8; NETMAP_NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(format!("os rng: {e}")))?;
        Ok(self.seal_with_nonce(plain, nonce))
    }

    fn seal_with_nonce(&self, plain: &[u8], nonce: [u8; NETMAP_NONCE_LEN]) -> Vec<u8> {
        use ring::aead::{Aad, Nonce};
        // Encrypted in place in the output, so no plaintext copy is left.
        let mut out = NETMAP_MAGIC.to_vec();
        out.extend_from_slice(&nonce);
        let header = out.len();
        out.extend_from_slice(plain);
        #[expect(
            clippy::expect_used,
            reason = "network map payload is well below ChaCha20-Poly1305 length limit"
        )]
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&self.aad),
                &mut out[header..],
            )
            .expect("a network map is far below ChaCha20-Poly1305's length limit");
        out.extend_from_slice(tag.as_ref());
        out
    }

    /// Opens a sealed file, or says why it is not one of this node's.
    pub fn open(&self, file: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, NetmapReject> {
        use ring::aead::{Aad, Nonce};
        let Some(rest) = file.strip_prefix(NETMAP_MAGIC) else {
            return Err(
                if serde_json::from_slice::<LegacyMap>(file).is_ok()
                    || serde_json::from_slice::<NetmapLogIn>(file).is_ok()
                {
                    NetmapReject::Unsealed
                } else {
                    NetmapReject::BadMagic
                },
            );
        };
        if rest.len() < NETMAP_NONCE_LEN + NETMAP_TAG_LEN {
            return Err(NetmapReject::TooShort);
        }
        let (nonce, sealed) = rest.split_at(NETMAP_NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| NetmapReject::TooShort)?;
        let mut body = zeroize::Zeroizing::new(sealed.to_vec());
        let len = self
            .key
            .open_in_place(nonce, Aad::from(&self.aad), &mut body)
            .map_err(|_| NetmapReject::AuthFailed)?
            .len();
        // Zeroizing a Vec clears its whole capacity, the cut tag included.
        body.truncate(len);
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn base_config(dir: &Path) -> Config {
        let kp = yip_crypto::generate_keypair();
        let mut c = Config::parse(&format!(
            "device=yip0\nlisten=0.0.0.0:443\nlocal_private={}\nlocal_public={}\n\
             control_url=http://127.0.0.1:1\ncontrol_ticket=t1\n",
            hex_encode(&kp.private),
            hex_encode(&kp.public)
        ))
        .unwrap();
        c.config_path = Some(dir.join("yip.conf"));
        c
    }

    fn response(ipv4: Option<&str>) -> CtrlEnrollResponse {
        CtrlEnrollResponse {
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            ipv4: ipv4.map(Into::into),
            ipv6: "fd00::2/128".into(),
            revision: 3,
            ca_addr: None,
            bootstrap_token_hex: None,
            ca_pubkeys: Vec::new(),
            netmap_pubkey: Some(hex_encode(&ctrl_pub())),
        }
    }

    /// The test controller's network map key.
    fn ctrl_pub() -> [u8; 32] {
        crate::ctrl_verify::testkit::key(0x4e)
            .verifying_key()
            .to_bytes()
    }

    #[test]
    fn a_node_enrols_once_and_restarts_without_the_controller() {
        let dir = test_dir("once");
        let calls = Cell::new(0);
        let enroll = |p: &EnrollParams<'_>| {
            calls.set(calls.get() + 1);
            assert_eq!(p.ticket, "t1");
            Ok((response(Some("10.55.0.2/24")), None))
        };
        let mut c = base_config(&dir);
        prepare(&mut c, None, false, &enroll).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(c.control_mesh_id.as_deref(), Some("m1"));
        assert_eq!(c.control_node_id.as_deref(), Some("n1"));
        assert_eq!(c.node_ipv4, Some(("10.55.0.2".parse().unwrap(), 24)));
        let sign = c.control_sign_private.unwrap();
        let state = dir.join("yip.conf.ctrl");
        assert_eq!(c.control_state.as_deref(), Some(state.as_path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let id = load_identity(&state).unwrap().unwrap();
        assert_eq!(id.local_private, None, "a config file's key stays there");
        // The controller's key is pinned at enrolment (#464).
        assert_eq!(id.ctrl_public, Some(hex_encode(&ctrl_pub())));
        assert_eq!(c.control_public, Some(ctrl_pub()));

        // It keeps the ML-KEM key the controller was given, and notices another.
        assert!(enrolled_with_this_pq_key(&id, &c));
        let mut other = c.clone();
        other.local_pq_seed = Some([7; 64]);
        assert!(!enrolled_with_this_pq_key(&id, &other));
        assert_eq!(other_pq_key_note(&id, &c, &state), None);
        let note = other_pq_key_note(&id, &other, &state).unwrap();
        assert!(note.contains("member_sign_private="), "{note}");
        // An enrolment from before this was saved: the key made from `local_private`.
        let mut old = id.clone();
        old.pq_public = None;
        let mut from_private = c.clone();
        from_private.local_pq_seed = None;
        assert!(enrolled_with_this_pq_key(&old, &from_private));
        assert!(!enrolled_with_this_pq_key(&old, &other));

        // Restart: same config, no enrolment, same identity, no ticket needed.
        let mut c2 = base_config(&dir);
        c2.local_private = c.local_private;
        c2.local_public = c.local_public;
        c2.control_ticket = None;
        let refuse = |_: &EnrollParams<'_>| -> Result<_, String> { panic!("enrolled twice") };
        prepare(&mut c2, None, false, &refuse).unwrap();
        assert_eq!(c2.control_sign_private, Some(sign));
        assert_eq!(c2.control_node_id.as_deref(), Some("n1"));
        assert_eq!(c2.node_ipv4, c.node_ipv4);
        assert_eq!(c2.control_public, Some(ctrl_pub()), "the pin is read back");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The way back the start-up warning names: a config with the saved
    /// signing key, no saved enrolment, a new ticket.
    #[test]
    fn a_node_enrols_again_as_itself_with_a_new_ml_kem_key() {
        let dir = test_dir("again");
        let text = |more: &str| {
            format!(
                "local_private={}\nlocal_public={}\nlisten=127.0.0.1:0\ndevice=yip0\n\
                 control_url=http://127.0.0.1:1\ncontrol_ticket=t1\ncontrol_state={}\n{more}",
                "01".repeat(32),
                "02".repeat(32),
                dir.join("state").display()
            )
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let enroll = |p: &EnrollParams<'_>| {
            let pq = p.pq_public_key.map(<[u8]>::to_vec);
            seen.borrow_mut().push((p.sign_key.to_bytes(), pq));
            Ok((response(None), None))
        };
        let mut c = Config::parse(&text("")).unwrap();
        prepare(&mut c, None, false, &enroll).unwrap();
        let state = dir.join("state");
        let id = load_identity(&state).unwrap().unwrap();
        std::fs::rename(&state, dir.join("away")).unwrap();

        let more = format!(
            "local_pq_seed={}\nmember_sign_private={}\ncontrol_public={}\n",
            "ab".repeat(64),
            id.sign_private.as_str(),
            id.ctrl_public.unwrap()
        );
        let mut c = Config::parse(&text(&more)).unwrap();
        prepare(&mut c, None, false, &enroll).unwrap();
        let id = load_identity(&state).unwrap().unwrap();
        assert!(enrolled_with_this_pq_key(&id, &c));
        let seen = seen.borrow();
        assert_eq!(seen[0].0, seen[1].0, "the same signing key");
        assert_ne!(seen[0].1, seen[1].1, "another ML-KEM key");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Enrols a fresh node of `base_config` with `edit` applied, against a
    /// controller that offers `offered`.
    fn enrol_offered(
        tag: &str,
        offered: Option<[u8; 32]>,
        edit: impl FnOnce(&mut Config),
    ) -> (io::Result<Config>, PathBuf) {
        let dir = test_dir(tag);
        let enroll = |_: &EnrollParams<'_>| {
            let mut r = response(None);
            r.netmap_pubkey = offered.map(|k| hex_encode(&k));
            Ok((r, None))
        };
        let mut c = base_config(&dir);
        edit(&mut c);
        let r = prepare(&mut c, None, false, &enroll).map(|()| c);
        (r, dir)
    }

    #[test]
    fn a_controller_that_does_not_sign_is_refused_at_enrolment_unless_allowed() {
        let (r, dir) = enrol_offered("unsigned-ctrl", None, |_| {});
        let err = r.unwrap_err();
        assert!(
            err.to_string().contains("control_allow_unsigned_map=true"),
            "{err}"
        );
        // The controller has enrolled the node: say that a retry reuses it.
        assert!(
            err.to_string().contains("enrols as this same node"),
            "{err}"
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // What `prepare` wrote is the JSON of the one wiped buffer (#478).
        let state = dir.join("yip.conf.ctrl");
        let pend = load_pending(&state).unwrap().unwrap();
        assert_eq!(
            std::fs::read(pending_path(&state)).unwrap(),
            *pending_json(&pend).unwrap()
        );
        assert!(load_identity(&dir.join("yip.conf.ctrl")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);

        let (r, dir) = enrol_offered("unsigned-ok", None, |c| c.control_allow_unsigned_map = true);
        assert_eq!(r.unwrap().control_public, None);
        let id = load_identity(&dir.join("yip.conf.ctrl")).unwrap().unwrap();
        assert_eq!(id.ctrl_public, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_key_set_before_enrolment_must_be_the_one_the_controller_offers() {
        let (r, dir) = enrol_offered("prepinned", Some(ctrl_pub()), |c| {
            c.control_public = Some(ctrl_pub())
        });
        assert_eq!(r.unwrap().control_public, Some(ctrl_pub()));
        let _ = std::fs::remove_dir_all(dir);

        // Another key in the response (a forged enrolment): refused.
        let (r, dir) = enrol_offered("prepinned-other", Some([9; 32]), |c| {
            c.control_public = Some(ctrl_pub())
        });
        let err = r.unwrap_err().to_string();
        assert!(err.contains("is not control_public="), "{err}");
        assert!(err.contains(&hex_encode(&[9; 32])), "{err}");
        assert!(load_identity(&dir.join("yip.conf.ctrl")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);

        // Requiring a signed map refuses a controller that offers no key,
        // even with control_allow_unsigned_map.
        let (r, dir2) = enrol_offered("require-none", None, |c| {
            c.control_require_signed_map = true;
            c.control_allow_unsigned_map = true;
        });
        let err = r.unwrap_err().to_string();
        assert!(err.contains("control_require_signed_map=true"), "{err}");
        let _ = std::fs::remove_dir_all(dir2);

        // No key in the response: refused even with the switch.
        let (r, dir) = enrol_offered("prepinned-none", None, |c| {
            c.control_public = Some(ctrl_pub());
            c.control_allow_unsigned_map = true;
        });
        let err = r.unwrap_err().to_string();
        assert!(err.contains("does not sign"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_malformed_key_in_the_enrolment_response_is_refused() {
        let dir = test_dir("bad-offer");
        let enroll = |_: &EnrollParams<'_>| {
            let mut r = response(None);
            r.netmap_pubkey = Some("zz".into());
            Ok((r, None))
        };
        let mut c = base_config(&dir);
        let err = prepare(&mut c, None, false, &enroll).unwrap_err();
        assert!(err.to_string().contains("malformed"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn control_public_pins_a_node_enrolled_before_464_and_replaces_a_stale_pin() {
        let dir = test_dir("repin");
        let state = dir.join("yip.conf.ctrl");
        let mut id = CtrlIdentity {
            version: STATE_VERSION,
            control_url: "http://127.0.0.1:1".into(),
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            local_public: String::new(),
            local_private: None,
            local_pq_seed: None,
            pq_public: None,
            sign_private: hex_encode(&[3; 32]).into(),
            ipv4: None,
            ca_addr: None,
            ctrl_public: None,
            ctrl_rotated_from: None,
        };
        save_identity(&state, &id).unwrap();
        // An enrolment from before #464 (no `ctrl_public` field at all) reads.
        let json = std::fs::read_to_string(&state).unwrap();
        assert!(!json.contains("ctrl_public"), "{json}");

        // No pin anywhere: the map is not verified.
        let mut c = base_config(&dir);
        apply_identity(&mut c, &id, &state).unwrap();
        assert_eq!(c.control_public, None);

        // control_public= pins it, and the pin is saved.
        let mut c = base_config(&dir);
        c.control_public = Some(ctrl_pub());
        apply_identity(&mut c, &id, &state).unwrap();
        assert_eq!(c.control_public, Some(ctrl_pub()));
        id = load_identity(&state).unwrap().unwrap();
        assert_eq!(id.ctrl_public, Some(hex_encode(&ctrl_pub())));

        // Later starts without it use the saved pin.
        let mut c = base_config(&dir);
        apply_identity(&mut c, &id, &state).unwrap();
        assert_eq!(c.control_public, Some(ctrl_pub()));

        // Another control_public= replaces the saved pin (a missed
        // rotation, re-pinned by hand).
        let mut c = base_config(&dir);
        c.control_public = Some([5; 32]);
        apply_identity(&mut c, &id, &state).unwrap();
        assert_eq!(c.control_public, Some([5; 32]));
        let after = load_identity(&state).unwrap().unwrap();
        assert_eq!(after.ctrl_public, Some(hex_encode(&[5; 32])));

        // The same one is not saved again (a path that cannot be written
        // shows it).
        let mut c = base_config(&dir);
        c.control_public = Some([5; 32]);
        let unwritable = state.join("not-a-dir");
        apply_identity(&mut c, &after, &unwritable).unwrap();
        assert_eq!(c.control_public, Some([5; 32]));
        // A new one is, so there the error shows.
        c.control_public = Some([6; 32]);
        assert!(apply_identity(&mut c, &after, &unwritable).is_err());

        // A pin the controller rotated to: a control_public= still naming
        // the key it rotated away from is stale, and does not undo it.
        let rotated = CtrlIdentity {
            ctrl_public: Some(hex_encode(&ctrl_pub())),
            ctrl_rotated_from: Some(hex_encode(&[5; 32])),
            ..after.clone()
        };
        save_identity(&state, &rotated).unwrap();
        let before = std::fs::read(&state).unwrap();
        let mut c = base_config(&dir);
        c.control_public = Some([5; 32]);
        apply_identity(&mut c, &rotated, &state).unwrap();
        assert_eq!(
            c.control_public,
            Some(ctrl_pub()),
            "the rotated pin is kept"
        );
        assert_eq!(std::fs::read(&state).unwrap(), before);
        // Any other control_public= still replaces it, and is no longer
        // a rotation.
        let mut c = base_config(&dir);
        c.control_public = Some([6; 32]);
        apply_identity(&mut c, &rotated, &state).unwrap();
        assert_eq!(c.control_public, Some([6; 32]));
        let now = load_identity(&state).unwrap().unwrap();
        assert_eq!(now.ctrl_public, Some(hex_encode(&[6; 32])));
        assert_eq!(now.ctrl_rotated_from, None);

        // A malformed saved pin is an error, not an unverified start.
        let mut bad = after.clone();
        bad.ctrl_public = Some("zz".into());
        assert!(apply_identity(&mut base_config(&dir), &bad, &state).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_lease_outside_the_private_ranges_is_refused() {
        assert!(check_lease("10.42.0.5/16").is_ok());
        assert!(check_lease("100.64.3.1/10").is_ok());
        assert!(check_lease("172.20.0.9/24").is_ok());
        assert!(check_lease("192.168.4.2/24").is_ok());
        for bad in [
            "128.0.0.5/1",
            "10.0.0.5/0",
            "10.0.0.5/7",
            "8.8.8.8/32",
            "172.15.0.1/24",
        ] {
            assert!(check_lease(bad).is_err(), "{bad}");
        }

        let dir = test_dir("lease");
        let wide = |_: &EnrollParams<'_>| Ok((response(Some("128.0.0.5/1")), None));
        let mut c = base_config(&dir);
        let err = prepare(&mut c, None, false, &wide).unwrap_err();
        assert!(err.to_string().contains("private range"), "{err}");
        assert!(load_identity(&dir.join("yip.conf.ctrl")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn state_files_sit_beside_the_state_path() {
        let st = Path::new("/var/lib/yip/n.ctrl");
        assert_eq!(cert_path(st), PathBuf::from("/var/lib/yip/n.ctrl.cert"));
        assert_eq!(netmap_path(st), PathBuf::from("/var/lib/yip/n.ctrl.netmap"));
        assert_eq!(addrs_path(st), PathBuf::from("/var/lib/yip/n.ctrl.addrs"));
        assert_eq!(
            pending_path(st),
            PathBuf::from("/var/lib/yip/n.ctrl.pending")
        );
    }

    #[test]
    fn unreadable_state_is_an_error_not_a_fresh_start() {
        let dir = test_dir("unreadable");
        let st = dir.join("n.ctrl");
        // A directory where a file should be: not "missing", so not None.
        std::fs::create_dir_all(&st).unwrap();
        std::fs::create_dir_all(pending_path(&st)).unwrap();
        assert!(load_identity(&st).is_err());
        assert!(load_pending(&st).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_parents_are_created_private() {
        let dir = test_dir("parents");
        let deep = dir.join("a").join("b").join("n.ctrl");
        ensure_parent(&deep).unwrap();
        let parent = deep.parent().unwrap();
        assert!(parent.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(parent).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        // An existing parent, and a bare file name, are fine as they are.
        ensure_parent(&deep).unwrap();
        ensure_parent(Path::new("n.ctrl")).unwrap();
        // A parent that is a file is an error.
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(ensure_parent(&file.join("sub").join("n.ctrl")).is_err());
        // A dangling symlink is not there to exists() but is to mkdir: left
        // as it is, like a directory made at the same moment by someone else.
        #[cfg(unix)]
        {
            let link = dir.join("dangling");
            std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
            ensure_parent(&link.join("n.ctrl")).unwrap();
            assert!(!dir.join("nowhere").exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn another_keys_pending_enrolment_is_not_reused() {
        let dir = test_dir("pending-other");
        let seen = std::cell::RefCell::new(Vec::new());
        let fail = |p: &EnrollParams<'_>| -> Result<_, String> {
            seen.borrow_mut().push(p.sign_key.to_bytes());
            Err("down".into())
        };
        let mut a = base_config(&dir);
        assert!(prepare(&mut a, None, false, &fail).is_err());
        let mut b = base_config(&dir); // a new X25519 key, same controller and state
        assert!(prepare(&mut b, None, false, &fail).is_err());
        let keys = seen.borrow();
        assert_ne!(
            keys[0], keys[1],
            "a different node gets its own signing key"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_enrolment_is_retried_as_the_same_node() {
        let dir = test_dir("retry");
        let seen = std::cell::RefCell::new(Vec::new());
        let fail = |p: &EnrollParams<'_>| -> Result<_, String> {
            seen.borrow_mut().push(p.sign_key.to_bytes());
            Err("yip-ca unreachable".into())
        };
        let mut c = base_config(&dir);
        assert!(prepare(&mut c, None, false, &fail).is_err());
        let state = dir.join("yip.conf.ctrl");
        assert!(load_identity(&state).unwrap().is_none());
        assert!(load_pending(&state).unwrap().is_some());

        let ok = |p: &EnrollParams<'_>| {
            seen.borrow_mut().push(p.sign_key.to_bytes());
            Ok((response(None), None))
        };
        let mut c2 = base_config(&dir);
        c2.local_private = c.local_private;
        c2.local_public = c.local_public;
        prepare(&mut c2, None, false, &ok).unwrap();
        let keys = seen.borrow();
        assert_eq!(keys[0], keys[1], "the retry presents the same signing key");
        assert!(
            load_pending(&state).unwrap().is_none(),
            "cleared on success"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_cli_node_retries_with_the_keys_it_made() {
        let dir = test_dir("cli-retry");
        let state = dir.join("n.ctrl");
        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            ticket: Some("t1".into()),
            device: "yip9".into(),
            listen: "0.0.0.0:443".into(),
            state: Some(state.clone()),
            ..CliControl::default()
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let fail = |p: &EnrollParams<'_>| -> Result<_, String> {
            seen.borrow_mut()
                .push((p.public_key, p.sign_key.to_bytes()));
            Err("down".into())
        };
        assert!(cli_config(&cli, &fail).is_err());
        assert!(cli_config(&cli, &fail).is_err());
        let s = seen.borrow();
        assert_eq!(s[0], s[1], "same X25519 and signing keys on retry");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_saved_enrolment_for_another_key_or_controller_is_refused() {
        let dir = test_dir("mismatch");
        let ok = |_: &EnrollParams<'_>| Ok((response(None), None));
        let mut c = base_config(&dir);
        prepare(&mut c, None, false, &ok).unwrap();

        let mut other_key = base_config(&dir);
        let err = prepare(&mut other_key, None, false, &ok).unwrap_err();
        assert!(err.to_string().contains("another key"), "{err}");

        let mut other_url = base_config(&dir);
        other_url.local_private = c.local_private;
        other_url.local_public = c.local_public;
        other_url.control_url = Some("https://elsewhere.example".into());
        let err = prepare(&mut other_url, None, false, &ok).unwrap_err();
        assert!(err.to_string().contains("not https://elsewhere"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn without_a_ticket_or_a_place_to_save_there_is_no_enrolment() {
        let dir = test_dir("noticket");
        let never = |_: &EnrollParams<'_>| -> Result<_, String> { panic!("no ticket") };
        let mut c = base_config(&dir);
        c.control_ticket = None;
        let err = prepare(&mut c, None, false, &never).unwrap_err();
        assert!(err.to_string().contains("no control_ticket"), "{err}");

        let mut c = base_config(&dir);
        c.config_path = None;
        let err = prepare(&mut c, None, false, &never).unwrap_err();
        assert!(err.to_string().contains("control_state"), "{err}");

        // No control_url: nothing to do.
        let mut c = base_config(&dir);
        c.control_url = None;
        prepare(&mut c, None, false, &never).unwrap();
        assert_eq!(c.control_mesh_id, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_pre_generated_signing_key_is_used_and_cli_keys_are_kept() {
        let dir = test_dir("signkey");
        let mut c = base_config(&dir);
        c.member_sign_private = Some([5; 32]);
        let want = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key();
        let enroll = |p: &EnrollParams<'_>| {
            assert_eq!(p.sign_key.verifying_key(), want);
            assert!(p.pq_public_key.is_some());
            Ok((response(None), None))
        };
        prepare(&mut c, Some("n".into()), true, &enroll).unwrap();
        let id = load_identity(&state_path(&c).unwrap()).unwrap().unwrap();
        assert_eq!(id.local_private, Some(hex_encode(&c.local_private).into()));
        assert_eq!(id.sign_private, hex_encode(&[5; 32]).into());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn args(v: &[&str]) -> std::vec::IntoIter<String> {
        v.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn cli_options_parse() {
        let cli = parse_cli_control(
            "https://c".into(),
            &mut args(&[
                "--ticket",
                "t",
                "--device",
                "yip7",
                "--listen",
                "0.0.0.0:51820",
                "--name",
                "n",
                "--state",
                "/s",
                "--control-ca",
                "/ca.pem",
                "--ca-public",
                "ab",
                "--endpoint",
                "198.51.100.1:51820",
                "--control-insecure",
                "--allow-exit",
                "--control-public",
                "cd",
                "--control-allow-unsigned-map",
                "--control-require-signed-map",
            ]),
        )
        .unwrap();
        assert_eq!(cli.ticket.as_deref(), Some("t"));
        assert_eq!(
            (cli.device.as_str(), cli.listen.as_str()),
            ("yip7", "0.0.0.0:51820")
        );
        assert_eq!(cli.name.as_deref(), Some("n"));
        assert_eq!(cli.state.as_deref(), Some(Path::new("/s")));
        assert_eq!(cli.ca_file.as_deref(), Some(Path::new("/ca.pem")));
        assert_eq!(cli.ca_public, vec!["ab"]);
        assert_eq!(cli.endpoint.as_deref(), Some("198.51.100.1:51820"));
        assert!(cli.insecure && cli.allow_exit);
        assert_eq!(cli.control_public.as_deref(), Some("cd"));
        assert!(cli.allow_unsigned_map);
        assert!(cli.require_signed_map);

        let d = parse_cli_control(
            "u".into(),
            &mut args(&[
                "--accept-routes",
                "10.9.0.0/16",
                "--accept-split-dns",
                "corp.example",
                "--control-max-offline",
                "0",
            ]),
        )
        .unwrap();
        assert_eq!(d.max_offline.as_deref(), Some("0"));
        assert_eq!(d.accept_split_dns.as_deref(), Some("corp.example"));
        assert_eq!(d.url, "u");
        assert_eq!(d.accept_routes.as_deref(), Some("10.9.0.0/16"));
        assert_eq!(
            (d.device.as_str(), d.listen.as_str()),
            ("yip0", "0.0.0.0:443")
        );
        assert!(!d.insecure && !d.allow_exit);
        assert_eq!(d.control_public, None);
        assert!(!d.allow_unsigned_map);
        assert!(!d.require_signed_map);
        assert!(parse_cli_control("u".into(), &mut args(&["--ticket"])).is_err());
        assert!(parse_cli_control("u".into(), &mut args(&["--bogus"])).is_err());
    }

    #[test]
    fn cli_nodes_keep_their_key_across_restarts() {
        let dir = test_dir("cli");
        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            ticket: Some("t1".into()),
            device: "yip9".into(),
            listen: "0.0.0.0:51820".into(),
            state: Some(dir.join("yip9.ctrl")),
            endpoint: Some("198.51.100.1:51820".into()),
            allow_exit: true,
            ..CliControl::default()
        };
        let seen = std::cell::RefCell::new(None);
        let enroll = |p: &EnrollParams<'_>| {
            *seen.borrow_mut() = Some((p.public_key, p.endpoint.clone()));
            Ok((response(Some("10.55.0.9/24")), None))
        };
        let c1 = cli_config(&cli, &enroll).unwrap();
        let (pk, ep) = seen.borrow().clone().unwrap();
        assert_eq!(pk, c1.local_public);
        assert_eq!(ep.as_deref(), Some("198.51.100.1:51820"));
        assert!(c1.control_allow_exit);
        assert_eq!(c1.device, "yip9");

        let mut no_ticket = cli.clone();
        no_ticket.ticket = None;
        let refuse = |_: &EnrollParams<'_>| -> Result<_, String> { panic!("enrolled twice") };
        let c2 = cli_config(&no_ticket, &refuse).unwrap();
        assert_eq!(c2.local_public, c1.local_public);
        assert_eq!(c2.local_private, c1.local_private);
        assert_eq!(c2.control_node_id, c1.control_node_id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cli_controller_key_options_reach_the_config() {
        let dir = test_dir("cli-pin");
        let unsigned_ctrl = |_: &EnrollParams<'_>| {
            let mut r = response(None);
            r.netmap_pubkey = None;
            Ok((r, None))
        };
        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            ticket: Some("t1".into()),
            device: "yip9".into(),
            listen: "0.0.0.0:51820".into(),
            state: Some(dir.join("a.ctrl")),
            allow_unsigned_map: true,
            max_offline: Some("0".into()),
            ..CliControl::default()
        };
        let c = cli_config(&cli, &unsigned_ctrl).unwrap();
        assert!(c.control_allow_unsigned_map);
        assert_eq!(c.control_max_offline, 0);
        assert_eq!(c.control_public, None);

        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            ticket: Some("t1".into()),
            device: "yip9".into(),
            listen: "0.0.0.0:51820".into(),
            state: Some(dir.join("b.ctrl")),
            control_public: Some(hex_encode(&ctrl_pub())),
            ..CliControl::default()
        };
        let c = cli_config(&cli, &|_: &EnrollParams<'_>| Ok((response(None), None))).unwrap();
        assert_eq!(c.control_public, Some(ctrl_pub()));
        assert!(!c.control_allow_unsigned_map);
        assert_eq!(c.control_max_offline, 86_400, "a day unless told otherwise");
        assert!(!c.control_require_signed_map);

        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            ticket: Some("t1".into()),
            device: "yip9".into(),
            listen: "0.0.0.0:51820".into(),
            state: Some(dir.join("c.ctrl")),
            require_signed_map: true,
            ..CliControl::default()
        };
        let c = cli_config(&cli, &|_: &EnrollParams<'_>| Ok((response(None), None))).unwrap();
        assert!(c.control_require_signed_map);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_config_file_nodes_state_is_not_taken_by_the_cli() {
        let dir = test_dir("cli-vs-file");
        let ok = |_: &EnrollParams<'_>| Ok((response(None), None));
        let mut c = base_config(&dir);
        prepare(&mut c, None, false, &ok).unwrap();
        let cli = CliControl {
            url: "http://127.0.0.1:1".into(),
            device: "yip0".into(),
            listen: "0.0.0.0:443".into(),
            state: Some(state_path(&c).unwrap()),
            ..CliControl::default()
        };
        let err = cli_config(&cli, &ok).unwrap_err();
        assert!(err.to_string().contains("config file"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn peer(pk: &str) -> CtrlPeer {
        CtrlPeer {
            node_id: pk.into(),
            name: None,
            public_key: pk.into(),
            sign_pubkey: String::new(),
            pq_public_key: None,
            cert_hex: None,
            endpoint: None,
            ipv4: None,
            ipv6: String::new(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            online: false,
        }
    }

    fn d(rev: u64, full: bool, up: &[&str], rm: &[&str]) -> NetmapDelta {
        NetmapDelta {
            rev,
            full_snapshot: full,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: up.iter().map(|p| peer(p)).collect(),
            remove_peers: rm.iter().map(|s| s.to_string()).collect(),
            keepalive: false,
            relays: None,
            dns: None,
        }
    }

    /// An enrolment from before #464: frames are not verified.
    fn unpinned() -> NetmapTrust {
        NetmapTrust {
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            pin: None,
            require_signed: false,
        }
    }

    fn pinned(n: u8) -> NetmapTrust {
        NetmapTrust {
            pin: Some(crate::ctrl_verify::testkit::key(n).verifying_key()),
            ..unpinned()
        }
    }

    /// Records `d` as an unsigned frame.
    fn rec(m: &mut NetmapCache, d: NetmapDelta) -> bool {
        m.record("x", crate::ctrl_verify::testkit::unsigned(d))
    }

    #[test]
    fn the_netmap_cache_follows_the_controller_and_survives_a_restart() {
        let dir = test_dir("netmap");
        let mut m = NetmapCache::default();
        rec(&mut m, d(5, true, &["a", "b"], &[]));
        rec(&mut m, d(6, false, &["c"], &["a"]));
        // A presence update can arrive without a new revision.
        rec(&mut m, d(6, false, &["b"], &[]));
        assert_eq!(m.rev, 6);
        assert_eq!(m.peers.keys().collect::<Vec<_>>(), vec!["b", "c"]);
        let mut ka = d(9, false, &["z"], &[]);
        ka.keepalive = true;
        m.merge(&ka);
        assert!(rec(&mut m, ka));
        assert_eq!(m.rev, 6, "keepalives change nothing");
        assert_eq!(m.frames.len(), 3, "and are not kept");

        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        let back = NetmapCache::load(&path, &seal, &unpinned());
        assert_eq!(back, m);
        let snap = back.as_snapshot();
        assert!(snap.full_snapshot);
        assert_eq!((snap.rev, snap.upsert_peers.len()), (6, 2));

        m.merge(&d(7, true, &["x"], &[]));
        assert_eq!(m.peers.keys().collect::<Vec<_>>(), vec!["x"]);

        // A controller restored from backup: its snapshot's lower revision wins.
        m.merge(&d(3, true, &["y"], &[]));
        assert_eq!(m.rev, 3);
        m.merge(&d(2, false, &["w"], &[]));
        assert_eq!(m.rev, 3, "an older increment never lowers it");

        std::fs::write(&path, b"junk").unwrap();
        assert_eq!(
            NetmapCache::load(&path, &seal, &unpinned()),
            NetmapCache::default()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── #371: the saved map is sealed to the node ──────────────────────

    fn seal_for(key: u8, mesh: &str, node: &str) -> NetmapSeal {
        NetmapSeal::new(&[key; 32], mesh, node)
    }

    /// The saved map's JSON is the same as `serde_json::to_vec`, written
    /// into one buffer of exactly its size: counted first, so nothing
    /// reallocates and leaves a copy of the plaintext behind (#469).
    #[test]
    fn netmap_json_is_written_into_one_exact_buffer() {
        let named = vec![RelayEndpoint {
            id: "r-b".into(),
            uri: "relay-b.example:7000".into(),
        }];
        let resolved = |id: &str| {
            Some(vec![RelayEndpoint {
                id: id.into(),
                uri: "198.51.100.9:7000".into(),
            }])
        };
        let mut matching = sample_map();
        matching.relays = Some(named.clone());
        matching.relay_addrs = resolved("r-b");
        // Another list's addresses: left out of what is saved.
        let mut stale = matching.clone();
        stale.relay_addrs = resolved("r-a");
        for (map, has_addrs) in [(sample_map(), false), (matching, true), (stale, false)] {
            let json = map.to_json().unwrap();
            let log = map.log_out();
            assert_eq!(log.relay_addrs.is_some(), has_addrs);
            let expected = serde_json::to_vec(&log).unwrap();
            assert_eq!(*json, expected);
            assert_eq!(json.capacity(), json.len());
            let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(value.get("relay_addrs").is_some(), has_addrs);

            let mut count = ByteCount(0);
            serde_json::to_writer(&mut count, &log).unwrap();
            assert_eq!(count.0, expected.len());
            io::Write::flush(&mut count).unwrap();
        }
    }

    /// Only compiles for a type that wipes itself when dropped.
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    /// The identity, with its private keys, is written the same way as the
    /// saved map: into one buffer of exactly its size (#478).
    #[test]
    fn identity_json_is_written_into_one_exact_buffer() {
        let id = CtrlIdentity {
            version: STATE_VERSION,
            control_url: "http://127.0.0.1:1".into(),
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            local_public: hex_encode(&[1; 32]),
            local_private: Some(hex_encode(&[2; 32]).into()),
            local_pq_seed: Some(hex_encode(&[5; 64]).into()),
            pq_public: None,
            sign_private: hex_encode(&[3; 32]).into(),
            ipv4: Some("100.64.0.2".into()),
            ca_addr: None,
            ctrl_public: Some(hex_encode(&[4; 32])),
            ctrl_rotated_from: None,
        };
        let json = identity_json(&id).unwrap();
        assert_eq!(*json, serde_json::to_vec(&id).unwrap());
        assert_eq!(json.capacity(), json.len());

        // The private keys are wiped when the identity is dropped, so a
        // load-then-save (`repin`) frees no plaintext copy (#478).
        wiped_on_drop(&id.sign_private);
        wiped_on_drop(id.local_private.as_ref().unwrap());
        wiped_on_drop(id.local_pq_seed.as_ref().unwrap());

        // The pending enrolment too, written and held.
        let pend = PendingEnrolment {
            control_url: "http://127.0.0.1:1".into(),
            local_public: hex_encode(&[1; 32]),
            local_private: Some(hex_encode(&[2; 32]).into()),
            local_pq_seed: Some(hex_encode(&[5; 64]).into()),
            sign_private: hex_encode(&[3; 32]).into(),
        };
        let json = pending_json(&pend).unwrap();
        assert_eq!(*json, serde_json::to_vec(&pend).unwrap());
        assert_eq!(json.capacity(), json.len());
        wiped_on_drop(&pend.sign_private);
        wiped_on_drop(pend.local_private.as_ref().unwrap());
        wiped_on_drop(pend.local_pq_seed.as_ref().unwrap());

        // What is saved is that JSON, and reads back.
        let dir = test_dir("identity-json");
        let state = dir.join("yip.conf.ctrl");
        save_identity(&state, &id).unwrap();
        assert_eq!(std::fs::read(&state).unwrap(), *identity_json(&id).unwrap());
        assert_eq!(load_identity(&state).unwrap(), Some(id));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Debug output names the node and leaves its private keys out (#478).
    #[test]
    fn the_enrolment_debugs_without_its_private_keys() {
        let (local, pq_seed, sign) = (
            hex_encode(&[2; 32]),
            hex_encode(&[5; 64]),
            hex_encode(&[3; 32]),
        );
        let pend = PendingEnrolment {
            control_url: "http://ctrl".into(),
            local_public: hex_encode(&[1; 32]),
            local_private: Some(local.clone().into()),
            local_pq_seed: Some(pq_seed.clone().into()),
            sign_private: sign.clone().into(),
        };
        let id = CtrlIdentity {
            version: STATE_VERSION,
            control_url: "http://ctrl".into(),
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            local_public: hex_encode(&[1; 32]),
            local_private: pend.local_private.clone(),
            local_pq_seed: pend.local_pq_seed.clone(),
            pq_public: None,
            sign_private: pend.sign_private.clone(),
            ipv4: None,
            ca_addr: None,
            ctrl_public: None,
            ctrl_rotated_from: None,
        };
        for shown in [format!("{pend:?}"), format!("{id:?}")] {
            assert!(!shown.contains(&local), "{shown}");
            assert!(!shown.contains(&pq_seed), "{shown}");
            assert!(!shown.contains(&sign), "{shown}");
            assert!(shown.contains("http://ctrl"), "{shown}");
            assert!(shown.contains("redacted"), "{shown}");
        }
        let none = PendingEnrolment {
            local_private: None,
            local_pq_seed: None,
            ..pend
        };
        let shown_none = format!("{none:?}");
        assert!(shown_none.contains("local_private: None"), "{shown_none}");
        assert!(shown_none.contains("local_pq_seed: None"), "{shown_none}");
    }

    /// Legacy `control_state` JSON saved before `local_pq_seed` existed still
    /// deserializes cleanly with `local_pq_seed: None`.
    #[test]
    fn legacy_control_state_without_local_pq_seed_deserializes() {
        let legacy_json = serde_json::json!({
            "version": STATE_VERSION,
            "control_url": "http://127.0.0.1:1",
            "mesh_id": "m1",
            "node_id": "n1",
            "local_public": hex_encode(&[1; 32]),
            "local_private": hex_encode(&[2; 32]),
            "sign_private": hex_encode(&[3; 32]),
        });
        let dir = test_dir("legacy-ctrl-state");
        let state = dir.join("yip.conf.ctrl");
        std::fs::write(&state, serde_json::to_vec(&legacy_json).unwrap()).unwrap();

        let id = load_identity(&state).unwrap().unwrap();
        assert_eq!(id.local_pq_seed, None);
        assert_eq!(id.local_public, hex_encode(&[1; 32]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_cli_keys_keeps_pq_seed_in_zeroizing() {
        let dir = test_dir("resolve-cli-keys-zeroizing");
        let state = dir.join("yip.conf.ctrl");
        let (_, _, fresh_seed): ([u8; 32], [u8; 32], Option<zeroize::Zeroizing<[u8; 64]>>) =
            resolve_cli_keys(&state, "https://ctrl.example.com").unwrap();
        assert!(fresh_seed.is_some());

        let expected_seed = [0x42u8; 64];
        let id = CtrlIdentity {
            version: STATE_VERSION,
            control_url: "https://ctrl.example.com".into(),
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            local_public: hex_encode(&[1; 32]),
            local_private: Some(hex_encode(&[2; 32]).into()),
            local_pq_seed: Some(hex_encode(&expected_seed).into()),
            pq_public: None,
            sign_private: hex_encode(&[3; 32]).into(),
            ipv4: None,
            ca_addr: None,
            ctrl_public: None,
            ctrl_rotated_from: None,
        };
        std::fs::write(&state, serde_json::to_vec(&id).unwrap()).unwrap();
        let (_, _, loaded_seed): ([u8; 32], [u8; 32], Option<zeroize::Zeroizing<[u8; 64]>>) =
            resolve_cli_keys(&state, "https://ctrl.example.com").unwrap();
        assert_eq!(loaded_seed.as_deref(), Some(&expected_seed));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The config text, which holds the private key, is built in one
    /// buffer of exactly its size (#478).
    #[test]
    fn config_text_is_written_into_one_exact_buffer() {
        let text = config_text(&[("device", "yip0"), ("local_private", "abcdef"), ("x", "")]);
        assert_eq!(*text, "device=yip0\nlocal_private=abcdef\nx=\n");
        assert_eq!(text.capacity(), text.len());
    }

    /// The buffer refuses to grow: a write past its capacity fails and
    /// leaves it as it was, while one that fills it exactly succeeds.
    #[test]
    fn a_fixed_buffer_never_reallocates() {
        use std::io::Write;
        let mut v = Vec::with_capacity(4);
        let cap = v.capacity();
        let ptr = v.as_ptr();
        let mut w = FixedBuf(&mut v);
        assert_eq!(w.write(b"ab").unwrap(), 2);
        assert!(w.write(b"cde").is_err());
        assert_eq!(w.write(&b"cdef"[..cap - 2]).unwrap(), cap - 2);
        assert!(w.write(b"x").is_err());
        w.flush().unwrap();
        assert_eq!(&v[..2], b"ab");
        assert_eq!(v.len(), cap);
        assert_eq!((v.capacity(), v.as_ptr()), (cap, ptr));
    }

    fn sample_map() -> NetmapCache {
        let mut m = NetmapCache::default();
        let mut snap = d(4, true, &["a", "b"], &[]);
        snap.self_ipv4 = Some("10.55.0.7/16".into());
        rec(&mut m, snap);
        m
    }

    /// A sealed file of `sample_map()` under `seal_for(7, "m1", "n1")`.
    fn sealed_sample(dir: &Path) -> (PathBuf, Vec<u8>) {
        let path = netmap_path(&dir.join("s"));
        sample_map().save(&path, &seal_for(7, "m1", "n1")).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    }

    fn read_bytes(
        dir: &Path,
        bytes: &[u8],
        seal: &NetmapSeal,
    ) -> Result<NetmapCache, NetmapReject> {
        let path = dir.join("probe.netmap");
        std::fs::write(&path, bytes).unwrap();
        let r = NetmapCache::read(&path, seal, &unpinned());
        if r.is_err() {
            assert_eq!(
                NetmapCache::load(&path, seal, &unpinned()),
                NetmapCache::default(),
                "a rejected map is an empty one"
            );
        }
        r
    }

    #[test]
    fn a_map_older_than_max_age_is_ignored_and_younger_or_equal_is_kept() {
        let dir = test_dir("max-age");
        let (path, _) = sealed_sample(&dir);
        let seal = seal_for(7, "m1", "n1");
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(100))
            .unwrap();
        drop(f);
        // No limit: kept, age reported.
        let (m, age) = NetmapCache::load_with_max_age(&path, &seal, &unpinned(), None);
        assert_eq!(m, sample_map());
        assert!(age.unwrap() >= std::time::Duration::from_secs(100));
        // Limit above the age: kept.
        let (m, age) = NetmapCache::load_with_max_age(
            &path,
            &seal,
            &unpinned(),
            Some(std::time::Duration::from_secs(500)),
        );
        assert_eq!(m, sample_map());
        assert!(age.is_some());
        // Limit below the age: ignored, no age.
        let (m, age) = NetmapCache::load_with_max_age(
            &path,
            &seal,
            &unpinned(),
            Some(std::time::Duration::from_secs(50)),
        );
        assert_eq!(m, NetmapCache::default());
        assert_eq!(age, None);
        // Exact boundary: age == limit is kept, age == limit + 1ns expires.
        let limit = std::time::Duration::from_secs(60);
        assert!(!NetmapCache::exceeds_max_age(limit, limit));
        assert!(NetmapCache::exceeds_max_age(
            limit + std::time::Duration::from_nanos(1),
            limit
        ));
        // Dated ahead: a little is clock skew; more, and its age is unknown.
        let now = std::time::SystemTime::now();
        assert_eq!(NetmapCache::age_at(now - limit, now), Some(limit));
        assert_eq!(
            NetmapCache::age_at(now + limit, now),
            Some(std::time::Duration::ZERO)
        );
        assert_eq!(
            NetmapCache::age_at(now + limit + std::time::Duration::from_nanos(1), now),
            None
        );
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(now + std::time::Duration::from_secs(3_600))
            .unwrap();
        drop(f);
        let (m, age) = NetmapCache::load_with_max_age(&path, &seal, &unpinned(), Some(limit));
        assert_eq!((m, age), (NetmapCache::default(), None));
        let (m, _) = NetmapCache::load_with_max_age(&path, &seal, &unpinned(), None);
        assert_eq!(m, sample_map(), "without a limit its date does not matter");
        // No file is not an old file.
        let gone = dir.join("none");
        let (m, age) = NetmapCache::load_with_max_age(&gone, &seal, &unpinned(), Some(limit));
        assert_eq!((m, age), (NetmapCache::default(), None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_sealed_map_round_trips_and_hides_its_contents() {
        let dir = test_dir("seal-rt");
        let (path, bytes) = sealed_sample(&dir);
        let seal = seal_for(7, "m1", "n1");
        assert_eq!(
            NetmapCache::read(&path, &seal, &unpinned()),
            Ok(sample_map())
        );
        assert_eq!(NetmapCache::load(&path, &seal, &unpinned()), sample_map());
        assert_eq!(&bytes[..8], b"YIPNMC1\0");
        let json = sample_map().to_json().unwrap();
        // magic + nonce + ciphertext of the JSON + tag
        assert_eq!(bytes.len(), 8 + 12 + json.len() + 16);
        assert!(
            !bytes.windows(6).any(|w| w == b"10.55." || w == b"\"rev\":"),
            "no plaintext on disk"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_seal_matches_an_independent_implementation() {
        // Python `cryptography`: HKDF-SHA256(ikm=[7;32], salt="", info=
        // "yipd netmap cache v1") -> ChaCha20-Poly1305, nonce [9;12], AAD
        // magic || be32(len) mesh || be32(len) node.
        let want = "5949504e4d4331000909090909090909090909090f9a90f097100ce94873d3a0\
                    2adf7d0aa6e2662a994b432689dd946900e200a8264bbd93";
        let seal = seal_for(7, "m1", "n1");
        let plain = br#"{"rev":1,"peers":{}}"#;
        let got = seal.seal_with_nonce(plain, [9; 12]);
        assert_eq!(hex_encode(&got), want);
        assert_eq!(seal.open(&got).map(|p| p.to_vec()), Ok(plain.to_vec()));
    }

    #[test]
    fn a_seal_debugs_without_its_key() {
        let seal = seal_for(7, "m1", "n1");
        assert_eq!(format!("{seal:?}"), "NetmapSeal(..)");
    }

    #[test]
    fn every_save_uses_a_fresh_nonce() {
        let seal = seal_for(7, "m1", "n1");
        let a = seal.seal(b"same").unwrap();
        let b = seal.seal(b"same").unwrap();
        assert_ne!(a[8..20], b[8..20]);
        assert_eq!(seal.open(&a).map(|p| p.to_vec()), Ok(b"same".to_vec()));
        assert_eq!(seal.open(&b).map(|p| p.to_vec()), Ok(b"same".to_vec()));
    }

    #[test]
    fn a_flipped_byte_anywhere_is_rejected() {
        let dir = test_dir("seal-flip");
        let (_, good) = sealed_sample(&dir);
        let seal = seal_for(7, "m1", "n1");
        let n = good.len();
        // magic, nonce, ciphertext, tag
        for (at, want) in [
            (0, NetmapReject::BadMagic),
            (7, NetmapReject::BadMagic),
            (8, NetmapReject::AuthFailed),
            (19, NetmapReject::AuthFailed),
            (20, NetmapReject::AuthFailed),
            (n - 17, NetmapReject::AuthFailed),
            (n - 16, NetmapReject::AuthFailed),
            (n - 1, NetmapReject::AuthFailed),
        ] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            assert_eq!(read_bytes(&dir, &bad, &seal), Err(want), "byte {at}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_truncated_map_is_rejected() {
        let dir = test_dir("seal-trunc");
        let (_, good) = sealed_sample(&dir);
        let seal = seal_for(7, "m1", "n1");
        for (len, want) in [
            (0, NetmapReject::BadMagic),
            (4, NetmapReject::BadMagic),
            (8, NetmapReject::TooShort),
            (35, NetmapReject::TooShort),
            (36, NetmapReject::AuthFailed),
            (good.len() - 1, NetmapReject::AuthFailed),
        ] {
            assert_eq!(
                read_bytes(&dir, &good[..len], &seal),
                Err(want),
                "{len} bytes"
            );
        }
        // The shortest sealed file (empty plaintext) is 36 bytes and opens.
        let empty = seal.seal(b"").unwrap();
        assert_eq!(empty.len(), 36);
        assert_eq!(seal.open(&empty).map(|p| p.to_vec()), Ok(Vec::new()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_map_sealed_for_another_node_or_mesh_is_rejected() {
        let dir = test_dir("seal-other");
        let (_, good) = sealed_sample(&dir);
        for other in [
            seal_for(8, "m1", "n1"),
            seal_for(7, "m2", "n1"),
            seal_for(7, "m1", "n2"),
            seal_for(7, "n1", "m1"),
        ] {
            assert_eq!(
                read_bytes(&dir, &good, &other),
                Err(NetmapReject::AuthFailed),
                "{other:?}"
            );
        }
        // The ids are length-prefixed: moving a byte from one to the other
        // is a different binding.
        let ab_c = seal_for(7, "ab", "c").seal(b"x").unwrap();
        assert_eq!(
            seal_for(7, "a", "bc").open(&ab_c),
            Err(NetmapReject::AuthFailed)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unsealed_map_from_an_older_yipd_is_ignored() {
        let dir = test_dir("seal-legacy");
        let seal = seal_for(7, "m1", "n1");
        let plain = sample_map().to_json().unwrap();
        assert_eq!(read_bytes(&dir, &plain, &seal), Err(NetmapReject::Unsealed));
        // As written before #464, too.
        let legacy = br#"{"rev":4,"peers":{}}"#;
        assert_eq!(read_bytes(&dir, legacy, &seal), Err(NetmapReject::Unsealed));
        assert_eq!(
            read_bytes(&dir, b"junk", &seal),
            Err(NetmapReject::BadMagic)
        );
        assert_eq!(
            read_bytes(&dir, b"{\"not\":\"a map\"}", &seal),
            Err(NetmapReject::BadMagic)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_authentic_file_that_is_not_a_map_is_rejected() {
        let dir = test_dir("seal-contents");
        let seal = seal_for(7, "m1", "n1");
        let sealed = seal.seal(b"not json").unwrap();
        assert_eq!(
            read_bytes(&dir, &sealed, &seal),
            Err(NetmapReject::BadContents)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_map_is_empty_and_an_unreadable_one_is_rejected() {
        let dir = test_dir("seal-missing");
        let seal = seal_for(7, "m1", "n1");
        let path = dir.join("none.netmap");
        assert_eq!(
            NetmapCache::read(&path, &seal, &unpinned()),
            Err(NetmapReject::Missing)
        );
        assert_eq!(
            NetmapCache::load(&path, &seal, &unpinned()),
            NetmapCache::default()
        );
        // A directory where the file should be.
        assert!(matches!(
            NetmapCache::read(&dir, &seal, &unpinned()),
            Err(NetmapReject::Unreadable(k)) if k != io::ErrorKind::NotFound
        ));
        assert_eq!(
            NetmapCache::load(&dir, &seal, &unpinned()),
            NetmapCache::default()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn each_rejection_is_logged_once_by_class_and_path_and_a_missing_map_is_not() {
        let p = Path::new("/var/lib/yip/n.ctrl.netmap");
        assert_eq!(NetmapReject::Missing.message(p), None);
        let warn = |class: &str| {
            Some(format!(
                "yipd: warning: /var/lib/yip/n.ctrl.netmap: saved network map rejected \
                 ({class}); starting without it"
            ))
        };
        assert_eq!(NetmapReject::BadMagic.message(p), warn("bad magic"));
        assert_eq!(NetmapReject::TooShort.message(p), warn("too short"));
        assert_eq!(
            NetmapReject::AuthFailed.message(p),
            warn("failed authentication")
        );
        assert_eq!(
            NetmapReject::BadContents.message(p),
            warn("not a network map")
        );
        assert_eq!(
            NetmapReject::Unreadable(io::ErrorKind::PermissionDenied).message(p),
            warn("unreadable: permission denied")
        );
        assert_eq!(
            NetmapReject::Unsealed.message(p),
            warn("unsealed: written by an older yipd or edited")
        );
        assert_eq!(
            NetmapReject::Unverified.message(p),
            warn("not verified: written by an older yipd")
        );
        assert_eq!(
            NetmapReject::Refused(Refusal::NoSnapshot).message(p),
            warn("a frame is refused: does not start with a full snapshot")
        );
    }

    #[test]
    fn a_saved_map_is_private_and_a_save_replaces_a_rejected_one() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = test_dir("seal-mode");
        let seal = seal_for(7, "m1", "n1");
        let path = dir.join("m.netmap");
        // A map sealed under another key (a rotated static key) ...
        sample_map().save(&path, &seal_for(8, "m1", "n1")).unwrap();
        assert_eq!(
            NetmapCache::read(&path, &seal, &unpinned()),
            Err(NetmapReject::AuthFailed)
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        sample_map().save(&path, &seal).unwrap();
        // ... is replaced by the next save, at 0600.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            NetmapCache::read(&path, &seal, &unpinned()),
            Ok(sample_map())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_cached_relay_list_follows_the_controller_and_survives_a_restart() {
        use yip_proto::ctrl::RelayEndpoint;
        let dir = test_dir("netmap-relays");
        let list = |uri: &str| {
            Some(vec![RelayEndpoint {
                id: "r".into(),
                uri: uri.into(),
            }])
        };
        let mut m = NetmapCache::default();
        rec(&mut m, d(1, true, &["a"], &[]));
        assert_eq!(m.relays, None);
        let mut with = d(2, false, &[], &[]);
        with.relays = list("198.51.100.1:7000");
        m.merge(&with);
        // No list: unchanged, even on a full snapshot.
        m.merge(&d(3, true, &["a"], &[]));
        assert_eq!(m.relays, list("198.51.100.1:7000"));
        let mut next = d(4, false, &[], &[]);
        next.relays = list("198.51.100.2:7000");
        rec(&mut m, next);

        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        let back = NetmapCache::load(&path, &seal, &unpinned());
        assert_eq!(back.relays, list("198.51.100.2:7000"));
        assert_eq!(back.as_snapshot().relays, list("198.51.100.2:7000"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_relay_list_leaves_the_addresses_in_use() {
        use yip_proto::ctrl::RelayEndpoint;
        let ep = |uri: &str| RelayEndpoint {
            id: "r".into(),
            uri: uri.into(),
        };
        let mut m = NetmapCache::default();
        let mut snap = d(2, true, &[], &[]);
        snap.relays = Some(vec![ep("relay.example:7000")]);
        rec(&mut m, snap);
        m.relay_addrs = Some(vec![ep("198.51.100.9:7000")]);
        // The relays in use change only once a list resolves (the sync
        // client records that), not when one arrives.
        let mut next = d(3, false, &[], &[]);
        next.relays = Some(vec![ep("other.example:7000")]);
        rec(&mut m, next);
        assert_eq!(m.relays, Some(vec![ep("other.example:7000")]));
        assert_eq!(m.relay_addrs, Some(vec![ep("198.51.100.9:7000")]));
        // Saved and loaded with them.
        let dir = test_dir("netmap-relay-addrs");
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        assert_eq!(NetmapCache::load(&path, &seal, &unpinned()), m);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_merged_map_from_before_the_map_was_signed_is_not_used() {
        // Sealed as #465 writes it: merged, so nothing in it can be
        // verified, even by a node that pinned no key.
        let dir = test_dir("netmap-legacy-merged");
        let seal = seal_for(7, "m1", "n1");
        for json in [
            &br#"{"rev":9,"peers":{}}"#[..],
            br#"{"rev":9,"peers":{},"relays":[{"id":"r1","uri":"198.51.100.3:7000"}]}"#,
        ] {
            let sealed = seal.seal(json).unwrap();
            assert_eq!(
                read_bytes(&dir, &sealed, &seal),
                Err(NetmapReject::Unverified)
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── #464: the saved map is verified again under the pinned key ─────

    use crate::ctrl_verify::testkit::{key, sign, signed};

    /// Records `f`, signed for `(m1, n1, nonce)`.
    fn rec_signed(m: &mut NetmapCache, nonce: &str, f: NetmapFrame) {
        assert!(m.record(nonce, f));
    }

    /// Two streams' frames signed by key 1: a snapshot at 4, a delta to 6,
    /// then (after a reconnect) a presence update at 6.
    fn signed_map() -> NetmapCache {
        let mut m = NetmapCache::default();
        let ids = ("m1", "n1", "s1");
        // A snapshot answering `since=2` (the node was at 2, and the
        // controller resent everything): it starts the log on any base.
        rec_signed(
            &mut m,
            "s1",
            signed(&key(1), ids, 0, 2, d(4, true, &["a"], &[])),
        );
        rec_signed(
            &mut m,
            "s1",
            signed(&key(1), ids, 1, 4, d(6, false, &["b"], &["a"])),
        );
        let ids = ("m1", "n1", "s2");
        rec_signed(
            &mut m,
            "s2",
            signed(&key(1), ids, 0, 6, d(6, false, &["c"], &[])),
        );
        m
    }

    /// `m`'s frames sealed as a saved map, with `edit` applied to them
    /// first (by someone holding the seal key).
    fn tampered(dir: &Path, m: &NetmapCache, edit: impl FnOnce(&mut Vec<CachedFrame>)) -> Vec<u8> {
        let mut frames = m.frames.clone();
        edit(&mut frames);
        let forged = NetmapCache {
            frames,
            ..NetmapCache::default()
        };
        let path = dir.join("forged.netmap");
        forged.save(&path, &seal_for(7, "m1", "n1")).unwrap();
        std::fs::read(&path).unwrap()
    }

    fn read_pinned(dir: &Path, bytes: &[u8], pin: u8) -> Result<NetmapCache, NetmapReject> {
        let path = dir.join("probe.netmap");
        std::fs::write(&path, bytes).unwrap();
        let r = NetmapCache::read(&path, &seal_for(7, "m1", "n1"), &pinned(pin));
        if r.is_err() {
            let empty = NetmapCache::load(&path, &seal_for(7, "m1", "n1"), &pinned(pin));
            assert_eq!(
                empty,
                NetmapCache::default(),
                "a rejected map is an empty one"
            );
        }
        r
    }

    #[test]
    fn a_saved_map_of_signed_frames_loads_under_the_pinned_key() {
        let dir = test_dir("netmap-signed");
        let m = signed_map();
        assert_eq!(m.rev, 6);
        assert_eq!(m.peers.keys().collect::<Vec<_>>(), vec!["b", "c"]);
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        assert_eq!(NetmapCache::read(&path, &seal, &pinned(1)), Ok(m.clone()));
        assert_eq!(NetmapCache::read(&path, &seal, &unpinned()), Ok(m));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn relay(id: &str, uri: &str) -> RelayEndpoint {
        RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        }
    }

    /// A snapshot signed by key 1 carrying `carried`, saved with `saved`
    /// and `addrs` as the relay list in use and its resolution (by someone
    /// holding the seal key), then read back under key 1.
    fn relays_read_back(
        tag: &str,
        carried: Option<Vec<RelayEndpoint>>,
        saved: Option<Vec<RelayEndpoint>>,
        addrs: Option<Vec<RelayEndpoint>>,
    ) -> NetmapCache {
        let dir = test_dir(tag);
        let mut snap = d(4, true, &["a"], &[]);
        snap.relays = carried;
        let mut m = NetmapCache::default();
        rec_signed(
            &mut m,
            "s1",
            signed(&key(1), ("m1", "n1", "s1"), 0, 2, snap),
        );
        m.relays = saved;
        m.relay_addrs = addrs;
        let path = dir.join("relays.netmap");
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        let back = NetmapCache::read(&path, &seal, &pinned(1)).unwrap();
        let _ = std::fs::remove_dir_all(dir);
        back
    }

    #[test]
    fn saved_relay_addresses_no_signed_list_vouches_for_are_dropped() {
        let good = vec![relay("r1", "198.51.100.1:7000")];
        let made_up = vec![relay("r1", "203.0.113.66:7000")];
        // Beside a signed list of addresses: they must be that list.
        let m = relays_read_back(
            "relays-fabricated",
            Some(good.clone()),
            Some(good.clone()),
            Some(made_up.clone()),
        );
        assert_eq!(m.relays, Some(good.clone()));
        assert_eq!(m.relay_addrs, None);
        // One more relay than was signed.
        let mut more = good.clone();
        more.push(relay("r2", "203.0.113.67:7000"));
        let m = relays_read_back(
            "relays-extra",
            Some(good.clone()),
            Some(good.clone()),
            Some(more),
        );
        assert_eq!(m.relay_addrs, None);
        // With no list signed at all.
        let m = relays_read_back("relays-none-signed", None, None, Some(made_up.clone()));
        assert_eq!((m.relays, m.relay_addrs), (None, None));
    }

    #[test]
    fn a_saved_relay_list_vouches_for_nothing_by_itself() {
        let made_up = vec![relay("r1", "203.0.113.66:7000")];
        // The list in use and its addresses agree, but no frame sent them.
        let m = relays_read_back(
            "relays-self-vouched",
            None,
            Some(made_up.clone()),
            Some(made_up.clone()),
        );
        assert_eq!((m.relays, m.relay_addrs), (None, None));
        // The frames' own list stands, without addresses.
        let signed_list = vec![relay("r1", "198.51.100.1:7000")];
        let m = relays_read_back(
            "relays-self-vouched-signed",
            Some(signed_list.clone()),
            Some(made_up.clone()),
            Some(made_up),
        );
        assert_eq!((m.relays, m.relay_addrs), (Some(signed_list), None));
    }

    #[test]
    fn saved_relay_addresses_are_checked_entry_by_entry() {
        let named = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r2", "relay.example:7000"),
        ];
        let read = |tag: &str, addrs: Vec<RelayEndpoint>| {
            relays_read_back(tag, Some(named.clone()), Some(named.clone()), Some(addrs)).relay_addrs
        };
        // The address entry swapped, beside a host that resolved.
        let swapped = vec![
            relay("r1", "203.0.113.66:7000"),
            relay("r2", "198.51.100.9:7000"),
        ];
        assert_eq!(read("relays-mixed-swapped", swapped), None);
        // An extra entry.
        let extra = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r2", "198.51.100.9:7000"),
            relay("r3", "203.0.113.66:7000"),
        ];
        assert_eq!(read("relays-mixed-extra", extra), None);
        // One entry short.
        assert_eq!(
            read("relays-mixed-short", vec![relay("r1", "198.51.100.1:7000")]),
            None
        );
        // Another id (the addresses of a list from before).
        let other_id = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r-old", "198.51.100.9:7000"),
        ];
        assert_eq!(read("relays-mixed-id", other_id), None);
        // A host "resolved" to anything but an address.
        let not_addr = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r2", "elsewhere.example:7000"),
        ];
        assert_eq!(read("relays-mixed-not-addr", not_addr), None);
    }

    #[test]
    fn addresses_of_another_list_are_not_saved_with_it() {
        let mut m = NetmapCache::default();
        let mut snap = d(4, true, &["a"], &[]);
        snap.relays = Some(vec![relay("r-b", "relay-b.example:7000")]);
        rec(&mut m, snap);
        let json = |m: &NetmapCache| {
            serde_json::from_slice::<serde_json::Value>(&m.to_json().unwrap()).unwrap()
        };
        // Still the previous list's addresses (B waits for DNS).
        m.relay_addrs = Some(vec![relay("r-a", "198.51.100.9:7000")]);
        assert_eq!(json(&m).get("relay_addrs"), None);
        // B's own are saved.
        m.relay_addrs = Some(vec![relay("r-b", "198.51.100.20:7000")]);
        assert_eq!(
            json(&m)["relay_addrs"][0]["uri"],
            serde_json::json!("198.51.100.20:7000")
        );
    }

    #[test]
    fn a_signed_relay_list_keeps_its_resolution() {
        let good = vec![relay("r1", "198.51.100.1:7000")];
        let m = relays_read_back(
            "relays-matching",
            Some(good.clone()),
            Some(good.clone()),
            Some(good.clone()),
        );
        assert_eq!((m.relays, m.relay_addrs), (Some(good.clone()), Some(good)));
        // A list naming a host keeps its resolution: it cannot be checked
        // without DNS.
        let named = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r2", "relay.example:7000"),
        ];
        let addrs = vec![
            relay("r1", "198.51.100.1:7000"),
            relay("r2", "198.51.100.9:7000"),
        ];
        let m = relays_read_back(
            "relays-named",
            Some(named.clone()),
            Some(named.clone()),
            Some(addrs.clone()),
        );
        assert_eq!((m.relays, m.relay_addrs), (Some(named), Some(addrs)));
        // No list in use (every signed one was refused): no addresses.
        let m = relays_read_back(
            "relays-refused",
            Some(vec![relay("r1", "198.51.100.1:7000")]),
            None,
            Some(vec![relay("r1", "198.51.100.1:7000")]),
        );
        assert_eq!((m.relays, m.relay_addrs), (None, None));
    }

    #[test]
    fn a_saved_map_under_another_key_is_refused() {
        let dir = test_dir("netmap-other-key");
        let bytes = tampered(&dir, &signed_map(), |_| {});
        assert_eq!(
            read_pinned(&dir, &bytes, 2),
            Err(NetmapReject::Refused(Refusal::BadSignature))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_tampered_saved_map_is_refused() {
        let dir = test_dir("netmap-tampered");
        let m = signed_map();
        // A peer slipped into a signed frame.
        let bytes = tampered(&dir, &m, |f| {
            f[1].frame.delta.upsert_peers.push(peer("evil"))
        });
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::BadSignature))
        );
        // A frame moved to another stream.
        let bytes = tampered(&dir, &m, |f| f[2].nonce = "s1".into());
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::BadSignature))
        );
        // A signature stripped.
        let bytes = tampered(&dir, &m, |f| f[1].frame.sig = None);
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::Unsigned))
        );
        // A revoking delta dropped: the next frame no longer follows on.
        let bytes = tampered(&dir, &m, |f| {
            f.remove(1);
        });
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::WrongBase {
                want: 4,
                got: 6
            }))
        );
        // The snapshot dropped.
        let bytes = tampered(&dir, &m, |f| {
            f.remove(0);
        });
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::NoSnapshot))
        );
        // Re-signed by another key, the chain intact.
        let bytes = tampered(&dir, &m, |f| {
            for cf in f.iter_mut() {
                let nonce = cf.nonce.clone();
                sign(&key(2), ("m1", "n1", &nonce), &mut cf.frame);
            }
        });
        assert_eq!(
            read_pinned(&dir, &bytes, 1),
            Err(NetmapReject::Refused(Refusal::BadSignature))
        );
        // Unpinned nodes do not check, but still need a snapshot first.
        let bytes = tampered(&dir, &m, |f| {
            f.remove(0);
        });
        let path = dir.join("probe.netmap");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            NetmapCache::read(&path, &seal_for(7, "m1", "n1"), &unpinned()),
            Err(NetmapReject::Refused(Refusal::NoSnapshot))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_saved_log_restarts_at_each_snapshot_and_is_bounded() {
        let mut m = NetmapCache::default();
        assert!(rec(&mut m, d(1, true, &["a"], &[])));
        for i in 1..MAX_LOG_FRAMES {
            assert!(rec(&mut m, d(1, false, &["a"], &[])), "{i}");
        }
        assert_eq!(m.frames.len(), MAX_LOG_FRAMES);
        assert!(
            !rec(&mut m, d(1, false, &["b"], &[])),
            "full: ask for a snapshot"
        );
        assert!(rec(&mut m, d(2, true, &["c"], &[])));
        assert_eq!(m.frames.len(), 1);
        assert_eq!(m.peers.keys().collect::<Vec<_>>(), vec!["c"]);
    }

    #[test]
    fn with_require_signed_an_unpinned_node_does_not_load_its_saved_map() {
        let dir = test_dir("netmap-require");
        let m = sample_map();
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        m.save(&path, &seal).unwrap();
        let strict = NetmapTrust {
            require_signed: true,
            ..unpinned()
        };
        assert_eq!(
            NetmapCache::read(&path, &seal, &strict),
            Err(NetmapReject::Refused(Refusal::NoPin))
        );
        assert_eq!(NetmapCache::read(&path, &seal, &unpinned()), Ok(m));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_saved_relay_list_no_verified_frame_carried_is_not_used() {
        let ep = |id: &str, uri: &str| RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        };
        let good = vec![ep("r1", "relay.example:7000")];
        let resolved = vec![ep("r1", "198.51.100.9:7000")];
        let dir = test_dir("netmap-relays-local");
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        let read = |m: &NetmapCache| {
            m.save(&path, &seal).unwrap();
            NetmapCache::read(&path, &seal, &unpinned()).unwrap()
        };
        let mut snap = d(4, true, &["a"], &[]);
        snap.relays = Some(good.clone());
        let mut m = NetmapCache::default();
        rec(&mut m, snap);
        rec(&mut m, d(5, false, &["b"], &[]));
        m.relay_addrs = Some(resolved.clone());

        // A list a frame carried is used (the last good one after a
        // refusal), with its resolution.
        let back = read(&m);
        assert_eq!(back.relays, Some(good.clone()));
        assert_eq!(back.relay_addrs, Some(resolved.clone()));
        // The resolved list in use vouches for nothing by itself (a
        // hostname list refused once resolved is dropped for it until a
        // restart): the frames' own list is used, resolved afresh.
        m.relays = Some(resolved.clone());
        let back = read(&m);
        assert_eq!(back.relays, Some(good.clone()));
        assert_eq!(back.relay_addrs, None);
        // A list no frame carried (written by whoever holds the seal key)
        // is not used either.
        m.relays = Some(vec![ep("evil", "203.0.113.66:7000")]);
        assert_eq!(read(&m).relays, Some(good.clone()));
        // No list is fine.
        m.relays = None;
        assert_eq!(read(&m).relays, None);

        // A log with no frames vouches for no list at all.
        let empty = NetmapCache {
            relays: Some(resolved.clone()),
            relay_addrs: Some(resolved.clone()),
            ..NetmapCache::default()
        };
        assert_eq!(read(&empty).relays, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn with_require_signed_and_no_pin_even_an_empty_saved_map_is_refused() {
        let dir = test_dir("netmap-require-empty");
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        NetmapCache::default().save(&path, &seal).unwrap();
        let strict = NetmapTrust {
            require_signed: true,
            ..unpinned()
        };
        assert_eq!(
            NetmapCache::read(&path, &seal, &strict),
            Err(NetmapReject::Refused(Refusal::NoPin))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_saved_log_is_bounded_in_bytes_too() {
        let one = |m: &NetmapCache| {
            let mut n = ByteCount(0);
            serde_json::to_writer(&mut n, &m.frames[0]).unwrap();
            n.0
        };
        let mut m = NetmapCache::default();
        rec(&mut m, d(1, true, &["a"], &[]));
        assert_eq!(m.log_bytes, one(&m));
        // A peer list that fills the cap at once.
        let mut big = d(2, false, &["b"], &[]);
        big.upsert_peers[0].routes_v4 = vec!["10.0.0.0/8".into(); MAX_LOG_BYTES / 12];
        assert!(!rec(&mut m, big), "past the byte cap: ask for a snapshot");
        assert!(m.log_bytes > MAX_LOG_BYTES);
        // A snapshot starts the count again; the saved log counts the same.
        assert!(rec(&mut m, d(3, true, &["c"], &[])));
        assert_eq!(m.log_bytes, one(&m));
        let dir = test_dir("netmap-bytes");
        let path = netmap_path(&dir.join("s"));
        let seal = seal_for(7, "m1", "n1");
        rec(&mut m, d(4, false, &["d"], &[]));
        m.save(&path, &seal).unwrap();
        assert_eq!(NetmapCache::read(&path, &seal, &unpinned()), Ok(m));
        let _ = std::fs::remove_dir_all(dir);
    }
}
