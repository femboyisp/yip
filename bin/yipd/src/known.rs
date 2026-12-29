//! The addresses of the controller and the relays (#573).
//!
//! The system resolver's queries cannot carry the underlay mark. With an exit
//! route up they go through the tunnel, and the tunnel may need the very name
//! that is being looked up. So the last good answer for each name is kept,
//! here for as long as yipd runs and, once the far end has proved who it is,
//! in a file beside the enrolment for the next start.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Controller,
    Relay,
}

/// A host yipd must reach outside the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Needed {
    pub role: Role,
    pub host: String,
    /// Empty until its name has been resolved once.
    pub addrs: Vec<IpAddr>,
}

#[derive(Debug, Default)]
struct Known {
    file: Option<PathBuf>,
    /// Host by host, the last good answer.
    last: BTreeMap<String, Vec<SocketAddr>>,
    /// What `file` holds.
    saved: BTreeMap<String, Vec<IpAddr>>,
    needed: Vec<(Role, String)>,
}

impl Known {
    fn resolve(
        &mut self,
        host: &str,
        port: u16,
        found: io::Result<Vec<SocketAddr>>,
    ) -> io::Result<Vec<SocketAddr>> {
        let why = match found {
            Ok(v) if !v.is_empty() => {
                self.last.insert(host.into(), v.clone());
                return Ok(v);
            }
            Ok(_) => io::Error::new(io::ErrorKind::NotFound, "resolved to no addresses"),
            Err(e) => e,
        };
        let last = self.last.get(host).into_iter().flatten();
        let mut old: Vec<SocketAddr> = last.map(|a| SocketAddr::new(a.ip(), port)).collect();
        if old.is_empty() {
            let saved = self.saved.get(host).into_iter().flatten();
            old = saved.map(|ip| SocketAddr::new(*ip, port)).collect();
        }
        if old.is_empty() {
            Err(why)
        } else {
            Ok(old)
        }
    }

    fn addrs(&self, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        match (self.last.get(host), self.saved.get(host)) {
            (Some(l), _) => l.iter().map(SocketAddr::ip).collect(),
            (None, saved) => saved.cloned().unwrap_or_default(),
        }
    }

    /// `ip` answered and proved to be the real one. Returns whether there is
    /// something new to save.
    fn confirm(&mut self, ip: IpAddr) -> bool {
        let is_it = |l: &Vec<SocketAddr>| l.iter().any(|a| a.ip() == ip);
        let hosts = self.last.iter().filter(|(_, l)| is_it(l));
        let new: Vec<String> = hosts
            .map(|(h, _)| h.clone())
            .filter(|h| h.parse::<IpAddr>().is_err() && self.saved.get(h) != Some(&vec![ip]))
            .collect();
        for h in &new {
            self.saved.insert(h.clone(), vec![ip]);
        }
        !new.is_empty()
    }
}

static KNOWN: Mutex<Option<Known>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Known) -> T) -> T {
    let mut k: MutexGuard<'_, Option<Known>> = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    f(k.get_or_insert_with(Known::default))
}

fn read(file: &Path) -> BTreeMap<String, Vec<IpAddr>> {
    let Ok(text) = std::fs::read_to_string(file) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("yipd: ignoring {}: {e}", file.display());
        BTreeMap::new()
    })
}

/// Use `file` for the addresses of earlier runs. Call it before the first
/// lookup.
pub fn open(file: PathBuf) {
    let saved = read(&file);
    with(|k| (k.saved, k.file) = (saved, Some(file)));
}

/// yipd needs `host`, a name or an address, outside the tunnel.
pub fn need(role: Role, host: &str) {
    let entry = (role, host.to_string());
    with(|k| {
        if !k.needed.contains(&entry) {
            k.needed.push(entry);
        }
    });
}

/// Every host given to [`need`], with what is known of it.
pub fn needed() -> Vec<Needed> {
    with(|k| {
        let one = |(role, host): &(Role, String)| Needed {
            role: *role,
            host: host.clone(),
            addrs: k.addrs(host),
        };
        k.needed.iter().map(one).collect()
    })
}

/// What `host` resolved to: `found`, or its last known addresses if the
/// lookup failed.
pub fn or_last_known(
    host: &str,
    port: u16,
    found: io::Result<Vec<SocketAddr>>,
) -> io::Result<Vec<SocketAddr>> {
    with(|k| k.resolve(host, port, found))
}

/// The host at `ip` has proved who it is: keep its address for the next
/// start. A resolver's word alone is never saved.
pub fn confirm(ip: IpAddr) {
    let save = with(|k| {
        let new = k.confirm(ip);
        k.file.clone().filter(|_| new).map(|f| (f, k.saved.clone()))
    });
    let Some((file, saved)) = save else {
        return;
    };
    if let Some(parent) = file.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent);
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let written = serde_json::to_vec(&saved)
        .map_err(io::Error::from)
        .and_then(|json| crate::peer_manager::write_private_atomic(&file, &json));
    if let Err(e) = written {
        eprintln!("yipd: cannot save {}: {e}", file.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    #[test]
    fn a_failed_lookup_uses_the_last_known_addresses() {
        let (a, b) = (at([192, 0, 2, 1], 443), at([192, 0, 2, 2], 443));
        let failed = || Err(io::Error::other("no resolver"));
        let mut k = Known::default();
        assert!(k.resolve("h", 443, failed()).is_err());
        assert!(k.resolve("h", 443, Ok(vec![])).is_err());
        assert_eq!(k.resolve("h", 443, Ok(vec![a])).unwrap(), [a]);
        assert_eq!(k.resolve("h", 443, failed()).unwrap(), [a]);
        assert_eq!(k.resolve("h", 443, Ok(vec![])).unwrap(), [a]);
        let other_port = at([192, 0, 2, 1], 80);
        assert_eq!(k.resolve("h", 80, failed()).unwrap(), [other_port]);
        assert_eq!(k.resolve("h", 443, Ok(vec![b])).unwrap(), [b]);
        assert_eq!(k.resolve("h", 443, failed()).unwrap(), [b]);
        assert!(k.resolve("other", 443, failed()).is_err());
    }

    /// An answer that nothing confirmed does not outlive the process.
    #[test]
    fn only_an_address_that_proved_itself_is_saved() {
        let mut k = Known::default();
        let (good, bad) = (at([192, 0, 2, 1], 443), at([203, 0, 113, 9], 443));
        k.resolve("h", 443, Ok(vec![bad, good])).unwrap();
        assert!(k.saved.is_empty());
        assert!(!k.confirm([198, 51, 100, 1].into()), "nobody's");
        assert!(k.confirm(good.ip()));
        assert!(!k.confirm(good.ip()), "saved once");
        assert_eq!(k.saved["h"], [good.ip()]);
        // The next start, with no resolver.
        let mut next = Known {
            saved: k.saved,
            ..Known::default()
        };
        assert_eq!(next.addrs("h"), [good.ip()]);
        let failed = Err(io::Error::other("no resolver"));
        assert_eq!(next.resolve("h", 443, failed).unwrap(), [good]);
        assert_eq!(next.addrs("192.0.2.77"), [IpAddr::from([192, 0, 2, 77])]);
        assert!(next.addrs("unknown").is_empty());
    }

    #[test]
    fn saved_addresses_are_read_back() {
        let dir = std::env::temp_dir().join(format!("yip-known-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("state.addrs");
        assert!(read(&file).is_empty(), "no file yet");
        open(file.clone());
        let host = "known-test.invalid";
        need(Role::Relay, host);
        need(Role::Relay, host);
        let of_ours = || needed().into_iter().filter(|n| n.host == host);
        assert_eq!(of_ours().count(), 1);
        assert!(of_ours().all(|n| n.addrs.is_empty() && n.role == Role::Relay));
        let a = at([192, 0, 2, 55], 443);
        or_last_known(host, 443, Ok(vec![a])).unwrap();
        assert!(!file.exists(), "not on a resolver's word");
        confirm(a.ip());
        assert_eq!(read(&file)[host], [a.ip()]);
        assert_eq!(of_ours().next().unwrap().addrs, [a.ip()]);
        std::fs::write(&file, "junk").unwrap();
        assert!(read(&file).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
