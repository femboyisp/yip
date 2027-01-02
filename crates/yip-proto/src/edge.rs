//! Controller-managed HTTPS ingress. Only the controller supplies an address.
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

/// Exact DNS names only. Use A-labels for internationalized names.
pub fn domain(name: &str) -> Result<String, &'static str> {
    if name.len() > 253
        || !name.contains('.')
        || name.parse::<IpAddr>().is_ok()
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("expected an exact DNS name");
    }
    Ok(name.to_ascii_lowercase())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Terminate TLS and send HTTP through the tunnel.
    Http,
    /// Preserve TLS all the way to the origin.
    Tls,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub edge: String,
    pub origin: String,
    pub port: u16,
    pub mode: Mode,
    pub oidc: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Expose {
    pub domain: Option<String>,
    pub port: u16,
    pub mode: Mode,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub domain: String,
    pub edge_ip: IpAddr,
    pub origin: String,
    pub upstream: SocketAddr,
    pub mode: Mode,
    pub oidc: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_canonical_and_exact() {
        assert_eq!(domain("Web-2.TEST").unwrap(), "web-2.test");
        for bad in [
            "",
            "local",
            "127.0.0.1",
            "a..b",
            ".a",
            "a.",
            "-a.b",
            "a-.b",
            "*.example",
            "a.b:443",
            "a/b.c",
            "a.b\0",
            "é.test",
        ] {
            assert!(domain(bad).is_err(), "{bad:?}");
        }
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(domain(&max).unwrap(), max);
        assert!(domain(&format!("{max}a")).is_err());
        assert!(domain(&format!("{label}a.test")).is_err());
    }
}
