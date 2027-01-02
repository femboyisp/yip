//! Activate a domain already approved by the mesh administrator.
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use yip_proto::edge::{domain, Expose, Mode};
use yipd::ctrl_client::EdgeClient;

const USAGE: &str =
    "Usage: yip expose <http|tls> <port> [--domain NAME] [--device TUN] [--state PATH] [--control-ca PATH]";

// A TCP SYN from the edge cannot create the initial NAT mapping at
// the origin. Start the ordinary yip handshake from this side with one
// empty datagram to the edge's overlay discard port, pinned to the TUN.
#[cfg(target_os = "linux")]
fn start_tunnel(device: &str, ip: std::net::IpAddr) -> io::Result<()> {
    let socket = std::net::UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket2::SockRef::from(&socket).bind_device(Some(device.as_bytes()))?;
    socket.send_to(&[], (ip, 9))?;
    Ok(())
}

pub(super) fn activate(
    state: &Path,
    ca: Option<PathBuf>,
    device: &str,
    req: Expose,
) -> Result<String, String> {
    let route = EdgeClient::new(state, ca)?.expose(&req)?;
    #[cfg(target_os = "linux")]
    start_tunnel(device, route.edge_ip).map_err(|e| {
        format!(
            "{} activated, could not start tunnel on {device}: {e}",
            route.domain
        )
    })?;
    #[cfg(not(target_os = "linux"))]
    let _ = device;
    Ok(route.domain)
}

pub(super) fn run(
    mut args: impl Iterator<Item = String>,
    out: &mut impl Write,
    activate: impl FnOnce(&Path, Option<PathBuf>, &str, Expose) -> Result<String, String>,
) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mode = match args.next().as_deref() {
        Some("--help" | "-h") => return writeln!(out, "{USAGE}"),
        Some("http") => Mode::Http,
        Some("tls") => Mode::Tls,
        _ => return Err(invalid()),
    };
    let port = args
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(invalid)?;
    let mut name = None;
    let mut state = None;
    let mut device = None;
    let mut ca = None;
    while let Some(arg) = args.next() {
        let value = args.next().ok_or_else(invalid)?;
        match arg.as_str() {
            "--domain" if name.is_none() => name = Some(domain(&value).map_err(io::Error::other)?),
            "--state" if state.is_none() => state = Some(PathBuf::from(value)),
            "--device"
                if device.is_none()
                    && !value.is_empty()
                    && value.len() < 16
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)) =>
            {
                device = Some(value)
            }
            "--control-ca" if ca.is_none() => ca = Some(PathBuf::from(value)),
            _ => return Err(invalid()),
        }
    }
    let device = device.as_deref().unwrap_or("yip0");
    let state = state.unwrap_or_else(|| PathBuf::from(format!("/etc/yip/{device}.ctrl")));
    let host = activate(
        &state,
        ca,
        device,
        Expose {
            domain: name,
            port,
            mode,
        },
    )
    .map_err(io::Error::other)?;
    writeln!(out, "https://{host}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_and_activation_failures() {
        for flag in ["--help", "-h"] {
            let mut out = Vec::new();
            run([flag.into()].into_iter(), &mut out, |_, _, _, _| panic!()).unwrap();
            assert_eq!(out, format!("{USAGE}\n").as_bytes());
        }
        let missing = activate(
            Path::new("/dev/null/missing"),
            None,
            "yip0",
            Expose {
                domain: None,
                port: 443,
                mode: Mode::Tls,
            },
        );
        assert!(missing.is_err());
        #[cfg(target_os = "linux")]
        assert!(start_tunnel("absent-yip-376", "127.0.0.1".parse().unwrap()).is_err());
    }

    #[test]
    fn exposes_the_requested_service() {
        let mut out = Vec::new();
        run(
            "http 8080 --domain Web.TEST --device yip1 --state id --control-ca ca"
                .split_whitespace()
                .map(String::from),
            &mut out,
            |path, ca, device, req| {
                assert_eq!(device, "yip1");
                assert_eq!(path, Path::new("id"));
                assert_eq!(ca, Some(PathBuf::from("ca")));
                assert_eq!(
                    req,
                    Expose {
                        port: 8080,
                        mode: Mode::Http,
                        domain: Some("web.test".into())
                    }
                );
                Ok("web.test".into())
            },
        )
        .unwrap();
        assert_eq!(out, b"https://web.test\n");
        let err = run(
            "tls 443".split_whitespace().map(String::from),
            &mut out,
            |path, ca, device, req| {
                assert_eq!(device, "yip0");
                assert_eq!(path, Path::new("/etc/yip/yip0.ctrl"));
                assert!(ca.is_none());
                assert_eq!(
                    req,
                    Expose {
                        mode: Mode::Tls,
                        port: 443,
                        domain: None
                    }
                );
                Err("denied".into())
            },
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "denied");
        assert_eq!(out, b"https://web.test\n");
    }

    #[test]
    fn malformed_commands_do_not_contact_the_controller() {
        for cmd in [
            "",
            "ftp 2",
            "http",
            "tls 0",
            "http 65536",
            "http 443 --domain *.bad",
            "http 22 --other a",
            "http 3 --domain",
            "http 2 --domain a.b --domain c.d",
            "http 2 --device ../bad",
            "tls 1 --device 0123456789abcdef",
            "tls 1 --device yip0 --device yip1",
            "tls 1 --control-ca a --control-ca b",
            "tls 1 --state a --state b",
        ] {
            let mut out = Vec::new();
            assert!(
                run(
                    cmd.split_whitespace().map(String::from),
                    &mut out,
                    |_, _, _, _| panic!()
                )
                .is_err(),
                "{cmd}"
            );
            assert!(out.is_empty());
        }
    }
}
