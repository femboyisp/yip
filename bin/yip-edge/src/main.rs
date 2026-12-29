#![forbid(unsafe_code)]
//! An enrolled edge serves only the names currently assigned to that node.
//! Controller I/O, certificate orders and origin connections run independently.

mod acme;
mod http;
#[cfg(test)]
mod tests;
mod tls;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio::time::{sleep, timeout, Instant};
use yip_proto::edge::{domain, Mode, Route};
use yipd::ctrl_client::EdgeClient;

const HANDSHAKE: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    device: String,
    state: PathBuf,
    control_ca: Option<PathBuf>,
    #[serde(default)]
    certificates: HashMap<String, tls::Files>,
    /// Per-host oauth2-proxy instances, private to this edge.
    #[serde(default)]
    oidc: HashMap<String, SocketAddr>,
    acme: Option<acme::Config>,
}

impl Config {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.device.is_empty()
                && self.device.len() < 16
                && self
                    .device
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
            "invalid tunnel device"
        );
        for host in self.certificates.keys().chain(self.oidc.keys()) {
            ensure!(
                domain(host).as_ref() == Ok(host),
                "expected lowercase DNS name"
            );
        }
        for addr in self.oidc.values() {
            ensure!(
                addr.ip().is_loopback() && addr.port() != 0,
                "OIDC proxy must listen on loopback"
            );
        }
        if let Some(issuer) = &self.acme {
            issuer.validate()?
        }
        Ok(())
    }
}

struct Site {
    route: Route,
    slots: Semaphore,
    certificate: RwLock<Option<tls::Certificate>>,
    challenge: RwLock<Option<acme::Challenge>>,
}

type Sites = HashMap<String, Arc<Site>>;

struct Edge {
    config: Config,
    sites: watch::Sender<Sites>,
    account: tokio::sync::OnceCell<instant_acme::Account>,
}

impl Edge {
    fn new(config: Config) -> Self {
        Self {
            config,
            sites: watch::Sender::new(Sites::new()),
            account: tokio::sync::OnceCell::new(),
        }
    }

    fn site(&self, host: &str) -> Option<Arc<Site>> {
        self.sites.borrow().get(host).cloned()
    }

    fn replace(self: &Arc<Self>, routes: Vec<Route>) {
        let mut next = Sites::new();
        let mut start = Vec::new();
        let mut changed = false;
        for route in routes {
            let host = &route.domain;
            if domain(host).as_ref() != Ok(host)
                || route.upstream.port() == 0
                || (route.oidc && (route.mode == Mode::Tls || !self.config.oidc.contains_key(host)))
            {
                continue;
            }
            if let Some(current) = self.site(host).filter(|s| s.route == route) {
                next.insert(host.clone(), current);
            } else {
                changed = true;
                let site = Arc::new(Site {
                    route,
                    slots: Semaphore::new(128),
                    certificate: RwLock::new(None),
                    challenge: RwLock::new(None),
                });
                if site.route.mode == Mode::Http {
                    start.push(Arc::clone(&site));
                }
                next.insert(site.route.domain.clone(), site);
            }
        }
        if !changed && self.sites.borrow().len() == next.len() {
            return;
        }
        self.sites.send_replace(next);
        for site in start {
            tokio::spawn(tls::provision(Arc::clone(self), site));
        }
    }

    async fn revoked(&self, site: &Site) {
        let mut updates = self.sites.subscribe();
        let _ = updates
            .wait_for(|sites| {
                sites
                    .get(&site.route.domain)
                    .is_none_or(|s| !std::ptr::eq(site, s.as_ref()))
            })
            .await;
    }

    async fn poll(self: Arc<Self>, client: EdgeClient) {
        let client = Arc::new(client);
        let mut deadline = Instant::now() + LEASE;
        loop {
            let c = Arc::clone(&client);
            let started = Instant::now();
            let mut pending = tokio::task::spawn_blocking(move || c.list());
            let response = match tokio::time::timeout_at(deadline, &mut pending).await {
                Ok(result) => result,
                Err(_) => {
                    self.replace(vec![]);
                    pending.await
                }
            };
            match response {
                Ok(Ok(routes)) if started.elapsed() < LEASE => {
                    self.replace(routes);
                    deadline = started + LEASE;
                }
                _ => eprintln!("edge route refresh failed"),
            }
            sleep(Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())))
                .await;
            if Instant::now() >= deadline {
                self.replace(vec![]);
                deadline = Instant::now() + LEASE;
            }
        }
    }

    async fn serve(self: Arc<Self>, listener: TcpListener, challenge_only: bool) -> Result<()> {
        let slots = Arc::new(Semaphore::new(1024));
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    eprintln!("edge accept failed: {e}");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                continue;
            };
            let edge = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                if challenge_only {
                    let _ = timeout(HANDSHAKE, http::challenge(stream, edge)).await;
                } else {
                    let _ = tls::serve(stream, edge).await;
                }
            });
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn origin(_device: &str, _addr: SocketAddr) -> Result<TcpStream> {
    anyhow::bail!("binding the overlay requires Linux")
}

#[cfg(target_os = "linux")]
async fn origin(device: &str, addr: SocketAddr) -> Result<TcpStream> {
    use tokio::net::TcpSocket;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // A removed tunnel must never fall back to the host's default route.
    socket2::SockRef::from(&socket).bind_device(Some(device.as_bytes()))?;
    Ok(timeout(Duration::from_secs(3), socket.connect(addr)).await??)
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [file] = args.as_slice() else {
        anyhow::bail!("Usage: yip-edge CONFIG.json")
    };
    if file == "--help" || file == "-h" {
        println!("Usage: yip-edge CONFIG.json");
        return Ok(());
    }
    let config: Config = serde_json::from_slice(&std::fs::read(file)?)?;
    config.validate()?;
    let client =
        EdgeClient::new(&config.state, config.control_ca.clone()).map_err(anyhow::Error::msg)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .context("bind TLS listener")?;
    let edge = Arc::new(Edge::new(config));
    if let Some(addr) = edge
        .config
        .acme
        .as_ref()
        .and_then(acme::Config::http_listener)
    {
        let http = TcpListener::bind(addr)
            .await
            .context("bind HTTP-01 listener")?;
        tokio::spawn(Arc::clone(&edge).serve(http, true));
    }
    tokio::spawn(Arc::clone(&edge).poll(client));
    edge.serve(listener, false).await
}
