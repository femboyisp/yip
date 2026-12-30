//! Route a bounded, potentially fragmented ClientHello without losing bytes.
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{Accepted, Acceptor};
use rustls::ServerConfig;
use serde::Deserialize;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, sleep_until, timeout, Instant};
use tokio_rustls::server::StartHandshake;
use tokio_util::io::{InspectReader, InspectWriter};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};
use yip_proto::edge::{domain, Mode};
use zeroize::Zeroizing;

use crate::{acme::Challenge, http, origin, Edge, Site, HANDSHAKE};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Files {
    chain: PathBuf,
    key: PathBuf,
}

pub(crate) struct Certificate {
    config: Arc<ServerConfig>,
    expires: i64,
    renew: i64,
}

impl Certificate {
    pub(crate) fn parse(host: &str, chain: &[u8], key: &[u8]) -> Result<Self> {
        let chain = CertificateDer::pem_slice_iter(chain).collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.first().context("missing leaf certificate")?;
        webpki::EndEntityCert::try_from(leaf)?
            .verify_is_valid_for_subject_name(&ServerName::try_from(host)?)?;
        let (_, cert) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
        ensure!(
            cert.validity.is_valid(),
            "certificate outside validity period"
        );
        let expires = cert.validity.not_after.timestamp();
        let renew = expires - (expires - cert.validity.not_before.timestamp()) / 3;
        let key = PrivateKeyDer::from_pem_slice(key)?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(chain, key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            config: Arc::new(config),
            expires,
            renew,
        })
    }

    fn current(&self, now: i64) -> Option<Arc<ServerConfig>> {
        (now < self.expires).then(|| Arc::clone(&self.config))
    }

    // None means start an order now, including at the exact renewal time.
    fn next_check(&self, now: i64) -> Option<Duration> {
        (now < self.renew).then(|| Duration::from_secs(self.renew.abs_diff(now).min(3600)))
    }

    // Leave half the remaining lifetime for another attempt. After expiry
    // there is no longer a valid certificate to serve, so resume normal backoff.
    fn retry_after(&self, now: i64, limit: Duration) -> Duration {
        if now < self.expires {
            limit.min(Duration::from_secs((self.expires.abs_diff(now) / 2).max(1)))
        } else {
            limit
        }
    }
}

async fn refresh(edge: &Edge, site: &Site) -> Result<Duration> {
    let host = &site.route.domain;
    if let Some(files) = edge.config.certificates.get(host) {
        let files = files.clone();
        let host = host.clone();
        let cert = tokio::task::spawn_blocking(move || {
            let key = Zeroizing::new(std::fs::read(files.key)?);
            let chain = std::fs::read(files.chain)?;
            Certificate::parse(&host, &chain, &key)
        })
        .await??;
        *site.certificate.write().await = Some(cert);
        return Ok(Duration::from_secs(60));
    }
    let issuer = edge
        .config
        .acme
        .as_ref()
        .context("no certificate or ACME configured")?;
    if site.certificate.read().await.is_none() {
        if let Some(cert) = issuer.cached(host).await? {
            *site.certificate.write().await = Some(cert);
        }
    }
    let now = ASN1Time::now().timestamp();
    if let Some(delay) = site
        .certificate
        .read()
        .await
        .as_ref()
        .and_then(|c| c.next_check(now))
    {
        return Ok(delay);
    }
    let cert = issuer.issue(edge, site).await?;
    let now = ASN1Time::now().timestamp();
    let delay = cert
        .next_check(now)
        .unwrap_or_else(|| cert.retry_after(now, Duration::from_secs(3600)));
    *site.certificate.write().await = Some(cert);
    Ok(delay)
}

pub(crate) async fn refresh_delay(edge: &Edge, site: &Site, retry: &mut Duration) -> Duration {
    match refresh(edge, site).await {
        Ok(d) => {
            *retry = Duration::from_secs(30);
            d
        }
        Err(e) => {
            eprintln!("certificate for {} unavailable: {e}", site.route.domain);
            let delay = site
                .certificate
                .read()
                .await
                .as_ref()
                .map_or(*retry, |cert| {
                    cert.retry_after(ASN1Time::now().timestamp(), *retry)
                });
            *retry = (*retry * 2).min(Duration::from_secs(3600));
            delay
        }
    }
}

pub(crate) async fn provision(edge: Arc<Edge>, site: Arc<Site>) {
    let mut retry = Duration::from_secs(30);
    loop {
        let delay = refresh_delay(&edge, &site, &mut retry).await;
        tokio::select! {
            ()=edge.revoked(&site)=>return,
            ()=sleep(delay)=>{}
        }
    }
}

async fn hello(stream: &mut TcpStream) -> Result<(Accepted, Vec<u8>)> {
    let mut acceptor = Acceptor::default();
    let mut wire = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await?;
        ensure!(
            n > 0 && wire.len() + n <= 64 * 1024,
            "incomplete or oversized ClientHello"
        );
        wire.extend_from_slice(&buf[..n]);
        let mut input = &buf[..n];
        while !input.is_empty() {
            ensure!(acceptor.read_tls(&mut input)? > 0, "invalid TLS record");
        }
        if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e)? {
            return Ok((accepted, wire));
        }
    }
}

// Track real progress on the public socket. An independent timer must keep
// running even when Hyper has no body data to write or a write is blocked.
const IDLE: Duration = Duration::from_secs(60);

struct Activity(Mutex<Instant>);

impl Activity {
    fn monitor<T: AsyncRead + AsyncWrite + Unpin + 'static>(
        &self,
        stream: T,
    ) -> impl AsyncRead + AsyncWrite + Unpin + '_ {
        let progress = |bytes: &[u8]| {
            if !bytes.is_empty() {
                *self.0.lock().expect("activity clock") = Instant::now();
            }
        };
        InspectWriter::new(InspectReader::new(stream, progress), progress)
    }

    async fn expired(&self) {
        loop {
            let last = *self.0.lock().expect("activity clock");
            let deadline = last + IDLE;
            if Instant::now() >= deadline {
                return;
            }
            sleep_until(deadline).await;
        }
    }
}

pub(crate) async fn serve(mut stream: TcpStream, edge: Arc<Edge>) -> Result<()> {
    let (accepted, wire) = timeout(HANDSHAKE, hello(&mut stream)).await??;
    let hello = accepted.client_hello();
    let name = domain(hello.server_name().context("SNI required")?).map_err(anyhow::Error::msg)?;
    let site = edge.site(&name).context("unknown name")?;
    let _slot = site.slots.try_acquire()?;
    let challenge = hello
        .alpn()
        .is_some_and(|mut p| p.next() == Some(b"acme-tls/1".as_slice()) && p.next().is_none());
    let activity = Activity(Mutex::new(Instant::now()));
    let mut stream = activity.monitor(stream);
    let connection = async {
        if site.route.mode == Mode::Tls {
            let mut remote = origin(&edge.config.device, site.route.upstream).await?;
            timeout(HANDSHAKE, remote.write_all(&wire)).await??;
            copy_bidirectional(&mut stream, &mut remote).await?;
            return Ok(());
        }
        let config = if challenge {
            let guard = site.challenge.read().await;
            let Some(Challenge::Alpn(cert)) = guard.as_ref() else {
                bail!("no active TLS-ALPN-01 challenge")
            };
            Some(Arc::clone(cert))
        } else {
            site.certificate
                .read()
                .await
                .as_ref()
                .and_then(|cert| cert.current(ASN1Time::now().timestamp()))
        }
        .context("certificate unavailable")?;
        let tls = StartHandshake::from_parts(accepted, stream).into_stream(config);
        let mut tls = timeout(HANDSHAKE, tls).await??;
        if challenge {
            timeout(HANDSHAKE, tls.shutdown()).await??
        } else {
            http::serve(tls, Arc::clone(&edge), Arc::clone(&site)).await?
        }
        Ok(())
    };
    tokio::select! {
        result=connection=>result,
        ()=activity.expired()=>bail!("idle edge connection"),
        ()=edge.revoked(&site)=>Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn blocked_stream_expires_only_after_a_full_idle_interval() {
        let activity = Activity(Mutex::new(Instant::now()));
        let (socket, mut peer) = tokio::io::duplex(1);
        let mut stream = activity.monitor(socket);
        let start = Instant::now();
        let connection = async {
            sleep(Duration::from_secs(59)).await;
            peer.write_all(b"a").await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'a');
            sleep(Duration::from_secs(59)).await;
            // One byte fits. Nobody reads the peer end.
            stream.write_all(b"bc").await.unwrap();
        };
        tokio::select! {
            ()=connection=>panic!("write unexpectedly completed"),
            ()=activity.expired()=>assert_eq!(start.elapsed(), Duration::from_secs(178)),
        }
    }

    #[test]
    fn renew_after_two_thirds_and_stop_serving_at_expiry() {
        let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
        let chain = pair.cert.pem();
        let key = pair.signing_key.serialize_pem();
        let cert = Certificate::parse("app.test", chain.as_bytes(), key.as_bytes()).unwrap();
        let (_, leaf) = X509Certificate::from_der(pair.cert.der()).unwrap();
        let start = leaf.validity.not_before.timestamp();
        let end = leaf.validity.not_after.timestamp();
        assert_eq!(cert.renew, end - (end - start) / 3);
        assert!(cert.current(end - 1).is_some());
        assert!(cert.current(end).is_none());
        assert!(cert.current(end + 1).is_none());
    }

    #[test]
    fn short_lived_certificates_bound_polling_and_retry() {
        let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
        let key = pair.signing_key.serialize_pem();
        let mut cert =
            Certificate::parse("app.test", pair.cert.pem().as_bytes(), key.as_bytes()).unwrap();
        // A 30-minute leaf becomes due after 20 minutes. Model time directly
        // so the deadline checks are independent of the host's wall clock.
        cert.renew = 1200;
        cert.expires = 1800;
        let secs = Duration::from_secs;
        assert_eq!(cert.next_check(0), Some(secs(1200)));
        assert_eq!(cert.next_check(1199), Some(secs(1)));
        assert_eq!(cert.next_check(1200), None);
        assert_eq!(cert.next_check(1201), None);
        assert_eq!(cert.retry_after(1200, secs(3600)), secs(300));
        assert_eq!(cert.retry_after(1200, secs(30)), secs(30));
        assert_eq!(cert.retry_after(1601, secs(3600)), secs(99));
        assert_eq!(cert.retry_after(1799, secs(3600)), secs(1));
        assert_eq!(cert.retry_after(1800, secs(3600)), secs(3600));
    }

    #[tokio::test]
    async fn a_fresh_cached_certificate_needs_no_new_order() {
        let dir = tempfile::tempdir().unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
        std::fs::write(
            dir.path().join("app.test"),
            format!("{}{}", pair.cert.pem(), pair.signing_key.serialize_pem()),
        )
        .unwrap();
        let mut cfg = crate::tests::config();
        cfg.acme = Some(
            serde_json::from_value(serde_json::json!({
                "directory": "https://127.0.0.1:0/directory",
                "terms_of_service_agreed": true, "cache": dir.path(),
                "challenge": {"type": "tls-alpn-01"}
            }))
            .unwrap(),
        );
        let edge = Edge::new(cfg);
        let site = Site {
            route: crate::tests::route(),
            slots: tokio::sync::Semaphore::new(1),
            certificate: tokio::sync::RwLock::new(None),
            challenge: tokio::sync::RwLock::new(None),
        };
        assert_eq!(
            refresh(&edge, &site).await.unwrap(),
            Duration::from_secs(3600)
        );
        // Simulate reloading a short-lived leaf that is close to renewal.
        site.certificate.write().await.as_mut().unwrap().renew = ASN1Time::now().timestamp() + 120;
        let delay = refresh(&edge, &site).await.unwrap();
        assert!((1..=120).contains(&delay.as_secs()));
        assert!(edge.account.get().is_none());
    }
}
