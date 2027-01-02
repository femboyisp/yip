//! One ACME account per edge. Orders and challenge state are per domain.
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use hyper::{body::Bytes, Request};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, Error, HttpClient,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::ServerConfig;
use serde::Deserialize;
use tokio::process::Command;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::{tls::Certificate, Edge, Site};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    directory: String,
    cache: PathBuf,
    ca_file: Option<PathBuf>,
    terms_of_service_agreed: bool,
    challenge: Solver,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Solver {
    #[serde(rename = "http-01")]
    Http { listen: SocketAddr },
    #[serde(rename = "tls-alpn-01")]
    Alpn,
    #[serde(rename = "dns-01")]
    Dns { hook: PathBuf },
}

pub(crate) enum Challenge {
    Http { path: String, value: String },
    Alpn(Arc<ServerConfig>),
}

/// Preserve yip's CA bundle selection and hostname verification.
struct Https(Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl HttpClient for Https {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let response = self.0.request(req);
        Box::pin(async move {
            response
                .await
                .map(BytesResponse::from)
                .map_err(|e| Error::Other(Box::new(e)))
        })
    }
}

fn create_cache(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn save(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    Ok(())
}

fn alpn(host: &str, digest: &[u8]) -> Result<Arc<ServerConfig>> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    // RFC 8737 requires a critical acmeIdentifier. It makes this proof
    // intentionally unsuitable as a Web PKI leaf. Only the key and its
    // self-signed certificate just generated here enter the ALPN resolver.
    let der = Zeroizing::new(key.serialize_der());
    let signer = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        der.as_slice().into(),
    ))?;
    let proof = CertifiedKey::new(vec![cert.der().clone()], signer);
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(proof)));
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    Ok(Arc::new(config))
}

async fn dns(hook: &Path, action: &str, host: &str, value: &str) -> Result<()> {
    let status = timeout(
        Duration::from_secs(90),
        Command::new(hook)
            .arg(action)
            .arg(format!("_acme-challenge.{host}"))
            .arg(value)
            .kill_on_drop(true)
            .status(),
    )
    .await??;
    ensure!(status.success(), "DNS hook failed");
    Ok(())
}

impl Config {
    // A CA may reuse a still-valid authorization on renewal.
    fn challenge_type(&self, status: AuthorizationStatus) -> Result<Option<ChallengeType>> {
        match status {
            AuthorizationStatus::Valid => Ok(None),
            AuthorizationStatus::Pending => Ok(Some(match self.challenge {
                Solver::Http { .. } => ChallengeType::Http01,
                Solver::Alpn => ChallengeType::TlsAlpn01,
                Solver::Dns { .. } => ChallengeType::Dns01,
            })),
            _ => anyhow::bail!("unexpected authorization status"),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.terms_of_service_agreed,
            "ACME requires explicit terms acceptance"
        );
        ensure!(
            self.directory.starts_with("https://"),
            "expected HTTPS ACME directory"
        );
        if let Solver::Dns { hook } = &self.challenge {
            ensure!(hook.is_absolute(), "expected absolute DNS hook path")
        }
        Ok(())
    }

    pub(crate) fn http_listener(&self) -> Option<SocketAddr> {
        if let Solver::Http { listen } = self.challenge {
            Some(listen)
        } else {
            None
        }
    }

    async fn account(&self) -> Result<Account> {
        let ca_file = self.ca_file.clone();
        let cache = self.cache.clone();
        let (mut config, saved) = tokio::task::spawn_blocking(move || -> Result<_> {
            let config =
                yipd::ctrl_conn::client_config(ca_file.as_deref()).map_err(anyhow::Error::msg)?;
            create_cache(&cache)?;
            let path = cache.join("account");
            let saved = if path.try_exists()? {
                Some(Zeroizing::new(std::fs::read(path)?))
            } else {
                None
            };
            Ok((config, saved))
        })
        .await??;
        // hyper-rustls populates ALPN to match the enabled protocols.
        config.alpn_protocols.clear();
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(config)
            .https_only()
            .enable_http1()
            .build();
        let builder = Account::builder_with_http(Box::new(Https(
            Client::builder(TokioExecutor::new()).build(https),
        )));
        if let Some(bytes) = saved {
            let (directory, credentials): (String, _) = serde_json::from_slice(&bytes)?;
            ensure!(
                directory == self.directory,
                "ACME directory changed, use a separate cache"
            );
            return Ok(builder.from_credentials(credentials).await?);
        }
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &[],
                    terms_of_service_agreed: self.terms_of_service_agreed,
                    only_return_existing: false,
                },
                self.directory.clone(),
                None,
            )
            .await?;
        let bytes = Zeroizing::new(serde_json::to_vec(&(&self.directory, credentials))?);
        let cache = self.cache.clone();
        tokio::task::spawn_blocking(move || save(&cache, "account", &bytes)).await??;
        Ok(account)
    }

    pub(crate) async fn cached(&self, host: &str) -> Result<Option<Certificate>> {
        let path = self.cache.join(host);
        let host = host.to_owned();
        tokio::task::spawn_blocking(move || {
            if !path.try_exists()? {
                return Ok(None);
            }
            let pem = Zeroizing::new(std::fs::read(path)?);
            // An expired or unusable cache entry needs a fresh order.
            Ok(Certificate::parse(&host, &pem, &pem).ok())
        })
        .await?
    }

    pub(crate) async fn issue(&self, edge: &Edge, site: &Site) -> Result<Certificate> {
        let mut txt = None;
        let result = tokio::select! {
            result=timeout(Duration::from_secs(240), self.order(edge,site,&mut txt))=>result,
            ()=edge.revoked(site)=>Ok(Err(anyhow::anyhow!("route withdrawn"))),
        };
        *site.challenge.write().await = None;
        if let (Solver::Dns { hook }, Some(value)) = (&self.challenge, txt) {
            if let Err(e) = dns(hook, "cleanup", &site.route.domain, &value).await {
                eprintln!("DNS challenge cleanup failed: {e}");
            }
        }
        result?
    }

    async fn order(
        &self,
        edge: &Edge,
        site: &Site,
        txt: &mut Option<String>,
    ) -> Result<Certificate> {
        let account = edge.account.get_or_try_init(|| self.account()).await?;
        let host = &site.route.domain;
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(host.clone())]))
            .await?;
        let mut authorizations = order.authorizations();
        while let Some(auth) = authorizations.next().await {
            let mut auth = auth?;
            ensure!(
                auth.identifier().to_string() == *host,
                "unexpected authorization name"
            );
            let Some(ty) = self.challenge_type(auth.status)? else {
                continue;
            };
            let mut challenge = auth.challenge(ty).context("challenge unavailable")?;
            let key = challenge.key_authorization();
            let proof = match &self.challenge {
                Solver::Http { .. } => Some(Challenge::Http {
                    path: format!("/.well-known/acme-challenge/{}", challenge.token),
                    value: key.as_str().to_owned(),
                }),
                Solver::Alpn => Some(Challenge::Alpn(alpn(host, key.digest().as_ref())?)),
                Solver::Dns { hook } => {
                    let value = txt.insert(key.dns_value());
                    dns(hook, "present", host, value).await?;
                    None
                }
            };
            *site.challenge.write().await = proof;
            challenge.set_ready().await?;
        }
        ensure!(
            order.poll_ready(&RetryPolicy::default()).await? == OrderStatus::Ready,
            "ACME order failed"
        );
        let key = Zeroizing::new(order.finalize().await?);
        let mut chain = Zeroizing::new(order.poll_certificate(&RetryPolicy::default()).await?);
        let cert = Certificate::parse(host, chain.as_bytes(), key.as_bytes())?;
        chain.push('\n');
        chain.push_str(&key);
        let cache = self.cache.clone();
        let name = host.clone();
        tokio::task::spawn_blocking(move || save(&cache, &name, chain.as_bytes())).await??;
        Ok(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pending_authorizations_need_a_challenge() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = settings(dir.path(), serde_json::json!({"type":"tls-alpn-01"}));
        assert_eq!(
            cfg.challenge_type(AuthorizationStatus::Pending).unwrap(),
            Some(ChallengeType::TlsAlpn01)
        );
        assert_eq!(
            cfg.challenge_type(AuthorizationStatus::Valid).unwrap(),
            None
        );
        assert!(cfg.challenge_type(AuthorizationStatus::Invalid).is_err());
    }

    fn settings(dir: &Path, challenge: serde_json::Value) -> Config {
        serde_json::from_value(serde_json::json!({
            "directory":"https://acme.test/directory","cache":dir,
            "terms_of_service_agreed":true,"challenge":challenge
        }))
        .unwrap()
    }

    #[test]
    fn challenge_modes_validate_and_only_http_gets_a_listener() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = settings(
            dir.path(),
            serde_json::json!({"type":"http-01","listen":"127.0.0.1:80"}),
        );
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.http_listener(), Some("127.0.0.1:80".parse().unwrap()));
        cfg.terms_of_service_agreed = false;
        assert!(cfg.validate().is_err());
        cfg.terms_of_service_agreed = true;
        cfg.directory = "http://ca.test".into();
        assert!(cfg.validate().is_err());
        let dns = settings(
            dir.path(),
            serde_json::json!({"type":"dns-01","hook":"relative/path"}),
        );
        assert!(dns.validate().is_err());
        assert_eq!(dns.http_listener(), None);
        let config = alpn("app.test", &[7; 32]).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"acme-tls/1".to_vec()]);
    }

    #[cfg(unix)]
    #[test]
    fn new_cache_directories_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("edge/cache");
        create_cache(&path).unwrap();
        create_cache(&path).unwrap();
        for dir in [path.as_path(), path.parent().unwrap()] {
            assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[tokio::test]
    async fn cache_requires_matching_name_and_key_and_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = settings(dir.path(), serde_json::json!({"type":"tls-alpn-01"}));
        assert!(cfg.cached("app.test").await.unwrap().is_none());
        let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
        let pem = format!("{}{}", pair.cert.pem(), pair.signing_key.serialize_pem());
        for host in ["app.test", "other.test"] {
            save(dir.path(), host, pem.as_bytes()).unwrap();
        }
        assert!(cfg.cached("app.test").await.unwrap().is_some());
        assert!(cfg.cached("other.test").await.unwrap().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = dir
                .path()
                .join("app.test")
                .metadata()
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        let wrong = format!(
            "{}{}",
            pair.cert.pem(),
            rcgen::KeyPair::generate().unwrap().serialize_pem()
        );
        save(dir.path(), "app.test", wrong.as_bytes()).unwrap();
        assert!(cfg.cached("app.test").await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_hook_errors_stop_issuance() {
        assert!(
            dns(Path::new("/bin/false"), "present", "app.test", "record")
                .await
                .is_err()
        );
        dns(Path::new("/bin/true"), "cleanup", "app.test", "record")
            .await
            .unwrap();
    }
}
