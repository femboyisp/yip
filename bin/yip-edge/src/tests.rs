use super::*;

pub(crate) fn config() -> Config {
    serde_json::from_str(r#"{"listen":"127.0.0.1:443","state":"test.ctrl","device":"yip0"}"#)
        .unwrap()
}

pub(crate) fn route() -> Route {
    Route {
        domain: "app.test".into(),
        upstream: "10.2.0.3:8080".parse().unwrap(),
        origin: "node".into(),
        edge_ip: "10.2.0.2".parse().unwrap(),
        mode: Mode::Http,
        oidc: false,
    }
}

#[test]
fn invalid_devices_domains_and_external_auth_proxies_are_rejected() {
    let mut cfg = config();
    assert!(cfg.validate().is_ok());
    for device in ["", "invalid/name", "1234567890123456", "bad\0name"] {
        cfg.device = device.into();
        assert!(cfg.validate().is_err());
    }
    cfg.device = "123456789012345".into();
    assert!(cfg.validate().is_ok());
    for (host, addr) in [
        ("Bad.test", "127.0.0.1:1000"),
        ("app.test", "127.0.0.1:0"),
        ("app.test", "192.0.2.1:80"),
    ] {
        cfg.oidc = HashMap::from([(host.to_owned(), addr.parse().unwrap())]);
        assert!(cfg.validate().is_err());
    }
    cfg.oidc = HashMap::from([("app.test".into(), "[::1]:4444".parse().unwrap())]);
    assert!(cfg.validate().is_ok());
}

#[tokio::test]
async fn only_changed_routes_lose_connections_and_policy_fails_closed() {
    let active = route();
    let edge = Arc::new(Edge::new(config()));
    let oidc = Route {
        oidc: true,
        ..active.clone()
    };
    let passthrough = Route {
        domain: "tls.test".into(),
        mode: Mode::Tls,
        ..active.clone()
    };
    edge.replace(vec![active.clone(), passthrough.clone()]);
    let web = edge.site("app.test").unwrap();
    let tls = edge.site("tls.test").unwrap();
    edge.replace(vec![active, passthrough.clone()]);
    assert!(Arc::ptr_eq(&web, &edge.site("app.test").unwrap()));
    let mut replacement = route();
    replacement.upstream.set_port(8081);
    edge.replace(vec![replacement, passthrough.clone()]);
    assert_eq!(edge.site("app.test").unwrap().route.upstream.port(), 8081);
    timeout(Duration::from_millis(100), edge.revoked(&web))
        .await
        .unwrap();
    let web = edge.site("app.test").unwrap();
    edge.replace(vec![oidc.clone(), passthrough]);
    assert!(edge.site("app.test").is_none());
    timeout(Duration::from_millis(100), edge.revoked(&web))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&tls, &edge.site("tls.test").unwrap()));
    edge.replace(vec![]);
    timeout(Duration::from_millis(100), edge.revoked(&tls))
        .await
        .unwrap();

    let mut cfg = config();
    cfg.oidc
        .insert(oidc.domain.clone(), "127.0.0.1:4180".parse().unwrap());
    let protected = Arc::new(Edge::new(cfg));
    protected.replace(vec![oidc.clone()]);
    assert!(protected.site("app.test").unwrap().route.oidc);
    protected.replace(vec![Route {
        mode: Mode::Tls,
        ..oidc
    }]);
    assert!(protected.site("app.test").is_none());
    protected.replace(vec![Route {
        domain: "*.test".into(),
        ..route()
    }]);
    assert!(protected.sites.borrow().is_empty());
    let mut invalid = route();
    invalid.upstream.set_port(0);
    protected.replace(vec![invalid]);
    assert!(protected.sites.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn stale_policy_never_opens_an_expired_route() {
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::advance;
    let edge = Arc::new(Edge::new(config()));
    let (tx, mut polls) = mpsc::unbounded_channel();
    let task = tokio::spawn(Arc::clone(&edge).poll(move || {
        let (send, reply) = oneshot::channel();
        tx.send(send).unwrap();
        async move { reply.await.unwrap() }
    }));
    // Keep the simulated lease clock independent of certificate timers.
    let active = Route {
        mode: Mode::Tls,
        ..route()
    };
    let start = Instant::now();
    let initial = polls.recv().await.unwrap();
    initial.send(Ok(vec![active.clone()])).unwrap();
    let second = polls.recv().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    let current = edge.site("app.test").unwrap();
    second.send(Err(anyhow::anyhow!("offline"))).unwrap();
    let slow = polls.recv().await.unwrap();
    assert!(Arc::ptr_eq(&current, &edge.site("app.test").unwrap()));
    let sent = Instant::now();
    advance(Duration::from_secs(7)).await;
    tokio::task::yield_now().await;
    assert!(edge.site("app.test").is_some());
    advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(edge.site("app.test").is_none());
    advance(Duration::from_secs(2)).await;
    assert_eq!(sent.elapsed(), LEASE);
    let changes = edge.sites.subscribe();
    slow.send(Ok(vec![active.clone()])).unwrap();
    let fresh = polls.recv().await.unwrap();
    assert!(
        !changes.has_changed().unwrap(),
        "published a stale snapshot"
    );
    assert!(edge.site("app.test").is_none());
    fresh.send(Ok(vec![active])).unwrap();
    let _next = polls.recv().await.unwrap();
    assert!(edge.site("app.test").is_some());
    task.abort();
}

#[tokio::test]
async fn missing_tunnel_cannot_fall_back_to_loopback() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    assert!(origin("absent-yip-376", addr).await.is_err());
    assert!(timeout(Duration::from_millis(50), server.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn failed_provisioning_backs_off_and_recovers_when_files_appear() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    let chain = dir.path().join("chain");
    let mut cfg = config();
    cfg.certificates.insert(
        "app.test".into(),
        serde_json::from_value(serde_json::json!({
            "key": key, "chain": chain
        }))
        .unwrap(),
    );
    let edge = Edge::new(cfg);
    let site = Site {
        route: route(),
        slots: Semaphore::new(1),
        certificate: RwLock::new(None),
        challenge: RwLock::new(None),
    };
    let mut retry = Duration::from_secs(30);
    for delay in [30, 60, 120, 240, 480, 960, 1920, 3600, 3600] {
        assert_eq!(
            tls::refresh_delay(&edge, &site, &mut retry).await,
            Duration::from_secs(delay)
        );
    }
    assert!(site.certificate.read().await.is_none());
    let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    std::fs::write(&chain, pair.cert.pem()).unwrap();
    assert_eq!(
        tls::refresh_delay(&edge, &site, &mut retry).await,
        Duration::from_secs(60)
    );
    assert_eq!(retry, Duration::from_secs(30));
    assert!(site.certificate.read().await.is_some());
}

#[tokio::test]
async fn http_challenge_is_bound_to_method_name_and_exact_token() {
    let edge = Arc::new(Edge::new(config()));
    edge.replace(vec![route()]);
    let site = edge.site("app.test").unwrap();
    *site.challenge.write().await = Some(acme::Challenge::Http {
        path: "/.well-known/acme-challenge/test".into(),
        value: "proof".into(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(Arc::clone(&edge).serve(listener, true));
    for (method, host, token, expected) in [
        ("GET", "app.test", "test", 200),
        ("HEAD", "app.test", "test", 404),
        ("GET", "other.test", "test", 404),
        ("GET", "app.test", "alternate", 404),
    ] {
        let req = hyper::Request::builder()
            .method(method)
            .uri(format!("/.well-known/acme-challenge/{token}"))
            .header("host", host)
            .body(http_body_util::Empty::new())
            .unwrap();
        let result = exchange(TcpStream::connect(addr).await.unwrap(), req).await;
        assert_eq!(result.0, expected);
        if expected == 200 {
            assert_eq!(result.2, "proof");
        }
    }
    task.abort();
}

async fn exchange<I>(
    io: I,
    req: hyper::Request<http_body_util::Empty<hyper::body::Bytes>>,
) -> (hyper::StatusCode, hyper::HeaderMap, hyper::body::Bytes)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use http_body_util::BodyExt;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (head, body) = timeout(Duration::from_secs(3), sender.send_request(req))
        .await
        .unwrap()
        .unwrap()
        .into_parts();
    (
        head.status,
        head.headers,
        body.collect().await.unwrap().to_bytes(),
    )
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tls_and_oidc_reach_only_the_granted_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()]).unwrap();
    let key = dir.path().join("key");
    let chain = dir.path().join("chain");
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    std::fs::write(&chain, pair.cert.pem()).unwrap();
    let cfg: Config = serde_json::from_value(serde_json::json!({
        "state":"test.ctrl","listen":"127.0.0.1:443","device":"lo",
        "oidc":{"app.test":auth.local_addr().unwrap()},
        "certificates":{"app.test":{"key":key,"chain":chain}},
    }))
    .unwrap();
    let edge = Arc::new(Edge::new(cfg));
    let active = Route {
        upstream: app.local_addr().unwrap(),
        oidc: true,
        ..route()
    };
    edge.replace(vec![active]);
    let site = edge.site("app.test").unwrap();
    timeout(Duration::from_secs(3), async {
        while site.certificate.read().await.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(Arc::clone(&edge).serve(listener, false));
    let request = async |host: &'static str, path: &'static str| {
        let stream = TcpStream::connect(addr).await.unwrap();
        let tls = timeout(
            HANDSHAKE,
            connector.connect("app.test".try_into().unwrap(), stream),
        )
        .await
        .expect("edge did not terminate the TLS connection")
        .unwrap();
        let req = hyper::Request::get(path)
            .header("host", host)
            .header("cookie", "_oauth2_proxy=secret; app=public")
            .body(http_body_util::Empty::new())
            .unwrap();
        exchange(tls, req).await
    };
    assert_eq!(request("attacker.test", "/").await.0, 421);
    let respond = |listener: Arc<TcpListener>, response: &'static [u8]| {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
            }
            stream.write_all(response).await.unwrap();
            String::from_utf8(bytes).unwrap()
        })
    };
    // The proxy may refresh a split session in a successful auth check.
    // Keep both parts (and all attributes) even when the origin also sets cookies.
    let auth = Arc::new(auth);
    let check = respond(
        Arc::clone(&auth),
        b"HTTP/1.1 202 Accepted\r\n\
        Set-Cookie: _oauth2_proxy=fresh; Secure; HttpOnly\r\n\
        Set-Cookie: _oauth2_proxy_1=tail; Secure; HttpOnly\r\n\
        Set-Cookie: app=wrong\r\nContent-Length: 0\r\n\r\n",
    );
    let response = b"HTTP/1.1 200 OK\r\nSet-Cookie: _oauth2_proxy=overwritten\r\nSet-Cookie: app=changed\r\nContent-Length: 4\r\n\r\ndone";
    let origin = respond(Arc::new(app), response);
    let (status, headers, body) = request("app.test", "/private?x=1").await;
    assert_eq!(status, 200);
    assert_eq!(body, "done");
    assert_eq!(
        headers.get_all("set-cookie").iter().collect::<Vec<_>>(),
        [
            "app=changed",
            "_oauth2_proxy=fresh; Secure; HttpOnly",
            "_oauth2_proxy_1=tail; Secure; HttpOnly",
        ]
    );
    let auth_request = timeout(HANDSHAKE, check)
        .await
        .expect("expected an OIDC proxy request")
        .unwrap();
    assert!(auth_request.contains("_oauth2_proxy=secret"));
    assert!(!auth_request.contains("app=public"));
    let app_request = timeout(HANDSHAKE, origin)
        .await
        .expect("expected the authorized origin request")
        .unwrap();
    assert!(app_request.starts_with("GET /private?x=1 HTTP/1.1"));
    assert!(app_request.contains("app=public"));
    assert!(!app_request.contains("_oauth2_proxy"));
    // The single-use origin has stopped. Keep the session even on a 502.
    let check = respond(
        auth,
        b"HTTP/1.1 202 Accepted\r\nSet-Cookie: _oauth2_proxy=renewed\r\nContent-Length: 0\r\n\r\n",
    );
    let (status, headers, _) = request("app.test", "/").await;
    assert_eq!(status, 502);
    assert_eq!(headers["set-cookie"], "_oauth2_proxy=renewed");
    timeout(HANDSHAKE, check).await.unwrap().unwrap();
    // With the proxy itself down, no session can be refreshed.
    let (status, headers, _) = request("app.test", "/").await;
    assert_eq!(status, 502);
    assert!(!headers.contains_key("set-cookie"));

    // Relaxing policy must not expose a previous session to the origin.
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    edge.replace(vec![Route {
        upstream: app.local_addr().unwrap(),
        ..route()
    }]);
    let site = edge.site("app.test").unwrap();
    timeout(HANDSHAKE, async {
        while site.certificate.read().await.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        request("app.test", "/oauth2/callback?code=example").await.0,
        404
    );
    let origin = respond(Arc::new(app), response);
    let (status, headers, _) = request("app.test", "/").await;
    assert_eq!(status, 200);
    assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
    assert_eq!(headers["set-cookie"], "app=changed");
    let forwarded = timeout(HANDSHAKE, origin).await.unwrap().unwrap();
    assert!(!forwarded.contains("secret"));
    assert!(forwarded.contains("app=public"));
    serve.abort();
}
