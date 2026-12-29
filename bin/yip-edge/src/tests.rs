use super::*;

fn config() -> Config {
    serde_json::from_str(r#"{"listen":"127.0.0.1:443","state":"test.ctrl","device":"yip0"}"#)
        .unwrap()
}

fn route() -> Route {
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
    let request = async |host: &'static str| {
        let stream = TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect("app.test".try_into().unwrap(), stream)
            .await
            .unwrap();
        let req = hyper::Request::get("/private?x=1")
            .header("host", host)
            .header("cookie", "_oauth2_proxy=secret; app=public")
            .body(http_body_util::Empty::new())
            .unwrap();
        exchange(tls, req).await
    };
    assert_eq!(request("attacker.test").await.0, 421);
    let respond = |listener: TcpListener, response: &'static [u8]| {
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
    let auth = respond(auth, b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n");
    let origin=respond(app,b"HTTP/1.1 200 OK\r\nSet-Cookie: _oauth2_proxy=overwritten\r\nSet-Cookie: app=changed\r\nContent-Length: 4\r\n\r\ndone");
    let (status, headers, body) = request("app.test").await;
    assert_eq!(status, 200);
    assert_eq!(body, "done");
    assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
    assert_eq!(headers["set-cookie"], "app=changed");
    let auth_request = auth.await.unwrap();
    assert!(auth_request.contains("_oauth2_proxy=secret"));
    assert!(!auth_request.contains("app=public"));
    let app_request = origin.await.unwrap();
    assert!(app_request.starts_with("GET /private?x=1 HTTP/1.1"));
    assert!(app_request.contains("app=public"));
    assert!(!app_request.contains("secret"));
    assert_eq!(request("app.test").await.0, 502);
    serve.abort();
}
