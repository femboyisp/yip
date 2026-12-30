//! One HTTP/1 request per TLS connection. Never route using an untrusted URI.
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, ALLOW, CONNECTION, COOKIE, HOST, LOCATION, SET_COOKIE,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use yip_proto::edge::domain;

use crate::{acme::Challenge, origin, Edge, Site, HANDSHAKE};

type Reply = Response<UnsyncBoxBody<Bytes, hyper::Error>>;

fn response(status: StatusCode, msg: impl Into<Bytes>) -> Reply {
    let body = Full::new(msg.into())
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut res = Response::new(body);
    *res.status_mut() = status;
    res
}

fn host<B>(req: &Request<B>) -> Option<String> {
    if req.uri().authority().is_some()
        || req.uri().scheme().is_some()
        || req.method() == Method::CONNECT
        || req.headers().get_all(HOST).iter().count() != 1
    {
        return None;
    }
    let value = req.headers().get(HOST)?.to_str().ok()?;
    let name = if let Some((name, port)) = value.split_once(':') {
        port.parse::<u16>().ok()?;
        name
    } else {
        value
    };
    domain(name).ok()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let mut remove = Vec::new();
    for value in headers.get_all(CONNECTION) {
        if let Ok(value) = value.to_str() {
            remove.extend(
                value
                    .split(',')
                    .filter_map(|s| HeaderName::from_bytes(s.trim().as_bytes()).ok()),
            );
        }
    }
    for name in remove {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn strip_identity(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| {
            let n = name.as_str();
            n == "forwarded"
                || n == "x-real-ip"
                || n.starts_with("x-forwarded-")
                || n.starts_with("x-auth-request-")
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
}

// oauth2-proxy's default cookie name, including split cookies and CSRF.
// The origin must neither see the edge session nor replace it.
fn session(cookie: &str) -> bool {
    cookie.trim_start().starts_with("_oauth2_proxy")
}

fn cookies(headers: &HeaderMap, auth: bool) -> Result<Option<HeaderValue>> {
    let mut keep = Vec::new();
    for value in headers.get_all(COOKIE) {
        keep.extend(
            value
                .to_str()?
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty() && session(s) == auth),
        );
    }
    if keep.is_empty() {
        Ok(None)
    } else {
        Ok(Some(HeaderValue::from_str(&keep.join("; "))?))
    }
}

async fn send<B>(stream: TcpStream, req: Request<B>) -> Result<Reply>
where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut res = timeout(Duration::from_secs(30), sender.send_request(req)).await??;
    strip_hop_by_hop(res.headers_mut());
    Ok(res.map(BodyExt::boxed_unsync))
}

enum Authorization {
    Forward { refresh: Vec<HeaderValue> },
    Respond(Reply),
}

/// Delegate the authorization-code flow and token verification to a dedicated
/// local OIDC proxy. Only its exact affirmative status opens the origin.
async fn authorize<B>(req: &Request<B>, addr: SocketAddr, host: &str) -> Result<Authorization> {
    let path = req.uri().path();
    let login = matches!(path, "/oauth2/start" | "/oauth2/callback");
    let uri = if login {
        if req.method() != Method::GET {
            let mut res = response(StatusCode::METHOD_NOT_ALLOWED, "Login requires GET");
            res.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET"));
            return Ok(Authorization::Respond(res));
        }
        req.uri().clone()
    } else {
        "/oauth2/auth".parse()?
    };
    let mut check = Request::get(uri)
        .header(HOST, host)
        .header("x-forwarded-proto", "https")
        .body(Empty::<Bytes>::new())?;
    let Ok(session_cookies) = cookies(req.headers(), true) else {
        return Ok(Authorization::Respond(response(
            StatusCode::BAD_REQUEST,
            "Invalid Cookie header",
        )));
    };
    if let Some(value) = session_cookies {
        check.headers_mut().insert(COOKIE, value);
    }
    let stream = timeout(HANDSHAKE, TcpStream::connect(addr)).await??;
    let res = send(stream, check).await?;
    if login {
        return Ok(Authorization::Respond(res));
    }
    match res.status() {
        StatusCode::ACCEPTED => Ok(Authorization::Forward {
            refresh: res
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .filter(|v| v.to_str().is_ok_and(session))
                .cloned()
                .collect(),
        }),
        StatusCode::UNAUTHORIZED => {
            let mut redirect = response(StatusCode::SEE_OTHER, "Sign in");
            redirect
                .headers_mut()
                .insert(LOCATION, HeaderValue::from_static("/oauth2/start?rd=%2F"));
            Ok(Authorization::Respond(redirect))
        }
        _ => Ok(Authorization::Respond(response(
            StatusCode::FORBIDDEN,
            "Access denied",
        ))),
    }
}

async fn forward(mut req: Request<Incoming>, edge: &Edge, site: &Site) -> Result<Reply> {
    let route = &site.route;
    if host(&req).as_ref() != Some(&route.domain) {
        return Ok(response(
            StatusCode::MISDIRECTED_REQUEST,
            "Host must match SNI",
        ));
    }
    strip_hop_by_hop(req.headers_mut());
    strip_identity(req.headers_mut());
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(&route.domain)?);
    let mut refresh = Vec::new();
    let proxy = edge.config.oidc.get(&route.domain);
    if let Some(proxy) = proxy {
        if route.oidc {
            match authorize(&req, *proxy, &route.domain).await? {
                Authorization::Respond(reply) => return Ok(reply),
                Authorization::Forward { refresh: cookies } => refresh = cookies,
            }
        } else if matches!(req.uri().path(), "/oauth2/start" | "/oauth2/callback") {
            return Ok(response(StatusCode::NOT_FOUND, "Sign-in disabled"));
        }
        // Browsers can still have a session or a pending callback when
        // the controller relaxes policy. Keep both local to the proxy.
        let Ok(origin_cookies) = cookies(req.headers(), false) else {
            return Ok(response(StatusCode::BAD_REQUEST, "Invalid Cookie header"));
        };
        req.headers_mut().remove(COOKIE);
        if let Some(value) = origin_cookies {
            req.headers_mut().insert(COOKIE, value);
        }
    } else if route.oidc {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in unavailable",
        ));
    }
    // A successful auth check may have rotated the session. Return the
    // refreshed cookies even if connecting to the origin subsequently fails.
    let mut reply = async {
        let upstream = origin(&edge.config.device, route.upstream).await?;
        send(upstream, req).await
    }
    .await
    .unwrap_or_else(|_| response(StatusCode::BAD_GATEWAY, "Upstream unavailable"));
    if proxy.is_some() {
        let keep: Vec<_> = reply
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter(|v| v.to_str().is_ok_and(|s| !session(s)))
            .cloned()
            .collect();
        reply.headers_mut().remove(SET_COOKIE);
        for value in keep.into_iter().chain(refresh) {
            reply.headers_mut().append(SET_COOKIE, value);
        }
    }
    Ok(reply)
}

pub(crate) async fn serve(
    tls: TlsStream<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    edge: Arc<Edge>,
    site: Arc<Site>,
) -> Result<()> {
    let service = service_fn(|req| async {
        let reply = forward(req, &edge, &site)
            .await
            .unwrap_or_else(|_| response(StatusCode::BAD_GATEWAY, "Upstream unavailable"));
        Ok::<_, Infallible>(reply)
    });
    hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE)
        .serve_connection(TokioIo::new(tls), service)
        .await?;
    Ok(())
}

async fn proof(req: Request<Incoming>, edge: &Edge) -> Option<Reply> {
    if req.method() != Method::GET {
        return None;
    }
    let site = edge.site(&host(&req)?)?;
    let guard = site.challenge.read().await;
    let Challenge::Http { path, value } = guard.as_ref()? else {
        return None;
    };
    if req.uri().path() != path {
        return None;
    }
    Some(response(StatusCode::OK, value.clone()))
}

pub(crate) async fn challenge(stream: TcpStream, edge: Arc<Edge>) -> Result<()> {
    let service = service_fn(|req| async {
        let res = proof(req, &edge)
            .await
            .unwrap_or_else(|| response(StatusCode::NOT_FOUND, "Not found"));
        Ok::<_, Infallible>(res)
    });
    hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn host_must_be_unique_and_the_request_target_relative() {
        for (method, uri, value, expected) in [
            ("GET", "/abc?x=y", "App.test:443", Some("app.test")),
            ("GET", "/", "app.test:bad", None),
            ("GET", "https://other.test/", "app.test", None),
            ("GET", "other.test:443", "app.test", None),
            ("CONNECT", "/", "app.test", None),
            ("GET", "/", "app.test@other.test", None),
            ("GET", "/", "127.0.0.1", None),
            ("CONNECT", "other.test:443", "app.test", None),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(HOST, value)
                .body(())
                .unwrap();
            assert_eq!(host(&req).as_deref(), expected);
        }
        let req = Request::get("/")
            .header(HOST, "app.test")
            .header(HOST, "other.test")
            .body(())
            .unwrap();
        assert!(host(&req).is_none());
        assert!(host(&Request::new(())).is_none());
    }

    #[test]
    fn identity_and_session_headers_are_isolated() {
        let req = Request::get("/")
            .header("connection", "X-Private, Upgrade")
            .header("upgrade", "websocket")
            .header("x-private", "private")
            .header("x-auth-request-user", "ignored")
            .header("x-real-ip", "ignored")
            .header("x-forwarded-for", "ignored")
            .header("x-forwarded-proto", "http")
            .header("forwarded", "ignored")
            .header(COOKIE, "_oauth2_proxy=a; app=b")
            .header(COOKIE, "x=c; _oauth2_proxy_1=d")
            .body(())
            .unwrap();
        let mut headers = req.into_parts().0.headers;
        strip_identity(&mut headers);
        strip_hop_by_hop(&mut headers);
        assert_eq!(headers.len(), 3);
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(
            cookies(&headers, true).unwrap().unwrap(),
            "_oauth2_proxy=a; _oauth2_proxy_1=d"
        );
        assert_eq!(cookies(&headers, false).unwrap().unwrap(), "app=b; x=c");
    }

    async fn mock_proxy(uri: &str, code: u16) -> (Authorization, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let n = io.read_buf(&mut request).await.unwrap();
                assert_ne!(n, 0);
            }
            let head =
                format!("HTTP/1.1 {code} Result\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            io.write_all(head.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let req = Request::get(uri)
            .header(COOKIE, "_oauth2_proxy=session; origin=private")
            .body(())
            .unwrap();
        let reply = authorize(&req, addr, "app.test").await.unwrap();
        let request = timeout(HANDSHAKE, task)
            .await
            .expect("expected an OIDC proxy request")
            .unwrap();
        (reply, request)
    }

    #[tokio::test]
    async fn invalid_login_requests_get_client_errors_without_calling_the_proxy() {
        let proxy = "127.0.0.1:0".parse().unwrap();
        for uri in ["/oauth2/start", "/oauth2/callback"] {
            let req = Request::post(uri).body(()).unwrap();
            let Authorization::Respond(reply) = authorize(&req, proxy, "app.test").await.unwrap()
            else {
                panic!("expected method error")
            };
            assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(reply.headers()[ALLOW], "GET");
        }
        let req = Request::get("/")
            .header(COOKIE, HeaderValue::from_bytes(&[255]).unwrap())
            .body(())
            .unwrap();
        let Authorization::Respond(reply) = authorize(&req, proxy, "app.test").await.unwrap()
        else {
            panic!("expected bad cookie")
        };
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn only_an_explicit_accepted_response_reaches_the_origin() {
        let (reply, check) = mock_proxy("/private?x=y", 202).await;
        assert!(matches!(reply, Authorization::Forward { refresh } if refresh.is_empty()));
        assert!(check.starts_with("GET /oauth2/auth HTTP/1.1"));
        assert!(check.contains("host: app.test"));
        assert!(check.contains("x-forwarded-proto: https"));
        assert!(check.contains("cookie: _oauth2_proxy=session"));
        assert!(!check.contains("private"));
        let (reply, _) = mock_proxy("/private", 401).await;
        let Authorization::Respond(redirect) = reply else {
            panic!("expected login")
        };
        assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
        assert_eq!(redirect.headers()[LOCATION], "/oauth2/start?rd=%2F");
        for status in [200, 302, 403, 500] {
            let Authorization::Respond(reply) = mock_proxy("/private", status).await.0 else {
                panic!("expected denial")
            };
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        }
        for uri in ["/oauth2/start?rd=%2F", "/oauth2/callback?code=example"] {
            let (reply, request) = mock_proxy(uri, 302).await;
            assert!(request.starts_with(&format!("GET {uri} HTTP/1.1")));
            let Authorization::Respond(reply) = reply else {
                panic!("expected redirect")
            };
            assert_eq!(reply.status(), StatusCode::FOUND);
        }
    }
}
