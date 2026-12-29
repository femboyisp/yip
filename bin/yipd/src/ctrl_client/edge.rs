//! Signed requests from the enrolled origin or edge. Use the regular
//! controller TLS policy and never opt into remote plaintext.
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use yip_proto::edge::{Expose, Route};
use zeroize::Zeroizing;

use super::{http_request, parse_ctrl_url, sign_auth, CtrlEndpoint, CtrlOptions};

pub struct EdgeClient {
    endpoint: CtrlEndpoint,
    mesh: String,
    node: String,
    key: SigningKey,
}

impl EdgeClient {
    pub fn new(state: &Path, ca_file: Option<PathBuf>) -> Result<Self, String> {
        let id = crate::ctrl_state::load_identity(state)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no enrolment at {}", state.display()))?;
        let endpoint = parse_ctrl_url(
            &id.control_url,
            &CtrlOptions {
                ca_file,
                ..CtrlOptions::default()
            },
        )?;
        let key =
            Zeroizing::new(crate::config::hex_to_32(&id.sign_private).map_err(|e| e.to_string())?);
        Ok(Self {
            endpoint,
            mesh: id.mesh_id,
            node: id.node_id,
            key: SigningKey::from_bytes(&key),
        })
    }

    pub fn list(&self) -> Result<Vec<Route>, String> {
        self.request("GET", "edge-routes", &[])
    }

    pub fn expose(&self, req: &Expose) -> Result<Route, String> {
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let mut routes = self.request("POST", "expose", &body)?;
        let [route] = routes.as_slice() else {
            return Err("expected one provisioned route".into());
        };
        if route.origin != self.node
            || route.upstream.port() != req.port
            || route.mode != req.mode
            || req.domain.as_ref().is_some_and(|d| d != &route.domain)
        {
            return Err("controller returned a different route".into());
        }
        Ok(routes.remove(0))
    }

    fn request(&self, method: &str, operation: &str, body: &[u8]) -> Result<Vec<Route>, String> {
        let path = format!("/v1/meshes/{}/{operation}", self.mesh);
        let target = format!("{}{path}", self.endpoint.base_path);
        let (auth, _) = sign_auth(&self.node, &self.key, method, &target, body)?;
        let (status, response) = http_request(&self.endpoint, method, &path, Some(&auth), body)?;
        if status != 200 {
            return Err(format!(
                "controller {operation} failed (HTTP {status}): {}",
                String::from_utf8_lossy(&response)
            ));
        }
        serde_json::from_slice(&response).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use yip_proto::edge::Mode;

    #[test]
    fn signed_client_checks_each_returned_binding() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/base", listener.local_addr().unwrap());
        let client = EdgeClient {
            endpoint: parse_ctrl_url(&url, &CtrlOptions::default()).unwrap(),
            key: SigningKey::from_bytes(&[55; 32]),
            node: "test".into(),
            mesh: "lab".into(),
        };
        let route = Route {
            domain: "worker.test".into(),
            edge_ip: "10.1.1.1".parse().unwrap(),
            origin: "test".into(),
            upstream: "10.1.1.2:8080".parse().unwrap(),
            mode: Mode::Http,
            oidc: false,
        };
        let outbound = route.clone();
        let task = std::thread::spawn(move || {
            for (i, returned) in [
                vec![outbound.clone()],
                vec![outbound.clone()],
                vec![],
                vec![Route {
                    origin: "wrong".into(),
                    ..outbound.clone()
                }],
                vec![Route {
                    upstream: "10.1.1.2:81".parse().unwrap(),
                    ..outbound.clone()
                }],
                vec![Route {
                    mode: Mode::Tls,
                    ..outbound.clone()
                }],
                vec![Route {
                    domain: "other.test".into(),
                    ..outbound
                }],
            ]
            .iter()
            .enumerate()
            {
                let mut io = BufReader::new(listener.accept().unwrap().0);
                let mut lines = Vec::new();
                for line in io.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    lines.push(line);
                }
                assert!(lines
                    .iter()
                    .any(|line| line.starts_with("Authorization: YipSig ")));
                let len = lines
                    .iter()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let mut buf = vec![0; len];
                io.read_exact(&mut buf).unwrap();
                if i == 0 {
                    assert_eq!(lines[0], "GET /base/v1/meshes/lab/edge-routes HTTP/1.1");
                    assert!(buf.is_empty());
                } else {
                    assert_eq!(lines[0], "POST /base/v1/meshes/lab/expose HTTP/1.1");
                    assert_eq!(serde_json::from_slice::<Expose>(&buf).unwrap().port, 8080);
                }
                let json = serde_json::to_string(returned).unwrap();
                write!(
                    io.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
                    json.len()
                )
                .unwrap();
            }
        });
        let request = Expose {
            domain: Some(route.domain.clone()),
            port: 8080,
            mode: Mode::Http,
        };
        assert_eq!(client.list().unwrap(), std::slice::from_ref(&route));
        assert_eq!(client.expose(&request).unwrap(), route);
        for _ in 0..5 {
            assert!(client.expose(&request).is_err())
        }
        task.join().unwrap();
    }
}
