//! Integration tests for `yip-ctrl` (#370):
//! 1. Resumable per-node delta sync & peer-visibility filtering
//! 2. 1,000 simulated nodes enrolling and syncing concurrently with zero lock errors
//! 3. `yip-ca` threshold CA handoff (controller never holds CA root signing key)

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use yip_ctrl::http::{serve_http, CtrlServerState};
use yip_ctrl::netmap_sign::NetmapSigner;
use yip_ctrl::presence::PresenceHub;
use yip_ctrl::relay_http::spawn_relay_reconciler;
use yip_ctrl::relay_hub::RelayHub;
use yip_ctrl::relay_reconcile::MoveTimings;
use yip_ctrl::store::{now_unix, StoreHandle};
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, format_yip_sig_header, CreateMeshRequest, CreateMeshResponse,
    CreateTicketRequest, CreateTicketResponse, CtrlEnrollRequest, CtrlEnrollResponse,
    CtrlHeartbeat, CtrlUploadCertRequest, NetmapDelta, NetmapFrame, UpdateRoutesRequest,
    UpdateVisibilityRequest,
};
use yip_proto::ctrl::{
    manifest_signing_bytes, netmap_signing_bytes, CreateRelayRequest, CreateRelayResponse,
    MeshRelaysResponse, PinMeshRelaysRequest, PutMeshRootsRequest, SignedRelayManifest,
    UpdateRelayRequest,
};

const ADMIN_TOKEN: &str = "test-admin-secret-token";

#[test]
fn controller_requires_the_complete_revocation_configuration() {
    let cli = || std::process::Command::new(env!("CARGO_BIN_EXE_yip-ctrl"));
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stderr).contains("--revocation-mesh"));
    // An intentionally incomplete admin flag stops a valid revocation
    // configuration before the controller can open the database or listen.
    let run = |args: &[&str], diagnostic: &str| {
        let output = cli()
            .args(["serve", "--admin-token-file"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(diagnostic),
            "{output:?}"
        );
    };
    let incomplete =
        "provide --revocations, --revocation-mesh, --revocation-ca and --revocation-key together";
    let proceed = "--admin-token-file needs a path";
    run(&[], proceed);
    run(&["--revocation-key", "key"], incomplete);
    run(&["--revocations", "dir"], incomplete);
    let complete = [
        "--revocations",
        "state",
        "--revocation-key",
        "key",
        "--revocation-ca",
        "ca",
        "--revocation-mesh",
        "mesh",
    ];
    run(&complete, proceed);
    run(&complete[..7], incomplete);
    let mut empty = complete;
    empty[3] = "";
    run(&empty, incomplete);
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The relay manifest signing key every test controller uses.
fn relay_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x52; 32])
}

/// The test controller's network map key (#464).
fn netmap_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x4e; 32])
}

struct Ctrl {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    /// `serve_http`'s task: done once it has drained after `shutdown`.
    server: tokio::task::JoinHandle<()>,
}

struct Opts {
    relay_key: Option<SigningKey>,
    /// Reconciler startup grace.
    grace: Duration,
    /// Relay long-poll hold.
    hold: Duration,
    /// First pause between unacknowledged relay pulls (zero: none).
    untrusted_backoff: Duration,
    /// The network map signer (default: `netmap_signing_key()`, no rotation).
    netmap: Option<Arc<NetmapSigner>>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            relay_key: Some(relay_signing_key()),
            grace: Duration::ZERO,
            // Short: a relay with nothing assigned is held too (#456).
            hold: Duration::from_millis(500),
            untrusted_backoff: yip_ctrl::relay_hub::UNTRUSTED_BACKOFF_MIN,
            netmap: None,
        }
    }
}

/// A controller; with `relay_key`, the relay API is on and the reconciler
/// runs (its timer effectively off, so only nudges drive it).
async fn start_ctrl_with(db_path: &std::path::Path, opts: Opts) -> Ctrl {
    let Opts {
        relay_key,
        grace,
        hold,
        untrusted_backoff,
        netmap,
    } = opts;
    let presence = Arc::new(PresenceHub::new());
    let hub = RelayHub::with_untrusted_backoff(
        untrusted_backoff,
        yip_ctrl::relay_hub::UNTRUSTED_BACKOFF_MAX,
    );
    let store = StoreHandle::open(db_path, presence, Arc::new(hub)).expect("open store");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let nudge = Arc::new(tokio::sync::Notify::new());
    if relay_key.is_some() {
        spawn_relay_reconciler(
            store.clone(),
            Default::default(),
            MoveTimings::default(),
            Duration::from_secs(3_600),
            grace,
            nudge.clone(),
            rx.clone(),
        );
    }
    let state =
        CtrlServerState {
            enroll_limiter: Arc::new(yip_ctrl::http::EnrollLimiter::new(u32::MAX)),
            trusted_proxies: Default::default(),
            relay_key: relay_key.map(Arc::new),
            netmap_key: Some(netmap.unwrap_or_else(|| {
                Arc::new(NetmapSigner::new(netmap_signing_key(), None).unwrap())
            })),
            relay_hub: store.relay_hub().clone(),
            relay_nudge: nudge,
            relay_poll_hold: hold,
            relay_clock: Default::default(),
            store,
            admin_token: Arc::new(ADMIN_TOKEN.to_string()),
        };
    let server = tokio::spawn(async move {
        let _ = serve_http(listener, state, rx).await;
    });
    Ctrl {
        addr,
        shutdown: tx,
        server,
    }
}

async fn start_ctrl(db_path: &std::path::Path) -> (SocketAddr, watch::Sender<bool>) {
    let c = start_ctrl_with(db_path, Opts::default()).await;
    (c.addr, c.shutdown)
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    target: &str,
    auth_header: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut buf = vec![0u8; content_len];
    reader.read_exact(&mut buf).await.unwrap();
    (status, String::from_utf8(buf).unwrap())
}

fn sign_node_auth(
    node_id: &str,
    sk: &SigningKey,
    method: &str,
    target: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let ts = now_unix();
    let msg = ctrl_request_signing_bytes(method, target, ts, nonce, body);
    let sig = sk.sign(&msg).to_bytes();
    format_yip_sig_header(node_id, ts, nonce, &sig)
}

async fn read_first_sync_delta(
    addr: SocketAddr,
    mesh_id: &str,
    node_id: &str,
    sk: &SigningKey,
    since_rev: u64,
    nonce: &str,
) -> NetmapDelta {
    let mut reader = open_sync(addr, mesh_id, node_id, sk, since_rev, nonce).await;
    read_signed_delta(&mut reader, mesh_id, node_id, since_rev, nonce, 0).await
}

async fn open_sync(
    addr: SocketAddr,
    mesh_id: &str,
    node_id: &str,
    sk: &SigningKey,
    since_rev: u64,
    nonce: &str,
) -> BufReader<TcpStream> {
    let target = format!("/v1/meshes/{mesh_id}/sync?since={since_rev}");
    let auth = sign_node_auth(node_id, sk, "GET", &target, nonce, b"");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(
        status_line.contains("200"),
        "expected 200 OK on sync, got {status_line}"
    );
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }
    reader
}

async fn read_signed_delta(
    reader: &mut BufReader<TcpStream>,
    mesh_id: &str,
    node_id: &str,
    since_rev: u64,
    nonce: &str,
    seq: u64,
) -> NetmapDelta {
    // Read one chunked NDJSON frame, including its trailing CRLF.
    let mut size_line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut size_line))
        .await
        .expect("timed out waiting for sync delta")
        .unwrap();
    let chunk_len = usize::from_str_radix(size_line.trim(), 16).unwrap();
    let mut chunk_buf = vec![0u8; chunk_len];
    reader.read_exact(&mut chunk_buf).await.unwrap();
    let mut crlf = [0; 2];
    reader.read_exact(&mut crlf).await.unwrap();
    assert_eq!(&crlf, b"\r\n");
    let frame: NetmapFrame = serde_json::from_slice(&chunk_buf).unwrap();
    assert_eq!((frame.seq, frame.base_rev), (seq, since_rev));
    let sig: [u8; 64] = hex_decode(frame.sig.as_deref().expect("signed frame"))
        .try_into()
        .unwrap();
    let msg = netmap_signing_bytes(mesh_id, node_id, nonce, &frame);
    netmap_signing_key()
        .verifying_key()
        .verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
        .expect("frame verifies under the controller's netmap key");
    let other = netmap_signing_bytes(mesh_id, node_id, "another-nonce", &frame);
    assert!(netmap_signing_key()
        .verifying_key()
        .verify_strict(&other, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_err());
    frame.delta
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn resumable_delta_sync_and_visibility_filtering() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");

    // 1. Create mesh with IPv4 pool.
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        &serde_json::to_string(&CreateMeshRequest {
            name: "test-mesh".into(),
            ipv4_cidr: Some("10.42.0.0/16".into()),
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: Vec::new(),
            allow_all: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();

    // 2. Create multi-use ticket.
    let (st, body) = http_json(
        addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 10,
            ttl_secs: 3_600,
            bootstrap_token_hex: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let ticket: CreateTicketResponse = serde_json::from_str(&body).unwrap();

    // 3. Enrol nodes A, B, C.
    let enroll = |seed: u8, name: &str| {
        let tkt = ticket.ticket.clone();
        let name = name.to_string();
        async move {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            let pk = [seed.wrapping_add(100); 32];
            let req = CtrlEnrollRequest {
                listen_port: None,
                ticket: tkt,
                public_key: hex_encode(&pk),
                sign_pubkey: hex_encode(&sk.verifying_key().to_bytes()),
                pq_public_key: None,
                endpoint: Some(format!("198.51.100.{seed}:443")),
                name: Some(name),
            };
            let (st, b) = http_json(
                addr,
                "POST",
                "/v1/enroll",
                None,
                &serde_json::to_string(&req).unwrap(),
            )
            .await;
            assert_eq!(st, 200, "{b}");
            let resp: CtrlEnrollResponse = serde_json::from_str(&b).unwrap();
            (sk, hex_encode(&pk), resp)
        }
    };

    let (sk_a, _pk_a, node_a) = enroll(1, "node-a").await;
    let (_sk_b, pk_b, node_b) = enroll(2, "node-b").await;
    let (_sk_c, pk_c, node_c) = enroll(3, "node-c").await;

    // Initial full snapshot for Node A sees B and C (not itself).
    let snap = read_first_sync_delta(addr, &mesh.mesh_id, &node_a.node_id, &sk_a, 0, "n1").await;
    assert!(snap.full_snapshot);
    assert_eq!(snap.upsert_peers.len(), 2);
    let rev_after_abc = snap.rev;

    // 4. Node A disconnects; while away, update B's routes, enrol D, and delete C.
    let (st, _) = http_json(
        addr,
        "PUT",
        &format!(
            "/v1/admin/meshes/{}/nodes/{}/routes",
            mesh.mesh_id, node_b.node_id
        ),
        Some(&bearer),
        &serde_json::to_string(&UpdateRoutesRequest {
            routes_v4: vec!["192.168.50.0/24".into()],
            routes_v6: vec!["fdcd:edcb:d76f::/64".into()],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200);

    let (_sk_d, pk_d, _node_d) = enroll(4, "node-d").await;

    let (st, _) = http_json(
        addr,
        "DELETE",
        &format!("/v1/admin/meshes/{}/nodes/{}", mesh.mesh_id, node_c.node_id),
        Some(&bearer),
        "",
    )
    .await;
    assert_eq!(st, 200);

    // 5. Node A reconnects with `since=rev_after_abc`: receives ONLY incremental delta!
    let delta = read_first_sync_delta(
        addr,
        &mesh.mesh_id,
        &node_a.node_id,
        &sk_a,
        rev_after_abc,
        "n2",
    )
    .await;
    assert!(
        !delta.full_snapshot,
        "resumed sync must send incremental delta"
    );
    assert!(delta.rev > rev_after_abc);
    let upserted_pks: Vec<&str> = delta
        .upsert_peers
        .iter()
        .map(|p| p.public_key.as_str())
        .collect();
    assert!(upserted_pks.contains(&pk_b.as_str()));
    assert!(upserted_pks.contains(&pk_d.as_str()));
    assert_eq!(delta.remove_peers, vec![pk_c]);
    let peer_b = delta
        .upsert_peers
        .iter()
        .find(|p| p.public_key == pk_b)
        .unwrap();
    assert_eq!(peer_b.routes_v4, vec!["192.168.50.0/24"]);
    assert_eq!(peer_b.routes_v6, vec!["fdcd:edcb:d76f::/64"]);

    // 6. Heartbeat updates in-memory presence without touching SQLite.
    let hb_target = format!("/v1/meshes/{}/heartbeat", mesh.mesh_id);
    let hb_body = serde_json::to_string(&CtrlHeartbeat {
        listen_port: None,
        endpoint: Some("203.0.113.10:443".into()),
    })
    .unwrap();
    let hb_auth = sign_node_auth(
        &node_a.node_id,
        &sk_a,
        "POST",
        &hb_target,
        "hb1",
        hb_body.as_bytes(),
    );
    let (st, _) = http_json(addr, "POST", &hb_target, Some(&hb_auth), &hb_body).await;
    assert_eq!(st, 200);
    // Replaying the same nonce must be rejected (401).
    let (st_replay, _) = http_json(addr, "POST", &hb_target, Some(&hb_auth), &hb_body).await;
    assert_eq!(st_replay, 401);

    // 7. Visibility filtering: restrict A to see ONLY B (hiding D).
    let (st, _) = http_json(
        addr,
        "PUT",
        &format!("/v1/admin/meshes/{}/visibility", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&UpdateVisibilityRequest {
            allow_all: false,
            pairs: vec![(node_a.node_id.clone(), node_b.node_id.clone())],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200);

    let filtered =
        read_first_sync_delta(addr, &mesh.mesh_id, &node_a.node_id, &sk_a, delta.rev, "n3").await;
    assert!(
        filtered.full_snapshot,
        "visibility change emits filtered snapshot"
    );
    assert_eq!(filtered.upsert_peers.len(), 1);
    assert_eq!(filtered.upsert_peers[0].public_key, pk_b);

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn thousand_nodes_enroll_and_sync_without_lock_errors() {
    let dir = std::env::temp_dir().join(format!("yip-ctrl-1000-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("ctrl.db");

    let (addr, shutdown) = start_ctrl(&db_path).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");

    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        &serde_json::to_string(&CreateMeshRequest {
            name: "scale-1000".into(),
            ipv4_cidr: Some("10.100.0.0/16".into()),
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: Vec::new(),
            allow_all: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();

    let (st, body) = http_json(
        addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 1_000,
            ttl_secs: 3_600,
            bootstrap_token_hex: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let ticket: CreateTicketResponse = serde_json::from_str(&body).unwrap();

    // Enrol 1,000 simulated nodes concurrently (bounded to 64 in-flight TCP connections
    // at a time so we don't hit per-process fd limits while stressing the single writer).
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut handles = Vec::with_capacity(1_000);
    for i in 0u32..1_000 {
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let tkt = ticket.ticket.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&i.to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let mut pk = [0u8; 32];
            pk[0..4].copy_from_slice(&(i + 10_000).to_le_bytes());
            let req = CtrlEnrollRequest {
                listen_port: None,
                ticket: tkt,
                public_key: hex_encode(&pk),
                sign_pubkey: hex_encode(&sk.verifying_key().to_bytes()),
                pq_public_key: None,
                endpoint: None,
                name: Some(format!("node-{i}")),
            };
            let (st, b) = http_json(
                addr,
                "POST",
                "/v1/enroll",
                None,
                &serde_json::to_string(&req).unwrap(),
            )
            .await;
            assert_eq!(st, 200, "node {i} enroll failed: {b}");
            let resp: CtrlEnrollResponse = serde_json::from_str(&b).unwrap();
            (sk, resp)
        }));
    }

    let mut enrolled = Vec::with_capacity(1_000);
    let mut seen_ips = std::collections::HashSet::with_capacity(1_000);
    for h in handles {
        let (sk, resp) = h.await.unwrap();
        assert!(
            seen_ips.insert(resp.ipv4.clone().unwrap()),
            "duplicate IPv4 lease allocated"
        );
        enrolled.push((sk, resp));
    }
    assert_eq!(enrolled.len(), 1_000);

    // Spot-check 32 concurrent resumable /sync streams at once: each receives 999 peers at rev 1000.
    let mut sync_handles = Vec::with_capacity(32);
    for (idx, (sk, n)) in enrolled.iter().take(32).enumerate() {
        let sk = sk.clone();
        let node_id = n.node_id.clone();
        let mesh_id = mesh.mesh_id.clone();
        sync_handles.push(tokio::spawn(async move {
            let snap =
                read_first_sync_delta(addr, &mesh_id, &node_id, &sk, 0, &format!("sync{idx}"))
                    .await;
            assert_eq!(snap.rev, 1_000);
            assert_eq!(snap.upsert_peers.len(), 999);
        }));
    }
    for h in sync_handles {
        h.await.unwrap();
    }

    let _ = shutdown.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn yip_ca_handoff_verifies_cert_without_ctrl_holding_ca_key() {
    use yip_ca::enroll::{enroll_node_for_ca, CertRequest, EnrollAuth};
    use yip_ca::policy::BootstrapToken;
    use yip_ca::serve::{run_coordinator, run_signer};
    use yip_ca::signer_daemon::SignerPolicy;
    use yip_ca::threshold::dealer_generate;

    // 1. Start a real 2-of-3 FROST threshold CA.
    let (pubkey_pkg, key_pkgs) = dealer_generate(2, 3).unwrap();
    let ca_pub: [u8; 32] = pubkey_pkg
        .verifying_key()
        .serialize()
        .unwrap()
        .try_into()
        .unwrap();
    let admin_sk = SigningKey::from_bytes(&[0x55; 32]);
    let dir = db_dir("delegated");
    let db = dir.join("ctrl.sqlite");
    let setup = start_ctrl_with(&db, Opts::default()).await;
    let ctrl_addr = setup.addr;
    let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca_addr = ca_listener.local_addr().unwrap();
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let (st, body) = http_json(
        ctrl_addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        &serde_json::to_string(&CreateMeshRequest {
            name: "ca-mesh".into(),
            ipv4_cidr: Some("10.77.0.0/24".into()),
            ipv6_cidr: None,
            ca_addr: Some(ca_addr.to_string()),
            ca_pubkeys: vec![hex_encode(&ca_pub)],
            allow_all: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();
    let net_id: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&mesh.mesh_id[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    setup.shutdown.send(true).unwrap();
    setup.server.await.unwrap();
    // The coordinator and both signers independently authorize this mesh.
    let delegate_path = dir.join("delegate.key");
    let delegate =
        yip_ctrl::relay_http::load_or_create_signing_key(&delegate_path, "revocation").unwrap();
    std::fs::write(dir.join("revoked.bin"), []).unwrap();
    let policy = SignerPolicy {
        revocations: Some(yip_ca::revocation::RevocationPolicy {
            directory: dir.0.clone(),
            network: net_id,
            delegate: delegate.verifying_key().to_bytes(),
        }),
        admin_provisioning_pubkey: Some(admin_sk.verifying_key()),
        ..SignerPolicy::default()
    };
    let coord_pk = pubkey_pkg.clone();
    let coord_pol = policy.clone();
    tokio::spawn(async move {
        let _ = run_coordinator(ca_listener, 2, coord_pk, coord_pol).await;
    });
    for kp in key_pkgs.values().take(2).cloned() {
        let spk = pubkey_pkg.clone();
        let spol = policy.clone();
        tokio::spawn(async move {
            let _ = run_signer(ca_addr, kp, spk, spol).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    tokio::time::timeout(Duration::from_secs(20), async {
        while !dir.join("delegation.bin").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("quorum must issue the controller delegation");
    let mut map = NetmapSigner::new(netmap_signing_key(), None).unwrap();
    let authority = yip_ctrl::revocation::Authority::open(
        mesh.mesh_id.clone(),
        dir.0.clone(),
        &delegate_path,
        &hex_encode(&ca_pub),
    )
    .unwrap();
    map.revocations = Some(Arc::new(authority));
    let ctrl = start_ctrl_with(
        &db,
        Opts {
            netmap: Some(Arc::new(map)),
            ..Opts::default()
        },
    )
    .await;
    let ctrl_addr = ctrl.addr;
    let shutdown = ctrl.shutdown;
    // 3. Issue a yip-ca bootstrap token and attach it to a yip-ctrl ticket.
    let node_sk = SigningKey::from_bytes(&[0x77; 32]);
    let node_pk = [0x88; 32];
    let mut bs_token = BootstrapToken {
        token_id: [0x11; 16],
        network_id: net_id,
        node_id: node_pk,
        node_sign_pubkey: node_sk.verifying_key().to_bytes(),
        node_ipv4: None,
        issued_at_unix: now_unix() - 600,
        not_after_unix: now_unix() + 600,
        admin_signature: [0u8; 64],
    };
    bs_token.admin_signature = admin_sk.sign(&bs_token.signing_bytes()).to_bytes();
    // As `yip-ca issue-token` prints it (`token=<hex>`), pasted whole into
    // the ticket.
    let bs_hex = format!("token={}", hex_encode(&bs_token.encode()));

    let (st, body) = http_json(
        ctrl_addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 2,
            ttl_secs: 600,
            bootstrap_token_hex: Some(bs_hex),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let ticket: CreateTicketResponse = serde_json::from_str(&body).unwrap();

    // 4. Node enrols with yip-ctrl -> receives ca_addr + ca_pubkeys + bootstrap_token_hex.
    let (st, body) = http_json(
        ctrl_addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&CtrlEnrollRequest {
            listen_port: None,
            ticket: ticket.ticket.clone(),
            public_key: hex_encode(&node_pk),
            sign_pubkey: hex_encode(&node_sk.verifying_key().to_bytes()),
            pq_public_key: None,
            endpoint: None,
            name: Some("ca-node".into()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let enrolled: CtrlEnrollResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(
        enrolled.ca_addr.as_deref(),
        Some(ca_addr.to_string().as_str())
    );

    // The token yipd enrols with is the one the controller hands back,
    // read exactly as yipd reads it (`ctrl_client::ticket_bootstrap_token`
    // is this call), not the test's own copy.
    let handed = BootstrapToken::from_hex(
        enrolled
            .bootstrap_token_hex
            .as_deref()
            .expect("the ticket's bootstrap token"),
    )
    .expect("yipd reads the controller's bootstrap token");
    assert_eq!(handed, bs_token);
    let bs_token = handed;

    // 5. Node obtains its FROST-signed Cert directly from yip-ca and uploads it to yip-ctrl.
    let cert = enroll_node_for_ca(
        ca_addr,
        &node_sk,
        CertRequest {
            member_pubkey: node_pk,
            network_id: net_id,
            tags: Vec::new(),
            ttl_secs: 3_600,
        },
        EnrollAuth::Token(bs_token),
        &[ca_pub],
    )
    .await
    .expect("yip-ca FROST enroll");

    let mut cert_bytes = Vec::new();
    cert.encode(&mut cert_bytes);
    let upload_body = serde_json::to_string(&CtrlUploadCertRequest {
        cert_hex: hex_encode(&cert_bytes),
    })
    .unwrap();
    let target = format!("/v1/meshes/{}/cert", mesh.mesh_id);
    let auth = sign_node_auth(
        &enrolled.node_id,
        &node_sk,
        "POST",
        &target,
        "cert1",
        upload_body.as_bytes(),
    );
    let (st, body) = http_json(ctrl_addr, "POST", &target, Some(&auth), &upload_body).await;
    assert_eq!(st, 200, "valid yip-ca cert must be accepted: {body}");

    // 6. Forged cert signed by a rogue key must be rejected (401).
    let mut forged = cert.clone();
    forged.ca_sig = [0x99; 64];
    let mut forged_bytes = Vec::new();
    forged.encode(&mut forged_bytes);
    let bad_body = serde_json::to_string(&CtrlUploadCertRequest {
        cert_hex: hex_encode(&forged_bytes),
    })
    .unwrap();
    let bad_auth = sign_node_auth(
        &enrolled.node_id,
        &node_sk,
        "POST",
        &target,
        "cert2",
        bad_body.as_bytes(),
    );
    let (st_bad, _) = http_json(ctrl_addr, "POST", &target, Some(&bad_auth), &bad_body).await;
    assert_eq!(st_bad, 401, "forged cert must be rejected");

    let viewer = enroll_raw(ctrl_addr, &ticket.ticket, 43, None, None).await;
    let viewer_sk = SigningKey::from_bytes(&[43; 32]);
    let mut stream = open_sync(
        ctrl_addr,
        &mesh.mesh_id,
        &viewer.node_id,
        &viewer_sk,
        0,
        "watch",
    )
    .await;
    let first = read_signed_delta(&mut stream, &mesh.mesh_id, &viewer.node_id, 0, "watch", 0).await;
    assert!(first.revocations.is_empty());
    // The controller removes the node and distributes both identity cutoffs.
    let url = format!(
        "/v1/admin/meshes/{}/nodes/{}/revoke",
        mesh.mesh_id, enrolled.node_id
    );
    let (status, _) = http_json(ctrl_addr, "POST", &url, None, "").await;
    assert_eq!(status, 401);
    let started = std::time::Instant::now();
    let (status, reply) = http_json(ctrl_addr, "POST", &url, Some(&bearer), "").await;
    assert_eq!(status, 200, "{reply}");
    let mut seq = 1;
    let change = loop {
        let delta = read_signed_delta(
            &mut stream,
            &mesh.mesh_id,
            &viewer.node_id,
            first.rev,
            "watch",
            seq,
        )
        .await;
        if delta.rev > first.rev {
            break delta;
        }
        seq += 1;
        assert!(seq < 8, "expected removal after presence updates");
    };
    eprintln!(
        "signed revocation reached connected viewer after {:?}",
        started.elapsed()
    );
    assert_eq!(change.revocations.len(), 1);
    assert!(change.remove_peers.contains(&hex_encode(&node_pk)));
    let notice =
        yip_membership::revocation::Revocation::decode(&hex_decode(&change.revocations[0]))
            .unwrap();
    assert!(notice.verify(&[ca_pub], &net_id, now_unix()));
    assert_eq!(notice.member, node_pk);
    assert_eq!(notice.signing, node_sk.verifying_key().to_bytes());
    let full = read_first_sync_delta(
        ctrl_addr,
        &mesh.mesh_id,
        &viewer.node_id,
        &viewer_sk,
        0,
        "restart",
    )
    .await;
    assert_eq!(full.revocations, change.revocations);
    let resumed = read_first_sync_delta(
        ctrl_addr,
        &mesh.mesh_id,
        &viewer.node_id,
        &viewer_sk,
        full.rev,
        "current",
    )
    .await;
    assert_eq!(resumed.rev, full.rev);
    assert!(!resumed.keepalive && !resumed.full_snapshot);
    assert_eq!(resumed.revocations, full.revocations);
    let journal = std::fs::read(dir.join("revoked.bin")).unwrap();
    let entries =
        yip_membership::revocation::Revocations::restore(&journal, &[ca_pub], &net_id, now_unix())
            .unwrap();
    assert!(entries.denies_cert(&cert));
    let renewal = enroll_node_for_ca(
        ca_addr,
        &node_sk,
        CertRequest::renewal_of(&cert),
        EnrollAuth::Renewal(cert),
        &[ca_pub],
    )
    .await
    .unwrap_err();
    assert!(renewal.contains("revoked"), "{renewal}");

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn security_and_edge_case_regressions() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");

    // 1. Admin auth negative checks: missing header -> 401, wrong token -> 403.
    let (st, _) = http_json(addr, "POST", "/v1/admin/meshes", None, "{}").await;
    assert_eq!(st, 401);
    let (st, _) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some("Bearer wrong-token"),
        "{}",
    )
    .await;
    assert_eq!(st, 403);

    // 2. Oversized header without '\n' must return 431 without OOMing.
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let big = vec![b'A'; 70 * 1024];
        let _ = stream.write_all(&big).await;
        let _ = stream.flush().await;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut status_line))
            .await
            .expect("431 timeout")
            .unwrap();
        assert!(
            status_line.contains("431"),
            "expected 431 for oversized header without newline, got: {status_line}"
        );
    }

    // 3. Create restricted (allow_all = false) mesh + single-use ticket.
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        &serde_json::to_string(&CreateMeshRequest {
            name: "restricted".into(),
            ipv4_cidr: Some("10.90.0.0/24".into()),
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: Vec::new(),
            allow_all: false,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();

    let (st, body) = http_json(
        addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 1,
            ttl_secs: 600,
            bootstrap_token_hex: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201);
    let one_shot: CreateTicketResponse = serde_json::from_str(&body).unwrap();

    // 4. Node A enrols; idempotent retry with same sign_pubkey succeeds even though max_uses == 1;
    //    impersonation with different sign_pubkey returns 409; different node hits 401 exhausted.
    let sk_a = SigningKey::from_bytes(&[0x11; 32]);
    let pk_a = [0xA1; 32];
    let enroll_a = CtrlEnrollRequest {
        listen_port: None,
        ticket: one_shot.ticket.clone(),
        public_key: hex_encode(&pk_a),
        sign_pubkey: hex_encode(&sk_a.verifying_key().to_bytes()),
        pq_public_key: None,
        endpoint: Some("198.51.100.1:443".into()),
        name: Some("a".into()),
    };
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&enroll_a).unwrap(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let node_a: CtrlEnrollResponse = serde_json::from_str(&body).unwrap();

    // Idempotent retry with the same sign_pubkey succeeds.
    let (st_retry, _) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&enroll_a).unwrap(),
    )
    .await;
    assert_eq!(st_retry, 200, "idempotent retry must succeed");

    // Re-enrollment with a DIFFERENT sign_pubkey must be rejected (409 Conflict).
    let rogue_sk = SigningKey::from_bytes(&[0x99; 32]);
    let hijack = CtrlEnrollRequest {
        listen_port: None,
        sign_pubkey: hex_encode(&rogue_sk.verifying_key().to_bytes()),
        ..enroll_a.clone()
    };
    let (st_hijack, _) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&hijack).unwrap(),
    )
    .await;
    assert_eq!(st_hijack, 409, "sign_pubkey mismatch must return 409");

    // Different node using the exhausted one-shot ticket must be rejected (401).
    let sk_b = SigningKey::from_bytes(&[0x22; 32]);
    let pk_b = [0xB2; 32];
    let (st_exhausted, _) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&CtrlEnrollRequest {
            listen_port: None,
            ticket: one_shot.ticket.clone(),
            public_key: hex_encode(&pk_b),
            sign_pubkey: hex_encode(&sk_b.verifying_key().to_bytes()),
            pq_public_key: None,
            endpoint: None,
            name: Some("b".into()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_exhausted, 401, "exhausted ticket must return 401");

    // Enrol Node B with a fresh ticket and allow A <-> B visibility.
    let (_, tb) = http_json(
        addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 2,
            ttl_secs: 600,
            bootstrap_token_hex: None,
        })
        .unwrap(),
    )
    .await;
    let ticket_b: CreateTicketResponse = serde_json::from_str(&tb).unwrap();
    let (st, bb) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&CtrlEnrollRequest {
            listen_port: None,
            ticket: ticket_b.ticket,
            public_key: hex_encode(&pk_b),
            sign_pubkey: hex_encode(&sk_b.verifying_key().to_bytes()),
            pq_public_key: None,
            endpoint: Some("198.51.100.2:443".into()),
            name: Some("b".into()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200);
    let node_b: CtrlEnrollResponse = serde_json::from_str(&bb).unwrap();

    let (st, _) = http_json(
        addr,
        "PUT",
        &format!("/v1/admin/meshes/{}/visibility", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&UpdateVisibilityRequest {
            allow_all: false,
            pairs: vec![(node_a.node_id.clone(), node_b.node_id.clone())],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200);

    // 5. Negative YipSig checks: stale timestamp (> 300s skew) -> 401, bad signature -> 401,
    //    and malformed `?since=abc` -> 400.
    let sync_target = format!("/v1/meshes/{}/sync?since=0", mesh.mesh_id);
    let stale_ts = now_unix().saturating_sub(600);
    let stale_msg = ctrl_request_signing_bytes("GET", &sync_target, stale_ts, "stale1", b"");
    let stale_sig = sk_a.sign(&stale_msg).to_bytes();
    let stale_auth = format_yip_sig_header(&node_a.node_id, stale_ts, "stale1", &stale_sig);
    let (st, _) = http_json(addr, "GET", &sync_target, Some(&stale_auth), "").await;
    assert_eq!(st, 401, "stale YipSig must be rejected");

    let bad_sig_auth = format_yip_sig_header(&node_a.node_id, now_unix(), "badsig1", &[0u8; 64]);
    let (st, _) = http_json(addr, "GET", &sync_target, Some(&bad_sig_auth), "").await;
    assert_eq!(st, 401, "bad Ed25519 signature must be rejected");

    let bad_since = format!("/v1/meshes/{}/sync?since=notanumber", mesh.mesh_id);
    let bad_since_auth = sign_node_auth(&node_a.node_id, &sk_a, "GET", &bad_since, "bs1", b"");
    let (st, _) = http_json(addr, "GET", &bad_since, Some(&bad_since_auth), "").await;
    assert_eq!(st, 400, "malformed since query must return 400");

    // 6. Future `since` revision (`since > current_rev`) must send `full_snapshot: true`.
    let future_snap =
        read_first_sync_delta(addr, &mesh.mesh_id, &node_a.node_id, &sk_a, 999_999, "fut1").await;
    assert!(
        future_snap.full_snapshot,
        "since > current_rev must trigger full_snapshot"
    );

    // 7. Live heartbeat endpoint update is pushed immediately over an open /sync stream.
    let open_target = format!("/v1/meshes/{}/sync?since=0", mesh.mesh_id);
    let open_auth = sign_node_auth(&node_a.node_id, &sk_a, "GET", &open_target, "live1", b"");
    let mut live_stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {open_target} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {open_auth}\r\n\r\n"
    );
    live_stream.write_all(req.as_bytes()).await.unwrap();
    live_stream.flush().await.unwrap();
    let mut reader = BufReader::new(live_stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.contains("200"));
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }
    // Consume initial snapshot chunk.
    let mut sz = String::new();
    reader.read_line(&mut sz).await.unwrap();
    let len = usize::from_str_radix(sz.trim(), 16).unwrap();
    let mut buf = vec![0u8; len + 2];
    reader.read_exact(&mut buf).await.unwrap();

    // Node B sends a heartbeat with a new roaming endpoint.
    let hb_target = format!("/v1/meshes/{}/heartbeat", mesh.mesh_id);
    let hb_body = serde_json::to_string(&CtrlHeartbeat {
        listen_port: None,
        endpoint: Some("203.0.113.77:51820".into()),
    })
    .unwrap();
    let hb_auth = sign_node_auth(
        &node_b.node_id,
        &sk_b,
        "POST",
        &hb_target,
        "roam1",
        hb_body.as_bytes(),
    );
    let (st, _) = http_json(addr, "POST", &hb_target, Some(&hb_auth), &hb_body).await;
    assert_eq!(st, 200);

    // Node A's open /sync stream must immediately receive the presence endpoint delta!
    sz.clear();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut sz))
        .await
        .expect("timed out waiting for live heartbeat endpoint delta")
        .unwrap();
    let len2 = usize::from_str_radix(sz.trim(), 16).unwrap();
    let mut buf2 = vec![0u8; len2];
    reader.read_exact(&mut buf2).await.unwrap();
    let ep_delta: NetmapDelta = serde_json::from_slice(&buf2).unwrap();
    assert_eq!(ep_delta.upsert_peers.len(), 1);
    assert_eq!(
        ep_delta.upsert_peers[0].endpoint.as_deref(),
        Some("203.0.113.77:51820")
    );
    drop(reader);

    // 8. Deleting Node B in an `allow_all = false` mesh must still deliver B's pubkey in remove_peers.
    let rev_before_del = future_snap.rev;
    let (st, _) = http_json(
        addr,
        "DELETE",
        &format!("/v1/admin/meshes/{}/nodes/{}", mesh.mesh_id, node_b.node_id),
        Some(&bearer),
        "",
    )
    .await;
    assert_eq!(st, 200);

    let del_delta = read_first_sync_delta(
        addr,
        &mesh.mesh_id,
        &node_a.node_id,
        &sk_a,
        rev_before_del,
        "del1",
    )
    .await;
    assert!(
        del_delta.remove_peers.contains(&hex_encode(&pk_b)),
        "revoked peer in allow_all=false mesh must appear in remove_peers: {del_delta:?}"
    );

    let _ = shutdown.send(true);
}

/// Creates a mesh and a 10-use ticket; returns (mesh_id, ticket).
async fn mesh_and_ticket(addr: SocketAddr, allow_all: bool) -> (String, String) {
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        &serde_json::to_string(&CreateMeshRequest {
            name: "m".into(),
            ipv4_cidr: Some("10.42.0.0/16".into()),
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: Vec::new(),
            allow_all,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();
    let (st, body) = http_json(
        addr,
        "POST",
        &format!("/v1/admin/meshes/{}/tickets", mesh.mesh_id),
        Some(&bearer),
        &serde_json::to_string(&CreateTicketRequest {
            max_uses: 10,
            ttl_secs: 3_600,
            bootstrap_token_hex: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let ticket: CreateTicketResponse = serde_json::from_str(&body).unwrap();
    (mesh.mesh_id, ticket.ticket)
}

async fn enroll_raw(
    addr: SocketAddr,
    ticket: &str,
    seed: u8,
    endpoint: Option<String>,
    listen_port: Option<u16>,
) -> CtrlEnrollResponse {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&CtrlEnrollRequest {
            listen_port,
            ticket: ticket.into(),
            public_key: hex_encode(&[seed.wrapping_add(100); 32]),
            sign_pubkey: hex_encode(&sk.verifying_key().to_bytes()),
            pq_public_key: None,
            endpoint,
            name: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let resp: CtrlEnrollResponse = serde_json::from_str(&body).unwrap();
    // Every enrolment names the key the node pins (#464).
    assert_eq!(
        resp.netmap_pubkey.as_deref(),
        Some(hex_encode(&netmap_signing_key().verifying_key().to_bytes()).as_str())
    );
    resp
}

#[tokio::test]
async fn ingress_needs_admin_reservation_origin_activation_and_a_signed_edge_poll() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (mesh, ticket) = mesh_and_ticket(addr, true).await;
    let origin = enroll_raw(addr, &ticket, 63, None, None).await;
    let edge = enroll_raw(addr, &ticket, 64, None, None).await;
    let reserve = format!("/v1/admin/meshes/{mesh}/edge-grants/app.test");
    let activate = format!("/v1/meshes/{mesh}/expose");
    let poll = format!("/v1/meshes/{mesh}/edge-routes");
    let admin = format!("Bearer {ADMIN_TOKEN}");
    let grant = serde_json::json!({"edge":edge.node_id,"origin":origin.node_id,
         "mode":"http","port":8080,"oidc":true})
    .to_string();
    let body = r#"{"domain":"app.test","mode":"http","port":8080}"#;
    for (method, path, input) in [
        ("PUT", &reserve, grant.as_str()),
        ("DELETE", &reserve, ""),
        ("POST", &activate, body),
        ("GET", &poll, ""),
    ] {
        assert_eq!(http_json(addr, method, path, None, input).await.0, 401);
    }
    for field in ["edge", "origin"] {
        let mut missing: serde_json::Value = serde_json::from_str(&grant).unwrap();
        missing[field] = "missing".into();
        assert_eq!(
            http_json(addr, "PUT", &reserve, Some(&admin), &missing.to_string())
                .await
                .0,
            404
        );
    }
    assert_eq!(
        http_json(addr, "PUT", &reserve, Some(&admin), &grant)
            .await
            .0,
        200
    );
    assert_eq!(
        http_json(addr, "PUT", &reserve, Some(&admin), &grant)
            .await
            .0,
        409
    );
    let origin_key = SigningKey::from_bytes(&[63; 32]);
    let edge_key = SigningKey::from_bytes(&[64; 32]);
    let edge_auth = |nonce| sign_node_auth(&edge.node_id, &edge_key, "GET", &poll, nonce, b"");
    let wrong = sign_node_auth(
        &edge.node_id,
        &edge_key,
        "POST",
        &activate,
        "wrong-node",
        body.as_bytes(),
    );
    assert_eq!(
        http_json(addr, "POST", &activate, Some(&wrong), body)
            .await
            .0,
        401
    );
    assert_eq!(
        http_json(addr, "GET", &poll, Some(&edge_auth("before")), "").await,
        (200, "[]".to_owned())
    );
    let signed = sign_node_auth(
        &origin.node_id,
        &origin_key,
        "POST",
        &activate,
        "approved",
        body.as_bytes(),
    );
    let (status, route) = http_json(addr, "POST", &activate, Some(&signed), body).await;
    assert_eq!(status, 200, "{route}");
    assert_eq!(
        http_json(addr, "POST", &activate, Some(&signed), body)
            .await
            .0,
        401
    );
    let routes: Vec<yip_proto::edge::Route> = serde_json::from_str(&route).unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].origin, origin.node_id);
    assert_eq!(routes[0].domain, "app.test");
    assert!(routes[0].oidc);
    assert_eq!(
        http_json(addr, "GET", &poll, Some(&edge_auth("active")), "").await,
        (200, route)
    );
    assert_eq!(
        http_json(addr, "DELETE", &reserve, Some(&admin), "")
            .await
            .0,
        200
    );
    assert_eq!(
        http_json(addr, "GET", &poll, Some(&edge_auth("after")), "").await,
        (200, "[]".to_owned())
    );
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn a_node_without_a_stated_endpoint_is_reached_where_it_connected_from() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (mesh_id, ticket) = mesh_and_ticket(addr, true).await;
    let _a = enroll_raw(addr, &ticket, 61, None, Some(41010)).await;
    let b = enroll_raw(addr, &ticket, 62, None, None).await;
    let sk_b = SigningKey::from_bytes(&[62; 32]);
    let delta = read_first_sync_delta(addr, &mesh_id, &b.node_id, &sk_b, 0, "n-observed").await;
    let a_pk = hex_encode(&[161; 32]);
    let a = delta
        .upsert_peers
        .iter()
        .find(|p| p.public_key == a_pk)
        .expect("B learns A");
    assert_eq!(a.endpoint.as_deref(), Some("127.0.0.1:41010"));
    let _ = shutdown.send(true);
}

/// While a key rotation is served, each node that opens a stream is
/// counted once, so the operator can see when the previous key can go
/// (#478).
#[tokio::test]
async fn a_key_rotation_counts_the_nodes_that_opened_a_stream() {
    let old = SigningKey::from_bytes(&[9; 32]);
    let signer = Arc::new(NetmapSigner::new(netmap_signing_key(), Some(&old)).unwrap());
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            netmap: Some(signer.clone()),
            ..Opts::default()
        },
    )
    .await;
    let (mesh_id, ticket) = mesh_and_ticket(c.addr, true).await;
    let a = enroll_raw(c.addr, &ticket, 63, None, Some(41011)).await;
    let b = enroll_raw(c.addr, &ticket, 64, None, Some(41012)).await;
    signer.set_enrolled([
        (mesh_id.clone(), a.node_id.clone()),
        (mesh_id.clone(), b.node_id.clone()),
    ]);
    let sk_a = SigningKey::from_bytes(&[63; 32]);
    let full = read_first_sync_delta(c.addr, &mesh_id, &a.node_id, &sk_a, 0, "n-rotation").await;
    // With something to send, that goes first (the hand-over rides it).
    assert!(full.full_snapshot && !full.keepalive, "{full:?}");
    assert_eq!(full.upsert_peers.len(), 1, "{full:?}");
    let summary = signer.rotation_summary().unwrap();
    assert!(summary.contains("1 of 2"), "{summary}");
    assert!(summary.contains(&b.node_id), "{summary}");
    assert!(!summary.contains(&a.node_id), "{summary}");
    assert_eq!(
        signer.stream_opened(&mesh_id, &a.node_id),
        None,
        "already seen"
    );
    // A node already up to date has nothing new, yet gets the hand-over at
    // once, on a keepalive.
    let sk_b = SigningKey::from_bytes(&[64; 32]);
    let ka = read_first_sync_delta(c.addr, &mesh_id, &b.node_id, &sk_b, full.rev, "n-b").await;
    assert!(ka.keepalive && ka.rev == full.rev, "{ka:?}");
    let summary = signer.rotation_summary().unwrap();
    assert!(summary.contains("every enrolled node (2)"), "{summary}");
    let _ = c.shutdown.send(true);
}

async fn sync_status(
    addr: SocketAddr,
    mesh_id: &str,
    node_id: &str,
    sk: &SigningKey,
    nonce: &str,
) -> u16 {
    let target = format!("/v1/meshes/{mesh_id}/sync?since=0");
    let auth = sign_node_auth(node_id, sk, "GET", &target, nonce, b"");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn a_removed_node_reaches_viewers_under_restricted_visibility() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let (mesh_id, ticket) = mesh_and_ticket(addr, false).await;
    let a = enroll_raw(addr, &ticket, 71, None, Some(1)).await;
    let b = enroll_raw(addr, &ticket, 72, None, Some(1)).await;
    let (st, body) = http_json(
        addr,
        "PUT",
        &format!("/v1/admin/meshes/{mesh_id}/visibility"),
        Some(&bearer),
        &serde_json::to_string(&UpdateVisibilityRequest {
            allow_all: false,
            pairs: vec![(b.node_id.clone(), a.node_id.clone())],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let sk_b = SigningKey::from_bytes(&[72; 32]);
    let a_pk = hex_encode(&[171; 32]);
    let first = read_first_sync_delta(addr, &mesh_id, &b.node_id, &sk_b, 0, "rv-1").await;
    assert!(first.upsert_peers.iter().any(|p| p.public_key == a_pk));

    // Removing A deletes its visibility rows; B must still be told.
    let (st, body) = http_json(
        addr,
        "DELETE",
        &format!("/v1/admin/meshes/{mesh_id}/nodes/{}", a.node_id),
        Some(&bearer),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let next = read_first_sync_delta(addr, &mesh_id, &b.node_id, &sk_b, first.rev, "rv-2").await;
    assert!(!next.full_snapshot);
    assert_eq!(next.remove_peers, vec![a_pk]);

    // And A, removed, can no longer sync.
    let sk_a = SigningKey::from_bytes(&[71; 32]);
    assert_eq!(
        sync_status(addr, &mesh_id, &a.node_id, &sk_a, "rv-3").await,
        401
    );
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn requests_without_the_right_credentials_are_refused() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (mesh1, ticket1) = mesh_and_ticket(addr, true).await;
    let (mesh2, _) = mesh_and_ticket(addr, true).await;
    let n = enroll_raw(addr, &ticket1, 81, None, Some(1)).await;
    let sk = SigningKey::from_bytes(&[81; 32]);

    // A node of one mesh cannot read another's map.
    assert_ne!(
        sync_status(addr, &mesh2, &n.node_id, &sk, "na-1").await,
        200
    );
    // Nor sign as another node.
    let other = SigningKey::from_bytes(&[82; 32]);
    assert_eq!(
        sync_status(addr, &mesh1, &n.node_id, &other, "na-2").await,
        401
    );

    // Admin endpoints need the exact token.
    for auth in [
        None,
        Some("Bearer wrong-token-wrong-token"),
        Some("Basic eA=="),
    ] {
        let (st, _) = http_json(
            addr,
            "GET",
            &format!("/v1/admin/meshes/{mesh1}/nodes"),
            auth,
            "",
        )
        .await;
        assert!(st == 401 || st == 403, "{auth:?}: {st}");
    }

    // An unknown ticket enrols nobody.
    let (st, _) = http_json(
        addr,
        "POST",
        "/v1/enroll",
        None,
        &serde_json::to_string(&CtrlEnrollRequest {
            listen_port: None,
            ticket: "yip-tkt-not-a-real-ticket".into(),
            public_key: hex_encode(&[1; 32]),
            sign_pubkey: hex_encode(&SigningKey::from_bytes(&[83; 32]).verifying_key().to_bytes()),
            pq_public_key: None,
            endpoint: None,
            name: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 401);

    // A body over the limit is refused before it is read.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST /v1/enroll HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("413"), "{status_line}");
    let _ = shutdown.send(true);
}

// ── Relay API (#386) ─────────────────────────────────────────────────────

/// A root set at `version` listing `ca`, signed by `ca`, as hex.
fn rootset_hex(ca: &SigningKey, version: u64) -> String {
    use yip_membership::cert::{rootset_signing_body, RootSet};
    let mut rs = RootSet {
        pq_keys: Default::default(),
        roots: vec![(
            ca.verifying_key().to_bytes(),
            "192.0.2.1:4000".parse().unwrap(),
        )],
        version,
        ca_sig: [0u8; 64],
    };
    rs.ca_sig = ca.sign(&rootset_signing_body(&rs)).to_bytes();
    let mut buf = Vec::new();
    rs.encode(&mut buf);
    hex_encode(&buf)
}

async fn create_relay(addr: SocketAddr, id: &str) -> String {
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/relays",
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        &serde_json::to_string(&CreateRelayRequest {
            id: id.into(),
            uri: format!("{id}.example:4000"),
            region: "eu".into(),
            asn: 64500,
            weight: 1,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let resp: CreateRelayResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(resp.id, id);
    resp.token
}

async fn pull(addr: SocketAddr, token: &str, since: u64) -> (u16, String) {
    pull_q(addr, token, &format!("since={since}")).await
}

async fn pull_q(addr: SocketAddr, token: &str, query: &str) -> (u16, String) {
    http_json(
        addr,
        "GET",
        &format!("/v1/relays/roots?{query}"),
        Some(&format!("Bearer {token}")),
        "",
    )
    .await
}

async fn pull_ok(addr: SocketAddr, token: &str, since: u64) -> SignedRelayManifest {
    let (st, body) = pull(addr, token, since).await;
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

async fn put_roots(addr: SocketAddr, mesh: &str, net: &str, roots_hex: String) -> (u16, String) {
    http_json(
        addr,
        "PUT",
        &format!("/v1/admin/meshes/{mesh}/roots"),
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        &serde_json::to_string(&PutMeshRootsRequest {
            network_id: net.into(),
            roots_hex,
            obf_psks_hex: Vec::new(),
        })
        .unwrap(),
    )
    .await
}

/// A relay serving one CA mesh: `(token, mesh_id, network_id, ca, manifest)`
/// where `manifest` is the relay's snapshot once the network is on it.
async fn relay_serving_a_mesh(
    addr: SocketAddr,
) -> (String, String, String, SigningKey, SignedRelayManifest) {
    let ca = SigningKey::from_bytes(&[0x61; 32]);
    let ca_pk = ca.verifying_key().to_bytes();
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        &serde_json::to_string(&CreateMeshRequest {
            name: "relay-mesh".into(),
            ipv4_cidr: None,
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: vec![hex_encode(&ca_pk)],
            allow_all: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();
    let token = create_relay(addr, "relay-a").await;
    // A relay that has never pulled is not healthy enough for a slot. With
    // nothing assigned its pull is held (#456), but acknowledged at once.
    let t = token.clone();
    let mut first = Some(tokio::spawn(async move { pull_ok(addr, &t, 0).await }));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let net = hex_encode(&yip_membership::network_id::network_id_from_ca(&ca_pk));
    let (st, body) = put_roots(addr, &mesh.mesh_id, &net, rootset_hex(&ca, 1)).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body, r#"{"revision":1}"#);

    // The roots change nudges the reconciler, which puts the network on
    // the relay, and wakes the held pull.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let m = match first.take() {
            Some(h) => tokio::time::timeout(Duration::from_secs(5), h)
                .await
                .expect("the held pull wakes when the network is placed")
                .unwrap(),
            None => pull_ok(addr, &token, 0).await,
        };
        assert_eq!(m.manifest.relay_id, "relay-a");
        if m.manifest.upserts.iter().any(|u| u.network_id == net) {
            return (token, mesh.mesh_id, net, ca, m);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the network never reached the relay: {m:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn relay_pull_requires_its_token() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let token_a = create_relay(addr, "relay-a").await;
    let token_b = create_relay(addr, "relay-b").await;

    let mut bodies = Vec::new();
    for auth in [
        None,
        Some("Bearer ".to_string() + &"0".repeat(64)),
        Some(format!("Bearer {ADMIN_TOKEN}")),
        Some(format!("Basic {token_a}")),
        Some(format!("Bearer {token_a}x")),
    ] {
        let (st, body) =
            http_json(addr, "GET", "/v1/relays/roots?since=0", auth.as_deref(), "").await;
        assert_eq!(st, 401, "{auth:?}: {body}");
        bodies.push(body);
    }
    bodies.dedup();
    assert_eq!(bodies.len(), 1, "every refusal reads the same: {bodies:?}");

    // The token names the relay.
    assert_eq!(
        pull_ok(addr, &token_a, 0).await.manifest.relay_id,
        "relay-a"
    );
    assert_eq!(
        pull_ok(addr, &token_b, 0).await.manifest.relay_id,
        "relay-b"
    );

    // A bad `since` is refused, but only once the token checks out.
    let (st, _) = http_json(addr, "GET", "/v1/relays/roots?since=x", None, "").await;
    assert_eq!(st, 401);
    let (st, body) = http_json(
        addr,
        "GET",
        "/v1/relays/roots?since=-1",
        Some(&format!("Bearer {token_a}")),
        "",
    )
    .await;
    assert_eq!(st, 400, "{body}");
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn relay_manifest_is_signed_by_the_logged_key() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (st, body) = http_json(
        addr,
        "GET",
        "/v1/admin/relay-key",
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let pk_hex = v["public_key"].as_str().unwrap().to_string();
    assert_eq!(
        pk_hex,
        hex_encode(&relay_signing_key().verifying_key().to_bytes())
    );
    let mut pk = [0u8; 32];
    for (i, b) in pk.iter_mut().enumerate() {
        *b = u8::from_str_radix(&pk_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();

    let (_, _, net, _, signed) = relay_serving_a_mesh(addr).await;
    assert!(signed.manifest.full_snapshot);
    assert!(signed.manifest.upserts.iter().any(|u| u.network_id == net));
    assert_eq!(signed.sig_hex.len(), 128);
    let mut sig = [0u8; 64];
    for (i, b) in sig.iter_mut().enumerate() {
        *b = u8::from_str_radix(&signed.sig_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    vk.verify_strict(&manifest_signing_bytes(&signed.manifest), &sig)
        .expect("the manifest verifies under the controller's relay key");

    // The signature covers the contents.
    let mut forged = signed.manifest.clone();
    forged.rev += 1;
    assert!(vk
        .verify_strict(&manifest_signing_bytes(&forged), &sig)
        .is_err());
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn relay_long_poll_returns_early_on_change() {
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            hold: yip_ctrl::relay_http::RELAY_LONG_POLL_TIMEOUT,
            ..Opts::default()
        },
    )
    .await;
    let (addr, shutdown) = (c.addr, c.shutdown);
    let (token, mesh, net, ca, signed) = relay_serving_a_mesh(addr).await;
    let rev = signed.manifest.rev;
    assert!(rev >= 1);

    // Up to date: the pull waits.
    let started = tokio::time::Instant::now();
    let t = token.clone();
    let q = format!("since={rev}&tag={}", signed.manifest.rev_tag);
    let poll = tokio::spawn(async move { pull_q(addr, &t, &q).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !poll.is_finished(),
        "an up-to-date relay's pull is held open"
    );

    // A rotation wakes it with the new chain.
    let (st, body) = put_roots(addr, &mesh, &net, rootset_hex(&ca, 2)).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body, r#"{"revision":2}"#);
    let (st, body) = tokio::time::timeout(Duration::from_secs(5), poll)
        .await
        .expect("the pull returns early on a change")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(st, 200, "{body}");
    let m: SignedRelayManifest = serde_json::from_str(&body).unwrap();
    assert!(m.manifest.rev > rev);
    assert!(!m.manifest.full_snapshot);
    let entry = m
        .manifest
        .upserts
        .iter()
        .find(|u| u.network_id == net)
        .expect("the rotated network is upserted");
    assert_eq!(entry.chain_hex.len(), 2);

    // A revision this controller never issued (e.g. after a restore) gets
    // a full snapshot at once.
    let started = tokio::time::Instant::now();
    let m = pull_ok(addr, &token, m.manifest.rev + 100).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(m.manifest.full_snapshot);
    assert!(m.manifest.upserts.iter().any(|u| u.network_id == net));
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn admin_relay_routes_require_admin_token() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (mesh, _) = mesh_and_ticket(addr, true).await;
    create_relay(addr, "relay-a").await;
    let create = serde_json::to_string(&CreateRelayRequest {
        id: "relay-x".into(),
        uri: "relay-x.example:4000".into(),
        region: "eu".into(),
        asn: 1,
        weight: 1,
    })
    .unwrap();
    let update = serde_json::to_string(&UpdateRelayRequest {
        status: Some("draining".into()),
        weight: None,
        region: None,
        asn: None,
    })
    .unwrap();
    let pin = serde_json::to_string(&PinMeshRelaysRequest {
        relays: Some(vec!["relay-a".into()]),
    })
    .unwrap();
    let roots = serde_json::to_string(&PutMeshRootsRequest {
        network_id: "00".repeat(16),
        roots_hex: "00".into(),
        obf_psks_hex: Vec::new(),
    })
    .unwrap();
    let routes = [
        ("POST", "/v1/admin/relays".to_string(), create.clone()),
        (
            "PATCH",
            "/v1/admin/relays/relay-a".to_string(),
            update.clone(),
        ),
        ("PUT", format!("/v1/admin/meshes/{mesh}/roots"), roots),
        (
            "PUT",
            format!("/v1/admin/meshes/{mesh}/relays"),
            pin.clone(),
        ),
        (
            "GET",
            format!("/v1/admin/meshes/{mesh}/relays"),
            String::new(),
        ),
        ("GET", "/v1/admin/relay-key".to_string(), String::new()),
    ];
    for (method, target, body) in &routes {
        for auth in [
            None,
            Some("Bearer wrong-token-wrong-token"),
            Some("Basic eA=="),
        ] {
            let (st, resp) = http_json(addr, method, target, auth, body).await;
            assert!(
                st == 401 || st == 403,
                "{method} {target} {auth:?}: {st} {resp}"
            );
        }
    }

    // With the token: nothing above changed anything, and the routes work.
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let (st, body) = http_json(addr, "PUT", &routes[3].1, Some(&bearer), &pin).await;
    assert_eq!(st, 204, "{body}");
    let (st, body) = http_json(addr, "GET", &routes[4].1, Some(&bearer), "").await;
    assert_eq!(st, 200, "{body}");
    let view: MeshRelaysResponse = serde_json::from_str(&body).unwrap();
    assert!(view.pinned);
    let (st, body) = http_json(addr, "PATCH", &routes[1].1, Some(&bearer), &update).await;
    assert_eq!(st, 204, "{body}");
    let (st, _) = http_json(
        addr,
        "PATCH",
        "/v1/admin/relays/no-such-relay",
        Some(&bearer),
        &update,
    )
    .await;
    assert_eq!(st, 404);
    let (st, body) = http_json(addr, "POST", &routes[0].1, Some(&bearer), &create).await;
    assert_eq!(
        st, 200,
        "relay-x was not created by the refused requests: {body}"
    );
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn relay_routes_are_off_without_a_signing_key() {
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            relay_key: None,
            ..Opts::default()
        },
    )
    .await;
    let (mesh, _) = mesh_and_ticket(c.addr, true).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    for (method, target) in [
        ("POST", "/v1/admin/relays".to_string()),
        ("PATCH", "/v1/admin/relays/relay-a".to_string()),
        ("PUT", format!("/v1/admin/meshes/{mesh}/roots")),
        ("PUT", format!("/v1/admin/meshes/{mesh}/relays")),
        ("GET", format!("/v1/admin/meshes/{mesh}/relays")),
        ("GET", "/v1/admin/relay-key".to_string()),
        ("GET", "/v1/relays/roots?since=0".to_string()),
    ] {
        let (st, body) = http_json(c.addr, method, &target, Some(&bearer), "{}").await;
        assert_eq!(st, 404, "{method} {target}: {body}");
    }
    let _ = c.shutdown.send(true);
}

#[tokio::test]
async fn relay_long_poll_times_out_with_no_entries_at_the_same_rev() {
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            hold: Duration::from_millis(400),
            ..Opts::default()
        },
    )
    .await;
    let (token, _, _, _, signed) = relay_serving_a_mesh(c.addr).await;
    let rev = signed.manifest.rev;
    let started = tokio::time::Instant::now();
    let m = pull_after(c.addr, &token, &signed).await;
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(350),
        "held for the hold: {took:?}"
    );
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(m.manifest.rev, rev);
    assert!(!m.manifest.full_snapshot);
    assert!(m.manifest.upserts.is_empty());
    assert!(m.manifest.removals.is_empty());
    let _ = c.shutdown.send(true);
}

#[tokio::test]
async fn relay_long_poll_ends_on_shutdown() {
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            hold: Duration::from_secs(3_600),
            ..Opts::default()
        },
    )
    .await;
    let (token, _, _, _, signed) = relay_serving_a_mesh(c.addr).await;
    let rev = signed.manifest.rev;
    let addr = c.addr;
    let q = format!("since={rev}&tag={}", signed.manifest.rev_tag);
    let poll = tokio::spawn(async move { pull_q(addr, &token, &q).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!poll.is_finished());
    let _ = c.shutdown.send(true);
    let (st, body) = tokio::time::timeout(Duration::from_secs(5), poll)
        .await
        .expect("shutdown ends a held pull")
        .unwrap();
    assert_eq!(st, 200, "{body}");
    let m: SignedRelayManifest = serde_json::from_str(&body).unwrap();
    assert_eq!(m.manifest.rev, rev);
    assert!(m.manifest.upserts.is_empty());
}

async fn mesh_view(addr: SocketAddr, mesh: &str) -> MeshRelaysResponse {
    let (st, body) = http_json(
        addr,
        "GET",
        &format!("/v1/admin/meshes/{mesh}/relays"),
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// A CA mesh with its roots uploaded; returns the mesh id.
async fn ca_mesh_with_roots(addr: SocketAddr) -> String {
    let ca = SigningKey::from_bytes(&[0x62; 32]);
    let ca_pk = ca.verifying_key().to_bytes();
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        &serde_json::to_string(&CreateMeshRequest {
            name: "grace-mesh".into(),
            ipv4_cidr: None,
            ipv6_cidr: None,
            ca_addr: None,
            ca_pubkeys: vec![hex_encode(&ca_pk)],
            allow_all: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let mesh: CreateMeshResponse = serde_json::from_str(&body).unwrap();
    let net = hex_encode(&yip_membership::network_id::network_id_from_ca(&ca_pk));
    let (st, body) = put_roots(addr, &mesh.mesh_id, &net, rootset_hex(&ca, 1)).await;
    assert_eq!(st, 200, "{body}");
    mesh.mesh_id
}

#[tokio::test]
async fn relay_reconcile_waits_out_the_startup_grace() {
    let grace = Duration::from_millis(1_500);
    let c = start_ctrl_with(
        std::path::Path::new(":memory:"),
        Opts {
            grace,
            ..Opts::default()
        },
    )
    .await;
    let started = tokio::time::Instant::now();
    // Two relays whose last pull is long past (never); one reconnects
    // during the grace. Every change below nudges the reconciler.
    let token_a = create_relay(c.addr, "relay-a").await;
    create_relay(c.addr, "relay-b").await;
    pull_ok(c.addr, &token_a, 0).await;
    let mesh = ca_mesh_with_roots(c.addr).await;

    while started.elapsed() + Duration::from_millis(300) < grace {
        let v = mesh_view(c.addr, &mesh).await;
        assert!(
            v.relays.is_empty() && v.moving.is_none() && v.note.is_none(),
            "no pass runs during the grace: {v:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // After it, the kept nudge runs a pass that starts on the relay that pulled.
    let deadline = started + grace + Duration::from_secs(5);
    loop {
        let v = mesh_view(c.addr, &mesh).await;
        if let Some(mv) = &v.moving {
            assert_eq!(mv.to.as_deref(), Some("relay-a"), "{v:?}");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no move after the grace: {v:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = c.shutdown.send(true);
}

#[tokio::test]
async fn relay_pull_from_an_unissued_revision_is_not_an_ack() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let token = create_relay(addr, "relay-a").await;
    // Ahead of the controller (#457): its rev is raised to the relay's,
    // and it gets a full snapshot at that rev with a fresh tag, but no ack
    // (not healthy).
    let m = pull_ok(addr, &token, 5).await;
    assert!(m.manifest.full_snapshot);
    assert_eq!(m.manifest.rev, 5);
    assert!(yip_proto::ctrl::is_rev_tag(&m.manifest.rev_tag));
    let mesh = ca_mesh_with_roots(addr).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let v = loop {
        let v = mesh_view(addr, &mesh).await;
        if v.note.is_some() || v.moving.is_some() {
            break v;
        }
        assert!(tokio::time::Instant::now() < deadline, "{v:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(v.moving.is_none(), "an unacked relay gets no slot: {v:?}");

    // A pull from 0 acknowledges nothing at rev 5: still no slot.
    pull_ok(addr, &token, 0).await;
    // The pull from the raised rev with its tag acks; the next pass
    // (nudged by the weight change) starts on it.
    pull_after(addr, &token, &m).await;
    let (st, body) = http_json(
        addr,
        "PATCH",
        "/v1/admin/relays/relay-a",
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        r#"{"weight":2}"#,
    )
    .await;
    assert_eq!(st, 204, "{body}");
    loop {
        let v = mesh_view(addr, &mesh).await;
        if v.moving.is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline + Duration::from_secs(5),
            "{v:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = shutdown.send(true);
}

// ── Restore-safe pulls: per-revision tags (#386) ─────────────────────────

/// A test directory, removed when dropped, so a failing test leaves
/// nothing behind either (#456).
struct TestDir(std::path::PathBuf);

impl std::ops::Deref for TestDir {
    type Target = std::path::PathBuf;
    fn deref(&self) -> &std::path::PathBuf {
        &self.0
    }
}

impl AsRef<std::path::Path> for TestDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh directory for a test's database files.
fn db_dir(name: &str) -> TestDir {
    let dir = std::env::temp_dir().join(format!("yip-ctrl-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TestDir(dir)
}

/// `GET /v1/relays/roots?<query>` as `token`'s relay.
async fn pull_query(addr: SocketAddr, token: &str, query: &str) -> SignedRelayManifest {
    let (st, body) = http_json(
        addr,
        "GET",
        &format!("/v1/relays/roots?{query}"),
        Some(&format!("Bearer {token}")),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// A pull from `m`'s rev with its tag, as a relay that applied `m` sends.
async fn pull_after(addr: SocketAddr, token: &str, m: &SignedRelayManifest) -> SignedRelayManifest {
    let q = format!("since={}&tag={}", m.manifest.rev, m.manifest.rev_tag);
    pull_query(addr, token, &q).await
}

/// `(applied_rev, recorded failures)` of relay `id`, read from the database.
fn relay_acks(db: &std::path::Path, id: &str) -> (i64, i64) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.query_row(
        "SELECT applied_rev, (SELECT COUNT(*) FROM relay_failures WHERE relay_id = ?1)
         FROM relays WHERE id = ?1",
        rusqlite::params![id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

fn chain_of<'a>(m: &'a SignedRelayManifest, net: &str) -> Option<&'a Vec<String>> {
    m.manifest
        .upserts
        .iter()
        .find(|u| u.network_id == net)
        .map(|u| &u.chain_hex)
}

#[tokio::test]
async fn a_restored_controller_answers_a_lost_timelines_rev_with_a_full_snapshot() {
    let dir = db_dir("restore");
    let db = dir.join("ctrl.db");
    let backup = dir.join("backup.db");
    let c = start_ctrl_with(
        &db,
        Opts {
            hold: Duration::from_millis(100),
            ..Opts::default()
        },
    )
    .await;
    let (token, mesh, net, ca, first) = relay_serving_a_mesh(c.addr).await;
    let acked = pull_after(c.addr, &token, &first).await;
    assert_eq!(acked.manifest.rev, first.manifest.rev);
    assert_eq!(relay_acks(&db, "relay-a").0 as u64, first.manifest.rev);

    // The backup, taken here.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            rusqlite::params![backup.to_str().unwrap()],
        )
        .unwrap();

    // The original timeline goes on: a rotation to version 2, which the
    // relay applies and acknowledges at S.
    let (st, body) = put_roots(c.addr, &mesh, &net, rootset_hex(&ca, 2)).await;
    assert_eq!(st, 200, "{body}");
    let s = pull_after(c.addr, &token, &acked).await;
    assert!(!s.manifest.full_snapshot);
    assert_eq!(chain_of(&s, &net).unwrap().len(), 2);
    let _ = c.shutdown.send(true);

    // Restored from the backup: its rev for the relay is below S, and it
    // rotates to version 3 instead, reaching S on another timeline, before
    // the relay's next pull.
    let r = start_ctrl_with(
        &backup,
        Opts {
            hold: Duration::from_millis(100),
            ..Opts::default()
        },
    )
    .await;
    let (before, _) = relay_acks(&backup, "relay-a");
    let (st, body) = put_roots(r.addr, &mesh, &net, rootset_hex(&ca, 3)).await;
    assert_eq!(st, 200, "{body}");
    let restored_now = pull_query(r.addr, &token, "since=0").await;
    assert!(
        restored_now.manifest.rev >= s.manifest.rev,
        "caught up: {} < {}",
        restored_now.manifest.rev,
        s.manifest.rev
    );

    // The relay asks from S with S's tag, reporting the network (live in
    // its manifest) failed as of S: a full snapshot at once, no ack, the
    // report not recorded.
    let q = format!(
        "since={}&tag={}&failed={net}",
        s.manifest.rev, s.manifest.rev_tag
    );
    let started = tokio::time::Instant::now();
    let m = pull_query(r.addr, &token, &q).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(m.manifest.full_snapshot, "{m:?}");
    assert_ne!(m.manifest.rev_tag, s.manifest.rev_tag);
    assert_eq!(
        chain_of(&m, &net),
        chain_of(&restored_now, &net),
        "exactly the restored controller's set"
    );
    assert_eq!(
        chain_of(&m, &net).unwrap().last().unwrap(),
        &rootset_hex(&ca, 3)
    );
    assert_eq!(
        relay_acks(&backup, "relay-a"),
        (before, 0),
        "nothing acknowledged"
    );

    // From the restored controller's own rev and tag: a delta, acknowledged.
    let next = pull_after(r.addr, &token, &m).await;
    assert!(!next.manifest.full_snapshot);
    assert_eq!(relay_acks(&backup, "relay-a").0 as u64, m.manifest.rev);
    let _ = r.shutdown.send(true);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_pull_without_its_revs_tag_gets_a_full_snapshot_and_acks_nothing() {
    let dir = db_dir("tagless");
    let db = dir.join("ctrl.db");
    let c = start_ctrl_with(
        &db,
        Opts {
            hold: Duration::from_secs(2),
            // Every malformed tag in a row is answered (no pacing here).
            untrusted_backoff: Duration::ZERO,
            ..Opts::default()
        },
    )
    .await;
    let (token, _, net, _, m) = relay_serving_a_mesh(c.addr).await;
    let rev = m.manifest.rev;
    let tag = m.manifest.rev_tag.clone();
    assert!(yip_proto::ctrl::is_rev_tag(&tag), "{tag:?}");
    let before = relay_acks(&db, "relay-a");
    // The network is live in the relay's manifest, so a trusted report of
    // it is recorded (checked last).
    let failed = format!("&failed={net}");
    for query in [
        format!("since={rev}{failed}"),
        format!("since={rev}&tag={}{failed}", tag.to_uppercase()),
        format!("since={rev}&tag={}{failed}", &tag[..31]),
        format!("since={rev}&tag={tag}0{failed}"),
        format!("since={rev}&tag={}{failed}", "0".repeat(32)),
        format!("since={rev}&tag=%30{}{failed}", &tag[1..]),
    ] {
        let started = tokio::time::Instant::now();
        let got = pull_query(c.addr, &token, &query).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{query}: answered at once, not held"
        );
        assert!(got.manifest.full_snapshot, "{query}");
        assert!(chain_of(&got, &net).is_some(), "{query}");
        assert_eq!(relay_acks(&db, "relay-a"), before, "{query}");
    }

    // The right tag: held (up to date), not a snapshot, acknowledged with
    // its failure report.
    let started = tokio::time::Instant::now();
    let got = pull_query(c.addr, &token, &format!("since={rev}&tag={tag}{failed}")).await;
    assert!(started.elapsed() >= Duration::from_millis(1_800));
    assert!(!got.manifest.full_snapshot);
    assert_eq!(got.manifest.rev_tag, tag);
    assert_eq!(relay_acks(&db, "relay-a"), (rev as i64, 1));
    let _ = c.shutdown.send(true);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn unacknowledged_pulls_are_paced_per_relay() {
    // #457: a relay that never sends this controller's tag gets a full
    // snapshot for its first such pull, then 429 until a pause has passed;
    // an acknowledging pull starts the pacing over.
    let dir = db_dir("pacing");
    let db = dir.join("ctrl.db");
    let c = start_ctrl_with(
        &db,
        Opts {
            hold: Duration::from_millis(100),
            untrusted_backoff: Duration::from_millis(400),
            ..Opts::default()
        },
    )
    .await;
    let (token, _, _, _, m) = relay_serving_a_mesh(c.addr).await;
    let untagged = format!("/v1/relays/roots?since={}", m.manifest.rev);
    let auth = format!("Bearer {token}");
    let first = pull_query(c.addr, &token, &format!("since={}", m.manifest.rev)).await;
    assert!(first.manifest.full_snapshot);
    let (st, body) = http_json(c.addr, "GET", &untagged, Some(&auth), "").await;
    assert_eq!(st, 429, "{body}");
    assert!(body.contains("retry in 1 s"), "{body}");
    // A pull from 0 is never paced (a restarted relay), and acks nothing.
    pull_query(c.addr, &token, "since=0").await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    pull_query(c.addr, &token, &format!("since={}", m.manifest.rev)).await;
    let (st, _) = http_json(c.addr, "GET", &untagged, Some(&auth), "").await;
    assert_eq!(st, 429, "the pause doubled");
    // Acknowledging (with the tag) starts it over.
    pull_after(c.addr, &token, &m).await;
    pull_query(c.addr, &token, &format!("since={}", m.manifest.rev)).await;
    let (st, _) = http_json(c.addr, "GET", &untagged, Some(&auth), "").await;
    assert_eq!(st, 429);
    let _ = c.shutdown.send(true);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_snapshot_page_is_asked_for_by_cursor() {
    // #453: `since=0&after=<id>&snap=<rev>&tag=<tag>` continues the full
    // snapshot whose first page was at `rev` with `tag`, after that id.
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let (token, _, net, _, first) = relay_serving_a_mesh(addr).await;
    assert!(first.manifest.full_snapshot && !first.manifest.more);
    assert_eq!(first.manifest.page_after, "");
    let snap = format!("snap={}&tag={}", first.manifest.rev, first.manifest.rev_tag);
    let before = format!("{:032x}", 0);
    let page = pull_query(addr, &token, &format!("since=0&after={before}&{snap}")).await;
    assert_eq!(page.manifest.page_after, before);
    assert_eq!(
        (page.manifest.base_rev, &page.manifest.base_tag),
        (first.manifest.rev, &first.manifest.rev_tag),
        "bound to its snapshot"
    );
    assert!(chain_of(&page, &net).is_some());
    let past = pull_query(addr, &token, &format!("since=0&after={net}&{snap}")).await;
    assert_eq!(past.manifest.page_after, net);
    assert!(past.manifest.upserts.is_empty() && !past.manifest.more);
    let auth = format!("Bearer {token}");
    for (q, want) in [
        (
            format!("since={}&after={net}&{snap}", first.manifest.rev),
            400,
        ),
        (format!("since=0&after={}&{snap}", net.to_uppercase()), 400),
        ("since=0&after=x".to_string(), 400),
        (format!("since=0&after={net}"), 400),
        // A snapshot this controller did not serve.
        (
            format!(
                "since=0&after={net}&snap={}&tag={}",
                first.manifest.rev,
                "ab".repeat(16)
            ),
            409,
        ),
    ] {
        let (st, body) = http_json(
            addr,
            "GET",
            &format!("/v1/relays/roots?{q}"),
            Some(&auth),
            "",
        )
        .await;
        assert_eq!(st, want, "{q}: {body}");
    }
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn a_relay_with_nothing_assigned_is_held_until_something_is() {
    // #456: rev 0 and `since=0` is up to date: the pull is held, and
    // returns early once the relay gets its first network.
    let dir = db_dir("idle");
    let db = dir.join("ctrl.db");
    let c = start_ctrl_with(
        &db,
        Opts {
            hold: Duration::from_millis(400),
            ..Opts::default()
        },
    )
    .await;
    let token = create_relay(c.addr, "relay-a").await;
    let started = tokio::time::Instant::now();
    let m = pull_query(c.addr, &token, "since=0").await;
    assert!(started.elapsed() >= Duration::from_millis(350), "held");
    assert_eq!(m.manifest.rev, 0);
    let _ = c.shutdown.send(true);
    let _ = std::fs::remove_dir_all(dir);
}

/// Shutdown lets a request already in flight finish before `serve_http`
/// returns (after which the process exits and would drop it).
#[tokio::test]
async fn shutdown_drains_in_flight_requests() {
    let dir = db_dir("drain");
    let ctrl = start_ctrl_with(&dir.0.join("ctrl.db"), Opts::default()).await;

    // Half a request: the connection is accepted and its handler is waiting.
    let mut stream = TcpStream::connect(ctrl.addr).await.expect("connect");
    stream
        .write_all(b"GET /v1/no-such-endpoint HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    ctrl.shutdown.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !ctrl.server.is_finished(),
        "serve_http returned with a request still in flight"
    );

    // The rest of the request still gets an answer.
    stream.write_all(b"\r\n").await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(
        status_line.starts_with("HTTP/1.1 "),
        "no response after shutdown: {status_line:?}"
    );

    tokio::time::timeout(Duration::from_secs(5), ctrl.server)
        .await
        .expect("serve_http did not return after draining")
        .unwrap();
}

#[tokio::test]
async fn policy_requires_admin_and_changes_the_signed_view() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let (mesh, ticket) = mesh_and_ticket(addr, true).await;
    let path = format!("/v1/admin/meshes/{mesh}/policy");
    let a = enroll_raw(addr, &ticket, 1, None, Some(443)).await;
    let b = enroll_raw(addr, &ticket, 2, None, Some(443)).await;
    let _c = enroll_raw(addr, &ticket, 3, None, Some(443)).await;
    for method in ["GET", "PUT"] {
        assert_eq!(http_json(addr, method, &path, None, "{}").await.0, 401);
        assert_eq!(
            http_json(addr, method, &path, Some("Bearer wrong"), "{}")
                .await
                .0,
            403
        );
    }
    let bad = r#"{"grants":[],"tests":[{"src":"a","dst":"b","ip":"ssh","allow":true}]}"#;
    assert_eq!(
        http_json(addr, "PUT", &path, Some(&bearer), bad).await.0,
        400
    );
    let (code, body) = http_json(addr, "GET", &path, Some(&bearer), "").await;
    assert_eq!(code, 200);
    assert_eq!(body.trim(), "null");
    let policy = serde_json::json!({"grants":[{
        "src":[format!("node:{}",a.node_id)],
        "dst":[format!("node:{}",b.node_id)],
        "ip":["tcp:443"]
    }]})
    .to_string();
    let (code, body) = http_json(addr, "PUT", &path, Some(&bearer), &policy).await;
    assert_eq!(code, 200, "{body}");
    let revision = serde_json::from_str::<serde_json::Value>(&body).unwrap()["revision"]
        .as_u64()
        .unwrap();
    assert!(revision > 1);
    let (code, body) = http_json(addr, "GET", &path, Some(&bearer), "").await;
    assert_eq!(code, 200);
    let got = yip_proto::policy::Policy::parse(body.as_bytes()).unwrap();
    assert_eq!(got.edge_access(&a.node_id, &b.node_id, 443), Some(false));
    let key = SigningKey::from_bytes(&[2; 32]);
    let d = read_first_sync_delta(addr, &mesh, &b.node_id, &key, 0, "policy-allowed").await;
    assert_eq!(d.rev, revision);
    assert_eq!(d.upsert_peers.len(), 1);
    assert_eq!(d.upsert_peers[0].node_id, a.node_id);
    let rules = d.ingress.unwrap();
    assert!(!rules.is_empty());
    assert!(rules
        .iter()
        .all(|r| r.source == [101; 32] && r.service == "tcp:443".parse().unwrap()));
    assert_eq!(
        http_json(addr, "PUT", &path, Some(&bearer), r#"{"grants":[]}"#)
            .await
            .0,
        200
    );
    let d = read_first_sync_delta(addr, &mesh, &b.node_id, &key, revision, "policy-denied").await;
    assert!(d.full_snapshot);
    assert_eq!(d.ingress, Some(vec![]));
    assert!(d.upsert_peers.is_empty());
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn admin_mesh_dns_put_get_roundtrip_and_validation() {
    let (addr, shutdown) = start_ctrl(std::path::Path::new(":memory:")).await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");

    // Create a mesh.
    let (st, body) = http_json(
        addr,
        "POST",
        "/v1/admin/meshes",
        Some(&bearer),
        r#"{"name":"dns-mesh","ipv4_cidr":"10.88.0.0/24"}"#,
    )
    .await;
    assert_eq!(st, 201, "{body}");
    let mesh: yip_proto::ctrl::CreateMeshResponse = serde_json::from_str(&body).unwrap();
    let dns_path = format!("/v1/admin/meshes/{}/dns", mesh.mesh_id);

    // Unauthenticated GET and PUT return 401.
    let (st, _) = http_json(addr, "GET", &dns_path, None, "").await;
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "PUT", &dns_path, None, "{}").await;
    assert_eq!(st, 401);

    // Initial GET returns 200 with null / empty config.
    let (st, body) = http_json(addr, "GET", &dns_path, Some(&bearer), "").await;
    assert_eq!(st, 200, "{body}");

    // Invalid upstream (loopback / systemd-resolved stub) returns 400.
    let bad_body = serde_json::json!({
        "mesh_name": "acme",
        "split_dns": [{"domain": "corp.example", "upstreams": ["127.0.0.53"]}]
    })
    .to_string();
    let (st, _) = http_json(addr, "PUT", &dns_path, Some(&bearer), &bad_body).await;
    assert_eq!(st, 400);

    // Valid PUT persists config and bumps revision (1, then 2 on update — kills Ok(0)/Ok(1)).
    let good_body = serde_json::json!({
        "mesh_name": "acme",
        "split_dns": [{"domain": "CORP.EXAMPLE.", "upstreams": ["10.88.0.53"]}]
    })
    .to_string();
    let (st, body) = http_json(addr, "PUT", &dns_path, Some(&bearer), &good_body).await;
    assert_eq!(st, 200, "{body}");
    let put_val: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(put_val["revision"].as_u64(), Some(1));

    let (st, body) = http_json(addr, "PUT", &dns_path, Some(&bearer), &good_body).await;
    assert_eq!(st, 200, "{body}");
    let put_val2: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(put_val2["revision"].as_u64(), Some(2));

    // Subsequent GET returns the normalized persisted CtrlDnsConfig.
    let (st, body) = http_json(addr, "GET", &dns_path, Some(&bearer), "").await;
    assert_eq!(st, 200, "{body}");
    let got: yip_proto::ctrl::CtrlDnsConfig = serde_json::from_str(&body).unwrap();
    assert_eq!(got.mesh_name.as_deref(), Some("acme"));
    assert_eq!(got.split_dns.len(), 1);
    assert_eq!(got.split_dns[0].domain, "corp.example");
    assert_eq!(got.split_dns[0].upstreams, vec!["10.88.0.53:53".to_owned()]);

    let _ = shutdown.send(true);
}
