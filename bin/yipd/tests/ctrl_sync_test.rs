//! End-to-end `yipd` <-> `yip-ctrl` resumable sync & controller-kill resilience test (#370),
//! with the map signed by the controller and checked by the node (#464).

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use tokio::sync::watch;
use yip_ctrl::http::{serve_http, CtrlServerState};
use yip_ctrl::netmap_sign::NetmapSigner;
use yip_ctrl::presence::PresenceHub;
use yip_ctrl::relay_hub::RelayHub;
use yip_ctrl::store::StoreHandle;
use yip_proto::ctrl::{CreateMeshRequest, CreateTicketRequest};
use yipd::ctrl_client::{
    enroll_with_controller, Advertise, CtrlOptions, CtrlSyncClient, EnrollParams, NetmapPin,
};

/// The controller's network map key; it survives the restart.
fn netmap_key() -> Option<Arc<NetmapSigner>> {
    Some(Arc::new(
        NetmapSigner::new(SigningKey::from_bytes(&[0x4e; 32]), None).unwrap(),
    ))
}
use yipd::mode::TunnelMode;
use yipd::peer_manager::PeerManager;

#[test]
fn killing_yip_ctrl_leaves_peers_up_and_restarting_resumes_deltas() {
    let dir = std::env::temp_dir().join(format!("yipd-ctrl-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("ctrl.db");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Start yip-ctrl backed by an on-disk SQLite DB.
    let (ctrl_addr, store, shutdown1) = rt.block_on(async {
        let presence = Arc::new(PresenceHub::new());
        let store = StoreHandle::open(&db_path, presence, Arc::new(RelayHub::new())).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let state = CtrlServerState {
            enroll_limiter: Arc::new(yip_ctrl::http::EnrollLimiter::new(u32::MAX)),
            trusted_proxies: Default::default(),
            relay_key: None,
            netmap_key: netmap_key(),
            relay_hub: store.relay_hub().clone(),
            relay_nudge: Default::default(),
            relay_poll_hold: yip_ctrl::relay_http::RELAY_LONG_POLL_TIMEOUT,
            relay_clock: Default::default(),
            store: store.clone(),
            admin_token: Arc::new("admin-secret".into()),
        };
        tokio::spawn(async move {
            let _ = serve_http(listener, state, rx).await;
        });
        (addr, store, tx)
    });
    let ctrl_url = format!("http://{ctrl_addr}");

    // 2. Create mesh + multi-use ticket.
    let (mesh, ticket) = rt.block_on(async {
        let m = store
            .create_mesh(CreateMeshRequest {
                name: "resilience-mesh".into(),
                ipv4_cidr: Some("10.55.0.0/16".into()),
                ipv6_cidr: None,
                ca_addr: None,
                ca_pubkeys: Vec::new(),
                allow_all: true,
            })
            .await
            .unwrap();
        let t = store
            .create_ticket(
                m.mesh_id.clone(),
                CreateTicketRequest {
                    max_uses: 10,
                    ttl_secs: 3_600,
                    bootstrap_token_hex: None,
                },
            )
            .await
            .unwrap();
        (m, t)
    });

    // 3. Enrol Node A and Node B.
    let kp_a = yip_crypto::generate_keypair();
    let sk_a = SigningKey::from_bytes(&[0x11; 32]);
    let (enr_a, _) = enroll_with_controller(&EnrollParams {
        control_url: &ctrl_url,
        opts: &CtrlOptions::default(),
        ticket: &ticket.ticket,
        public_key: kp_a.public,
        sign_key: &sk_a,
        pq_public_key: None,
        endpoint: Some("127.0.0.1:41001".into()),
        listen_port: None,
        name: Some("node-a".into()),
        pinned_ca: &[],
    })
    .expect("enrol A");

    let kp_b = yip_crypto::generate_keypair();
    let sk_b = SigningKey::from_bytes(&[0x22; 32]);
    let (_enr_b, _) = enroll_with_controller(&EnrollParams {
        control_url: &ctrl_url,
        opts: &CtrlOptions::default(),
        ticket: &ticket.ticket,
        public_key: kp_b.public,
        sign_key: &sk_b,
        pq_public_key: None,
        endpoint: Some("127.0.0.1:41002".into()),
        listen_port: None,
        name: Some("node-b".into()),
        pinned_ca: &[],
    })
    .expect("enrol B");

    // 4. Attach CtrlSyncClient to Node A's PeerManager and verify Node B arrives live.
    let mut pm_a = PeerManager::new(
        kp_a.private,
        kp_a.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    // As the tunnel does: the lease (10.55.0.x/16) gives the mesh pool that
    // controller routes must fall inside.
    let lease = enr_a.ipv4.as_deref().expect("A has an IPv4 lease");
    let (ip, pfx) = lease.split_once('/').unwrap();
    pm_a.set_local_ipv4(Some((ip.parse().unwrap(), pfx.parse().unwrap())));
    // A pins the key its enrolment named, and checks every frame with it.
    let pinned: [u8; 32] = yipd::ctrl_client::decode_hex(enr_a.netmap_pubkey.as_deref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        pinned,
        SigningKey::from_bytes(&[0x4e; 32])
            .verifying_key()
            .to_bytes()
    );
    let start = |pin: [u8; 32], sk: SigningKey, max_offline: Option<Duration>| {
        CtrlSyncClient::start(
            &ctrl_url,
            &CtrlOptions::default(),
            mesh.mesh_id.clone(),
            enr_a.node_id.clone(),
            sk,
            Advertise {
                endpoint: Some("127.0.0.1:41001".into()),
                listen_port: None,
                listen_addr: None,
            },
            None,
            NetmapPin {
                key: Some(pin),
                state: None,
                require: false,
                max_offline,
            },
        )
        .expect("start sync")
    };

    // Pinned to any other key, A refuses every frame and learns nothing.
    let mut wrong = start(
        SigningKey::from_bytes(&[0x4f; 32])
            .verifying_key()
            .to_bytes(),
        sk_a.clone(),
        None,
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        wrong.poll_deltas().is_empty(),
        "a map under another key is refused"
    );
    assert_eq!(wrong.last_rev(), 0);
    drop(wrong);

    let sync_client = start(pinned, sk_a.clone(), None);
    pm_a.set_ctrl_sync(Some(sync_client));

    let deadline = Instant::now() + Duration::from_secs(5);
    while pm_a.list_peers().is_empty() && Instant::now() < deadline {
        pm_a.poll_ctrl_sync();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(pm_a.list_peers().len(), 1, "Node A must learn Node B");
    assert_eq!(pm_a.list_peers()[0].public_key, kp_b.public);
    let b_v4 = pm_a.peer_routes_v4(&kp_b.public);
    assert_eq!(b_v4, vec![(Ipv4Addr::new(10, 55, 0, 2), 32)]);

    // 5. Kill yip-ctrl: Node A's PeerManager must keep Node B and its routes intact!
    let _ = shutdown1.send(true);
    std::thread::sleep(Duration::from_millis(150));
    pm_a.poll_ctrl_sync();
    assert_eq!(
        pm_a.list_peers().len(),
        1,
        "killing yip-ctrl must leave existing peers intact"
    );
    assert_eq!(pm_a.peer_routes_v4(&kp_b.public), b_v4);

    // 6. Restart yip-ctrl on the SAME SQLite DB & port, enrol Node C, and verify
    //    Node A reconnects and receives Node C via incremental delta without losing B.
    let (store2, shutdown2) = rt.block_on(async {
        let presence = Arc::new(PresenceHub::new());
        let store = StoreHandle::open(&db_path, presence, Arc::new(RelayHub::new())).unwrap();
        let listener = TcpListener::bind(ctrl_addr).await.unwrap();
        let (tx, rx) = watch::channel(false);
        let state = CtrlServerState {
            enroll_limiter: Arc::new(yip_ctrl::http::EnrollLimiter::new(u32::MAX)),
            trusted_proxies: Default::default(),
            relay_key: None,
            netmap_key: netmap_key(),
            relay_hub: store.relay_hub().clone(),
            relay_nudge: Default::default(),
            relay_poll_hold: yip_ctrl::relay_http::RELAY_LONG_POLL_TIMEOUT,
            relay_clock: Default::default(),
            store: store.clone(),
            admin_token: Arc::new("admin-secret".into()),
        };
        tokio::spawn(async move {
            let _ = serve_http(listener, state, rx).await;
        });
        (store, tx)
    });

    let kp_c = yip_crypto::generate_keypair();
    let sk_c = SigningKey::from_bytes(&[0x33; 32]);
    let (enr_c, _) = enroll_with_controller(&EnrollParams {
        control_url: &ctrl_url,
        opts: &CtrlOptions::default(),
        ticket: &ticket.ticket,
        public_key: kp_c.public,
        sign_key: &sk_c,
        pq_public_key: None,
        endpoint: Some("127.0.0.1:41003".into()),
        listen_port: None,
        name: Some("node-c".into()),
        pinned_ca: &[],
    })
    .expect("enrol C after restart");

    let deadline = Instant::now() + Duration::from_secs(6);
    while pm_a.list_peers().len() < 2 && Instant::now() < deadline {
        pm_a.poll_ctrl_sync();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        pm_a.list_peers().len(),
        2,
        "Node A must resume sync after yip-ctrl restart and receive Node C"
    );
    assert!(pm_a
        .list_peers()
        .iter()
        .any(|p| p.public_key == kp_b.public));
    assert!(pm_a
        .list_peers()
        .iter()
        .any(|p| p.public_key == kp_c.public));

    // 7. With `control_max_offline`, a node cut off from yip-ctrl does not keep
    //    a removed node for good: C is removed while A cannot hear of it.
    let limited = start(pinned, sk_a, Some(Duration::from_secs(2)));
    let deadline = Instant::now() + Duration::from_secs(5);
    while limited.last_rev() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(limited.last_rev(), 0, "A must sync again");
    pm_a.set_ctrl_sync(Some(limited));
    let _ = shutdown2.send(true);
    rt.block_on(store2.delete_node(mesh.mesh_id.clone(), enr_c.node_id))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pm_a.list_peers().is_empty() && Instant::now() < deadline {
        pm_a.poll_ctrl_sync();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        pm_a.list_peers().is_empty(),
        "past the limit A must drop the controller's peers"
    );

    // 8. Once yip-ctrl answers again, B comes back and C does not.
    let shutdown3 = rt.block_on(async {
        let listener = TcpListener::bind(ctrl_addr).await.unwrap();
        let (tx, rx) = watch::channel(false);
        let state = CtrlServerState {
            enroll_limiter: Arc::new(yip_ctrl::http::EnrollLimiter::new(u32::MAX)),
            trusted_proxies: Default::default(),
            relay_key: None,
            netmap_key: netmap_key(),
            relay_hub: store2.relay_hub().clone(),
            relay_nudge: Default::default(),
            relay_poll_hold: yip_ctrl::relay_http::RELAY_LONG_POLL_TIMEOUT,
            relay_clock: Default::default(),
            store: store2.clone(),
            admin_token: Arc::new("admin-secret".into()),
        };
        tokio::spawn(async move {
            let _ = serve_http(listener, state, rx).await;
        });
        tx
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while pm_a.list_peers().is_empty() && Instant::now() < deadline {
        pm_a.poll_ctrl_sync();
        std::thread::sleep(Duration::from_millis(20));
    }
    let back: Vec<_> = pm_a.list_peers().iter().map(|p| p.public_key).collect();
    assert_eq!(back, [kp_b.public], "only B comes back");

    drop(pm_a);
    let _ = shutdown3.send(true);
    drop(store2);
    let _ = std::fs::remove_dir_all(&dir);
}
