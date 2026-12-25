use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use yip_ca::enroll::{enroll_node, CertRequest, EnrollAuth};
use yip_ca::policy::BootstrapToken;
use yip_ca::serve::{run_coordinator, run_signer};
use yip_ca::signer_daemon::SignerPolicy;
use yip_ca::threshold::dealer_generate;
use yip_membership::cert::verify_cert;
use yip_membership::RootSet;
use yipd::control::{dispatch_cmd, ControlCmd, ControlResponse};
use yipd::membership::Membership;
use yipd::peer_manager::PeerManager;

#[test]
fn test_cert_status_and_renewal_flow() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let threshold = 2;
    let max_signers = 3;
    let (pubkey_package, key_packages) = dealer_generate(threshold, max_signers).unwrap();
    let root_pk: [u8; 32] = pubkey_package
        .verifying_key()
        .serialize()
        .unwrap()
        .try_into()
        .unwrap();

    let admin = SigningKey::from_bytes(&[0x21; 32]);
    let policy = SignerPolicy {
        admin_provisioning_pubkey: Some(admin.verifying_key()),
        ..SignerPolicy::default()
    };

    let (coord_addr, _handles) = rt.block_on(async {
        let coord_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_addr: SocketAddr = coord_listener.local_addr().unwrap();

        let coord_pk = pubkey_package.clone();
        let coord_policy = policy.clone();
        let c_handle = tokio::spawn(async move {
            let _ =
                run_coordinator(coord_listener, threshold as usize, coord_pk, coord_policy).await;
        });

        let mut signer_handles = Vec::new();
        let signers: Vec<_> = key_packages.values().take(2).cloned().collect();
        for kp in signers {
            let s_pk = pubkey_package.clone();
            let s_policy = policy.clone();
            let h = tokio::spawn(async move {
                if let Err(e) = run_signer(coord_addr, kp, s_pk, s_policy).await {
                    eprintln!("run_signer error: {e}");
                } else {
                    eprintln!("run_signer exited cleanly");
                }
            });
            signer_handles.push(h);
        }

        tokio::time::sleep(Duration::from_millis(1000)).await;
        (coord_addr, (c_handle, signer_handles))
    });

    // Create client node keypair
    let client_priv_bytes = [0x77u8; 32];
    let client_signing_key = SigningKey::from_bytes(&client_priv_bytes);
    let member_pubkey = client_signing_key.verifying_key().to_bytes();
    let member_sign_pubkey = member_pubkey;
    let network_id = [0x55u8; 16];

    // Initial short-lived cert (100 s), enrolled with an administrator's
    // bootstrap token: the CA renews only certificates it signed.
    let mut token = BootstrapToken {
        token_id: [1; 16],
        network_id,
        node_id: member_pubkey,
        node_sign_pubkey: member_sign_pubkey,
        node_ipv4: None,
        issued_at_unix: 0,
        not_after_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600,
        admin_signature: [0; 64],
    };
    token.sign(&admin);
    let initial_cert = rt
        .block_on(enroll_node(
            coord_addr,
            &client_signing_key,
            CertRequest {
                member_pubkey,
                network_id,
                tags: Vec::new(),
                ttl_secs: 100,
            },
            EnrollAuth::Token(token),
        ))
        .expect("token enrolment must succeed");
    assert_eq!(initial_cert.member_sign_pubkey, member_sign_pubkey);
    let now = initial_cert.not_before;

    let roots = RootSet {
        pq_keys: Default::default(),
        version: 1,
        roots: vec![(root_pk, "127.0.0.1:9000".parse().unwrap())],
        ca_sig: [0u8; 64],
    };

    let membership = Membership::new(
        vec![root_pk],
        network_id,
        initial_cert,
        client_priv_bytes,
        roots,
        Vec::new(),
    );

    let mut pm = PeerManager::new(
        client_priv_bytes,
        member_pubkey,
        &[],
        yipd::mode::TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    pm.set_threshold_ca_server(Some(coord_addr));
    let cert_dir = std::env::temp_dir().join(format!("yipd-renewal-test-{}", std::process::id()));
    std::fs::create_dir_all(&cert_dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &cert_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let cert_file = cert_dir.join("node.cert");
    pm.set_cert_path(Some(cert_file.clone()));

    let start_time = Instant::now();

    // 1. Test ControlCmd::CertStatus
    let resp = dispatch_cmd(&mut pm, ControlCmd::CertStatus, "yip0", start_time);
    match resp {
        ControlResponse::CertStatus {
            ok,
            not_before,
            not_after,
            ttl_remaining_secs,
            renewal_threshold_secs,
            is_threshold_ca,
            renewal_in_progress,
            renewals,
            last_renewal_error,
            cert_save_error,
        } => {
            assert!(!renewal_in_progress);
            assert_eq!(renewals, 0);
            assert_eq!(last_renewal_error, None);
            assert_eq!(cert_save_error, None);
            assert!(ok);
            assert_eq!(not_before, now);
            assert_eq!(not_after, now + 100);
            assert!(ttl_remaining_secs <= 100);
            assert_eq!(renewal_threshold_secs, 70); // 70% of 100s TTL
            assert!(is_threshold_ca);
        }
        other => panic!("expected CertStatus response, got: {other:?}"),
    }

    // 2. Test check_cert_rotation logic (70% rule)
    assert_eq!(
        pm.check_cert_rotation(now + 60),
        Some(false),
        "60% elapsed must not trigger renewal"
    );
    assert_eq!(
        pm.check_cert_rotation(now + 70),
        Some(true),
        "70% elapsed must trigger renewal"
    );
    assert_eq!(
        pm.check_cert_rotation(now + 90),
        Some(true),
        "90% elapsed must trigger renewal"
    );

    // 3. ControlCmd::CertRenew starts a renewal and answers at once: the
    // CA round trip runs on its own thread (#422), and polling installs it.
    // Wait a little, so the renewed cert (same 100 s lifetime) ends later.
    std::thread::sleep(Duration::from_millis(1_100));
    let renew_resp = dispatch_cmd(&mut pm, ControlCmd::CertRenew, "yip0", start_time);
    match renew_resp {
        ControlResponse::CertRenew {
            ok,
            renewed,
            new_not_after,
            ..
        } => {
            assert!(ok);
            assert!(!renewed, "the renewal runs in the background");
            assert_eq!(new_not_after, None);
        }
        other => panic!("expected CertRenew response, got: {other:?}"),
    }
    // A second request while one runs is refused, not queued.
    match dispatch_cmd(&mut pm, ControlCmd::CertRenew, "yip0", start_time) {
        ControlResponse::Err { error, .. } => assert!(error.contains("already in progress")),
        other => panic!("expected a refusal, got: {other:?}"),
    }
    let deadline = Instant::now() + yipd::peer_manager::RENEWAL_TIMEOUT;
    while !pm.poll_cert_renewal(0) {
        assert!(Instant::now() < deadline, "renewal never finished");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The save runs on a thread of its own; the tick loop collects it.
    while pm.cert_save_in_progress() {
        assert!(Instant::now() < deadline, "save never finished");
        pm.poll_cert_renewal(0);
        std::thread::sleep(Duration::from_millis(5));
    }
    match dispatch_cmd(&mut pm, ControlCmd::CertStatus, "yip0", start_time) {
        ControlResponse::CertStatus {
            not_after,
            renewal_in_progress,
            renewals,
            last_renewal_error,
            cert_save_error,
            ..
        } => {
            assert_eq!(last_renewal_error, None);
            assert_eq!(cert_save_error, None);
            assert!(!renewal_in_progress);
            assert_eq!(renewals, 1);
            assert!(
                not_after > now + 100,
                "renewed cert must have extended validity"
            );
        }
        other => panic!("expected CertStatus response, got: {other:?}"),
    }

    // 4. Verify updated cert passes RootSet verification against root_pk
    let renewed_cert = pm.membership().unwrap().own_cert();
    assert_eq!(renewed_cert.member_pubkey, member_pubkey);
    let verify_res = verify_cert(
        renewed_cert,
        &[root_pk],
        &network_id,
        &member_pubkey,
        now,
        10,
    );
    assert_eq!(
        verify_res,
        Ok(()),
        "renewed cert must verify against threshold group public key!"
    );

    // 5. The renewed cert was saved where `cert=` points, in its format.
    let saved = std::fs::read_to_string(&cert_file).expect("renewed cert saved");
    let hex = saved.trim();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(
        &yip_membership::Cert::decode(&bytes).unwrap(),
        pm.membership().unwrap().own_cert()
    );
    std::fs::remove_dir_all(&cert_dir).unwrap();
}
