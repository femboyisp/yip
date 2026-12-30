//! The online CA over loopback: a coordinator and two of three signers.

use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use yip_ca::enroll::{enroll_node, CertRequest, EnrollAuth};
use yip_ca::policy::{now_unix, BootstrapToken};
use yip_ca::revocation::RevocationPolicy;
use yip_ca::rpc::{
    CaWireMessage, CertTbs, ClientRpcRequest, ClientRpcResponse, EnrollmentCredential,
    QuorumRpcMessage, SubmitEnrollmentPayload, ENROLL_POP_CONTEXT,
};
use yip_ca::serve::{
    read_framed, run_coordinator, run_signer, write_framed, MAX_UNTRUSTED_CONNS_PER_IP,
};
use yip_ca::signer_daemon::SignerPolicy;
use yip_ca::threshold::dealer_generate;
use yip_membership::cert::{verify_cert, TAG_NODE_IPV4, TAG_PQ_ENCAPS_KEY};

const NET: [u8; 16] = [0x42; 16];

struct Ca {
    addr: SocketAddr,
    root_pk: [u8; 32],
    admin: SigningKey,
}

async fn start_ca() -> Ca {
    start_ca_with(|p| p).await
}

/// Starts a CA whose signers run `signer_policy(coordinator's policy)`.
async fn start_ca_with(signer_policy: impl Fn(SignerPolicy) -> SignerPolicy) -> Ca {
    start_ca_configured(None, signer_policy).await
}

async fn start_ca_configured(
    revocations: Option<RevocationPolicy>,
    signer_policy: impl Fn(SignerPolicy) -> SignerPolicy,
) -> Ca {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let root_pk: [u8; 32] = pubkey_package
        .verifying_key()
        .serialize()
        .unwrap()
        .try_into()
        .unwrap();
    let admin = SigningKey::from_bytes(&[0x21; 32]);
    let policy = SignerPolicy {
        admin_provisioning_pubkey: Some(admin.verifying_key()),
        revocations,
        ..SignerPolicy::default()
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let coord_pk = pubkey_package.clone();
    let coord_policy = policy.clone();
    tokio::spawn(async move {
        run_coordinator(listener, 2, coord_pk, coord_policy)
            .await
            .unwrap();
    });
    for kp in key_packages.values().take(2).cloned() {
        let s_pk = pubkey_package.clone();
        let s_policy = signer_policy(policy.clone());
        tokio::spawn(async move {
            run_signer(addr, kp, s_pk, s_policy).await.unwrap();
        });
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    Ca {
        addr,
        root_pk,
        admin,
    }
}

#[tokio::test]
async fn coordinator_publishes_a_delegation_approved_by_the_signers() {
    use yip_membership::revocation::Delegation;

    let directory = std::env::temp_dir().join(format!(
        "yip-ca-delegation-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&directory).unwrap();
    let delegate = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    let policy = RevocationPolicy {
        network: NET,
        delegate,
        directory: directory.clone(),
    };
    let start = now_unix();
    let ca = start_ca_configured(Some(policy), |p| p).await;
    let path = directory.join("delegation.bin");
    // Startup may precede the signers' first commitments. Wait for publication,
    // including a retry if necessary, without assuming a fixed startup time.
    let published = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match std::fs::read(&path) {
                Ok(bytes) => break bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => panic!("cannot read delegation: {e}"),
            }
        }
    })
    .await;
    std::fs::remove_dir_all(directory).unwrap();
    let bytes = published.expect("coordinator never published the delegation");
    let grant = Delegation::decode(&bytes).expect("complete delegation");
    assert_eq!(grant.delegate, delegate);
    assert_eq!(grant.network, NET);
    assert!(grant.valid_from >= start);
    assert_eq!(grant.valid_until - grant.valid_from, 21_600);
    assert!(grant.verify(&[ca.root_pk], &NET, now_unix()));
}

#[tokio::test]
async fn coordinator_and_signers_reopen_revocation_journals() {
    let directory = std::env::temp_dir().join(format!(
        "yip-ca-journal-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let signers = directory.join("signers");
    std::fs::create_dir_all(&signers).unwrap();
    let coord_path = directory.join("revoked.bin");
    let signer_path = signers.join("revoked.bin");
    std::fs::write(&coord_path, []).unwrap();
    std::fs::write(&signer_path, []).unwrap();
    let policy = RevocationPolicy {
        network: NET,
        delegate: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
        directory: directory.clone(),
    };
    let ca = start_ca_configured(Some(policy), |mut p| {
        p.revocations.as_mut().unwrap().directory = signers.clone();
        p
    })
    .await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: Vec::new(),
        ttl_secs: 3_600,
    };
    let token = token_for(&ca, node_id, &node_sign, None);
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .unwrap();
    let renew = || {
        enroll_node(
            ca.addr,
            &node_sign,
            CertRequest::renewal_of(&cert),
            EnrollAuth::Renewal(cert.clone()),
        )
    };
    for path in [&coord_path, &signer_path] {
        std::fs::write(path, [1]).unwrap();
        let err = renew().await.expect_err("bad journal must fail closed");
        assert!(err.contains("invalid revocation journal length"), "{err}");
        assert_eq!(
            err.contains("a signer refused"),
            path == &signer_path,
            "{err}"
        );
        std::fs::write(path, []).unwrap();
        renew().await.expect("CA must recover after journal repair");
    }
    std::fs::remove_dir_all(directory).unwrap();
}

fn token_for(
    ca: &Ca,
    node_id: [u8; 32],
    node_sign: &SigningKey,
    node_ipv4: Option<([u8; 4], u8)>,
) -> BootstrapToken {
    token_issued_at(ca, node_id, node_sign, node_ipv4, now_unix() - 3_600)
}

fn token_issued_at(
    ca: &Ca,
    node_id: [u8; 32],
    node_sign: &SigningKey,
    node_ipv4: Option<([u8; 4], u8)>,
    issued_at_unix: u64,
) -> BootstrapToken {
    let mut token = BootstrapToken {
        token_id: [0x11; 16],
        network_id: NET,
        node_id,
        node_sign_pubkey: node_sign.verifying_key().to_bytes(),
        node_ipv4,
        issued_at_unix,
        not_after_unix: now_unix() + 600,
        admin_signature: [0; 64],
    };
    token.sign(&ca.admin);
    token
}

#[tokio::test]
async fn a_token_enrols_a_node_and_its_cert_renews() {
    let ca = start_ca().await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let tags = vec![
        (TAG_PQ_ENCAPS_KEY, vec![0xaa; 1184]),
        (TAG_NODE_IPV4, vec![10, 0, 0, 5, 24]),
    ];

    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: tags.clone(),
        ttl_secs: 3_600,
    };
    let token = token_for(&ca, node_id, &node_sign, Some(([10, 0, 0, 5], 24)));
    let issued = token.issued_at_unix;
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect("a token enrolment must succeed");
    assert_eq!(cert.member_pubkey, node_id);
    assert_eq!(
        cert.member_sign_pubkey,
        node_sign.verifying_key().to_bytes()
    );
    // The address's lease time is added at enrolment: the token's issue time.
    assert_eq!(cert.tags[..2], tags[..]);
    assert_eq!(cert.v4_leased_at(), Some(issued));
    // So is its first issue time, which ranks it for a contested name.
    assert_eq!(cert.first_issued(), Some(issued));
    let now = now_unix();
    verify_cert(&cert, &[ca.root_pk], &NET, &node_id, now, 10).unwrap();

    let renewed = enroll_node(
        ca.addr,
        &node_sign,
        CertRequest::renewal_of(&cert),
        EnrollAuth::Renewal(cert.clone()),
    )
    .await
    .expect("a renewal of a valid cert must succeed");
    assert_eq!(renewed.tags, cert.tags, "a renewal keeps the tags");
    assert_eq!(
        renewed.v4_leased_at(),
        Some(issued),
        "and the original lease time"
    );
    assert_eq!(renewed.name_seniority(), issued, "and its seniority");
    assert_eq!(
        renewed.not_after - renewed.not_before,
        cert.not_after - cert.not_before,
        "a renewal keeps the lifetime"
    );
    verify_cert(&renewed, &[ca.root_pk], &NET, &node_id, now, 10).unwrap();
}

/// The admin reassigns 10.0.0.5 from O to N with a newer token. O still holds
/// its old token (tokens live a day, and the CA keeps no spent ones) and
/// enrols again with it: the new cert's lease is still the old token's issue
/// time, so N's claim keeps outranking O's at every mesh peer.
#[tokio::test]
async fn reusing_an_old_token_does_not_win_back_a_reassigned_address() {
    let ca = start_ca().await;
    let ip = Some(([10, 0, 0, 5], 24));
    let request = |node_id| CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: vec![(TAG_NODE_IPV4, vec![10, 0, 0, 5, 24])],
        ttl_secs: 3_600,
    };
    let (o_sign, o_id) = (SigningKey::from_bytes(&[0x31; 32]), [0x44; 32]);
    let (n_sign, n_id) = (SigningKey::from_bytes(&[0x32; 32]), [0x45; 32]);
    let t_o = token_issued_at(&ca, o_id, &o_sign, ip, now_unix() - 7_200);
    let t_n = token_issued_at(&ca, n_id, &n_sign, ip, now_unix() - 3_600);

    let o_first = enroll_node(
        ca.addr,
        &o_sign,
        request(o_id),
        EnrollAuth::Token(t_o.clone()),
    )
    .await
    .expect("O enrols");
    let n = enroll_node(ca.addr, &n_sign, request(n_id), EnrollAuth::Token(t_n))
        .await
        .expect("N enrols with the newer token");
    assert!(n.v4_claim_rank() > o_first.v4_claim_rank());

    let o_again = enroll_node(
        ca.addr,
        &o_sign,
        request(o_id),
        EnrollAuth::Token(t_o.clone()),
    )
    .await
    .expect("the CA keeps no spent tokens, so O enrols again");
    assert!(o_again.not_before >= n.not_before, "a later cert");
    assert_eq!(
        o_again.v4_leased_at(),
        Some(t_o.issued_at_unix),
        "the same lease"
    );
    assert!(
        n.v4_claim_rank() > o_again.v4_claim_rank(),
        "N still owns the address"
    );
}

/// A token issued a moment ago: the cert starts at its issue time, not a
/// minute back, and a renewal straight after keeps a start no earlier than
/// the lease, so both rank as leased at mesh peers.
#[tokio::test]
async fn a_fresh_tokens_cert_and_its_quick_renewal_keep_their_lease_rank() {
    let ca = start_ca().await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let issued = now_unix();
    let token = token_issued_at(&ca, node_id, &node_sign, Some(([10, 0, 0, 5], 24)), issued);
    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: vec![(TAG_NODE_IPV4, vec![10, 0, 0, 5, 24])],
        ttl_secs: 3_600,
    };
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect("a fresh token enrols");
    assert!(cert.not_before >= issued);
    assert_eq!(cert.v4_claim_rank(), (true, issued));
    let renewed = enroll_node(
        ca.addr,
        &node_sign,
        CertRequest::renewal_of(&cert),
        EnrollAuth::Renewal(cert.clone()),
    )
    .await
    .expect("an immediate renewal succeeds");
    // A node installs only a newer, longer-lived certificate than its own.
    assert!(renewed.not_before > cert.not_before);
    assert!(renewed.not_after > cert.not_after);
    assert_eq!(renewed.v4_claim_rank(), (true, issued));
}

/// A token without an address: the cert carries no lease time either (the
/// CA would refuse one with nothing to lease), only the node's own tags.
#[tokio::test]
async fn a_token_without_an_address_gets_no_lease_time() {
    let ca = start_ca().await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let tags = vec![(TAG_PQ_ENCAPS_KEY, vec![0xaa; 1184])];
    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: tags.clone(),
        ttl_secs: 3_600,
    };
    let token = token_for(&ca, node_id, &node_sign, None);
    let issued = token.issued_at_unix;
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect("a token enrolment without an address must succeed");
    assert_eq!(cert.tags[..1], tags[..]);
    assert_eq!(cert.tags.len(), 2, "its own tag and the first issue time");
    assert_eq!(cert.first_issued(), Some(issued));
    assert_eq!(cert.v4_leased_at(), None);
}

#[tokio::test]
async fn a_token_for_another_node_is_refused() {
    let ca = start_ca().await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let request = CertRequest {
        member_pubkey: [0x44; 32],
        network_id: NET,
        tags: Vec::new(),
        ttl_secs: 3_600,
    };
    let token = token_for(&ca, [0x45; 32], &node_sign, None);
    let err = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect_err("a token for another node must be refused");
    assert!(err.contains("different node"), "{err}");
}

/// What any client could do before the fix: a self-made request with a
/// placeholder credential, claiming an address and routes.
#[tokio::test]
async fn a_request_with_a_placeholder_credential_is_refused() {
    use ed25519_dalek::Signer;

    let ca = start_ca().await;
    let attacker = SigningKey::from_bytes(&[0x66; 32]);
    let mut stream = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
    write_framed(
        &mut stream,
        &CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge),
    )
    .await
    .unwrap();
    let challenge_nonce = match read_framed::<CaWireMessage>(&mut stream).await.unwrap() {
        CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            challenge_nonce, ..
        }) => challenge_nonce,
        other => panic!("expected a challenge, got {other:?}"),
    };
    let now = now_unix();
    let csr_tbs = CertTbs {
        version: 1,
        member_pubkey: [0x67; 32],
        member_sign_pubkey: attacker.verifying_key().to_bytes(),
        network_id: NET,
        not_before: now,
        not_after: now + 3_600,
        tags: vec![
            (TAG_NODE_IPV4, vec![10, 0, 0, 1, 24]),
            (3, vec![1, 0, 0, 0, 0, 0]),
        ],
    };
    let mut pop_msg = ENROLL_POP_CONTEXT.to_vec();
    pop_msg.extend_from_slice(&challenge_nonce);
    pop_msg.extend_from_slice(&csr_tbs.to_canonical_bytes());
    let payload = SubmitEnrollmentPayload {
        challenge_nonce,
        csr_tbs,
        credential: EnrollmentCredential::RenewalCert {
            existing_cert_bytes: Vec::new(),
            renewal_signature: [0; 64],
        },
        pop_signature: attacker.sign(&pop_msg).to_bytes(),
    };
    write_framed(
        &mut stream,
        &CaWireMessage::ClientReq(ClientRpcRequest::SubmitEnrollment(Box::new(payload))),
    )
    .await
    .unwrap();
    match read_framed::<CaWireMessage>(&mut stream).await.unwrap() {
        CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason }) => {
            assert!(reason.contains("existing certificate"), "{reason}");
        }
        other => panic!("the CA must refuse, got {other:?}"),
    }
}

/// Signers stricter than the coordinator (here a shorter --max-ttl) refuse,
/// the client hears why, and the quorum still signs the next request: a
/// refusal used to drop the signers until the coordinator restarted.
#[tokio::test]
async fn a_signer_refusal_reaches_the_client_and_leaves_the_quorum_working() {
    let ca = start_ca_with(|p| SignerPolicy {
        max_ttl_secs: 3_600,
        ..p
    })
    .await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let ask = |ttl_secs| CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: Vec::new(),
        ttl_secs,
    };

    for _ in 0..3 {
        let token = token_for(&ca, node_id, &node_sign, None);
        let err = enroll_node(ca.addr, &node_sign, ask(7_200), EnrollAuth::Token(token))
            .await
            .expect_err("signers must refuse a lifetime over their maximum");
        assert!(err.contains("a signer refused"), "{err}");
        assert!(err.contains("maximum"), "{err}");
    }

    let token = token_for(&ca, node_id, &node_sign, None);
    enroll_node(ca.addr, &node_sign, ask(3_600), EnrollAuth::Token(token))
        .await
        .expect("after refusals the quorum must still sign");
}

/// The challenge carries the CA's maximum lifetime, and a request for more
/// (a cert issued under a larger limit, renewing) asks for the maximum.
#[tokio::test]
async fn a_request_asks_for_no_more_than_the_ca_maximum() {
    let ca = start_ca().await;
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let node_id = [0x44; 32];
    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: Vec::new(),
        ttl_secs: 365 * 86_400,
    };
    let token = token_for(&ca, node_id, &node_sign, None);
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect("an over-long request is shortened to the maximum");
    assert_eq!(
        cert.not_after - cert.not_before,
        SignerPolicy::default().max_ttl_secs
    );
}

/// The coordinator attaches a cached CA-signed `SignedPolicy` to challenges (#433),
/// and `enroll_node_for_ca` refuses a MITM that tampers with `max_ttl_secs` and
/// ignores a MITM that strips `signed_policy`.
#[tokio::test]
async fn challenge_carries_cached_signed_policy_and_defeats_ttl_mitm() {
    use yip_ca::enroll::enroll_node_for_ca;
    use yip_ca::policy::verify_signed_policy;

    let ca = start_ca().await;

    // 1. Two consecutive challenges return the same verified, cached SignedPolicy.
    let mut policies = Vec::new();
    for _ in 0..2 {
        let mut s = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
        write_framed(
            &mut s,
            &CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge),
        )
        .await
        .unwrap();
        match read_framed::<CaWireMessage>(&mut s).await.unwrap() {
            CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
                max_ttl_secs,
                signed_policy,
                ..
            }) => {
                let sp = signed_policy.expect("coordinator must attach SignedPolicy");
                assert_eq!(sp.max_ttl_secs, max_ttl_secs);
                verify_signed_policy(&ca.root_pk, &sp, now_unix())
                    .expect("SignedPolicy must verify under CA group key");
                policies.push(sp);
            }
            other => panic!("expected Challenge, got {other:?}"),
        }
    }
    assert_eq!(
        policies[0], policies[1],
        "subsequent GetChallenge must reuse cached SignedPolicy without extra FROST rounds"
    );

    // 2. MITM rewriting max_ttl_secs to 62 while keeping SignedPolicy is rejected.
    let mitm_tamper = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_tamper_addr = mitm_tamper.local_addr().unwrap();
    let real_ca = ca.addr;
    tokio::spawn(async move {
        let (mut client, _) = mitm_tamper.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(real_ca).await.unwrap();
        let req: CaWireMessage = read_framed(&mut client).await.unwrap();
        write_framed(&mut upstream, &req).await.unwrap();
        let mut resp: CaWireMessage = read_framed(&mut upstream).await.unwrap();
        if let CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            ref mut max_ttl_secs,
            ..
        }) = resp
        {
            *max_ttl_secs = 62;
        }
        write_framed(&mut client, &resp).await.unwrap();
    });

    let node_sign = SigningKey::from_bytes(&[0x35; 32]);
    let node_id = [0x45; 32];
    let token = token_for(&ca, node_id, &node_sign, None);
    let err = enroll_node_for_ca(
        mitm_tamper_addr,
        &node_sign,
        CertRequest {
            member_pubkey: node_id,
            network_id: NET,
            tags: Vec::new(),
            ttl_secs: 3_600,
        },
        EnrollAuth::Token(token),
        &[ca.root_pk],
    )
    .await
    .expect_err("MITM tampering with max_ttl_secs must be rejected");
    assert!(err.contains("disagrees with signed policy"), "{err}");

    // 3. MITM stripping SignedPolicy and rewriting max_ttl_secs to 62 cannot
    //    shorten the requested lifetime: client ignores unauthenticated max_ttl_secs.
    let mitm_strip = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_strip_addr = mitm_strip.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client, _) = mitm_strip.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(real_ca).await.unwrap();
        let req: CaWireMessage = read_framed(&mut client).await.unwrap();
        write_framed(&mut upstream, &req).await.unwrap();
        let mut resp: CaWireMessage = read_framed(&mut upstream).await.unwrap();
        if let CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            ref mut max_ttl_secs,
            ref mut signed_policy,
            ..
        }) = resp
        {
            *max_ttl_secs = 62;
            *signed_policy = None;
        }
        write_framed(&mut client, &resp).await.unwrap();
        let submit: CaWireMessage = read_framed(&mut client).await.unwrap();
        write_framed(&mut upstream, &submit).await.unwrap();
        let enrolled: CaWireMessage = read_framed(&mut upstream).await.unwrap();
        write_framed(&mut client, &enrolled).await.unwrap();
    });

    let token2 = token_for(&ca, node_id, &node_sign, None);
    let cert = enroll_node_for_ca(
        mitm_strip_addr,
        &node_sign,
        CertRequest {
            member_pubkey: node_id,
            network_id: NET,
            tags: Vec::new(),
            ttl_secs: 3_600,
        },
        EnrollAuth::Token(token2),
        &[ca.root_pk],
    )
    .await
    .expect("stripped policy must not break enrollment or shorten TTL");
    assert_eq!(
        cert.not_after - cert.not_before,
        3_600,
        "client must request its full 3600 s TTL when signed_policy is stripped"
    );
}

/// #566: a signer told to stop (SIGTERM/SIGINT in `run_signer`) returns
/// instead of being killed, so its nonce vault is dropped and wiped.
#[tokio::test]
async fn signer_returns_when_told_to_stop_so_its_vault_is_wiped() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let kp = key_packages.values().next().cloned().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let signer = tokio::spawn(yip_ca::serve::run_signer_until(
        addr,
        kp,
        pubkey_package,
        SignerPolicy::default(),
        async {
            let _ = stop_rx.await;
        },
    ));
    // The coordinator side: take the signer's commitments, then stay quiet.
    let (mut conn, _) = listener.accept().await.unwrap();
    let _: CaWireMessage = read_framed(&mut conn).await.unwrap();
    stop_tx.send(()).unwrap();
    let done = tokio::time::timeout(Duration::from_secs(5), signer)
        .await
        .expect("the signer must stop when told to, with the connection still open");
    done.unwrap().unwrap();
    drop(conn);

    // A stop before the coordinator ever reads anything (connect and the
    // first publish race it too).
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let kp = key_packages.values().next().cloned().unwrap();
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let done = tokio::time::timeout(
        Duration::from_secs(5),
        yip_ca::serve::run_signer_until(
            silent.local_addr().unwrap(),
            kp,
            pubkey_package,
            SignerPolicy::default(),
            std::future::ready(()),
        ),
    )
    .await
    .expect("a stop before the first publish returns at once");
    done.unwrap();
}

fn enrol_request(ca: &Ca, node_sign: &SigningKey) -> (CertRequest, EnrollAuth) {
    let node_id = [0x44; 32];
    let request = CertRequest {
        member_pubkey: node_id,
        network_id: NET,
        tags: vec![],
        ttl_secs: 3_600,
    };
    let token = token_for(ca, node_id, node_sign, None);
    (request, EnrollAuth::Token(token))
}

/// Signer ids are 1, 2, 3...: anyone can name one. A connection that cannot
/// prove it holds that signer's share must not take its place: it would be
/// sent the signing requests, and a bad answer would banish the real signer
/// until the coordinator restarts.
#[tokio::test]
async fn a_stranger_cannot_take_a_signers_place() {
    let ca = start_ca().await;
    // Real signer code with the same ids, but another CA's shares.
    let (other_group, strangers) = dealer_generate(2, 3).unwrap();
    for kp in strangers.into_values() {
        let run = run_signer(ca.addr, kp, other_group.clone(), SignerPolicy::default());
        let err = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("a stranger is turned away, not kept")
            .expect_err("a stranger is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    }
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let (request, auth) = enrol_request(&ca, &node_sign);
    enroll_node(ca.addr, &node_sign, request, auth)
        .await
        .expect("the real signers still serve");
}

/// Commitments sent without asking for a challenge are not registered, even
/// for a signer that is not connected.
#[tokio::test]
async fn commitments_without_a_challenge_are_ignored() {
    let ca = start_ca().await;
    let mut s = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
    let unasked = CaWireMessage::Quorum(QuorumRpcMessage::PublishCommitments {
        signer_id: 1u16.try_into().unwrap(),
        boot_epoch_id: 1,
        commitments: vec![],
        proof: [0; 64],
    });
    write_framed(&mut s, &unasked).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), read_framed::<CaWireMessage>(&mut s));
    assert!(reply.await.expect("closed at once").is_err());
}

/// A stranger may not make the coordinator set aside a large buffer.
#[tokio::test]
async fn a_large_frame_from_a_stranger_is_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ca = start_ca().await;
    let mut s = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
    s.write_all(&(1024u32 * 1024).to_be_bytes()).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(5), s.read(&mut [0u8; 1])).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
}

/// One IP may hold at most `MAX_UNTRUSTED_CONNS_PER_IP` unproven connections;
/// the next one from that IP is closed immediately, and dropping a held
/// connection frees a slot.
#[tokio::test]
async fn per_ip_untrusted_connection_cap_enforced_and_recovers() {
    use tokio::io::AsyncReadExt;

    let ca = start_ca().await;
    let mut held = Vec::with_capacity(MAX_UNTRUSTED_CONNS_PER_IP);
    for _ in 0..MAX_UNTRUSTED_CONNS_PER_IP {
        held.push(tokio::net::TcpStream::connect(ca.addr).await.unwrap());
    }
    // Let the coordinator accept all held connections and acquire their permits.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut extra = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut [0u8; 1])).await;
    assert!(
        matches!(closed, Ok(Ok(0) | Err(_))),
        "connection over per-IP cap must be closed immediately: {closed:?}"
    );

    // Dropping one held connection frees a slot for this IP.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let node_sign = SigningKey::from_bytes(&[0x39; 32]);
    let (request, auth) = enrol_request(&ca, &node_sign);
    enroll_node(ca.addr, &node_sign, request, auth)
        .await
        .expect("dropping a held connection must free a per-IP slot");
    drop(held);
}

/// The places past the cap are for signers: a client there gets no answer,
/// although the CA answers others.
#[tokio::test]
async fn a_client_in_a_place_kept_for_signers_gets_no_challenge() {
    let ca = start_ca().await;
    let ask = || async {
        let mut client = tokio::net::TcpStream::connect(ca.addr).await.unwrap();
        let req = CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge);
        // It may close before it has read this.
        write_framed(&mut client, &req).await?;
        let answer = read_framed::<CaWireMessage>(&mut client);
        tokio::time::timeout(Duration::from_secs(20), answer)
            .await
            .expect("answered or closed")
    };
    assert!(ask().await.is_ok(), "the CA answers");
    let mut held = Vec::with_capacity(MAX_UNTRUSTED_CONNS_PER_IP);
    for _ in 0..MAX_UNTRUSTED_CONNS_PER_IP {
        held.push(tokio::net::TcpStream::connect(ca.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let refused = ask().await;
    assert!(refused.is_err(), "{refused:?}");
    drop(held);
}

/// A signer that disconnects and reconnects re-authenticates cleanly and the
/// quorum keeps enrolling nodes.
#[tokio::test]
async fn signer_disconnect_and_reconnect_keeps_enrolling() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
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

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let coord_pk = pubkey_package.clone();
    let coord_policy = policy.clone();
    tokio::spawn(async move {
        run_coordinator(listener, 2, coord_pk, coord_policy)
            .await
            .unwrap();
    });

    let mut kps: Vec<_> = key_packages.values().take(2).cloned().collect();
    let kp1 = kps.remove(0);
    let kp2 = kps.remove(0);

    let s1_handle = {
        let kp = kp1.clone();
        let pk = pubkey_package.clone();
        let p = policy.clone();
        tokio::spawn(async move {
            let _ = run_signer(addr, kp, pk, p).await;
        })
    };
    {
        let pk = pubkey_package.clone();
        let p = policy.clone();
        tokio::spawn(async move {
            let _ = run_signer(addr, kp2, pk, p).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let ca = Ca {
        addr,
        root_pk,
        admin,
    };
    let node_sign = SigningKey::from_bytes(&[0x31; 32]);
    let (req1, auth1) = enrol_request(&ca, &node_sign);
    let cert1 = enroll_node(ca.addr, &node_sign, req1, auth1)
        .await
        .expect("initial enrollment must succeed");
    verify_cert(&cert1, &[ca.root_pk], &NET, &[0x44; 32], now_unix(), 10).unwrap();

    // Disconnect signer 1, let coordinator clean up, then reconnect signer 1.
    s1_handle.abort();
    let _ = s1_handle.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    tokio::spawn(async move {
        let _ = run_signer(addr, kp1, pubkey_package, policy).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (req2, auth2) = enrol_request(&ca, &node_sign);
    let cert2 = enroll_node(ca.addr, &node_sign, req2, auth2)
        .await
        .expect("enrollment after signer reconnect must succeed");
    verify_cert(&cert2, &[ca.root_pk], &NET, &[0x44; 32], now_unix(), 10).unwrap();
}

/// 16 silent client connections on 127.0.0.1 must NOT starve a real signer
/// reconnecting from 127.0.0.1.
#[tokio::test]
async fn client_flood_on_same_ip_does_not_starve_reconnecting_signer() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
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

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let coord_pk = pubkey_package.clone();
    let coord_policy = policy.clone();
    tokio::spawn(async move {
        run_coordinator(listener, 2, coord_pk, coord_policy)
            .await
            .unwrap();
    });

    let mut kps: Vec<_> = key_packages.values().take(2).cloned().collect();
    let kp1 = kps.remove(0);
    let kp2 = kps.remove(0);

    // Start only signer 2 initially; signer 1 will connect during the flood.
    {
        let pk = pubkey_package.clone();
        let p = policy.clone();
        tokio::spawn(async move {
            let _ = run_signer(addr, kp2, pk, p).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Saturate the per-IP client connection cap on 127.0.0.1 with silent sockets,
    // and confirm saturation by verifying a 17th client GetChallenge is rejected.
    let mut held = Vec::with_capacity(MAX_UNTRUSTED_CONNS_PER_IP);
    for _ in 0..MAX_UNTRUSTED_CONNS_PER_IP {
        held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let mut saturated = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut probe = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge);
        if write_framed(&mut probe, &req).await.is_err()
            || tokio::time::timeout(
                Duration::from_millis(500),
                read_framed::<CaWireMessage>(&mut probe),
            )
            .await
            .map_or(true, |r| r.is_err())
        {
            saturated = true;
            break;
        }
    }
    assert!(
        saturated,
        "16 held sockets must saturate the per-IP client cap"
    );

    // Now signer 1 reconnects from the same IP (127.0.0.1) while the flood is held.
    let s1 = tokio::spawn(async move { run_signer(addr, kp1, pubkey_package, policy).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !s1.is_finished(),
        "reconnecting signer must not be starved by client flood on the same IP"
    );

    // Free two client slots so `enroll_node` itself can connect from 127.0.0.1
    // even if signer 1 is still finishing debug-mode commitment preprocessing,
    // and verify the quorum (including the newly reconnected signer 1) enrolls.
    drop(held.pop());
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let ca = Ca {
        addr,
        root_pk,
        admin,
    };
    let node_sign = SigningKey::from_bytes(&[0x35; 32]);
    let (req, auth) = enrol_request(&ca, &node_sign);
    let cert = enroll_node(ca.addr, &node_sign, req, auth)
        .await
        .expect("enrollment must succeed with signer that reconnected during client flood");
    verify_cert(&cert, &[ca.root_pk], &NET, &[0x44; 32], now_unix(), 10).unwrap();
    drop(held);
}
