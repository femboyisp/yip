//! The online CA over loopback: a coordinator and two of three signers.

use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use yip_ca::enroll::{enroll_node, CertRequest, EnrollAuth};
use yip_ca::policy::{now_unix, BootstrapToken};
use yip_ca::rpc::{
    CaWireMessage, CertTbs, ClientRpcRequest, ClientRpcResponse, EnrollmentCredential,
    SubmitEnrollmentPayload, ENROLL_POP_CONTEXT,
};
use yip_ca::serve::{read_framed, run_coordinator, run_signer, write_framed};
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

fn token_for(
    ca: &Ca,
    node_id: [u8; 32],
    node_sign: &SigningKey,
    node_ipv4: Option<([u8; 4], u8)>,
) -> BootstrapToken {
    let mut token = BootstrapToken {
        token_id: [0x11; 16],
        network_id: NET,
        node_id,
        node_sign_pubkey: node_sign.verifying_key().to_bytes(),
        node_ipv4,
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
    let cert = enroll_node(ca.addr, &node_sign, request, EnrollAuth::Token(token))
        .await
        .expect("a token enrolment must succeed");
    assert_eq!(cert.member_pubkey, node_id);
    assert_eq!(
        cert.member_sign_pubkey,
        node_sign.verifying_key().to_bytes()
    );
    assert_eq!(cert.tags, tags);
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
    assert_eq!(renewed.tags, tags, "a renewal keeps the tags");
    assert_eq!(
        renewed.not_after - renewed.not_before,
        cert.not_after - cert.not_before,
        "a renewal keeps the lifetime"
    );
    verify_cert(&renewed, &[ca.root_pk], &NET, &node_id, now, 10).unwrap();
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
