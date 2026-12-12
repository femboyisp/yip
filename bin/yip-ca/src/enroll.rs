use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey};
use tokio::net::TcpStream;

use crate::policy::{now_unix, renewal_signing_bytes, BootstrapToken, CERT_VERSION};
use crate::rpc::{
    CaWireMessage, CertTbs, ClientRpcRequest, ClientRpcResponse, EnrollmentCredential,
    SubmitEnrollmentPayload, ENROLL_POP_CONTEXT,
};
use crate::serve::{read_framed, write_framed};
use yip_membership::cert::Cert;

/// What a node asks the CA to certify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertRequest {
    /// The node's static public key.
    pub member_pubkey: [u8; 32],
    /// The network the certificate is for.
    pub network_id: [u8; 16],
    /// Certificate tags (post-quantum key, overlay address, routes).
    pub tags: Vec<(u8, Vec<u8>)>,
    /// Validity window, in seconds, starting now.
    pub ttl_secs: u64,
}

impl CertRequest {
    /// A request for the same keys, network, tags and lifetime as `cert`:
    /// what a renewal must ask for.
    pub fn renewal_of(cert: &Cert) -> Self {
        Self {
            member_pubkey: cert.member_pubkey,
            network_id: cert.network_id,
            tags: cert.tags.clone(),
            ttl_secs: cert.not_after.saturating_sub(cert.not_before).max(1),
        }
    }
}

/// The credential a node presents.
#[derive(Clone, Debug)]
pub enum EnrollAuth {
    /// First certificate, with an administrator's bootstrap token.
    Token(BootstrapToken),
    /// Renewal of a still-valid certificate from the same CA.
    Renewal(Cert),
}

/// Asks the online threshold CA at `server_addr` for a certificate.
/// `client_signing_key` is the node's certificate signing key
/// (`Cert::member_sign_pubkey` is its public half).
pub async fn enroll_node(
    server_addr: SocketAddr,
    client_signing_key: &SigningKey,
    request: CertRequest,
    auth: EnrollAuth,
) -> Result<Cert, String> {
    let mut stream = TcpStream::connect(server_addr)
        .await
        .map_err(|e| format!("connection error: {e}"))?;

    // 1. Request challenge
    let req = CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge);
    write_framed(&mut stream, &req)
        .await
        .map_err(|e| format!("failed to send GetChallenge: {e}"))?;

    let challenge_resp: CaWireMessage = read_framed(&mut stream)
        .await
        .map_err(|e| format!("failed to read challenge: {e}"))?;

    let (challenge_nonce, max_ttl_secs) = match challenge_resp {
        CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            challenge_nonce,
            max_ttl_secs,
            ..
        }) => (challenge_nonce, max_ttl_secs),
        CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason }) => {
            return Err(format!("server rejected challenge request: {reason}"));
        }
        _ => return Err("expected challenge response from server".into()),
    };

    // 2. Build CertTbs
    let now = now_unix();
    let csr_tbs = CertTbs {
        version: CERT_VERSION,
        member_pubkey: request.member_pubkey,
        member_sign_pubkey: client_signing_key.verifying_key().to_bytes(),
        network_id: request.network_id,
        not_before: now.saturating_sub(60),
        // No longer than the CA signs: a cert issued under a larger limit
        // still renews, for the shorter lifetime.
        not_after: now
            .saturating_sub(60)
            .saturating_add(request.ttl_secs.min(max_ttl_secs)),
        tags: request.tags,
    };

    // 3. Compute Proof-of-Possession signature
    let tbs_bytes = csr_tbs.to_canonical_bytes();
    let mut pop_msg = Vec::new();
    pop_msg.extend_from_slice(ENROLL_POP_CONTEXT);
    pop_msg.extend_from_slice(&challenge_nonce);
    pop_msg.extend_from_slice(&tbs_bytes);

    let pop_signature: ed25519_dalek::Signature = client_signing_key.sign(&pop_msg);
    let mut pop_arr = [0u8; 64];
    pop_arr.copy_from_slice(&pop_signature.to_bytes());

    let credential = match auth {
        EnrollAuth::Token(token) => EnrollmentCredential::BootstrapToken(token),
        EnrollAuth::Renewal(existing) => {
            let mut existing_cert_bytes = Vec::new();
            existing.encode(&mut existing_cert_bytes);
            let renewal_signature = client_signing_key
                .sign(&renewal_signing_bytes(
                    &challenge_nonce,
                    &existing_cert_bytes,
                    &csr_tbs,
                ))
                .to_bytes();
            EnrollmentCredential::RenewalCert {
                existing_cert_bytes,
                renewal_signature,
            }
        }
    };

    // 4. Submit Enrollment
    let submit_payload = SubmitEnrollmentPayload {
        challenge_nonce,
        csr_tbs,
        credential,
        pop_signature: pop_arr,
    };

    let submit_msg =
        CaWireMessage::ClientReq(ClientRpcRequest::SubmitEnrollment(Box::new(submit_payload)));
    write_framed(&mut stream, &submit_msg)
        .await
        .map_err(|e| format!("failed to send SubmitEnrollment: {e}"))?;

    // 5. Read enrollment response
    let enroll_resp: CaWireMessage = read_framed(&mut stream)
        .await
        .map_err(|e| format!("failed to read enroll response: {e}"))?;

    match enroll_resp {
        CaWireMessage::ClientResp(ClientRpcResponse::Enrolled { cert_bytes, .. }) => {
            Cert::decode(&cert_bytes).ok_or_else(|| "failed to decode certificate".to_string())
        }
        CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason }) => {
            Err(format!("enrollment rejected by CA: {reason}"))
        }
        _ => Err("unexpected enrollment response".into()),
    }
}
