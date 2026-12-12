use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey};
use tokio::net::TcpStream;

use crate::policy::{now_unix, renewal_signing_bytes, BootstrapToken, CERT_VERSION};
use crate::rpc::{
    CaWireMessage, CertTbs, ClientRpcRequest, ClientRpcResponse, EnrollmentCredential,
    SubmitEnrollmentPayload, ENROLL_POP_CONTEXT,
};
use crate::serve::{read_frame_bytes, read_framed, write_framed};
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

    let frame = read_frame_bytes(&mut stream)
        .await
        .map_err(|e| format!("failed to read challenge: {e}"))?;
    let (challenge_nonce, max_ttl_secs) = decode_challenge(&frame)?;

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

/// A 0.2.x CA's challenge: today's without `max_ttl_secs`. Mirrors
/// `CaWireMessage::ClientResp(ClientRpcResponse::Challenge { .. })` up to
/// that variant, so postcard reads the same variant indices.
#[derive(serde::Deserialize)]
enum LegacyWire {
    Quorum(Never),
    ClientReq(Never),
    ClientResp(LegacyResponse),
}

#[derive(serde::Deserialize)]
enum LegacyResponse {
    Challenge {
        challenge_nonce: [u8; 32],
        #[expect(dead_code)]
        expires_at_unix: u64,
    },
}

#[derive(serde::Deserialize)]
enum Never {}

/// The challenge nonce and the CA's longest lifetime from a challenge
/// frame. A CA older than 0.3.0 does not send its maximum (and enforces
/// none for renewals): `u64::MAX` then, so the request asks for what it
/// would have asked for before. This keeps the documented upgrade order,
/// nodes before the CA, working.
fn decode_challenge(frame: &[u8]) -> Result<([u8; 32], u64), String> {
    match postcard::from_bytes::<CaWireMessage>(frame) {
        Ok(CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            challenge_nonce,
            max_ttl_secs,
            ..
        })) => Ok((challenge_nonce, max_ttl_secs)),
        Ok(CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason })) => {
            Err(format!("server rejected challenge request: {reason}"))
        }
        Ok(_) => Err("expected challenge response from server".into()),
        Err(e) => match postcard::from_bytes::<LegacyWire>(frame) {
            Ok(LegacyWire::ClientResp(LegacyResponse::Challenge {
                challenge_nonce, ..
            })) => Ok((challenge_nonce, u64::MAX)),
            Err(_) => Err(format!("failed to read challenge: {e}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Serialize)]
    enum OldWire {
        #[expect(dead_code)]
        Quorum(()),
        #[expect(dead_code)]
        ClientReq(()),
        ClientResp(OldResponse),
    }

    #[derive(serde::Serialize)]
    enum OldResponse {
        Challenge {
            challenge_nonce: [u8; 32],
            expires_at_unix: u64,
        },
    }

    #[test]
    fn a_challenge_from_this_version_carries_the_maximum() {
        let frame =
            postcard::to_allocvec(&CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
                challenge_nonce: [7; 32],
                expires_at_unix: 1_000,
                max_ttl_secs: 3_600,
            }))
            .unwrap();
        assert_eq!(decode_challenge(&frame).unwrap(), ([7; 32], 3_600));
    }

    /// The bytes a 0.2.x CA sends: no maximum. Read, with no limit.
    #[test]
    fn a_challenge_from_a_0_2_ca_is_read_with_no_maximum() {
        let frame = postcard::to_allocvec(&OldWire::ClientResp(OldResponse::Challenge {
            challenge_nonce: [9; 32],
            expires_at_unix: 1_000,
        }))
        .unwrap();
        assert!(postcard::from_bytes::<CaWireMessage>(&frame).is_err());
        assert_eq!(decode_challenge(&frame).unwrap(), ([9; 32], u64::MAX));
    }

    #[test]
    fn a_rejection_or_junk_is_an_error() {
        let frame =
            postcard::to_allocvec(&CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                reason: "busy".into(),
            }))
            .unwrap();
        assert!(decode_challenge(&frame).unwrap_err().contains("busy"));
        assert!(decode_challenge(&[0xff, 0xff]).is_err());
        assert!(decode_challenge(&[]).is_err());
    }
}
