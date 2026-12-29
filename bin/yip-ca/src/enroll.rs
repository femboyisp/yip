use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey};
use tokio::net::TcpStream;

use crate::policy::{
    now_unix, renewal_signing_bytes, verify_signed_policy, BootstrapToken, CERT_VERSION,
};
use crate::rpc::{
    CaWireMessage, CertTbs, ClientRpcRequest, ClientRpcResponse, EnrollmentCredential,
    SignedPolicy, SubmitEnrollmentPayload, ENROLL_POP_CONTEXT,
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
    enroll_node_for_ca(server_addr, client_signing_key, request, auth, &[]).await
}

/// Like [`enroll_node`], but verifies the CA challenge's [`SignedPolicy`]
/// against `ca_pubkeys` before trusting `max_ttl_secs` to shorten the
/// requested lifetime (#433). When `ca_pubkeys` is non-empty, an invalid or
/// expired policy signature fails enrollment, and a missing policy signature
/// (legacy CA or stripped by an on-path attacker) is ignored (`u64::MAX`) so
/// the request asks for its full `request.ttl_secs`.
pub async fn enroll_node_for_ca(
    server_addr: SocketAddr,
    client_signing_key: &SigningKey,
    request: CertRequest,
    auth: EnrollAuth,
    ca_pubkeys: &[[u8; 32]],
) -> Result<Cert, String> {
    let stream = TcpStream::connect(server_addr)
        .await
        .map_err(|e| format!("connection error: {e}"))?;
    enroll_node_over(stream, client_signing_key, request, auth, ca_pubkeys).await
}

/// [`enroll_node_for_ca`] over a connection the caller made: `yipd` marks its
/// own, so that a renewal does not go into an exit route.
pub async fn enroll_node_over(
    mut stream: TcpStream,
    client_signing_key: &SigningKey,
    request: CertRequest,
    auth: EnrollAuth,
    ca_pubkeys: &[[u8; 32]],
) -> Result<Cert, String> {
    // 1. Request challenge
    let req = CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge);
    write_framed(&mut stream, &req)
        .await
        .map_err(|e| format!("failed to send GetChallenge: {e}"))?;

    let frame = read_frame_bytes(&mut stream)
        .await
        .map_err(|e| format!("failed to read challenge: {e}"))?;
    let (challenge_nonce, raw_max_ttl, signed_policy) = decode_challenge(&frame)?;
    let now = now_unix();
    let max_ttl_secs =
        resolve_effective_max_ttl(raw_max_ttl, signed_policy.as_ref(), ca_pubkeys, now)?;

    // 2. Build CertTbs
    let mut not_before = now.saturating_sub(60);
    let mut tags = request.tags;
    if let EnrollAuth::Renewal(existing) = &auth {
        // Never start before the lease the renewal carries over: mesh
        // peers ignore a lease after the cert's start (a renewal right
        // after a token enrolment that started at the token's issue time).
        not_before = not_before.max(existing.v4_leased_at().unwrap_or(0));
        // Newer than the certificate it replaces, or the node refuses it: one
        // from a token starts at the token's issue time, which can be less
        // than a minute ago.
        not_before = not_before.max(existing.not_before.saturating_add(1));
    }
    if let EnrollAuth::Token(token) = &auth {
        // The CA signs no cert that starts before its token was issued.
        not_before = not_before.max(token.issued_at_unix);
        // When the node was first let in, which ranks it for a contested
        // device name: also the token's issue time. A renewal keeps it.
        tags.retain(|(t, _)| *t != yip_membership::TAG_FIRST_ISSUED);
        tags.push((
            yip_membership::TAG_FIRST_ISSUED,
            token.issued_at_unix.to_be_bytes().to_vec(),
        ));
        // A first certificate that grants a mesh IPv4 records when the
        // administrator leased it: the token's issue time, so enrolling
        // again with the same token cannot outrank a later lease. A renewal
        // keeps the tags it has, lease time included.
        if tags
            .iter()
            .any(|(t, _)| *t == yip_membership::TAG_NODE_IPV4)
        {
            tags.retain(|(t, _)| *t != yip_membership::TAG_V4_LEASED_AT);
            tags.push((
                yip_membership::TAG_V4_LEASED_AT,
                token.issued_at_unix.to_be_bytes().to_vec(),
            ));
        }
    }
    let csr_tbs = CertTbs {
        version: CERT_VERSION,
        member_pubkey: request.member_pubkey,
        member_sign_pubkey: client_signing_key.verifying_key().to_bytes(),
        network_id: request.network_id,
        not_before,
        // No longer than the CA signs: a cert issued under a larger limit
        // still renews, for the shorter lifetime.
        not_after: not_before.saturating_add(request.ttl_secs.min(max_ttl_secs)),
        tags,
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

/// A pre-#433 0.3.x CA's challenge: has `max_ttl_secs`, without `signed_policy`.
#[derive(serde::Deserialize)]
enum PrePolicyWire {
    Quorum(Never),
    ClientReq(Never),
    ClientResp(PrePolicyResponse),
}

#[derive(serde::Deserialize)]
enum PrePolicyResponse {
    Challenge {
        challenge_nonce: [u8; 32],
        #[expect(dead_code)]
        expires_at_unix: u64,
        max_ttl_secs: u64,
    },
}

/// The challenge nonce, the CA's advertised maximum lifetime, and optional
/// CA-signed policy statement from a challenge frame. Falls back cleanly to
/// pre-#433 0.3.x and 0.2.x layouts so nodes can upgrade before the CA.
fn decode_challenge(frame: &[u8]) -> Result<([u8; 32], u64, Option<SignedPolicy>), String> {
    match postcard::from_bytes::<CaWireMessage>(frame) {
        Ok(CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
            challenge_nonce,
            max_ttl_secs,
            signed_policy,
            ..
        })) => Ok((challenge_nonce, max_ttl_secs, signed_policy)),
        Ok(CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason })) => {
            Err(format!("server rejected challenge request: {reason}"))
        }
        Ok(_) => Err("expected challenge response from server".into()),
        Err(e) => {
            if let Ok((
                PrePolicyWire::ClientResp(PrePolicyResponse::Challenge {
                    challenge_nonce,
                    max_ttl_secs,
                    ..
                }),
                rem,
            )) = postcard::take_from_bytes::<PrePolicyWire>(frame)
            {
                if rem.is_empty() {
                    return Ok((challenge_nonce, max_ttl_secs, None));
                }
            }
            match postcard::take_from_bytes::<LegacyWire>(frame) {
                Ok((
                    LegacyWire::ClientResp(LegacyResponse::Challenge {
                        challenge_nonce, ..
                    }),
                    [],
                )) => Ok((challenge_nonce, u64::MAX, None)),
                _ => Err(format!("failed to read challenge: {e}")),
            }
        }
    }
}

/// Decides what `max_ttl_secs` cap the client should trust.
///
/// When `ca_pubkeys` is non-empty (renewal against a known CA), a `signed_policy`
/// MUST match `advertised_max_ttl` and verify under one of `ca_pubkeys` at `now`;
/// if no `signed_policy` is present (legacy CA or stripped by an on-path attacker),
/// returns `u64::MAX` so an unauthenticated challenge can never shorten a renewal.
pub(crate) fn resolve_effective_max_ttl(
    advertised_max_ttl: u64,
    signed_policy: Option<&SignedPolicy>,
    ca_pubkeys: &[[u8; 32]],
    now: u64,
) -> Result<u64, String> {
    if ca_pubkeys.is_empty() {
        return Ok(advertised_max_ttl);
    }
    let Some(policy) = signed_policy else {
        return Ok(u64::MAX);
    };
    if policy.max_ttl_secs != advertised_max_ttl {
        return Err("CA challenge max_ttl_secs disagrees with signed policy".into());
    }
    let verified = ca_pubkeys
        .iter()
        .any(|pk| verify_signed_policy(pk, policy, now).is_ok());
    if !verified {
        return Err("CA challenge policy signature failed verification or expired".into());
    }
    Ok(policy.max_ttl_secs)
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

    #[derive(serde::Serialize)]
    enum PrePolicyOutWire {
        #[expect(dead_code)]
        Quorum(()),
        #[expect(dead_code)]
        ClientReq(()),
        ClientResp(PrePolicyOutResponse),
    }

    #[derive(serde::Serialize)]
    enum PrePolicyOutResponse {
        Challenge {
            challenge_nonce: [u8; 32],
            expires_at_unix: u64,
            max_ttl_secs: u64,
        },
    }

    #[test]
    fn a_challenge_from_this_version_carries_the_maximum() {
        let ca_sk = SigningKey::from_bytes(&[0x42; 32]);
        let ca_pk = ca_sk.verifying_key().to_bytes();
        let sig = ca_sk
            .sign(&crate::policy::policy_signing_bytes(3_600, 5_000))
            .to_bytes();
        let policy = SignedPolicy {
            max_ttl_secs: 3_600,
            valid_until_unix: 5_000,
            signature: sig,
        };
        let frame =
            postcard::to_allocvec(&CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
                challenge_nonce: [7; 32],
                expires_at_unix: 1_000,
                max_ttl_secs: 3_600,
                signed_policy: Some(policy.clone()),
            }))
            .unwrap();
        let (nonce, ttl, sp) = decode_challenge(&frame).unwrap();
        assert_eq!(nonce, [7; 32]);
        assert_eq!(ttl, 3_600);
        assert_eq!(sp.as_ref(), Some(&policy));

        // Forward compatibility: 0.2.x (LegacyWire) and pre-#433 0.3.x (PrePolicyWire)
        // clients ignore trailing bytes and still decode challenges from a #433 CA.
        assert!(postcard::from_bytes::<LegacyWire>(&frame).is_ok());
        assert!(postcard::from_bytes::<PrePolicyWire>(&frame).is_ok());

        // Truncated signed_policy must fail rather than silently falling back to PrePolicyWire.
        let truncated = &frame[..frame.len() - 10];
        assert!(decode_challenge(truncated).is_err());

        // Valid signed policy is accepted and caps to 3_600.
        assert_eq!(
            resolve_effective_max_ttl(ttl, sp.as_ref(), &[ca_pk], 4_999).unwrap(),
            3_600
        );
        // Expired policy is rejected.
        assert!(resolve_effective_max_ttl(ttl, sp.as_ref(), &[ca_pk], 5_000).is_err());
        // Tampered advertised max_ttl_secs is rejected.
        assert!(resolve_effective_max_ttl(60, sp.as_ref(), &[ca_pk], 4_000).is_err());
        // Wrong CA key is rejected.
        assert!(resolve_effective_max_ttl(ttl, sp.as_ref(), &[[0x99; 32]], 4_000).is_err());
        // Stripped signed_policy cannot shorten TTL when CA pubkey is known.
        assert_eq!(
            resolve_effective_max_ttl(60, None, &[ca_pk], 4_000).unwrap(),
            u64::MAX
        );
        // Without a known CA pubkey (bootstrap enroll), advertised TTL is used.
        assert_eq!(
            resolve_effective_max_ttl(3_600, None, &[], 4_000).unwrap(),
            3_600
        );
    }

    /// The bytes a pre-#433 0.3.x CA sends: max_ttl_secs without signed_policy.
    #[test]
    fn a_challenge_from_a_pre_policy_0_3_ca_decodes_without_signature() {
        let frame = postcard::to_allocvec(&PrePolicyOutWire::ClientResp(
            PrePolicyOutResponse::Challenge {
                challenge_nonce: [8; 32],
                expires_at_unix: 1_000,
                max_ttl_secs: 3_600,
            },
        ))
        .unwrap();
        assert!(postcard::from_bytes::<CaWireMessage>(&frame).is_err());
        assert_eq!(decode_challenge(&frame).unwrap(), ([8; 32], 3_600, None));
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
        assert_eq!(decode_challenge(&frame).unwrap(), ([9; 32], u64::MAX, None));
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
