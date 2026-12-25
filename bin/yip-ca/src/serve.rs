use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frost_ed25519 as frost;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use crate::policy::{
    authorize, now_unix, policy_signing_bytes, EnrollmentPolicy, EnrollmentRequest,
    COORDINATOR_MARGIN_SECS, POLICY_LIFETIME_SECS, POLICY_REFRESH_MARGIN_SECS,
};
use crate::roast_coordinator::RoastCoordinator;
use crate::rpc::{
    CaWireMessage, ClientRpcRequest, ClientRpcResponse, QuorumRpcMessage, SignCertRequestPayload,
    SignPolicyRequestPayload, SignedPolicy,
};
use crate::signer_daemon::{group_pubkey, SignerPolicy, SignerState};
use yip_membership::cert::Cert;

/// Reads a length-prefixed postcard message from an async stream.
pub async fn read_framed<T: serde::de::DeserializeOwned>(
    stream: &mut TcpStream,
) -> Result<T, std::io::Error> {
    read_framed_io(stream).await
}

async fn read_framed_io<T: serde::de::DeserializeOwned, R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<T, std::io::Error> {
    let buf = read_frame_bytes_io(stream).await?;
    postcard::from_bytes(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Reads one length-prefixed frame without decoding it.
pub async fn read_frame_bytes(stream: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    read_frame_bytes_io(stream).await
}

async fn read_frame_bytes_io<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<Vec<u8>, std::io::Error> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 10 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "message frame too large",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Writes a length-prefixed postcard message to an async stream.
pub async fn write_framed<T: serde::Serialize>(
    stream: &mut TcpStream,
    msg: &T,
) -> Result<(), std::io::Error> {
    write_framed_io(stream, msg).await
}

async fn write_framed_io<T: serde::Serialize, W: AsyncWrite + Unpin>(
    stream: &mut W,
    msg: &T,
) -> Result<(), std::io::Error> {
    let bytes = postcard::to_allocvec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let len = bytes.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Cooldown after a failed policy-signing attempt so a quorum outage or signer
/// policy mismatch does not allow unauthenticated `GetChallenge` requests to
/// stall behind `policy_lock` or drain FROST commitments.
const POLICY_RETRY_COOLDOWN: Duration = Duration::from_secs(15);

/// Shared coordinator state managing connected signers and ROAST coordination.
pub struct CoordinatorState {
    pub threshold: usize,
    pub pubkey_package: frost::keys::PublicKeyPackage,
    pub signer_txs: BTreeMap<frost::Identifier, mpsc::Sender<QuorumRpcMessage>>,
    pub roast: RoastCoordinator,
    /// Cached CA-signed `max_ttl_secs` policy statement (#433), refreshed at most
    /// once per `POLICY_LIFETIME_SECS - POLICY_REFRESH_MARGIN_SECS`.
    pub cached_policy: Option<SignedPolicy>,
    /// Earliest instant at which another policy-signing round may be attempted
    /// after a failure.
    pub policy_retry_after: Option<Instant>,
}

impl CoordinatorState {
    pub fn new(threshold: usize, pubkey_package: frost::keys::PublicKeyPackage) -> Self {
        Self {
            threshold,
            pubkey_package: pubkey_package.clone(),
            signer_txs: BTreeMap::new(),
            roast: RoastCoordinator::new(threshold, pubkey_package, Vec::new()),
            cached_policy: None,
            policy_retry_after: None,
        }
    }
}

pub(crate) fn cached_policy_is_fresh(policy: &SignedPolicy, max_ttl_secs: u64, now: u64) -> bool {
    policy.max_ttl_secs == max_ttl_secs
        && policy.valid_until_unix > now.saturating_add(POLICY_REFRESH_MARGIN_SECS)
}

pub(crate) fn cached_policy_is_usable(policy: &SignedPolicy, max_ttl_secs: u64, now: u64) -> bool {
    policy.max_ttl_secs == max_ttl_secs && policy.valid_until_unix > now
}

/// Returns a fresh CA-signed policy statement for `max_ttl_secs`, reusing the
/// cached one when it still has more than `POLICY_REFRESH_MARGIN_SECS` left.
/// Serialized by `policy_lock` so concurrent `GetChallenge` requests do not
/// trigger duplicate FROST signing rounds; backs off for `POLICY_RETRY_COOLDOWN`
/// on failure and falls back to any still-unexpired cached policy.
async fn ensure_signed_policy(
    state: &Arc<Mutex<CoordinatorState>>,
    policy_lock: &Arc<Mutex<()>>,
    max_ttl_secs: u64,
) -> Option<SignedPolicy> {
    let _guard = policy_lock.lock().await;
    let now = now_unix();
    let fallback = {
        let s = state.lock().await;
        if let Some(ref p) = s.cached_policy {
            if cached_policy_is_fresh(p, max_ttl_secs, now) {
                return Some(p.clone());
            }
        }
        let usable = s
            .cached_policy
            .as_ref()
            .filter(|p| cached_policy_is_usable(p, max_ttl_secs, now))
            .cloned();
        if s.policy_retry_after.is_some_and(|t| Instant::now() < t) {
            return usable;
        }
        usable
    };

    let valid_until_unix = now.saturating_add(POLICY_LIFETIME_SECS);
    let msg = policy_signing_bytes(max_ttl_secs, valid_until_unix);

    let mut session_info = None;
    let mut signers_to_dispatch = Vec::new();
    for _ in 0..40 {
        let mut s = state.lock().await;
        s.roast.message = msg.clone();
        if let Some((session_id, pkg, slot_map)) = s.roast.try_spawn_session() {
            session_info = Some(session_id);
            for (id, slot) in slot_map {
                if let Some(tx) = s.signer_txs.get(&id) {
                    let req = SignPolicyRequestPayload {
                        session_id,
                        slot_id: slot,
                        signing_package: pkg.clone(),
                        max_ttl_secs,
                        valid_until_unix,
                    };
                    signers_to_dispatch.push((tx.clone(), req));
                }
            }
            break;
        }
        drop(s);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let Some(session_id) = session_info else {
        state.lock().await.policy_retry_after = Some(Instant::now() + POLICY_RETRY_COOLDOWN);
        return fallback;
    };
    for (tx, req) in signers_to_dispatch {
        let _ = tx
            .send(QuorumRpcMessage::SignPolicyRequest(Box::new(req)))
            .await;
    }

    let mut final_sig = None;
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let s = state.lock().await;
        if let Some(session) = s.roast.active_sessions.get(&session_id) {
            if session.refusal.is_some() {
                break;
            }
            if session.collected_shares.len() >= s.threshold {
                if let Ok(sig) = frost::aggregate(
                    &session.signing_package,
                    &session.collected_shares,
                    &s.pubkey_package,
                ) {
                    final_sig = Some(sig);
                    break;
                }
            }
        }
    }
    state.lock().await.roast.end_session(session_id);

    let Some(sig) = final_sig else {
        state.lock().await.policy_retry_after = Some(Instant::now() + POLICY_RETRY_COOLDOWN);
        return fallback;
    };
    let Ok(sig_bytes) = sig.serialize() else {
        state.lock().await.policy_retry_after = Some(Instant::now() + POLICY_RETRY_COOLDOWN);
        return fallback;
    };
    let mut signature = [0u8; 64];
    if sig_bytes.len() != 64 {
        state.lock().await.policy_retry_after = Some(Instant::now() + POLICY_RETRY_COOLDOWN);
        return fallback;
    }
    signature.copy_from_slice(&sig_bytes);
    let signed = SignedPolicy {
        max_ttl_secs,
        valid_until_unix,
        signature,
    };
    let mut s = state.lock().await;
    s.cached_policy = Some(signed.clone());
    s.policy_retry_after = None;
    Some(signed)
}

/// Runs the Coordinator daemon loop.
pub async fn run_coordinator(
    listener: TcpListener,
    threshold: usize,
    pubkey_package: frost::keys::PublicKeyPackage,
    policy: SignerPolicy,
) -> Result<(), std::io::Error> {
    // Stricter than the signers' checks, so what the coordinator accepts the
    // signers accept too, even a moment later.
    let enrollment_policy = Arc::new(EnrollmentPolicy {
        margin_secs: COORDINATOR_MARGIN_SECS,
        ..policy.enrollment_policy(group_pubkey(&pubkey_package))
    });
    let state = Arc::new(Mutex::new(CoordinatorState::new(threshold, pubkey_package)));
    let policy_lock = Arc::new(Mutex::new(()));

    loop {
        let (mut socket, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        let policy_lock = Arc::clone(&policy_lock);
        let enrollment_policy = Arc::clone(&enrollment_policy);

        tokio::spawn(async move {
            let first_msg: Result<CaWireMessage, _> = read_framed(&mut socket).await;
            match first_msg {
                Ok(CaWireMessage::Quorum(QuorumRpcMessage::PublishCommitments {
                    signer_id,
                    commitments,
                    ..
                })) => {
                    // Handle persistent Signer connection: split read/write halves so
                    // outbound writes never cancel an in-progress `read_framed` mid-frame.
                    let (mut read_half, mut write_half) = socket.into_split();
                    let (tx, mut rx) = mpsc::channel::<QuorumRpcMessage>(32);
                    let my_tx = tx.clone();
                    {
                        let mut s = state.lock().await;
                        s.signer_txs.insert(signer_id, tx);
                        s.roast.register_commitments(signer_id, commitments);
                    }

                    let mut writer_task = tokio::spawn(async move {
                        while let Some(out_msg) = rx.recv().await {
                            let wire_msg = CaWireMessage::Quorum(out_msg);
                            if write_framed_io(&mut write_half, &wire_msg).await.is_err() {
                                break;
                            }
                        }
                    });

                    loop {
                        tokio::select! {
                            // If writer_task exits (broken pipe), tear down the connection
                            // immediately (dropping read_half is cancel-safe).
                            _ = &mut writer_task => break,
                            in_msg = read_framed_io::<CaWireMessage, _>(&mut read_half) => {
                                match in_msg {
                                    Ok(CaWireMessage::Quorum(QuorumRpcMessage::SignCertResponse(
                                        payload,
                                    ))) => {
                                        let mut s = state.lock().await;
                                        let _ = s.roast.receive_share(
                                            payload.session_id,
                                            signer_id,
                                            payload.signature_share,
                                            payload.replenish_commitment,
                                        );
                                    }
                                    Ok(CaWireMessage::Quorum(QuorumRpcMessage::SignCertReject {
                                        session_id,
                                        reason,
                                        replenish_commitment,
                                        ..
                                    })) => {
                                        let mut s = state.lock().await;
                                        s.roast.receive_refusal(
                                            session_id,
                                            signer_id,
                                            reason,
                                            replenish_commitment.map(|b| *b),
                                        );
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }

                    writer_task.abort();
                    let mut s = state.lock().await;
                    if s.signer_txs
                        .get(&signer_id)
                        .is_some_and(|cur| cur.same_channel(&my_tx))
                    {
                        s.signer_txs.remove(&signer_id);
                        s.roast.signer_disconnected(signer_id);
                    }
                }
                Ok(CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge)) => {
                    // Handle client enrollment challenge request
                    let mut challenge_nonce = [0u8; 32];
                    rand::rngs::OsRng.fill_bytes(&mut challenge_nonce);
                    let expires_at_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        + 300;

                    let signed_policy =
                        ensure_signed_policy(&state, &policy_lock, enrollment_policy.max_ttl_secs)
                            .await;
                    let resp = CaWireMessage::ClientResp(ClientRpcResponse::Challenge {
                        challenge_nonce,
                        expires_at_unix,
                        max_ttl_secs: enrollment_policy.max_ttl_secs,
                        signed_policy,
                    });
                    if write_framed(&mut socket, &resp).await.is_err() {
                        return;
                    }

                    // Await enrollment submission
                    let submit_req: Result<CaWireMessage, _> = read_framed(&mut socket).await;
                    let payload = match submit_req {
                        Ok(CaWireMessage::ClientReq(ClientRpcRequest::SubmitEnrollment(p))) => *p,
                        _ => return,
                    };

                    if payload.challenge_nonce != challenge_nonce {
                        let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                            reason: "challenge nonce mismatch".into(),
                        });
                        let _ = write_framed(&mut socket, &rej).await;
                        return;
                    }

                    let request = EnrollmentRequest {
                        csr_tbs: &payload.csr_tbs,
                        credential: &payload.credential,
                        challenge_nonce: &challenge_nonce,
                        pop_signature: &payload.pop_signature,
                    };
                    if let Err(reason) = authorize(&enrollment_policy, &request, now_unix()) {
                        let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected { reason });
                        let _ = write_framed(&mut socket, &rej).await;
                        return;
                    }

                    let msg = payload.csr_tbs.to_canonical_bytes();

                    // Start ROAST signing round
                    let mut session_info = None;
                    let mut signers_to_dispatch = Vec::new();

                    for _ in 0..60 {
                        let mut s = state.lock().await;
                        s.roast.message = msg.clone();
                        if let Some((session_id, pkg, slot_map)) = s.roast.try_spawn_session() {
                            session_info = Some((session_id, pkg.clone()));
                            for (id, slot) in slot_map {
                                if let Some(tx) = s.signer_txs.get(&id) {
                                    let req = SignCertRequestPayload {
                                        session_id,
                                        slot_id: slot,
                                        signing_package: pkg.clone(),
                                        cert_tbs: payload.csr_tbs.clone(),
                                        credential: payload.credential.clone(),
                                        challenge_nonce,
                                        pop_signature: payload.pop_signature,
                                    };
                                    signers_to_dispatch.push((tx.clone(), req));
                                }
                            }
                            break;
                        }
                        drop(s);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }

                    if let Some((session_id, _)) = session_info {
                        for (tx, req) in signers_to_dispatch {
                            let _ = tx
                                .send(QuorumRpcMessage::SignCertRequest(Box::new(req)))
                                .await;
                        }

                        // Wait for ROAST completion (polling shares)
                        let mut final_sig = None;
                        let mut refusal = None;
                        for _ in 0..200 {
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                            let s = state.lock().await;
                            if let Some(session) = s.roast.active_sessions.get(&session_id) {
                                if let Some(reason) = &session.refusal {
                                    refusal = Some(reason.clone());
                                    break;
                                }
                                if session.collected_shares.len() >= s.threshold {
                                    if let Ok(sig) = frost::aggregate(
                                        &session.signing_package,
                                        &session.collected_shares,
                                        &s.pubkey_package,
                                    ) {
                                        final_sig = Some(sig);
                                        break;
                                    }
                                }
                            }
                        }

                        // The session is over either way; drop it so sessions
                        // do not pile up for the coordinator's lifetime.
                        state.lock().await.roast.end_session(session_id);

                        if let Some(reason) = refusal {
                            let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                                reason: format!("a signer refused: {reason}"),
                            });
                            let _ = write_framed(&mut socket, &rej).await;
                            return;
                        }

                        if let Some(sig) = final_sig {
                            let sig_bytes = sig.serialize().unwrap();
                            let mut sig_arr = [0u8; 64];
                            sig_arr.copy_from_slice(&sig_bytes);

                            let cert = Cert {
                                version: payload.csr_tbs.version,
                                member_pubkey: payload.csr_tbs.member_pubkey,
                                member_sign_pubkey: payload.csr_tbs.member_sign_pubkey,
                                network_id: payload.csr_tbs.network_id,
                                not_before: payload.csr_tbs.not_before,
                                not_after: payload.csr_tbs.not_after,
                                tags: payload.csr_tbs.tags.clone(),
                                ca_sig: sig_arr,
                            };

                            let mut cert_bytes = Vec::new();
                            cert.encode(&mut cert_bytes);

                            let root_vk = {
                                let s = state.lock().await;
                                let vk_b = s.pubkey_package.verifying_key().serialize().unwrap();
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&vk_b);
                                arr
                            };

                            let enrolled = CaWireMessage::ClientResp(ClientRpcResponse::Enrolled {
                                cert_bytes,
                                ca_public_key: root_vk,
                            });
                            let _ = write_framed(&mut socket, &enrolled).await;
                            return;
                        }
                    }

                    let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                        reason: "threshold signing quorum unreachable or stalled".into(),
                    });
                    let _ = write_framed(&mut socket, &rej).await;
                }
                _ => {}
            }
        });
    }
}

/// Runs a persistent Signer daemon connecting to the Coordinator.
pub async fn run_signer(
    coord_addr: SocketAddr,
    key_package: frost::keys::KeyPackage,
    pubkey_package: frost::keys::PublicKeyPackage,
    policy: SignerPolicy,
) -> Result<(), std::io::Error> {
    run_signer_until(
        coord_addr,
        key_package,
        pubkey_package,
        policy,
        stop_signal(),
    )
    .await
}

/// SIGTERM or SIGINT (#566). Caught, rather than left to kill the process,
/// so the signer returns and its nonce vault is dropped: zeroed, unlocked
/// and unmapped.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let term = match signal(SignalKind::terminate()) {
            Ok(term) => Some(term),
            Err(e) => {
                eprintln!("yip-ca: cannot catch SIGTERM ({e}); only SIGINT wipes the nonces");
                None
            }
        };
        let sigterm = async {
            match term {
                Some(mut term) => {
                    term.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = sigterm => {}
            () = ctrl_c_or_pending() => {}
        }
    }
    #[cfg(not(unix))]
    {
        ctrl_c_or_pending().await;
    }
}

/// Wait for SIGINT (Ctrl-C). If it cannot be caught, say so and wait
/// forever instead: failing to register a handler is not a request to
/// stop, so the signer keeps running.
async fn ctrl_c_or_pending() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        eprintln!("yip-ca: cannot catch SIGINT ({e}); it will not wipe the nonces");
        std::future::pending::<()>().await;
    }
}

/// [`run_signer`], stopping when `shutdown` completes. On return the
/// signer's state, nonce vault included, is dropped, which zeroes the
/// nonces still unspent.
pub async fn run_signer_until(
    coord_addr: SocketAddr,
    key_package: frost::keys::KeyPackage,
    pubkey_package: frost::keys::PublicKeyPackage,
    policy: SignerPolicy,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), std::io::Error> {
    // The vault comes first: a signer that cannot lock its nonce memory
    // (and was not told to go on without) refuses to start.
    let signer = Arc::new(
        SignerState::new(key_package, pubkey_package, policy).map_err(std::io::Error::other)?,
    );
    // Everything after it races `shutdown`, connecting and the first
    // publish included, so a stop at any point (even while a write is
    // blocked) returns here and drops the vault.
    let work = serve_signer(coord_addr, Arc::clone(&signer));
    tokio::select! {
        done = work => done,
        () = shutdown => {
            eprintln!("yip-ca: signer stopping; its unspent nonces are wiped");
            Ok(())
        }
    }
}

async fn serve_signer(coord_addr: SocketAddr, signer: Arc<SignerState>) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(coord_addr).await?;

    // Preprocess initial batch of 16 commitments
    let commitments = {
        let mut vault = signer.vault.lock().unwrap();
        vault
            .preprocess_batch(signer.key_package.signing_share(), 16)
            .map_err(std::io::Error::other)?
    };

    let pub_msg = CaWireMessage::Quorum(QuorumRpcMessage::PublishCommitments {
        signer_id: *signer.key_package.identifier(),
        boot_epoch_id: signer.vault.lock().unwrap().boot_epoch_id(),
        commitments,
    });
    write_framed(&mut stream, &pub_msg).await?;

    loop {
        let msg: CaWireMessage = match read_framed(&mut stream).await {
            Ok(m) => m,
            Err(_) => break,
        };

        match msg {
            CaWireMessage::Quorum(QuorumRpcMessage::SignCertRequest(req)) => {
                let resp = signer.handle_sign_request(&req);
                write_framed(&mut stream, &CaWireMessage::Quorum(resp)).await?;
            }
            CaWireMessage::Quorum(QuorumRpcMessage::SignPolicyRequest(req)) => {
                let resp = signer.handle_sign_policy_request(&req);
                write_framed(&mut stream, &CaWireMessage::Quorum(resp)).await?;
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_policy_freshness_boundaries() {
        let p = SignedPolicy {
            max_ttl_secs: 3_600,
            valid_until_unix: 10_000,
            signature: [0u8; 64],
        };
        assert!(cached_policy_is_fresh(
            &p,
            3_600,
            10_000 - POLICY_REFRESH_MARGIN_SECS - 1
        ));
        assert!(!cached_policy_is_fresh(
            &p,
            3_600,
            10_000 - POLICY_REFRESH_MARGIN_SECS
        ));
        assert!(!cached_policy_is_fresh(&p, 7_200, 1_000));
        assert!(cached_policy_is_usable(&p, 3_600, 9_999));
        assert!(!cached_policy_is_usable(&p, 3_600, 10_000));
        assert!(!cached_policy_is_usable(&p, 7_200, 1_000));
    }
}
