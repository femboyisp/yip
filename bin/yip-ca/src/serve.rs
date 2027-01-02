use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frost_ed25519 as frost;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::policy::{
    authorize, now_unix, policy_signing_bytes, EnrollmentPolicy, EnrollmentRequest,
    COORDINATOR_MARGIN_SECS, POLICY_LIFETIME_SECS, POLICY_REFRESH_MARGIN_SECS,
};
use crate::roast_coordinator::RoastCoordinator;
use crate::rpc::{
    CaWireMessage, ClientRpcRequest, ClientRpcResponse, NonceSlotId, QuorumRpcMessage,
    SignCertRequestPayload, SignPolicyRequestPayload, SignedPolicy,
};
use crate::signer_auth;
use crate::signer_daemon::{group_pubkey, SignerPolicy, SignerState};
use yip_membership::cert::Cert;

/// Largest frame accepted from a signer or the coordinator.
const MAX_FRAME_LEN: usize = 10 * 1024 * 1024;

/// Largest frame accepted from a connection that has proved nothing yet: room
/// for the biggest request `policy::check_size` allows (64 KiB of tags) with
/// an existing certificate as big.
const MAX_UNTRUSTED_FRAME_LEN: usize = 256 * 1024;

/// How long a connection that has proved nothing may take over one message.
const UNTRUSTED_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Short window for a connection admitted into the per-IP signer-reserved
/// overflow slots to send `SignerHello`; anything else (or silence) is closed
/// promptly so client floods cannot camp in the reserved band.
const SIGNER_HELLO_OVERFLOW_TIMEOUT: Duration = Duration::from_millis(500);

/// Connections open at once, authenticated signers not counted. Below the
/// usual limit of 1024 open files, so clients cannot use those up.
const MAX_UNTRUSTED_CONNS: usize = 512;

/// More connections open at once for signers only, when
/// [`MAX_UNTRUSTED_CONNS`] are: like the reserved ones of an IP group, for
/// those that say `SignerHello` within [`SIGNER_HELLO_OVERFLOW_TIMEOUT`] and
/// prove it within [`SIGNER_PROOF_OVERFLOW_TIMEOUT`].
const MAX_SIGNER_RESERVED: usize = 64;

/// How long a connection in a reserved place may take to prove it is a
/// signer: some round trips and a signature.
const SIGNER_PROOF_OVERFLOW_TIMEOUT: Duration = Duration::from_secs(3);

/// Unproven connections open at once from a single IP group (IPv4 `/32` or
/// IPv6 `/64`), so one host cannot exhaust [`MAX_UNTRUSTED_CONNS`] for
/// everyone else.
pub const MAX_UNTRUSTED_CONNS_PER_IP: usize = 16;

/// Additional per-IP-group slots reserved strictly for connections whose first
/// frame is `SignerHello`, preventing a client connection flood on a shared IP
/// (such as localhost or NAT) from starving a reconnecting signer.
pub const MAX_SIGNER_RESERVED_PER_IP: usize = 4;

/// Canonical per-source grouping key: IPv4 `/32` (with IPv4-mapped IPv6
/// canonicalized to IPv4) or IPv6 `/64` (low 64 bits zeroed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpGroup {
    V4(std::net::Ipv4Addr),
    V6([u8; 8]),
}

/// Map an `IpAddr` to its canonical [`IpGroup`].
pub fn ip_group(ip: IpAddr) -> IpGroup {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpGroup::V4(v4),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&octets[..8]);
            IpGroup::V6(prefix)
        }
    }
}

struct IpPermit {
    group: IpGroup,
    counts: Arc<std::sync::Mutex<HashMap<IpGroup, usize>>>,
}

impl IpPermit {
    /// Acquire a per-IP-group permit. Returns `Some((permit, signer_only))`,
    /// where `signer_only` is `true` when the general client cap
    /// (`MAX_UNTRUSTED_CONNS_PER_IP`) is full and the connection was admitted
    /// into the `MAX_SIGNER_RESERVED_PER_IP` overflow band.
    fn try_acquire(
        counts: &Arc<std::sync::Mutex<HashMap<IpGroup, usize>>>,
        ip: IpAddr,
    ) -> Option<(Self, bool)> {
        let group = ip_group(ip);
        let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.get(&group).copied().unwrap_or(0);
        if count >= MAX_UNTRUSTED_CONNS_PER_IP + MAX_SIGNER_RESERVED_PER_IP {
            return None;
        }
        let signer_only = count >= MAX_UNTRUSTED_CONNS_PER_IP;
        map.insert(group, count + 1);
        Some((
            Self {
                group,
                counts: Arc::clone(counts),
            },
            signer_only,
        ))
    }
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.group) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.group);
            }
        }
    }
}

/// The places for connections that have proved nothing yet.
struct Places {
    general: Arc<Semaphore>,
    signers: Arc<Semaphore>,
    per_ip: Arc<std::sync::Mutex<HashMap<IpGroup, usize>>>,
}

impl Places {
    fn new() -> Self {
        Self {
            general: Arc::new(Semaphore::new(MAX_UNTRUSTED_CONNS)),
            signers: Arc::new(Semaphore::new(MAX_SIGNER_RESERVED)),
            per_ip: Arc::default(),
        }
    }

    /// A place for a connection from `ip`, and whether it is one only a
    /// signer may use; `None` if there is none.
    fn take(&self, ip: IpAddr) -> Option<((OwnedSemaphorePermit, IpPermit), bool)> {
        let (ip_permit, over_ip_cap) = IpPermit::try_acquire(&self.per_ip, ip)?;
        if !over_ip_cap {
            if let Ok(permit) = Arc::clone(&self.general).try_acquire_owned() {
                return Some(((permit, ip_permit), false));
            }
        }
        let permit = Arc::clone(&self.signers).try_acquire_owned().ok()?;
        Some(((permit, ip_permit), true))
    }
}

/// Reads a length-prefixed postcard message from an async stream.
pub async fn read_framed<T: serde::de::DeserializeOwned>(
    stream: &mut TcpStream,
) -> Result<T, std::io::Error> {
    read_framed_io(stream).await
}

async fn read_framed_io<T: serde::de::DeserializeOwned, R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<T, std::io::Error> {
    decode_frame(&read_frame_bytes_io(stream, MAX_FRAME_LEN).await?)
}

fn decode_frame<T: serde::de::DeserializeOwned>(buf: &[u8]) -> Result<T, std::io::Error> {
    postcard::from_bytes(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Pre-#493 `SignCertRequestPayload` without the trailing `refresh_epoch`.
#[derive(serde::Deserialize)]
struct LegacySignCertRequestPayload {
    session_id: u128,
    slot_id: crate::rpc::NonceSlotId,
    signing_package: frost::SigningPackage,
    cert_tbs: crate::rpc::CertTbs,
    credential: crate::rpc::EnrollmentCredential,
    challenge_nonce: [u8; 32],
    #[serde(with = "crate::rpc::serde_bytes_64")]
    pop_signature: [u8; 64],
}

/// Pre-#493 `SignPolicyRequestPayload` without the trailing `refresh_epoch`.
#[derive(serde::Deserialize)]
struct LegacySignPolicyRequestPayload {
    session_id: u128,
    slot_id: crate::rpc::NonceSlotId,
    signing_package: frost::SigningPackage,
    max_ttl_secs: u64,
    valid_until_unix: u64,
}

/// Exact variant prefix of `QuorumRpcMessage` up through `SignPolicyRequest`,
/// allowing upgraded signers to accept frames from pre-#493 coordinators
/// (defaulting `refresh_epoch` to `0`). `postcard` is non-self-describing and
/// ignores `#[serde(default)]`.
#[derive(serde::Deserialize)]
enum LegacyQuorumRpcMessage {
    PublishCommitments {
        #[expect(dead_code)]
        signer_id: frost::Identifier,
        #[expect(dead_code)]
        boot_epoch_id: u128,
        #[expect(dead_code)]
        commitments: Vec<(crate::rpc::NonceSlotId, frost::round1::SigningCommitments)>,
        #[expect(dead_code)]
        #[serde(with = "crate::rpc::serde_bytes_64")]
        proof: [u8; 64],
    },
    SignCertRequest(Box<LegacySignCertRequestPayload>),
    #[expect(dead_code)]
    SignCertResponse(Box<crate::rpc::SignCertResponsePayload>),
    #[expect(dead_code)]
    SignCertReject {
        session_id: u128,
        signer_id: frost::Identifier,
        reason: String,
        replenish_commitment:
            Option<Box<(crate::rpc::NonceSlotId, frost::round1::SigningCommitments)>>,
    },
    SignPolicyRequest(Box<LegacySignPolicyRequestPayload>),
}

#[derive(serde::Deserialize)]
enum LegacySignerWire {
    Quorum(LegacyQuorumRpcMessage),
}

fn decode_signer_frame(buf: &[u8]) -> Result<CaWireMessage, std::io::Error> {
    match postcard::from_bytes::<CaWireMessage>(buf) {
        Ok(msg) => Ok(msg),
        Err(orig_err) => {
            if let Ok((LegacySignerWire::Quorum(legacy), [])) =
                postcard::take_from_bytes::<LegacySignerWire>(buf)
            {
                match legacy {
                    LegacyQuorumRpcMessage::SignCertRequest(p) => {
                        return Ok(CaWireMessage::Quorum(QuorumRpcMessage::SignCertRequest(
                            Box::new(SignCertRequestPayload {
                                session_id: p.session_id,
                                slot_id: p.slot_id,
                                signing_package: p.signing_package,
                                cert_tbs: p.cert_tbs,
                                credential: p.credential,
                                challenge_nonce: p.challenge_nonce,
                                pop_signature: p.pop_signature,
                                refresh_epoch: 0,
                            }),
                        )));
                    }
                    LegacyQuorumRpcMessage::SignPolicyRequest(p) => {
                        return Ok(CaWireMessage::Quorum(QuorumRpcMessage::SignPolicyRequest(
                            Box::new(SignPolicyRequestPayload {
                                session_id: p.session_id,
                                slot_id: p.slot_id,
                                signing_package: p.signing_package,
                                max_ttl_secs: p.max_ttl_secs,
                                valid_until_unix: p.valid_until_unix,
                                refresh_epoch: 0,
                            }),
                        )));
                    }
                    _ => {}
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                orig_err.to_string(),
            ))
        }
    }
}

/// Reads one message from a connection that has proved nothing: a small
/// frame, within `timeout`.
async fn read_untrusted_with_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<CaWireMessage, std::io::Error> {
    let read = read_frame_bytes_io(stream, MAX_UNTRUSTED_FRAME_LEN);
    decode_frame(&tokio::time::timeout(timeout, read).await??)
}

/// Reads one message from a connection that has proved nothing: a small
/// frame, within [`UNTRUSTED_IO_TIMEOUT`].
async fn read_untrusted(stream: &mut TcpStream) -> Result<CaWireMessage, std::io::Error> {
    read_untrusted_with_timeout(stream, UNTRUSTED_IO_TIMEOUT).await
}

/// Writes one message to a connection that has proved nothing, within
/// [`UNTRUSTED_IO_TIMEOUT`].
async fn write_untrusted<T: serde::Serialize>(
    stream: &mut TcpStream,
    msg: &T,
) -> Result<(), std::io::Error> {
    tokio::time::timeout(UNTRUSTED_IO_TIMEOUT, write_framed(stream, msg)).await??;
    Ok(())
}

/// Reads one length-prefixed frame without decoding it.
pub async fn read_frame_bytes(stream: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    read_frame_bytes_io(stream, MAX_FRAME_LEN).await
}

async fn read_frame_bytes_io<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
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
                        refresh_epoch: s.roast.refresh_epoch,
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

/// Challenges a connection that says it is a signer. Returns the signer it
/// proved to be and its commitments; a wrong proof is answered with the reason.
async fn authenticate_signer(
    socket: &mut TcpStream,
    group: &frost::keys::PublicKeyPackage,
    proof_timeout: Duration,
) -> Option<(
    frost::Identifier,
    Vec<(NonceSlotId, frost::round1::SigningCommitments)>,
)> {
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let challenge = CaWireMessage::Quorum(QuorumRpcMessage::SignerChallenge { nonce });
    write_untrusted(socket, &challenge).await.ok()?;
    let Ok(CaWireMessage::Quorum(QuorumRpcMessage::PublishCommitments {
        signer_id,
        boot_epoch_id,
        commitments,
        proof,
    })) = read_untrusted_with_timeout(socket, proof_timeout).await
    else {
        return None;
    };
    match signer_auth::verify(
        group,
        &nonce,
        &signer_id,
        boot_epoch_id,
        &commitments,
        &proof,
    ) {
        Ok(()) => Some((signer_id, commitments)),
        Err(reason) => {
            let refused = CaWireMessage::Quorum(QuorumRpcMessage::SignerRefused { reason });
            let _ = write_untrusted(socket, &refused).await;
            None
        }
    }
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
    let group = Arc::new(pubkey_package.clone());
    let state = Arc::new(Mutex::new(CoordinatorState::new(threshold, pubkey_package)));
    let policy_lock = Arc::new(Mutex::new(()));

    let places = Places::new();

    loop {
        let (mut socket, peer_addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Out of file descriptors, or a client that already left:
                // neither may stop the CA.
                eprintln!("coordinator: accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // Full: close the new connection instead of queueing it.
        let Some((permit, signer_only)) = places.take(peer_addr.ip()) else {
            continue;
        };
        let group = Arc::clone(&group);
        let state = Arc::clone(&state);
        let policy_lock = Arc::clone(&policy_lock);
        let enrollment_policy = Arc::clone(&enrollment_policy);

        tokio::spawn(async move {
            let permit = permit;
            let (first_timeout, proof_timeout) = if signer_only {
                (SIGNER_HELLO_OVERFLOW_TIMEOUT, SIGNER_PROOF_OVERFLOW_TIMEOUT)
            } else {
                (UNTRUSTED_IO_TIMEOUT, UNTRUSTED_IO_TIMEOUT)
            };
            match read_untrusted_with_timeout(&mut socket, first_timeout).await {
                Ok(CaWireMessage::Quorum(QuorumRpcMessage::SignerHello)) => {
                    let Some((signer_id, commitments)) =
                        authenticate_signer(&mut socket, &group, proof_timeout).await
                    else {
                        return;
                    };
                    // Only strangers count against the connection limits.
                    drop(permit);
                    // Handle persistent Signer connection: split read/write halves so
                    // outbound writes never cancel an in-progress `read_framed` mid-frame.
                    let (mut read_half, mut write_half) = socket.into_split();
                    let (tx, mut rx) = mpsc::channel::<QuorumRpcMessage>(32);
                    let my_tx = tx.clone();
                    {
                        let mut s = state.lock().await;
                        // A signer that reconnects before its old connection
                        // is seen to close: its old nonces are gone.
                        s.roast.signer_disconnected(signer_id);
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
                Ok(CaWireMessage::ClientReq(ClientRpcRequest::GetChallenge)) if !signer_only => {
                    // Handle client enrollment challenge request
                    let mut challenge_nonce = [0u8; 32];
                    rand::rngs::OsRng.fill_bytes(&mut challenge_nonce);
                    let expires_at_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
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
                    if write_untrusted(&mut socket, &resp).await.is_err() {
                        return;
                    }

                    // Await enrollment submission
                    let payload = match read_untrusted(&mut socket).await {
                        Ok(CaWireMessage::ClientReq(ClientRpcRequest::SubmitEnrollment(p))) => *p,
                        _ => return,
                    };

                    if payload.challenge_nonce != challenge_nonce {
                        let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                            reason: "challenge nonce mismatch".into(),
                        });
                        let _ = write_untrusted(&mut socket, &rej).await;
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
                        let _ = write_untrusted(&mut socket, &rej).await;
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
                                        refresh_epoch: s.roast.refresh_epoch,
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
                            let _ = write_untrusted(&mut socket, &rej).await;
                            return;
                        }

                        if let Some(sig) = final_sig {
                            let Ok(sig_bytes) = sig.serialize() else {
                                let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                                    reason: "failed to serialize threshold signature".into(),
                                });
                                let _ = write_untrusted(&mut socket, &rej).await;
                                return;
                            };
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
                                let Ok(vk_b) = s.pubkey_package.verifying_key().serialize() else {
                                    let rej =
                                        CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                                            reason: "failed to serialize CA verifying key".into(),
                                        });
                                    let _ = write_untrusted(&mut socket, &rej).await;
                                    return;
                                };
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&vk_b);
                                arr
                            };

                            let enrolled = CaWireMessage::ClientResp(ClientRpcResponse::Enrolled {
                                cert_bytes,
                                ca_public_key: root_vk,
                            });
                            let _ = write_untrusted(&mut socket, &enrolled).await;
                            return;
                        }
                    }

                    let rej = CaWireMessage::ClientResp(ClientRpcResponse::Rejected {
                        reason: "threshold signing quorum unreachable or stalled".into(),
                    });
                    let _ = write_untrusted(&mut socket, &rej).await;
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

    let hello = CaWireMessage::Quorum(QuorumRpcMessage::SignerHello);
    write_untrusted(&mut stream, &hello).await?;
    let nonce = match read_untrusted(&mut stream).await? {
        CaWireMessage::Quorum(QuorumRpcMessage::SignerChallenge { nonce }) => nonce,
        _ => return Err(std::io::Error::other("coordinator sent no challenge")),
    };

    // Preprocess initial batch of 16 commitments
    let (boot_epoch_id, commitments) = {
        let mut vault = signer
            .vault
            .lock()
            .map_err(|_| std::io::Error::other("nonce vault mutex poisoned"))?;
        let batch = vault
            .preprocess_batch(signer.key_package.signing_share(), 16)
            .map_err(std::io::Error::other)?;
        (vault.boot_epoch_id(), batch)
    };
    let proof = signer_auth::prove(
        &signer.key_package,
        &signer.pubkey_package,
        &nonce,
        boot_epoch_id,
        &commitments,
    )
    .map_err(std::io::Error::other)?;

    let pub_msg = CaWireMessage::Quorum(QuorumRpcMessage::PublishCommitments {
        signer_id: *signer.key_package.identifier(),
        boot_epoch_id,
        commitments,
        proof,
    });
    write_untrusted(&mut stream, &pub_msg).await?;

    loop {
        let msg: CaWireMessage = match read_frame_bytes_io(&mut stream, MAX_FRAME_LEN).await {
            Ok(bytes) => match decode_signer_frame(&bytes) {
                Ok(m) => m,
                Err(_) => break,
            },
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
            CaWireMessage::Quorum(QuorumRpcMessage::SignerRefused { reason }) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("coordinator refused this signer: {reason}"),
                ));
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clients from many addresses can fill the general places; a signer
    /// still finds one.
    #[test]
    fn a_full_coordinator_keeps_places_for_signers() {
        let places = Places::new();
        let host = |n: usize| {
            IpAddr::from(std::net::Ipv4Addr::from(
                0x0a00_0000 + u32::try_from(n).unwrap(),
            ))
        };
        let mut held: Vec<_> = (0..MAX_UNTRUSTED_CONNS)
            .map(|n| places.take(host(n)).unwrap())
            .collect();
        assert!(held.iter().all(|(_, signer_only)| !signer_only));
        for n in 0..MAX_SIGNER_RESERVED {
            let place = places.take(host(1000 + n)).unwrap();
            assert!(place.1, "only for a signer");
            held.push(place);
        }
        assert!(places.take(host(5000)).is_none());
        drop(held.swap_remove(0));
        assert!(!places.take(host(5000)).unwrap().1, "a place is free again");
    }

    #[test]
    fn decode_signer_frame_accepts_current_and_legacy_postcard_requests() {
        #[derive(serde::Serialize)]
        struct OldCertReq {
            session_id: u128,
            slot_id: crate::rpc::NonceSlotId,
            signing_package: frost::SigningPackage,
            cert_tbs: crate::rpc::CertTbs,
            credential: crate::rpc::EnrollmentCredential,
            challenge_nonce: [u8; 32],
            #[serde(with = "crate::rpc::serde_bytes_64")]
            pop_signature: [u8; 64],
        }
        #[derive(serde::Serialize)]
        struct OldPolicyReq {
            session_id: u128,
            slot_id: crate::rpc::NonceSlotId,
            signing_package: frost::SigningPackage,
            max_ttl_secs: u64,
            valid_until_unix: u64,
        }
        #[derive(serde::Serialize)]
        enum OldQuorum {
            #[expect(dead_code)]
            PublishCommitments,
            SignCertRequest(Box<OldCertReq>),
            #[expect(dead_code)]
            SignCertResponse,
            #[expect(dead_code)]
            SignCertReject,
            SignPolicyRequest(Box<OldPolicyReq>),
        }
        #[derive(serde::Serialize)]
        enum OldWire {
            Quorum(OldQuorum),
        }

        let slot_id = crate::rpc::NonceSlotId {
            boot_epoch_id: 7,
            sequence_idx: 2,
        };
        let pkg = frost::SigningPackage::new(std::collections::BTreeMap::new(), b"msg");
        let tbs = crate::rpc::CertTbs {
            version: 1,
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            network_id: [3; 16],
            not_before: 10,
            not_after: 20,
            tags: Vec::new(),
        };
        let cred =
            crate::rpc::EnrollmentCredential::BootstrapToken(crate::policy::BootstrapToken {
                token_id: [4; 16],
                network_id: [3; 16],
                node_id: [1; 32],
                node_sign_pubkey: [2; 32],
                node_ipv4: None,
                issued_at_unix: 10,
                not_after_unix: 20,
                admin_signature: [0; 64],
            });

        // Current SignCertRequest preserves refresh_epoch.
        let cur_cert = CaWireMessage::Quorum(QuorumRpcMessage::SignCertRequest(Box::new(
            SignCertRequestPayload {
                session_id: 1,
                slot_id,
                signing_package: pkg.clone(),
                cert_tbs: tbs.clone(),
                credential: cred.clone(),
                challenge_nonce: [5; 32],
                pop_signature: [6; 64],
                refresh_epoch: 3,
            },
        )));
        let cur_cert_bytes = postcard::to_allocvec(&cur_cert).unwrap();
        match decode_signer_frame(&cur_cert_bytes).unwrap() {
            CaWireMessage::Quorum(QuorumRpcMessage::SignCertRequest(p)) => {
                assert_eq!(p.refresh_epoch, 3);
                assert_eq!(p.session_id, 1);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Legacy SignCertRequest decodes with refresh_epoch == 0.
        let old_cert_bytes = postcard::to_allocvec(&OldWire::Quorum(OldQuorum::SignCertRequest(
            Box::new(OldCertReq {
                session_id: 11,
                slot_id,
                signing_package: pkg.clone(),
                cert_tbs: tbs,
                credential: cred,
                challenge_nonce: [5; 32],
                pop_signature: [6; 64],
            }),
        )))
        .unwrap();
        match decode_signer_frame(&old_cert_bytes).unwrap() {
            CaWireMessage::Quorum(QuorumRpcMessage::SignCertRequest(p)) => {
                assert_eq!(p.refresh_epoch, 0);
                assert_eq!(p.session_id, 11);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Trailing garbage bytes after a legacy frame are rejected.
        let mut trailing = old_cert_bytes;
        trailing.push(0xaa);
        assert!(decode_signer_frame(&trailing).is_err());

        // Current SignPolicyRequest preserves refresh_epoch.
        let cur_pol = CaWireMessage::Quorum(QuorumRpcMessage::SignPolicyRequest(Box::new(
            SignPolicyRequestPayload {
                session_id: 2,
                slot_id,
                signing_package: pkg.clone(),
                max_ttl_secs: 600,
                valid_until_unix: 900,
                refresh_epoch: 4,
            },
        )));
        let cur_pol_bytes = postcard::to_allocvec(&cur_pol).unwrap();
        match decode_signer_frame(&cur_pol_bytes).unwrap() {
            CaWireMessage::Quorum(QuorumRpcMessage::SignPolicyRequest(p)) => {
                assert_eq!(p.refresh_epoch, 4);
                assert_eq!(p.session_id, 2);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Legacy SignPolicyRequest decodes with refresh_epoch == 0.
        let old_pol_bytes = postcard::to_allocvec(&OldWire::Quorum(OldQuorum::SignPolicyRequest(
            Box::new(OldPolicyReq {
                session_id: 12,
                slot_id,
                signing_package: pkg,
                max_ttl_secs: 600,
                valid_until_unix: 900,
            }),
        )))
        .unwrap();
        match decode_signer_frame(&old_pol_bytes).unwrap() {
            CaWireMessage::Quorum(QuorumRpcMessage::SignPolicyRequest(p)) => {
                assert_eq!(p.refresh_epoch, 0);
                assert_eq!(p.session_id, 12);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_closed_connection_gives_back_only_its_own_place() {
        let counts = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let held = || counts.lock().unwrap().get(&ip_group(ip)).copied();
        let (first, _) = IpPermit::try_acquire(&counts, ip).unwrap();
        let (second, _) = IpPermit::try_acquire(&counts, ip).unwrap();
        assert_eq!(held(), Some(2));
        drop(first);
        assert_eq!(held(), Some(1));
        drop(second);
        assert_eq!(held(), None);
    }

    #[tokio::test]
    async fn a_frame_may_be_exactly_as_long_as_allowed() {
        assert_eq!(MAX_FRAME_LEN, 10_485_760);
        for (len, fits) in [(8u8, true), (9, false)] {
            let mut wire = vec![0, 0, 0, len];
            wire.extend(vec![7; usize::from(len)]);
            let got = read_frame_bytes_io(&mut wire.as_slice(), 8).await;
            assert_eq!(got.is_ok(), fits, "{len}");
        }
    }

    #[test]
    fn ipv6_slash64_shares_per_ip_untrusted_cap() {
        // IPv4-mapped IPv6 canonicalizes to the same group as IPv4.
        assert_eq!(
            ip_group("::ffff:192.0.2.1".parse().unwrap()),
            ip_group("192.0.2.1".parse().unwrap())
        );

        let counts = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut permits = Vec::new();
        for i in 1u16..=(MAX_UNTRUSTED_CONNS_PER_IP as u16) {
            let ip: IpAddr = format!("2001:db8:1:2::{i:x}").parse().unwrap();
            let (p, signer_only) = IpPermit::try_acquire(&counts, ip)
                .expect("distinct hosts within /64 share cap up to MAX_UNTRUSTED_CONNS_PER_IP");
            assert!(
                !signer_only,
                "first {MAX_UNTRUSTED_CONNS_PER_IP} slots are general"
            );
            permits.push(p);
        }
        // Next MAX_SIGNER_RESERVED_PER_IP addresses in the same /64 are signer-only.
        for i in 0..MAX_SIGNER_RESERVED_PER_IP {
            let ip: IpAddr = format!("2001:db8:1:2::ff0{i:x}").parse().unwrap();
            let (p, signer_only) =
                IpPermit::try_acquire(&counts, ip).expect("reserved signer slots available in /64");
            assert!(signer_only, "overflow slots must be signer-only");
            permits.push(p);
        }
        // Once general + signer-reserved slots are exhausted, another host in the same /64 is refused.
        let extra: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        assert!(
            IpPermit::try_acquire(&counts, extra).is_none(),
            "address in same IPv6 /64 must share the per-IP cap"
        );
        // A different /64 is unaffected.
        let other_net: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let (_p, signer_only) = IpPermit::try_acquire(&counts, other_net)
            .expect("different IPv6 /64 must have its own cap");
        assert!(!signer_only);
        drop(permits);
    }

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
