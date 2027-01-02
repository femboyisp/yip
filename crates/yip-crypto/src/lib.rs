//! Post-quantum hybrid Noise handshake and AEAD session crypto for the yip data plane.
//!
//! Establishing a [`Session`] requires completing a PQNoise handshake ([`InitiatorHandshake`]
//! or [`ResponderHandshake`]); the session then seals/opens inner frames with explicit per-frame
//! nonces and a sliding anti-replay window. Directional [`SessionPair`] engines handle zero-copy
//! in-place payload AEAD and 120s epoch rekeying using BLAKE3 in keyed mode.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod cookie;
pub mod handshake;
pub mod replay_math;
pub mod session;
pub mod symmetric;

pub use handshake::{
    InitiatorHandshake, PqKemAlgorithm, ResponderHandshake, FLIGHT_1_BASE_LEN, FLIGHT_2_BASE_LEN,
    MLKEM1024_CIPHERTEXT_LEN, MLKEM1024_DECAPS_KEY_LEN, MLKEM1024_ENCAPS_KEY_LEN,
    MLKEM1024_FLIGHT_1_BASE_LEN, MLKEM512_CIPHERTEXT_LEN, MLKEM512_DECAPS_KEY_LEN,
    MLKEM512_ENCAPS_KEY_LEN, MLKEM512_FLIGHT_1_BASE_LEN, MLKEM768_CIPHERTEXT_LEN,
    MLKEM768_DECAPS_KEY_LEN, MLKEM768_ENCAPS_KEY_LEN, MLKEM768_FLIGHT_1_BASE_LEN, POLY1305_TAG_LEN,
    PROTOCOL_NAME, PROTOCOL_NAME_MLKEM1024, PROTOCOL_NAME_MLKEM512, PROTOCOL_NAME_MLKEM768,
    X25519_PUBLIC_KEY_LEN,
};
pub use session::{
    noise_nonce, rekey_control_key, rekey_control_key_mixed, rekey_transport_key,
    split_wire_counter, ChaCha20Poly1305Cipher, ReplayProfile, ReplayWindow, Sealed, Session,
    SessionPair, SharedReplay, PHASE_BIT, REPLAY_WINDOW_BITS, REPLAY_WINDOW_BITS_HIGH_THROUGHPUT,
    REPLAY_WINDOW_BITS_STANDARD, REPLAY_WORDS, REPLAY_WORDS_HIGH_THROUGHPUT, REPLAY_WORDS_STANDARD,
};
pub use symmetric::SymmetricState;

#[expect(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    array::Array,
    kem::{Decapsulate, Kem, KeyExport},
    ml_kem_1024::{self, MlKem1024},
    ml_kem_512::{self, MlKem512},
    ml_kem_768::{self, MlKem768},
};
use zeroize::{Zeroize, Zeroizing};

/// An X25519 static keypair (32-byte private and public halves).
#[derive(Debug, Clone)]
pub struct Keypair {
    /// X25519 private key.
    pub private: [u8; 32],
    /// X25519 public key.
    pub public: [u8; 32],
}

#[cfg(any(test, feature = "testutil"))]
static TEST_PEER_KEY_REGISTRY: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 32]>>,
> = std::sync::OnceLock::new();

#[cfg(any(test, feature = "testutil"))]
#[doc(hidden)]
pub fn register_test_peer_key(pubkey: [u8; 32], privkey: [u8; 32]) {
    if let Ok(mut reg) = TEST_PEER_KEY_REGISTRY
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
    {
        reg.insert(pubkey, privkey);
    }
}

#[cfg(any(test, feature = "testutil"))]
#[doc(hidden)]
pub fn lookup_test_peer_key(pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    TEST_PEER_KEY_REGISTRY
        .get()?
        .lock()
        .ok()?
        .get(pubkey)
        .copied()
}

/// Generate a fresh X25519 static keypair.
pub fn generate_keypair() -> Keypair {
    let rng = ring::rand::SystemRandom::new();
    let mut private = [0u8; 32];
    #[expect(clippy::expect_used, reason = "OS CSPRNG failure is unrecoverable")]
    ring::rand::SecureRandom::fill(&rng, &mut private).expect("keypair generation");
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
    #[cfg(any(test, feature = "testutil"))]
    register_test_peer_key(public, private);
    Keypair { private, public }
}

/// Default ML-KEM-768 encapsulation key length in bytes (FIPS 203).
pub const PQ_ENCAPS_KEY_LEN: usize = MLKEM768_ENCAPS_KEY_LEN;

/// Default ML-KEM-768 ciphertext length in bytes (FIPS 203).
pub const PQ_CIPHERTEXT_LEN: usize = MLKEM768_CIPHERTEXT_LEN;

/// ML-KEM shared secret length in bytes (FIPS 203).
pub const PQ_SHARED_SECRET_LEN: usize = 32;

/// Default ML-KEM-768 decapsulation key length in bytes (FIPS 203).
pub const PQ_DECAPS_KEY_LEN: usize = MLKEM768_DECAPS_KEY_LEN;

/// A post-quantum public encapsulation key (ML-KEM-512, ML-KEM-768, or ML-KEM-1024).
#[derive(Clone, PartialEq, Eq)]
pub struct PqEncapsKey(pub Vec<u8>);

impl PqEncapsKey {
    /// Create encapsulation key from raw bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Detect or validate the ML-KEM parameter set from the key length.
    pub fn algorithm(&self) -> Result<PqKemAlgorithm, CryptoError> {
        match self.0.len() {
            MLKEM512_ENCAPS_KEY_LEN => Ok(PqKemAlgorithm::MlKem512),
            MLKEM768_ENCAPS_KEY_LEN => Ok(PqKemAlgorithm::MlKem768),
            MLKEM1024_ENCAPS_KEY_LEN => Ok(PqKemAlgorithm::MlKem1024),
            _ => Err(CryptoError::InvalidKey),
        }
    }

    /// Access raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for PqEncapsKey {
    fn from(arr: [u8; N]) -> Self {
        Self(arr.to_vec())
    }
}

impl From<&[u8]> for PqEncapsKey {
    fn from(slice: &[u8]) -> Self {
        Self(slice.to_vec())
    }
}

impl std::ops::Deref for PqEncapsKey {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PqEncapsKey {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::fmt::Debug for PqEncapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PqEncapsKey({} bytes, {:?})",
            self.0.len(),
            self.algorithm().ok()
        )
    }
}

/// Inner variants of decapsulation keys wrapped in zeroizing memory.
pub(crate) enum PqDecapsKeyInner {
    MlKem512(ml_kem_512::DecapsulationKey),
    MlKem768(ml_kem_768::DecapsulationKey),
    MlKem1024(ml_kem_1024::DecapsulationKey),
}

/// A private decapsulation key wrapped in zeroizing memory.
pub struct PqDecapsKey(pub(crate) Option<Box<PqDecapsKeyInner>>);

impl Drop for PqDecapsKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl zeroize::Zeroize for PqDecapsKey {
    fn zeroize(&mut self) {
        if let Some(inner) = self.0.take() {
            drop(inner);
        }
    }
}

impl zeroize::ZeroizeOnDrop for PqDecapsKey {}

impl PqDecapsKey {
    /// Return the algorithm associated with this decapsulation key.
    pub fn algorithm(&self) -> Result<PqKemAlgorithm, CryptoError> {
        match self.0.as_deref() {
            Some(PqDecapsKeyInner::MlKem512(_)) => Ok(PqKemAlgorithm::MlKem512),
            Some(PqDecapsKeyInner::MlKem768(_)) => Ok(PqKemAlgorithm::MlKem768),
            Some(PqDecapsKeyInner::MlKem1024(_)) => Ok(PqKemAlgorithm::MlKem1024),
            None => Err(CryptoError::Handshake),
        }
    }

    /// Export expanded decapsulation key bytes.
    #[expect(
        deprecated,
        clippy::expect_used,
        reason = "PqDecapsKey is always Some until Drop"
    )]
    pub fn to_bytes(&self) -> Vec<u8> {
        use ml_kem::ExpandedKeyEncoding;
        match self.0.as_deref().expect("PqDecapsKey uninitialized") {
            PqDecapsKeyInner::MlKem512(dk) => dk.to_expanded_bytes().as_slice().to_vec(),
            PqDecapsKeyInner::MlKem768(dk) => dk.to_expanded_bytes().as_slice().to_vec(),
            PqDecapsKeyInner::MlKem1024(dk) => dk.to_expanded_bytes().as_slice().to_vec(),
        }
    }

    /// Import an expanded ML-KEM decapsulation key from bytes.
    #[expect(deprecated)]
    pub fn from_bytes(algo: PqKemAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        use ml_kem::ExpandedKeyEncoding;
        match algo {
            PqKemAlgorithm::MlKem512 => {
                if bytes.len() != MLKEM512_DECAPS_KEY_LEN {
                    return Err(CryptoError::Handshake);
                }
                let mut arr = [0u8; MLKEM512_DECAPS_KEY_LEN];
                arr.copy_from_slice(bytes);
                let arr = ml_kem::array::Array::from(arr);
                let dk = ml_kem_512::DecapsulationKey::from_expanded_bytes(&arr)
                    .map_err(|_| CryptoError::Handshake)?;
                Ok(Self(Some(Box::new(PqDecapsKeyInner::MlKem512(dk)))))
            }
            PqKemAlgorithm::MlKem768 => {
                if bytes.len() != MLKEM768_DECAPS_KEY_LEN {
                    return Err(CryptoError::Handshake);
                }
                let mut arr = [0u8; MLKEM768_DECAPS_KEY_LEN];
                arr.copy_from_slice(bytes);
                let arr = ml_kem::array::Array::from(arr);
                let dk = ml_kem_768::DecapsulationKey::from_expanded_bytes(&arr)
                    .map_err(|_| CryptoError::Handshake)?;
                Ok(Self(Some(Box::new(PqDecapsKeyInner::MlKem768(dk)))))
            }
            PqKemAlgorithm::MlKem1024 => {
                if bytes.len() != MLKEM1024_DECAPS_KEY_LEN {
                    return Err(CryptoError::Handshake);
                }
                let mut arr = [0u8; MLKEM1024_DECAPS_KEY_LEN];
                arr.copy_from_slice(bytes);
                let arr = ml_kem::array::Array::from(arr);
                let dk = ml_kem_1024::DecapsulationKey::from_expanded_bytes(&arr)
                    .map_err(|_| CryptoError::Handshake)?;
                Ok(Self(Some(Box::new(PqDecapsKeyInner::MlKem1024(dk)))))
            }
        }
    }
}

impl std::fmt::Debug for PqDecapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqDecapsKey([REDACTED])")
    }
}

/// An ML-KEM encapsulated ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct PqCiphertext(pub Vec<u8>);

impl PqCiphertext {
    /// Create ciphertext from raw bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Detect or validate the ML-KEM parameter set from ciphertext length.
    pub fn algorithm(&self) -> Result<PqKemAlgorithm, CryptoError> {
        match self.0.len() {
            MLKEM512_CIPHERTEXT_LEN => Ok(PqKemAlgorithm::MlKem512),
            MLKEM768_CIPHERTEXT_LEN => Ok(PqKemAlgorithm::MlKem768),
            MLKEM1024_CIPHERTEXT_LEN => Ok(PqKemAlgorithm::MlKem1024),
            _ => Err(CryptoError::Handshake),
        }
    }

    /// Access raw ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for PqCiphertext {
    fn from(arr: [u8; N]) -> Self {
        Self(arr.to_vec())
    }
}

impl From<&[u8]> for PqCiphertext {
    fn from(slice: &[u8]) -> Self {
        Self(slice.to_vec())
    }
}

impl std::ops::Deref for PqCiphertext {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PqCiphertext {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::fmt::Debug for PqCiphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PqCiphertext({} bytes, {:?})",
            self.0.len(),
            self.algorithm().ok()
        )
    }
}

/// Generate a fresh default ML-KEM-768 keypair.
pub fn generate_pq_keypair() -> (PqEncapsKey, PqDecapsKey) {
    generate_pq_keypair_for_algo(PqKemAlgorithm::MlKem768)
}

/// Generate a fresh ML-KEM keypair for a specific algorithm.
pub fn generate_pq_keypair_for_algo(algo: PqKemAlgorithm) -> (PqEncapsKey, PqDecapsKey) {
    match algo {
        PqKemAlgorithm::MlKem512 => {
            let (dk, ek) = MlKem512::generate_keypair();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem512(dk)))),
            )
        }
        PqKemAlgorithm::MlKem768 => {
            let (dk, ek) = MlKem768::generate_keypair();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem768(dk)))),
            )
        }
        PqKemAlgorithm::MlKem1024 => {
            let (dk, ek) = MlKem1024::generate_keypair();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem1024(dk)))),
            )
        }
    }
}

/// Generate a fresh, independent 64-byte ML-KEM static seed from the OS CSPRNG.
///
/// The seed is independent of the X25519 static private key, unlike [`derive_pq_keypair`].
pub fn generate_pq_seed() -> Zeroizing<[u8; 64]> {
    let rng = ring::rand::SystemRandom::new();
    let mut seed = Zeroizing::new([0u8; 64]);
    #[expect(clippy::expect_used, reason = "OS CSPRNG failure is unrecoverable")]
    ring::rand::SecureRandom::fill(&rng, seed.as_mut()).expect("pq seed generation");
    seed
}

/// Context string for legacy derivation of a node's post-quantum static KEM keypair from its
/// X25519 private key.
pub const PQ_KEM_STATIC_KEY_CONTEXT_V2: &str = "yip-v2-static-mlkem-seed";

/// Legacy fallback: derive a static post-quantum ML-KEM keypair from the node's X25519 static
/// private key.
///
/// Retained for backward compatibility with legacy 0.2.x configurations that do not specify an
/// independent `local_pq_seed`: the ML-KEM seed is derived from the X25519 static private key.
///
/// Prefer [`generate_pq_seed`] + [`generate_pq_keypair_from_seed_for_algo`] and
/// [`Handshake::responder_with_kem_and_seed`].
pub fn derive_pq_keypair(
    local_private: &[u8; 32],
    algo: PqKemAlgorithm,
) -> (PqEncapsKey, PqDecapsKey) {
    let mut hasher = blake3::Hasher::new_derive_key(PQ_KEM_STATIC_KEY_CONTEXT_V2);
    hasher.update(local_private);
    hasher.update(algo.as_str().as_bytes());
    let mut seed_bytes = [0u8; 64];
    hasher.finalize_xof().fill(&mut seed_bytes);
    let (ek, dk) = generate_pq_keypair_from_seed_for_algo(algo, &seed_bytes);
    seed_bytes.zeroize();
    (ek, dk)
}

/// Generate default ML-KEM-768 keypair from a 64-byte seed.
pub fn generate_pq_keypair_from_seed(seed: &[u8; 64]) -> (PqEncapsKey, PqDecapsKey) {
    generate_pq_keypair_from_seed_for_algo(PqKemAlgorithm::MlKem768, seed)
}

/// Generate an ML-KEM keypair for a specific algorithm from a 64-byte seed.
pub fn generate_pq_keypair_from_seed_for_algo(
    algo: PqKemAlgorithm,
    seed: &[u8; 64],
) -> (PqEncapsKey, PqDecapsKey) {
    let arr = Array::from(*seed);
    match algo {
        PqKemAlgorithm::MlKem512 => {
            let dk = ml_kem_512::DecapsulationKey::from_seed(arr);
            let ek = dk.encapsulation_key();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem512(dk)))),
            )
        }
        PqKemAlgorithm::MlKem768 => {
            let dk = ml_kem_768::DecapsulationKey::from_seed(arr);
            let ek = dk.encapsulation_key();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem768(dk)))),
            )
        }
        PqKemAlgorithm::MlKem1024 => {
            let dk = ml_kem_1024::DecapsulationKey::from_seed(arr);
            let ek = dk.encapsulation_key();
            (
                PqEncapsKey(ek.to_bytes().as_slice().to_vec()),
                PqDecapsKey(Some(Box::new(PqDecapsKeyInner::MlKem1024(dk)))),
            )
        }
    }
}

/// Encapsulate a shared secret against `ek_bytes` using deterministic 32-byte seed `m`,
/// writing the ciphertext into `ct_out` and shared secret into `ss_out`.
///
/// Operates entirely on stack buffers with zero heap allocations.
/// Validates FIPS 203 Section 7.2 ByteDecode_12 (all 12-bit coefficients < 3329).
pub fn pq_encapsulate_to_slice(
    algo: PqKemAlgorithm,
    ek_bytes: &[u8],
    m: &[u8; 32],
    ct_out: &mut [u8],
    ss_out: &mut [u8; 32],
) -> Result<(), CryptoError> {
    if ek_bytes.len() != algo.encaps_key_len() || ct_out.len() < algo.ciphertext_len() {
        return Err(CryptoError::Handshake);
    }
    let poly_bytes = algo.bytedecode12_bytes_len();
    if ek_bytes.len() < poly_bytes {
        return Err(CryptoError::Handshake);
    }
    for chunk in ek_bytes[..poly_bytes].as_chunks::<3>().0 {
        let d0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
        let d1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if d0 >= 3329 || d1 >= 3329 {
            return Err(CryptoError::Handshake);
        }
    }

    let m_arr = Array::from(*m);
    match algo {
        PqKemAlgorithm::MlKem512 => {
            let mut ek_arr = [0u8; MLKEM512_ENCAPS_KEY_LEN];
            ek_arr.copy_from_slice(ek_bytes);
            let ek_arr = Array::from(ek_arr);
            let key =
                ml_kem_512::EncapsulationKey::new(&ek_arr).map_err(|_| CryptoError::Handshake)?;
            let (ct, ss) = key.encapsulate_deterministic(&m_arr);
            ct_out[..MLKEM512_CIPHERTEXT_LEN].copy_from_slice(ct.as_slice());
            ss_out.copy_from_slice(ss.as_slice());
            Ok(())
        }
        PqKemAlgorithm::MlKem768 => {
            let mut ek_arr = [0u8; MLKEM768_ENCAPS_KEY_LEN];
            ek_arr.copy_from_slice(ek_bytes);
            let ek_arr = Array::from(ek_arr);
            let key =
                ml_kem_768::EncapsulationKey::new(&ek_arr).map_err(|_| CryptoError::Handshake)?;
            let (ct, ss) = key.encapsulate_deterministic(&m_arr);
            ct_out[..MLKEM768_CIPHERTEXT_LEN].copy_from_slice(ct.as_slice());
            ss_out.copy_from_slice(ss.as_slice());
            Ok(())
        }
        PqKemAlgorithm::MlKem1024 => {
            let mut ek_arr = [0u8; MLKEM1024_ENCAPS_KEY_LEN];
            ek_arr.copy_from_slice(ek_bytes);
            let ek_arr = Array::from(ek_arr);
            let key =
                ml_kem_1024::EncapsulationKey::new(&ek_arr).map_err(|_| CryptoError::Handshake)?;
            let (ct, ss) = key.encapsulate_deterministic(&m_arr);
            ct_out[..MLKEM1024_CIPHERTEXT_LEN].copy_from_slice(ct.as_slice());
            ss_out.copy_from_slice(ss.as_slice());
            Ok(())
        }
    }
}

/// Decapsulate `ct_bytes` using expanded decapsulation key bytes `dk_bytes`,
/// writing the recovered 32-byte shared secret into `ss_out`.
///
/// Operates entirely on stack buffers with zero heap allocations.
#[expect(deprecated)]
pub fn pq_decapsulate_to_slice(
    algo: PqKemAlgorithm,
    dk_bytes: &[u8],
    ct_bytes: &[u8],
    ss_out: &mut [u8; 32],
) -> Result<(), CryptoError> {
    if dk_bytes.len() != algo.decaps_key_len() || ct_bytes.len() != algo.ciphertext_len() {
        return Err(CryptoError::Handshake);
    }
    match algo {
        PqKemAlgorithm::MlKem512 => {
            let mut dk_arr = [0u8; MLKEM512_DECAPS_KEY_LEN];
            dk_arr.copy_from_slice(dk_bytes);
            let dk = ml_kem_512::DecapsulationKey::from_expanded_bytes(&Array::from(dk_arr))
                .map_err(|_| CryptoError::Handshake)?;
            let mut ct_arr = [0u8; MLKEM512_CIPHERTEXT_LEN];
            ct_arr.copy_from_slice(ct_bytes);
            let ss = dk.decapsulate(&Array::from(ct_arr));
            ss_out.copy_from_slice(ss.as_slice());
            dk_arr.zeroize();
            ct_arr.zeroize();
            Ok(())
        }
        PqKemAlgorithm::MlKem768 => {
            let mut dk_arr = [0u8; MLKEM768_DECAPS_KEY_LEN];
            dk_arr.copy_from_slice(dk_bytes);
            let dk = ml_kem_768::DecapsulationKey::from_expanded_bytes(&Array::from(dk_arr))
                .map_err(|_| CryptoError::Handshake)?;
            let mut ct_arr = [0u8; MLKEM768_CIPHERTEXT_LEN];
            ct_arr.copy_from_slice(ct_bytes);
            let ss = dk.decapsulate(&Array::from(ct_arr));
            ss_out.copy_from_slice(ss.as_slice());
            dk_arr.zeroize();
            ct_arr.zeroize();
            Ok(())
        }
        PqKemAlgorithm::MlKem1024 => {
            let mut dk_arr = [0u8; MLKEM1024_DECAPS_KEY_LEN];
            dk_arr.copy_from_slice(dk_bytes);
            let dk = ml_kem_1024::DecapsulationKey::from_expanded_bytes(&Array::from(dk_arr))
                .map_err(|_| CryptoError::Handshake)?;
            let mut ct_arr = [0u8; MLKEM1024_CIPHERTEXT_LEN];
            ct_arr.copy_from_slice(ct_bytes);
            let ss = dk.decapsulate(&Array::from(ct_arr));
            ss_out.copy_from_slice(ss.as_slice());
            dk_arr.zeroize();
            ct_arr.zeroize();
            Ok(())
        }
    }
}

/// Encapsulate a shared secret toward `ek` using a deterministic 32-byte seed `m`,
/// producing `(ciphertext, shared_secret)`.
///
/// Explicitly validates FIPS 203 Section 7.2 ByteDecode_12 (all 12-bit coefficients < 3329)
/// across the polynomial vector before invoking key encapsulation.
pub fn pq_encapsulate_deterministic(
    ek: &PqEncapsKey,
    m: &[u8; 32],
) -> Result<(PqCiphertext, Zeroizing<[u8; PQ_SHARED_SECRET_LEN]>), CryptoError> {
    let algo = ek.algorithm()?;
    let mut ct = vec![0u8; algo.ciphertext_len()];
    let mut ss = Zeroizing::new([0u8; 32]);
    pq_encapsulate_to_slice(algo, ek.as_bytes(), m, &mut ct, &mut ss)?;
    Ok((PqCiphertext(ct), ss))
}

/// Encapsulate a shared secret toward `ek`, producing `(ciphertext, shared_secret)`.
///
/// Explicitly validates FIPS 203 Section 7.2 ByteDecode_12 (all 12-bit coefficients < 3329)
/// across the polynomial vector before invoking key encapsulation.
pub fn pq_encapsulate(
    ek: &PqEncapsKey,
) -> Result<(PqCiphertext, Zeroizing<[u8; PQ_SHARED_SECRET_LEN]>), CryptoError> {
    let rng = ring::rand::SystemRandom::new();
    let mut m = [0u8; 32];
    ring::rand::SecureRandom::fill(&rng, &mut m).map_err(|_| CryptoError::Handshake)?;
    let res = pq_encapsulate_deterministic(ek, &m);
    m.zeroize();
    res
}

/// Decapsulate `ct` using `dk`, recovering the 32-byte shared secret wrapped in zeroizing memory.
pub fn pq_decapsulate(
    dk: &PqDecapsKey,
    ct: &PqCiphertext,
) -> Result<Zeroizing<[u8; PQ_SHARED_SECRET_LEN]>, CryptoError> {
    let algo = dk.algorithm()?;
    if algo != ct.algorithm()? {
        return Err(CryptoError::Handshake);
    }
    let mut ss = Zeroizing::new([0u8; 32]);
    let dk_bytes = dk.to_bytes();
    pq_decapsulate_to_slice(algo, &dk_bytes, ct.as_bytes(), &mut ss)?;
    Ok(ss)
}

/// Errors from the crypto layer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD tag did not verify / decryption failed.
    #[error("decryption failed")]
    Decrypt,
    /// Nonce/counter outside the anti-replay window (replayed or too old).
    #[error("replayed message")]
    Replay,
    /// Handshake step failed (bad message, wrong state, or key error).
    #[error("handshake failed")]
    Handshake,
    /// Cryptographic key was invalid (e.g. low-order point or invalid encoding).
    #[error("invalid key")]
    InvalidKey,
}

/// The Noise prologue every [`Handshake`] mixes in: the version of yip's
/// handshake wire. Both sides must agree on it, so a node speaking another
/// version fails the handshake instead of half-working. Version 1 (an empty
/// prologue) had no cookie messages; version 2 adds the stateless responder
/// cookie (#566).
pub const HANDSHAKE_PROLOGUE: &[u8] = b"yip handshake v2";

/// Unified handshake interface driving native post-quantum hybrid key exchange.
pub struct Handshake {
    role: HandshakeRole,
}

enum HandshakeRole {
    Initiator(Box<InitiatorHandshake>),
    Responder(Box<(ResponderHandshake, Zeroizing<Vec<u8>>)>),
}

impl Handshake {
    /// Return the ML-KEM algorithm used by this handshake.
    pub fn algorithm(&self) -> PqKemAlgorithm {
        match &self.role {
            HandshakeRole::Initiator(ini) => ini.algorithm(),
            HandshakeRole::Responder(boxed) => boxed.0.algorithm(),
        }
    }

    /// Begin as the initiator, defaulting to ML-KEM-768.
    pub fn initiator(
        local_private: &[u8; 32],
        peer_public: &[u8; 32],
    ) -> Result<Handshake, CryptoError> {
        Self::initiator_with_kem(local_private, peer_public, PqKemAlgorithm::MlKem768)
    }

    /// Begin as the initiator with an explicit remote post-quantum encapsulation public key.
    pub fn initiator_with_remote_pq_ek(
        local_private: &[u8; 32],
        peer_public: &[u8; 32],
        remote_pq_ek: &[u8],
    ) -> Result<Handshake, CryptoError> {
        let ek = PqEncapsKey::new(remote_pq_ek);
        let algo = ek.algorithm()?;
        let inner = InitiatorHandshake::new_with_algo(
            algo,
            local_private,
            peer_public,
            remote_pq_ek,
            &[0u8; 32],
            HANDSHAKE_PROLOGUE,
        )?;
        Ok(Handshake {
            role: HandshakeRole::Initiator(Box::new(inner)),
        })
    }

    /// Begin as the initiator with explicit or fallback post-quantum encapsulation public key.
    pub fn initiator_with_kem_and_pq_ek(
        local_private: &[u8; 32],
        peer_public: &[u8; 32],
        algo: PqKemAlgorithm,
        remote_pq_ek: Option<&[u8]>,
    ) -> Result<Handshake, CryptoError> {
        let _ = algo;
        if let Some(ek) = remote_pq_ek {
            return Self::initiator_with_remote_pq_ek(local_private, peer_public, ek);
        }
        #[cfg(any(test, feature = "testutil"))]
        if let Some(privkey) = lookup_test_peer_key(peer_public) {
            let (ek, _dk) = derive_pq_keypair(&privkey, algo);
            return Self::initiator_with_remote_pq_ek(local_private, peer_public, ek.as_bytes());
        }
        Err(CryptoError::Handshake)
    }

    /// Begin as the initiator with an explicit KEM parameter set.
    pub fn initiator_with_kem(
        local_private: &[u8; 32],
        peer_public: &[u8; 32],
        algo: PqKemAlgorithm,
    ) -> Result<Handshake, CryptoError> {
        Self::initiator_with_kem_and_pq_ek(local_private, peer_public, algo, None)
    }

    /// Return the static ML-KEM encapsulation public key for this handshake role, if available.
    pub fn local_pq_ek(&self) -> Option<PqEncapsKey> {
        match &self.role {
            HandshakeRole::Responder(boxed) => Some(PqEncapsKey::new(boxed.0.local_pq_ek())),
            _ => None,
        }
    }

    /// Begin as the responder, defaulting to ML-KEM-768.
    pub fn responder(local_private: &[u8; 32]) -> Result<Handshake, CryptoError> {
        Self::responder_with_kem(local_private, PqKemAlgorithm::MlKem768)
    }

    /// Begin as the responder with an explicit KEM parameter set and an independent 64-byte
    /// ML-KEM static seed.
    ///
    /// Derives the static ML-KEM keypair solely from `pq_seed` rather than from the X25519
    /// `local_private` key.
    pub fn responder_with_kem_and_seed(
        local_private: &[u8; 32],
        pq_seed: &[u8; 64],
        algo: PqKemAlgorithm,
    ) -> Result<Handshake, CryptoError> {
        let (ek, dk) = generate_pq_keypair_from_seed_for_algo(algo, pq_seed);
        let dk_bytes = Zeroizing::new(dk.to_bytes());

        let inner = ResponderHandshake::new_with_algo(
            algo,
            local_private,
            ek.as_bytes(),
            &[0u8; 32],
            HANDSHAKE_PROLOGUE,
        )?;
        Ok(Handshake {
            role: HandshakeRole::Responder(Box::new((inner, dk_bytes))),
        })
    }

    /// Legacy fallback: begin as the responder with an explicit KEM parameter set, deriving the
    /// static ML-KEM keypair from the X25519 `local_private` key.
    ///
    /// Retained for backward compatibility with legacy 0.2.x configurations without an independent
    /// `local_pq_seed`: the ML-KEM keypair is derived from `local_private`. Prefer
    /// [`Self::responder_with_kem_and_seed`].
    pub fn responder_with_kem(
        local_private: &[u8; 32],
        algo: PqKemAlgorithm,
    ) -> Result<Handshake, CryptoError> {
        #[cfg(any(test, feature = "testutil"))]
        {
            let sec = x25519_dalek::StaticSecret::from(*local_private);
            let static_public = x25519_dalek::PublicKey::from(&sec).to_bytes();
            register_test_peer_key(static_public, *local_private);
        }
        let (ek, dk) = derive_pq_keypair(local_private, algo);
        let dk_bytes = Zeroizing::new(dk.to_bytes());

        let inner = ResponderHandshake::new_with_algo(
            algo,
            local_private,
            ek.as_bytes(),
            &[0u8; 32],
            HANDSHAKE_PROLOGUE,
        )?;
        Ok(Handshake {
            role: HandshakeRole::Responder(Box::new((inner, dk_bytes))),
        })
    }

    /// Produce the next handshake message to send to the peer.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &mut self.role {
            HandshakeRole::Initiator(ini) => {
                let mut out = vec![0u8; ini.algorithm().flight_1_base_len() + payload.len()];
                let n = ini.write_message_1(payload, &mut out)?;
                out.truncate(n);
                Ok(out)
            }
            HandshakeRole::Responder(boxed) => {
                let (res, _) = &mut **boxed;
                let mut out = vec![0u8; FLIGHT_2_BASE_LEN + payload.len()];
                let n = res.write_message_2(payload, &mut out)?;
                out.truncate(n);
                Ok(out)
            }
        }
    }

    /// Consume a handshake message received from the peer, returning the decrypted app payload.
    pub fn read_message(&mut self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &mut self.role {
            HandshakeRole::Responder(boxed) => {
                let (res, dk) = &mut **boxed;
                let mut out = vec![0u8; msg.len()];
                let n = res.read_message_1(msg, dk.as_slice(), &mut out)?;
                out.truncate(n);
                Ok(out)
            }
            HandshakeRole::Initiator(ini) => {
                let mut out = vec![0u8; msg.len()];
                let n = ini.read_message_2(msg, &mut out)?;
                out.truncate(n);
                Ok(out)
            }
        }
    }

    /// For an initiator that has written its Flight 1: a new initiator whose
    /// Flight 1 keeps the same ephemeral key and carries `payload`, with
    /// that Flight 1 (see [`InitiatorHandshake::rebuild_message_1`]). `self`
    /// is untouched and can still read a reply to the first one.
    pub fn rebuild_initiation(&self, payload: &[u8]) -> Result<(Handshake, Vec<u8>), CryptoError> {
        let HandshakeRole::Initiator(ini) = &self.role else {
            return Err(CryptoError::Handshake);
        };
        let mut out = vec![0u8; ini.algorithm().flight_1_base_len() + payload.len()];
        let (next, n) = ini.rebuild_message_1(payload, HANDSHAKE_PROLOGUE, &mut out)?;
        out.truncate(n);
        Ok((
            Handshake {
                role: HandshakeRole::Initiator(Box::new(next)),
            },
            out,
        ))
    }

    /// Whether the handshake has completed and a session can be derived.
    pub fn is_finished(&self) -> bool {
        match &self.role {
            HandshakeRole::Initiator(ini) => ini.is_finished(),
            HandshakeRole::Responder(boxed) => boxed.0.is_finished(),
        }
    }

    /// The peer's authenticated static public key, if learned yet.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        match &self.role {
            HandshakeRole::Initiator(ini) => ini.remote_static(),
            HandshakeRole::Responder(boxed) => boxed.0.remote_static(),
        }
    }

    /// The Noise channel-binding hash identical on both peers after handshake completion.
    pub fn channel_binding(&self) -> [u8; 32] {
        match &self.role {
            HandshakeRole::Initiator(ini) => ini.channel_binding(),
            HandshakeRole::Responder(boxed) => boxed.0.channel_binding(),
        }
    }

    /// Extract directional transport keys (k_send, k_recv).
    pub fn raw_split_keys(&self) -> ([u8; 32], [u8; 32]) {
        match &self.role {
            HandshakeRole::Initiator(ini) => ini.transport_keys().unwrap_or(([0u8; 32], [0u8; 32])),
            HandshakeRole::Responder(boxed) => {
                boxed.0.transport_keys().unwrap_or(([0u8; 32], [0u8; 32]))
            }
        }
    }

    /// Convert a completed handshake into an established [`SessionPair`].
    pub fn into_session_pair(self) -> Result<SessionPair, CryptoError> {
        match self.role {
            HandshakeRole::Initiator(ini) => ini.into_session_pair(),
            HandshakeRole::Responder(boxed) => boxed.0.into_session_pair(),
        }
    }

    /// Convert a completed handshake into an AEAD [`Session`].
    pub fn into_session(self) -> Result<Session, CryptoError> {
        match self.role {
            HandshakeRole::Initiator(ini) => ini.into_session(),
            HandshakeRole::Responder(boxed) => boxed.0.into_session(),
        }
    }
}

/// Test-only helper: drive a full initiator/responder handshake to completion
/// and return the two established sessions.
#[cfg(test)]
pub(crate) fn test_session_pair() -> (Session, Session) {
    let resp_kp = generate_keypair();
    let init_kp = generate_keypair();
    let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
    let m1 = ini.write_message(&[]).unwrap();
    let _ = res.read_message(&m1).unwrap();
    let m2 = res.write_message(&[]).unwrap();
    let _ = ini.read_message(&m2).unwrap();
    (ini.into_session().unwrap(), res.into_session().unwrap())
}

#[cfg(test)]
pub(crate) fn test_handshake_pair_with_keys(
    init_kp: &Keypair,
    resp_kp: &Keypair,
) -> (Handshake, Handshake) {
    let res = Handshake::responder(&resp_kp.private).unwrap();
    let resp_ek = res.local_pq_ek().unwrap();
    let ini = Handshake::initiator_with_remote_pq_ek(
        &init_kp.private,
        &resp_kp.public,
        resp_ek.as_bytes(),
    )
    .unwrap();
    (ini, res)
}

#[cfg(test)]
mod tests {

    /// I2: erasing a cipher overwrites its key schedule in place: what the
    /// old key sealed no longer opens under it, and what an all-zero key
    /// sealed does.
    #[test]
    fn erase_overwrites_the_key_in_place() {
        let seal = |c: &ChaCha20Poly1305Cipher| {
            let mut buf = b"secret".to_vec();
            buf.resize(6 + 16, 0);
            let n = c.seal_in_place(9, &mut buf, 6).unwrap();
            (buf, n)
        };
        let mut c = ChaCha20Poly1305Cipher::new([7; 32]);
        let (mut old, n) = seal(&c);
        c.erase();
        assert!(c.open_in_place(9, &mut old, n).is_err());
        let (mut zero, n) = seal(&ChaCha20Poly1305Cipher::new([0; 32]));
        assert_eq!(c.open_in_place(9, &mut zero, n).unwrap(), 6);
        assert_eq!(&zero[..6], b"secret");
    }
    use super::*;

    #[test]
    fn generated_keypairs_are_distinct_32_byte_keys() {
        let a = generate_keypair();
        let b = generate_keypair();
        assert_eq!(a.private.len(), 32);
        assert_eq!(a.public.len(), 32);
        assert_ne!(a.private, b.private, "two keypairs differ");
        assert_ne!(a.public, [0u8; 32], "public key is not all-zero");
    }

    #[test]
    fn session_seal_and_open_in_place_with_stride() {
        let (k_send, k_recv) = ([0x11u8; 32], [0x22u8; 32]);
        let mut s_tx = Session::from_raw_keys(&k_send, &k_recv, 2, 4).unwrap();
        let mut s_rx = Session::from_raw_keys(&k_recv, &k_send, 0, 1).unwrap();

        let mut buf = vec![0u8; 64];
        buf[..10].copy_from_slice(b"0123456789");

        let c1 = s_tx.seal_in_place(&mut buf, 10).unwrap();
        assert_eq!(c1, 2);
        let plain_len = s_rx.open_in_place(c1, &mut buf, 26).unwrap();
        assert_eq!(plain_len, 10);
        assert_eq!(&buf[..10], b"0123456789");

        // Next counter with stride 4
        buf[..10].copy_from_slice(b"abcdefghij");
        let c2 = s_tx.seal_in_place(&mut buf, 10).unwrap();
        assert_eq!(c2, 6);
        let plain_len2 = s_rx.open_in_place(c2, &mut buf, 26).unwrap();
        assert_eq!(plain_len2, 10);
        assert_eq!(&buf[..10], b"abcdefghij");

        // Replay of c2 should fail
        assert!(s_rx.open_in_place(c2, &mut buf, 26).is_err());
    }

    #[test]
    fn replay_window_accepts_fresh_rejects_replays_and_old() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.latest(), 0);
        assert_eq!(w.floor(), 0);
        assert!(w.check_and_set(0), "first counter accepted");
        assert_eq!(w.latest(), 0);
        assert_eq!(w.floor(), 0);
        assert!(!w.check_and_set(0), "exact replay rejected");
        assert!(w.check_and_set(1), "next in order accepted");
        assert_eq!(w.latest(), 1);
        assert!(w.check_and_set(5), "jump ahead accepted");
        assert_eq!(w.latest(), 5);
        assert!(w.check_and_set(3), "in-window out-of-order accepted");
        assert!(!w.check_and_set(3), "replay of out-of-order rejected");
        assert!(w.check_and_set(100), "large advance accepted");
        assert_eq!(w.latest(), 100);
        assert!(
            !w.check_and_set(5),
            "counter now far below window rejected as too old"
        );

        let big = 200_000u64;
        w.commit(big);
        assert_eq!(w.latest(), big);
        // The oldest word the ring still holds.
        assert_eq!(w.floor(), (big / 64 + 1) * 64 - w.profile().bits());
        assert!(w.check(w.floor()));
        assert!(!w.check(w.floor() - 1));
    }

    #[test]
    fn session_replay_latest_and_floor() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let mut s = Session::from_raw_keys(&k1, &k2, 0, 1).unwrap();
        assert_eq!(s.send_counter(), 0);
        assert_eq!(s.replay_latest(), 0);
        assert_eq!(s.replay_floor(), 0);

        let sealed = s.seal(b"hello").unwrap();
        assert_eq!(sealed.counter, 0);
        assert_eq!(s.send_counter(), 1);

        let mut s_peer = Session::from_raw_keys(&k2, &k1, 0, 1).unwrap();
        let sealed_peer = s_peer.seal(b"reply").unwrap();
        let opened = s
            .open(sealed_peer.counter, &sealed_peer.ciphertext)
            .unwrap();
        assert_eq!(opened, b"reply");
        assert_eq!(s.replay_latest(), 0);
        assert_eq!(s.replay_floor(), 0);

        let mut s_peer2 = Session::from_raw_keys(&k2, &k1, 200_000, 1).unwrap();
        let sealed_peer2 = s_peer2.seal(b"far_future").unwrap();
        assert_eq!(sealed_peer2.counter, 200_000);
        let opened2 = s
            .open(sealed_peer2.counter, &sealed_peer2.ciphertext)
            .unwrap();
        assert_eq!(opened2, b"far_future");
        assert_eq!(s.replay_latest(), 200_000);
        // Counter 0 is in a class that has not advanced.
        assert_eq!(s.replay_floor(), 0);
        s.commit_replay(840 * 1_000_000);
        assert_eq!(s.replay_floor(), 80, "now that of 200,000 is the oldest");
    }

    #[test]
    fn replay_window_advance_then_replay_old_counter_rejected() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(10), "counter 10 accepted as first");
        assert!(w.check_and_set(15), "advance to 15 accepted");
        assert!(
            !w.check_and_set(10),
            "replay of counter 10 after advance to 15 rejected"
        );
    }

    #[test]
    fn replay_window_new_latest_immediately_replayable_rejected() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(10), "first packet at 10");
        assert!(w.check_and_set(9), "counter 9 accepted in-order-ish");
        assert!(w.check_and_set(11), "advance to 11 accepted");
        assert!(!w.check_and_set(11), "replay of new latest 11 rejected");
    }

    #[test]
    fn replay_window_in_window_replay_rejected_after_advance() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(10), "first packet");
        assert!(w.check_and_set(15), "advance to 15");
        assert!(!w.check_and_set(10), "in-window replay at diff=5 rejected");
    }

    #[test]
    fn handshake_not_finished_before_message_exchange() {
        let kp = generate_keypair();
        let res = Handshake::responder(&kp.private).unwrap();
        assert!(
            !res.is_finished(),
            "responder reports not-finished before any messages"
        );
        let ini = Handshake::initiator(&kp.private, &kp.public).unwrap();
        assert!(
            !ini.is_finished(),
            "initiator reports not-finished before any messages"
        );
    }

    #[test]
    fn handshake_payload_round_trips_and_sessions_match() {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();
        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);

        let m1 = ini.write_message(b"cert-A").unwrap();
        let got_a = res.read_message(&m1).unwrap();
        assert_eq!(got_a, b"cert-A");

        let m2 = res.write_message(b"cert-B").unwrap();
        let got_b = ini.read_message(&m2).unwrap();
        assert_eq!(got_b, b"cert-B");

        assert_eq!(ini.channel_binding(), res.channel_binding());
        let mut ini_session = ini.into_session().unwrap();
        let mut res_session = res.into_session().unwrap();
        let sealed = ini_session.seal(b"payload round-trip ok").unwrap();
        assert_eq!(
            res_session
                .open(sealed.counter, &sealed.ciphertext)
                .unwrap(),
            b"payload round-trip ok"
        );
    }

    #[test]
    fn session_seals_and_opens_roundtrip() {
        let (mut a, mut b) = test_session_pair();
        let s = a.seal(b"inner packet").unwrap();
        assert_eq!(s.counter, 0, "first counter is 0");
        assert_eq!(b.open(s.counter, &s.ciphertext).unwrap(), b"inner packet");
    }

    #[test]
    fn session_opens_out_of_order() {
        let (mut a, mut b) = test_session_pair();
        let s0 = a.seal(b"zero").unwrap();
        let s1 = a.seal(b"one").unwrap();
        assert_eq!(s1.counter, 1);
        assert_eq!(b.open(s1.counter, &s1.ciphertext).unwrap(), b"one");
        assert_eq!(b.open(s0.counter, &s0.ciphertext).unwrap(), b"zero");
    }

    #[test]
    fn session_rejects_replay() {
        let (mut a, mut b) = test_session_pair();
        let s = a.seal(b"x").unwrap();
        assert!(b.open(s.counter, &s.ciphertext).is_ok());
        assert_eq!(b.open(s.counter, &s.ciphertext), Err(CryptoError::Replay));
    }

    #[test]
    fn session_rejects_tampered_ciphertext() {
        let (mut a, mut b) = test_session_pair();
        let s = a.seal(b"y").unwrap();
        let mut bad = s.ciphertext.clone();
        bad[0] ^= 0x01;
        assert_eq!(b.open(s.counter, &bad), Err(CryptoError::Decrypt));
    }

    #[test]
    fn forged_frame_does_not_advance_replay_window() {
        let (mut a, mut b) = test_session_pair();
        let s0 = a.seal(b"zero").unwrap();
        let s1 = a.seal(b"one").unwrap();

        assert_eq!(b.open(s0.counter, &s0.ciphertext).unwrap(), b"zero");

        let garbage = vec![0u8; s0.ciphertext.len()];
        assert_eq!(
            b.open(1_000_000, &garbage),
            Err(CryptoError::Decrypt),
            "forged frame fails AEAD"
        );

        assert_eq!(
            b.open(s1.counter, &s1.ciphertext).unwrap(),
            b"one",
            "legit frame still opens after forged far-future injection"
        );
    }

    #[test]
    fn forged_frame_does_not_advance_replay_window_open_into() {
        let (mut a, mut b) = test_session_pair();
        let s0 = a.seal(b"zero").unwrap();
        let s1 = a.seal(b"one").unwrap();
        let mut out = Vec::new();

        b.open_into(s0.counter, &s0.ciphertext, &mut out).unwrap();
        assert_eq!(out, b"zero");

        let garbage = vec![0u8; s0.ciphertext.len()];
        assert_eq!(
            b.open_into(1_000_000, &garbage, &mut out),
            Err(CryptoError::Decrypt),
            "forged frame fails AEAD"
        );

        b.open_into(s1.counter, &s1.ciphertext, &mut out).unwrap();
        assert_eq!(
            out, b"one",
            "legit frame still opens after forged injection"
        );
    }

    /// #566: a rebuilt Flight 1 keeps the ephemeral key (the cookie is bound
    /// to it), re-seals the payload under a new key (fresh KEM randomness),
    /// and completes; the original handshake can still complete with a
    /// reply to the original Flight 1.
    #[test]
    fn rebuilt_initiation_keeps_the_ephemeral_and_both_complete() {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();
        let (mut ini, _) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
        let m1 = ini.write_message(b"first").unwrap();
        let (mut ini2, m1b) = ini.rebuild_initiation(b"second, with a cookie").unwrap();
        assert_eq!(m1[..32], m1b[..32], "same ephemeral key");
        assert_eq!(
            m1[32..80],
            m1b[32..80],
            "same s token: same key, AD, plaintext"
        );
        assert_ne!(m1[80..], m1b[80..], "fresh KEM ciphertext and payload key");

        // The rebuilt one completes.
        let mut res = Handshake::responder(&resp_kp.private).unwrap();
        assert_eq!(res.read_message(&m1b).unwrap(), b"second, with a cookie");
        let m2 = res.write_message(&[]).unwrap();
        ini2.read_message(&m2).unwrap();
        assert_eq!(ini2.channel_binding(), res.channel_binding());
        // A reply to the rebuilt Flight 1 does not complete the original.
        assert!(ini.rebuild_initiation(b"x").is_ok());
        let (mut ini_again, _) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
        let _ = ini_again.write_message(b"first").unwrap();
        assert!(ini_again.read_message(&m2).is_err());

        // The original completes with a reply to the original Flight 1.
        let mut res1 = Handshake::responder(&resp_kp.private).unwrap();
        assert_eq!(res1.read_message(&m1).unwrap(), b"first");
        let m2a = res1.write_message(&[]).unwrap();
        ini.read_message(&m2a).unwrap();
        assert_eq!(ini.channel_binding(), res1.channel_binding());

        // Only an initiator that has written Flight 1 can rebuild it.
        let (fresh, res2) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
        assert!(fresh.rebuild_initiation(b"x").is_err());
        assert!(res2.rebuild_initiation(b"x").is_err());
    }

    #[test]
    fn channel_binding_matches_on_both_peers() {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();
        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
        let m1 = ini.write_message(&[]).unwrap();
        let _ = res.read_message(&m1).unwrap();
        let m2 = res.write_message(&[]).unwrap();
        let _ = ini.read_message(&m2).unwrap();
        assert!(ini.is_finished() && res.is_finished());
        assert_eq!(
            ini.channel_binding(),
            res.channel_binding(),
            "both peers derive the same binding"
        );
        assert_ne!(ini.channel_binding(), [0u8; 32]);
    }

    #[test]
    fn channel_binding_is_transcript_dependent_not_constant() {
        fn complete_binding() -> [u8; 32] {
            let resp_kp = generate_keypair();
            let init_kp = generate_keypair();
            let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
            let m1 = ini.write_message(&[]).unwrap();
            let _ = res.read_message(&m1).unwrap();
            let m2 = res.write_message(&[]).unwrap();
            let _ = ini.read_message(&m2).unwrap();
            assert!(ini.is_finished() && res.is_finished());
            let binding = ini.channel_binding();
            assert_eq!(binding, res.channel_binding());
            binding
        }

        let binding_a = complete_binding();
        let binding_b = complete_binding();
        assert_ne!(binding_a, [1u8; 32]);
        assert_ne!(binding_b, [1u8; 32]);
        assert_ne!(binding_a, binding_b);
    }

    #[test]
    fn ik_handshake_completes_and_authenticates_initiator() {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();

        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);

        let msg1 = ini.write_message(&[]).unwrap();
        let _ = res.read_message(&msg1).unwrap();
        let msg2 = res.write_message(&[]).unwrap();
        let _ = ini.read_message(&msg2).unwrap();

        assert!(ini.is_finished() && res.is_finished());
        assert_eq!(res.remote_static(), Some(init_kp.public));
    }

    #[test]
    fn seal_is_byte_identical_across_a_reference_session() {
        let (mut a, mut b) = crate::test_session_pair();
        for ctr in 0u64..8 {
            let s = a.seal(&[0x5Au8; 64]).unwrap();
            assert_eq!(s.counter, ctr);
            assert_eq!(b.open(s.counter, &s.ciphertext).unwrap(), vec![0x5Au8; 64]);
        }
    }

    #[test]
    fn open_rejects_tampered_ciphertext() {
        let (mut a, mut b) = crate::test_session_pair();
        let s = a.seal(b"secret").unwrap();
        let mut bad = s.ciphertext.clone();
        bad[0] ^= 1;
        assert_eq!(b.open(s.counter, &bad), Err(CryptoError::Decrypt));
    }

    #[test]
    fn open_rejects_replay_and_opens_out_of_order() {
        let (mut a, mut b) = crate::test_session_pair();
        let s0 = a.seal(b"zero").unwrap();
        let s1 = a.seal(b"one").unwrap();
        assert_eq!(b.open(s1.counter, &s1.ciphertext).unwrap(), b"one");
        assert_eq!(b.open(s0.counter, &s0.ciphertext).unwrap(), b"zero");
        assert_eq!(b.open(s1.counter, &s1.ciphertext), Err(CryptoError::Replay));
    }

    #[test]
    fn session_seal_and_rekey_roundtrip() {
        let (mut a, mut b) = crate::test_session_pair();
        let p1 = b"pre-rekey packet payload";
        let s1 = a.seal(p1).unwrap();
        assert_eq!(b.open(s1.counter, &s1.ciphertext).unwrap(), p1);

        // Rekey both sides (120s epoch ratchet)
        a.rekey();
        b.rekey();

        let p2 = b"post-rekey epoch 1 packet payload";
        let s2 = a.seal(p2).unwrap();
        assert_eq!(b.open(s2.counter, &s2.ciphertext).unwrap(), p2);
    }

    #[test]
    fn rekey_control_key_differs_from_transport_ratchet() {
        let k = [0x5au8; 32];
        assert_ne!(rekey_control_key(&k), rekey_transport_key(&k));
        assert_eq!(rekey_control_key(&k), rekey_control_key(&k));
        assert_eq!(rekey_transport_key(&k), rekey_transport_key(&k));
    }

    #[test]
    fn mixed_control_step_depends_on_the_data_key() {
        let ctrl = [0x5au8; 32];
        let (d1, d2) = ([0x11u8; 32], [0x22u8; 32]);
        let mixed = rekey_control_key_mixed(&ctrl, &d1);
        assert_ne!(mixed, rekey_control_key(&ctrl), "not the plain step");
        assert_ne!(
            mixed,
            rekey_control_key_mixed(&ctrl, &d2),
            "depends on data"
        );
        assert_ne!(mixed, rekey_control_key_mixed(&d1, &d1), "depends on ctrl");
        assert_eq!(mixed, rekey_control_key_mixed(&ctrl, &d1));
    }

    #[test]
    fn rekey_control_key_is_a_keyed_step_of_its_input() {
        let a = rekey_control_key(&[0x5a; 32]);
        let b = rekey_control_key(&[0xa5; 32]);
        assert_ne!(a, b, "the output depends on the key");
        for fixed in [[0u8; 32], [1u8; 32]] {
            assert_ne!(a, fixed);
        }
    }

    #[test]
    fn split_wire_counter_reads_bit_63_alone() {
        const BIT: u64 = 1 << 63;
        assert_eq!(split_wire_counter(5), (5, false));
        assert_eq!(split_wire_counter(BIT | 5), (5, true));
        assert_eq!(split_wire_counter(0), (0, false));
    }

    #[test]
    fn wire_counter_sets_the_phase_of_the_send_step() {
        const BIT: u64 = 1 << 63;
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let mut s = Session::from_raw_keys(&k1, &k2, 0, 1).unwrap();
        assert_eq!(s.send_step(), 0);
        assert_eq!(s.wire_counter(5), 5);
        assert_eq!(s.wire_counter(BIT | 5), 5, "an even step clears the bit");
        s.advance_send_to(3);
        assert_eq!(s.send_step(), 3);
        assert_eq!(s.wire_counter(5), BIT | 5);
        assert_eq!(s.wire_counter(BIT | 5), BIT | 5, "an odd step keeps it");
        s.advance_send_to(2);
        assert_eq!(s.send_step(), 3, "a step behind is ignored");
    }

    #[test]
    fn try_commit_replay_refuses_a_counter_seen_before() {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let mut s = Session::from_raw_keys(&k1, &k2, 0, 1).unwrap();
        assert!(s.try_commit_replay(7));
        assert!(!s.try_commit_replay(7));
        assert!(s.try_commit_replay(8));
    }

    #[test]
    fn phased_session_roundtrip_across_steps() {
        let (mut a, mut b) = crate::test_session_pair();
        let s0 = a.seal(b"step zero").unwrap();
        assert_eq!(a.wire_counter(s0.counter), s0.counter);
        assert_eq!(
            b.open_phased(s0.counter, false, &s0.ciphertext, false)
                .unwrap(),
            b"step zero"
        );

        a.advance_send_to(1);
        b.advance_recv_to(1);
        assert_eq!(a.send_step(), 1);
        assert_eq!(b.recv_step(), 1);
        let s1 = a.seal(b"step one").unwrap();
        let wire = a.wire_counter(s1.counter);
        assert_ne!(wire & PHASE_BIT, 0);
        assert_eq!(split_wire_counter(wire), (s1.counter, true));
        assert_eq!(
            b.open_phased(s1.counter, true, &s1.ciphertext, false)
                .unwrap(),
            b"step one"
        );

        let mut sbuf = Vec::new();
        let c = a.seal_into(b"into", &mut sbuf).unwrap();
        let mut obuf = Vec::new();
        b.open_phased_into(c, true, &sbuf, false, &mut obuf)
            .unwrap();
        assert_eq!(obuf, b"into");

        // The phase-less `open` uses the current receive step's phase.
        let s2 = a.seal(b"plain open").unwrap();
        assert_eq!(b.open(s2.counter, &s2.ciphertext).unwrap(), b"plain open");
    }

    #[test]
    fn packet_from_previous_step_opens_until_dropped() {
        let (mut a, mut b) = crate::test_session_pair();
        let s1 = a.seal(b"late one").unwrap();
        let s2 = a.seal(b"late two").unwrap();
        b.advance_recv_to(1);
        assert_eq!(
            b.open_phased(s1.counter, false, &s1.ciphertext, false)
                .unwrap(),
            b"late one"
        );
        b.drop_previous_recv();
        assert!(b
            .open_phased(s2.counter, false, &s2.ciphertext, false)
            .is_err());
    }

    #[test]
    fn next_step_opens_only_when_allowed() {
        let (mut a, mut b) = crate::test_session_pair();
        a.advance_send_to(1);
        let s = a.seal(b"early").unwrap();
        assert!(b
            .open_phased(s.counter, true, &s.ciphertext, false)
            .is_err());
        assert_eq!(
            b.open_phased(s.counter, true, &s.ciphertext, true).unwrap(),
            b"early"
        );
        assert_eq!(b.recv_step(), 0);
    }

    #[test]
    fn flipped_phase_bit_fails_and_changes_nothing() {
        let (mut a, mut b) = crate::test_session_pair();
        let s = a.seal(b"step zero").unwrap();
        assert!(b.open_phased(s.counter, true, &s.ciphertext, true).is_err());
        assert_eq!(b.recv_step(), 0);
        assert_eq!(
            b.open_phased(s.counter, false, &s.ciphertext, false)
                .unwrap(),
            b"step zero"
        );
    }

    #[test]
    fn advance_by_two_keeps_no_previous() {
        let (mut a, mut b) = crate::test_session_pair();
        a.advance_send_to(1);
        let s = a.seal(b"step one").unwrap();
        b.advance_recv_to(2);
        assert_eq!(b.recv_step(), 2);
        assert!(b.open_phased(s.counter, true, &s.ciphertext, true).is_err());
    }

    #[test]
    fn shards_with_shared_replay_step_independently() {
        let (mut a, mut b1) = crate::test_session_pair();
        let mut b2 = Session::from_raw_keys(b1.send_key(), b1.recv_key(), 0, 1).unwrap();
        b2.use_replay(b1.share_replay());

        a.advance_send_to(3);
        b1.advance_recv_to(3);
        b2.advance_recv_to(3);
        let s1 = a.seal(b"first").unwrap();
        let s2 = a.seal(b"second").unwrap();

        assert_eq!(
            b1.open_phased(s1.counter, true, &s1.ciphertext, false)
                .unwrap(),
            b"first"
        );
        assert_eq!(
            b2.open_phased(s2.counter, true, &s2.ciphertext, false)
                .unwrap(),
            b"second"
        );
        assert_eq!(
            b2.open_phased(s1.counter, true, &s1.ciphertext, false),
            Err(CryptoError::Replay)
        );
        assert_eq!(
            b1.open_phased(s2.counter, true, &s2.ciphertext, false),
            Err(CryptoError::Replay)
        );
    }

    #[test]
    fn seal_into_matches_seal_and_opens() {
        let (mut a, mut b) = crate::test_session_pair();
        let mut sbuf = Vec::new();
        let ctr = a.seal_into(b"reuse me", &mut sbuf).unwrap();
        let mut obuf = Vec::new();
        b.open_into(ctr, &sbuf, &mut obuf).unwrap();
        assert_eq!(obuf, b"reuse me");
    }

    #[test]
    fn test_wide_replay_window_jitter_and_rejection() {
        let mut w = ReplayWindow::new();
        assert!(w.check(0));
        w.commit(0);

        assert!(w.check(100_000));
        w.commit(100_000);

        assert!(w.check(50_000));
        w.commit(50_000);
        assert!(!w.check(50_000));
        assert!(!w.check(0));

        assert!(w.check(250_000));
        w.commit(250_000);
        assert!(!w.check(100_000));
    }

    #[test]
    fn test_seal_with_counter_and_open_with_window() {
        let (a, b) = crate::test_session_pair();
        let payload = b"concurrent multi-worker payload";
        let sealed = a.seal_with_counter(42, payload).unwrap();
        assert_eq!(sealed.counter, 42);

        let mut replay = ReplayWindow::new();
        let decrypted = b
            .open_with_window(sealed.counter, &sealed.ciphertext, &mut replay)
            .unwrap();
        assert_eq!(decrypted, payload);

        assert_eq!(
            b.open_with_window(sealed.counter, &sealed.ciphertext, &mut replay),
            Err(CryptoError::Replay)
        );
    }

    #[test]
    fn test_chacha20_poly1305_cipher_in_place() {
        let key = [0x5au8; 32];
        let cipher = ChaCha20Poly1305Cipher::new(key);
        let mut buffer = [0u8; 128];
        let plaintext = b"zero-copy in-place packet buffer payload";
        buffer[..plaintext.len()].copy_from_slice(plaintext);

        let counter = 100u64;
        let sealed_len = cipher
            .seal_in_place(counter, &mut buffer, plaintext.len())
            .expect("seal_in_place should succeed");
        assert_eq!(sealed_len, plaintext.len() + 16);
        assert_ne!(&buffer[..plaintext.len()], plaintext);

        let mut replay = ReplayWindow::new();
        let plain_len = cipher
            .open_in_place_with_window(counter, &mut buffer, sealed_len, &mut replay)
            .expect("open_in_place_with_window should succeed");
        assert_eq!(plain_len, plaintext.len());
        assert_eq!(&buffer[..plain_len], plaintext);

        assert_eq!(
            cipher.open_in_place_with_window(counter, &mut buffer, sealed_len, &mut replay),
            Err(CryptoError::Replay)
        );
    }

    #[test]
    fn test_chacha20_poly1305_cipher_debug_and_boundaries() {
        let key = [0x5au8; 32];
        let cipher = ChaCha20Poly1305Cipher::new(key);
        let debug_str = format!("{cipher:?}");
        assert!(debug_str.contains("ChaCha20Poly1305Cipher"));

        let mut buf = [0u8; 32];
        assert_eq!(cipher.seal_in_place(1, &mut buf[..16], 0).unwrap(), 16);
        assert_eq!(
            cipher.seal_in_place(1, &mut buf[..15], 0),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            cipher.open_in_place(1, &mut buf, 15),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            cipher.open_in_place(1, &mut buf, 0),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            cipher.open_in_place(1, &mut buf[..10], 16),
            Err(CryptoError::Decrypt)
        );

        let mut exact = [0u8; 16];
        cipher.seal_in_place(2, &mut exact, 0).unwrap();
        assert_eq!(cipher.open_in_place(2, &mut exact, 16).unwrap(), 0);
    }

    #[test]
    fn test_seal_into_with_counter_and_open_into_with_window() {
        let (a, b) = crate::test_session_pair();
        let payload = b"buffer test payload";
        let mut sealed_buf = Vec::new();
        a.seal_into_with_counter(42, payload, &mut sealed_buf)
            .unwrap();
        assert_ne!(sealed_buf, payload);
        assert_eq!(sealed_buf.len(), payload.len() + 16);

        let mut replay = ReplayWindow::new();
        let mut out = Vec::new();
        b.open_into_with_window(42, &sealed_buf, &mut replay, &mut out)
            .unwrap();
        assert_eq!(out, payload);

        out.clear();
        let err = b.open_into_with_window(42, &sealed_buf, &mut replay, &mut out);
        assert_eq!(err, Err(CryptoError::Replay));
        assert!(out.is_empty());

        let mut bad_buf = sealed_buf.clone();
        bad_buf[0] ^= 1;
        let mut fresh_replay = ReplayWindow::new();
        let bad_err = b.open_into_with_window(43, &bad_buf, &mut fresh_replay, &mut out);
        assert_eq!(bad_err, Err(CryptoError::Decrypt));
    }

    #[test]
    fn test_replay_window_word_idx_distinct_words() {
        let mut w = ReplayWindow::new();
        w.commit(0);
        assert!(w.check(64));
        assert!(w.check(128));
        w.commit(64);
        assert!(!w.check(64));
        assert!(!w.check(0));
        assert!(w.check(128));
    }

    #[test]
    fn test_promote_to_high_throughput_preserves_multi_word_state() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        w.commit(100);
        w.commit(200);
        w.commit(1000);
        w.commit(1500);
        w.promote_to_high_throughput();
        assert_eq!(w.profile(), ReplayProfile::HighThroughput);

        assert!(!w.check(100));
        assert!(!w.check(200));
        assert!(!w.check(1000));
        assert!(!w.check(1500));

        assert!(w.check(101));
        assert!(w.check(201));
        assert!(w.check(1001));
        assert!(w.check(1499));
    }

    #[test]
    fn test_promote_to_high_throughput_large_latest() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        let latest = 200 * 64 + 10;
        w.commit(latest);
        w.promote_to_high_throughput();

        assert!(
            w.check(72 * 64 + 10),
            "counter 72 * 64 + 10 was never committed and must be acceptable"
        );

        let mut w2 = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        w2.commit(73 * 64 + 10);
        w2.commit(latest);
        w2.promote_to_high_throughput();
        assert!(!w2.check(latest), "latest must still be marked seen");
        assert!(
            !w2.check(73 * 64 + 10),
            "tail counter in word 73 must be marked seen"
        );
    }

    #[test]
    fn test_replay_window_circular_word_clearing() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        w.commit(69);
        assert!(!w.check(69));

        w.commit(8192 + 74);
        assert!(!w.check(8192 + 74));

        assert!(
            w.check(8192 + 69),
            "counter 8192 + 69 must not be blocked by stale bit from counter 69"
        );
    }

    #[test]
    fn test_replay_window_consecutive_word_clearing() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        w.commit(130);
        w.commit(8192 + 70);
        w.commit(8192 + 135);
        assert!(
            w.check(8192 + 130),
            "counter 8192 + 130 must be accepted after word 2 is overtaken and cleared"
        );

        w.commit(5000);
        w.commit(5001);
        w.commit(5100);
        assert!(!w.check(5001), "counter 5001 must still be marked seen");
    }

    #[test]
    fn test_session_set_stride_and_send_counter() {
        let (mut a, _) = crate::test_session_pair();
        assert_eq!(a.send_counter(), 0);
        assert_ne!(a.send_counter(), 1);

        a.set_stride(5, 4).unwrap();
        assert_eq!(a.stride(), 4);
        assert_eq!(a.send_counter(), 5);

        a.set_stride(10, 0).unwrap();
        assert_eq!(a.stride(), 1);
        assert_eq!(a.send_counter(), 5);

        a.set_stride(3, 4).unwrap();
        assert_eq!(a.stride(), 4);
        assert_eq!(a.send_counter(), 7);
        assert_eq!(a.send_counter() % 4, 3);

        a.set_stride(1, 8).unwrap();
        assert_eq!(a.stride(), 8);
        assert_eq!(a.send_counter(), 9);
        assert_eq!(a.send_counter() % 8, 1);
    }

    /// Four sessions with one set of receive keys, as held by four shards.
    fn sharded_receivers() -> (Session, Vec<Session>) {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let sender = Session::from_raw_keys(&k1, &k2, 0, 1).unwrap();
        let mut shards: Vec<Session> = (0..4)
            .map(|k| Session::from_raw_keys(&k2, &k1, k, 4).unwrap())
            .collect();
        let shared = shards[0].share_replay();
        for s in &mut shards[1..] {
            s.use_replay(shared.clone());
        }
        (sender, shards)
    }

    /// #390: data noted by any shard's session is seen by all of them, and
    /// opening frames (data or control) does not by itself count as data.
    #[test]
    fn carried_data_is_shared_across_shards() {
        let (mut sender, mut shards) = sharded_receivers();
        let sealed = sender.seal(b"ctrl").unwrap();
        shards[1].open(sealed.counter, &sealed.ciphertext).unwrap();
        assert!(shards.iter().all(|s| !s.carried_data()));
        assert!(!sender.carried_data());
        shards[3].note_worker_data();
        shards[2].note_worker_data();
        assert!(shards[0].take_worker_data());
        assert!(!shards[0].take_worker_data());
        shards[0].note_data();
        assert!(!shards[0].take_worker_data());
        shards[1].note_worker_data();
        assert!(!sender.take_worker_data());
        assert!(shards[0].take_worker_data());
        assert!(shards.iter().all(Session::carried_data));
        assert!(!sender.carried_data(), "a different key set");
        let (_, other) = sharded_receivers();
        assert!(
            !other[0].carried_data(),
            "a new session starts without data"
        );
    }

    #[test]
    fn shared_replay_accepts_a_counter_once_across_sessions() {
        let (mut sender, mut shards) = sharded_receivers();
        for first in 0..8usize {
            let sealed = sender.seal(b"hello").unwrap();
            assert!(shards.iter().all(|s| s.check_replay(sealed.counter)));
            let got = shards[first % 4]
                .open(sealed.counter, &sealed.ciphertext)
                .unwrap();
            assert_eq!(got, b"hello");
            for s in &mut shards {
                assert!(!s.check_replay(sealed.counter));
                let mut buf = Vec::new();
                let c = sealed.counter;
                assert!(matches!(
                    s.open(c, &sealed.ciphertext),
                    Err(CryptoError::Replay)
                ));
                assert!(matches!(
                    s.open_into(c, &sealed.ciphertext, &mut buf),
                    Err(CryptoError::Replay)
                ));
                let mut in_place = sealed.ciphertext.clone();
                let len = in_place.len();
                assert!(matches!(
                    s.open_in_place(c, &mut in_place, len),
                    Err(CryptoError::Replay)
                ));
            }
        }
    }

    #[test]
    fn every_open_records_its_counter_in_the_shared_window() {
        let (mut sender, mut shards) = sharded_receivers();
        let a = sender.seal(b"a").unwrap();
        let b = sender.seal(b"b").unwrap();
        let c = sender.seal(b"c").unwrap();
        let mut out = Vec::new();
        shards[0]
            .open_into(a.counter, &a.ciphertext, &mut out)
            .unwrap();
        assert_eq!(out, b"a");
        let mut buf = b.ciphertext.clone();
        let len = buf.len();
        assert_eq!(
            shards[1].open_in_place(b.counter, &mut buf, len).unwrap(),
            1
        );
        shards[2].commit_replay(c.counter);
        for counter in [a.counter, b.counter, c.counter] {
            assert!(!shards[3].check_replay(counter));
        }
        assert_eq!(shards[3].replay_latest(), 2);
        assert!(shards[3].started());
    }

    #[test]
    fn a_failed_open_does_not_record_the_counter() {
        let (mut sender, mut shards) = sharded_receivers();
        let sealed = sender.seal(b"hello").unwrap();
        let mut forged = sealed.ciphertext.clone();
        forged[0] ^= 1;
        assert!(shards[0].open(sealed.counter, &forged).is_err());
        assert!(!shards[1].started());
        assert!(shards[1].open(sealed.counter, &sealed.ciphertext).is_ok());
    }

    /// Two shards that both checked a counter before either recorded it.
    #[test]
    fn racing_opens_accept_a_counter_once() {
        let (mut sender, shards) = sharded_receivers();
        let frames: Vec<_> = (0..2_000).map(|_| sender.seal(&[7; 64]).unwrap()).collect();
        let frames = std::sync::Arc::new(frames);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(shards.len()));
        let accepted: usize = shards
            .into_iter()
            .map(|mut s| {
                let (frames, barrier) = (frames.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let mut n = 0;
                    barrier.wait();
                    for f in frames.iter() {
                        n += usize::from(s.open(f.counter, &f.ciphertext).is_ok());
                    }
                    n
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .sum();
        assert_eq!(accepted, frames.len());
    }

    #[test]
    fn sharing_keeps_counters_already_seen_and_hands_out_one_window() {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let mut sender = Session::from_raw_keys(&k1, &k2, 0, 1).unwrap();
        let mut rx = Session::from_raw_keys(&k2, &k1, 0, 4).unwrap();
        let sealed = sender.seal(b"x").unwrap();
        rx.open(sealed.counter, &sealed.ciphertext).unwrap();

        let first = rx.share_replay();
        assert!(!rx.check_replay(sealed.counter));
        assert!(rx.check_replay(sealed.counter + 1));
        assert!(first.same_window(&rx.share_replay()));
        let other = Session::from_raw_keys(&k2, &k1, 1, 4).unwrap();
        assert!(!first.same_window(&other.share_replay()));
    }

    /// A sender's shards advance at different rates, and the receiver may have
    /// any number of shards itself.
    #[test]
    fn a_quiet_shard_of_the_sender_is_not_too_old() {
        for shards in 1..=8u64 {
            let mut rx = Session::from_raw_keys(&[2; 32], &[1; 32], 0, 1).unwrap();
            let busy = 840 * 20_000;
            rx.commit_replay(busy);
            assert_eq!(rx.replay_latest(), busy);
            for quiet in 1..shards {
                assert!(rx.check_replay(quiet), "shard {quiet} of {shards}");
                rx.commit_replay(quiet);
                assert!(!rx.check_replay(quiet));
            }
            assert!(!rx.check_replay(0), "the busy shard's own is too old");
        }
    }

    #[test]
    fn a_session_accepts_each_counter_once_however_late() {
        let mut rx = Session::from_raw_keys(&[2; 32], &[1; 32], 0, 1).unwrap();
        let late: Vec<u64> = (0..200_000).filter(|c| c % 7 == 3).collect();
        for c in (0..200_000u64).filter(|c| c % 7 != 3) {
            assert!(rx.check_replay(c));
            rx.commit_replay(c);
        }
        for c in late {
            assert!(rx.check_replay(c), "{c} arrived late");
            rx.commit_replay(c);
        }
        assert!((0..200_000).all(|c| !rx.check_replay(c)));
        assert!(rx.check_replay(200_000));
    }

    /// The ring forgets a whole word at a time; what it forgot must be too old.
    #[test]
    fn a_counter_once_seen_is_never_accepted_again() {
        for profile in [
            ReplayProfile::Standard,
            ReplayProfile::HighThroughput,
            ReplayProfile::PerClass,
        ] {
            for extra in [0, 1, 10, 62, 63, 64, 65, 1000] {
                let latest = profile.bits() + extra;
                let mut w = ReplayWindow::new_with_profile(profile);
                for c in 0..=latest {
                    assert!(w.check_and_set(c));
                }
                let again = (0..=latest).find(|c| w.check(*c));
                assert_eq!(again, None, "{profile:?}, latest {latest}");
                let floor = w.floor();
                assert_eq!(latest / 64 - floor / 64, profile.words() as u64 - 1);
                assert_eq!(floor % 64, 0);
            }
        }
    }

    #[test]
    fn a_late_counter_at_the_floor_is_accepted_and_one_below_is_not() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::PerClass);
        w.commit(5_000);
        let floor = w.floor();
        assert!(!w.check(floor - 1));
        assert!(w.check(floor));
        w.commit(floor);
        assert!(!w.check(floor));
    }

    #[test]
    fn the_floor_is_in_counters_not_class_positions() {
        let mut s = Session::from_raw_keys(&[2; 32], &[1; 32], 0, 1).unwrap();
        s.commit_replay(840 * 6_400 + 5);
        // Eight words are held, the newest being word 100.
        assert_eq!(s.replay_floor(), 840 * 93 * 64 + 5);
        assert!(s.check_replay(s.replay_floor()));
        assert!(!s.check_replay(s.replay_floor() - 840));
    }

    #[test]
    fn a_shared_replay_names_itself() {
        let s = Session::from_raw_keys(&[2; 32], &[1; 32], 0, 1).unwrap();
        assert_eq!(format!("{:?}", s.share_replay()), "SharedReplay");
    }

    #[test]
    fn set_stride_keeps_a_shared_window() {
        let mut s = Session::from_raw_keys(&[2; 32], &[1; 32], 0, 4).unwrap();
        let shared = s.share_replay();
        s.set_stride(1, 2).unwrap();
        assert_eq!(s.stride(), 2);
        assert!(shared.same_window(&s.share_replay()));
    }

    #[test]
    fn test_session_set_stride_rejected_after_traffic() {
        let (mut a, mut b) = crate::test_session_pair();
        assert!(!a.started());
        assert!(!b.started());

        // Stride configuration succeeds before any traffic
        assert!(a.set_stride(0, 2).is_ok());
        assert!(b.set_stride(0, 2).is_ok());

        // Seal a frame from a
        let sealed = a.seal(b"hello world").expect("seals frame");
        assert!(a.started());

        // Reconfiguring stride on a after sealing must fail (GHSA-c9px-46f5-763p)
        assert!(matches!(a.set_stride(1, 4), Err(CryptoError::Replay)));

        // b has not received yet, stride configuration still succeeds
        assert!(!b.started());

        // b opens the frame
        let plain = b
            .open(sealed.counter, &sealed.ciphertext)
            .expect("opens frame");
        assert_eq!(plain, b"hello world");
        assert!(b.started());

        // Reconfiguring stride on b after opening must fail (GHSA-c9px-46f5-763p)
        assert!(matches!(b.set_stride(1, 4), Err(CryptoError::Replay)));
    }

    #[test]
    fn test_session_seal_in_place_and_open_in_place_boundaries() {
        let (mut a, mut b) = crate::test_session_pair();
        let mut buf = [0u8; 32];
        let ctr = a.seal_in_place(&mut buf[..16], 0).unwrap();
        assert_eq!(ctr, 0);

        assert_eq!(
            a.seal_in_place(&mut buf[..15], 0),
            Err(CryptoError::Decrypt)
        );

        assert_eq!(b.open_in_place(0, &mut buf, 15), Err(CryptoError::Decrypt));
        assert_eq!(b.open_in_place(0, &mut buf, 0), Err(CryptoError::Decrypt));

        assert_eq!(
            b.open_in_place(0, &mut buf[..10], 16),
            Err(CryptoError::Decrypt)
        );

        let mut exact = [0u8; 16];
        let ctr2 = a.seal_in_place(&mut exact, 0).unwrap();
        assert_eq!(b.open_in_place(ctr2, &mut exact, 16).unwrap(), 0);
    }

    #[test]
    fn pq_keypair_encapsulate_decapsulate_roundtrip() {
        let (ek, dk) = generate_pq_keypair();
        assert_eq!(ek.0.len(), PQ_ENCAPS_KEY_LEN);

        let (ct, ss_sender) = pq_encapsulate(&ek).expect("encapsulation succeeds");
        assert_eq!(ct.0.len(), PQ_CIPHERTEXT_LEN);
        assert_eq!(ss_sender.len(), PQ_SHARED_SECRET_LEN);

        let ss_recipient = pq_decapsulate(&dk, &ct).expect("decapsulation succeeds");
        assert_eq!(
            *ss_sender, *ss_recipient,
            "both sides agree on 32-byte shared secret"
        );
    }

    #[test]
    fn pq_encapsulate_rejects_fips203_invalid_modulus() {
        let (mut ek, _dk) = generate_pq_keypair();
        ek.0[0] = 0xFF;
        ek.0[1] = 0x0F;
        let res = pq_encapsulate(&ek);
        assert!(
            res.is_err(),
            "encapsulation must reject coefficient >= 3329"
        );
    }

    #[test]
    fn pq_decapsulate_implicit_rejection_on_tampered_ciphertext() {
        let (ek, dk) = generate_pq_keypair();
        let (mut ct, ss_sender) = pq_encapsulate(&ek).expect("encapsulation succeeds");

        ct.0[0] ^= 0x01;
        let ss_recipient =
            pq_decapsulate(&dk, &ct).expect("decapsulation succeeds via implicit rejection");
        assert_ne!(
            *ss_sender, *ss_recipient,
            "FIPS 203 implicit rejection must yield a distinct pseudorandom secret on tampered ciphertext"
        );
    }

    #[test]
    fn pq_decaps_key_debug_redacted() {
        let (_ek, dk) = generate_pq_keypair();
        assert_eq!(format!("{:?}", dk), "PqDecapsKey([REDACTED])");
    }

    #[test]
    fn pq_encapsulate_rejects_fips203_invalid_modulus_second_coeff() {
        let (mut ek, _dk) = generate_pq_keypair();
        ek.0[0] = 0x00;
        ek.0[1] = 0xF0;
        ek.0[2] = 0xFF;
        let res = pq_encapsulate(&ek);
        assert!(
            res.is_err(),
            "encapsulation must reject second coefficient >= 3329"
        );
    }

    #[test]
    fn pq_hybrid_handshake_roundtrip_with_payload() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();

        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);

        let cert_a = b"initiator-test-certificate-128b";
        let cert_b = b"responder-test-certificate-128b";

        // Msg 1: Initiator -> Responder
        let msg1 = ini.write_message(cert_a).unwrap();
        assert_eq!(msg1.len(), FLIGHT_1_BASE_LEN + cert_a.len());

        let p1 = res.read_message(&msg1).unwrap();
        assert_eq!(p1, cert_a);
        assert_eq!(res.remote_static(), Some(init_kp.public));

        // Msg 2: Responder -> Initiator
        let msg2 = res.write_message(cert_b).unwrap();
        assert_eq!(msg2.len(), FLIGHT_2_BASE_LEN + cert_b.len());

        let p2 = ini.read_message(&msg2).unwrap();
        assert_eq!(p2, cert_b);
        assert_eq!(ini.remote_static(), Some(resp_kp.public));

        assert!(ini.is_finished());
        assert!(res.is_finished());
        assert_eq!(ini.channel_binding(), res.channel_binding());

        let (ini_send, ini_recv) = ini.raw_split_keys();
        let (res_send, res_recv) = res.raw_split_keys();
        assert_eq!(ini_send, res_recv);
        assert_eq!(ini_recv, res_send);

        let mut ini_session = ini.into_session().unwrap();
        let mut res_session = res.into_session().unwrap();
        let sealed = ini_session.seal(b"quantum safe transport payload").unwrap();
        let opened = res_session
            .open(sealed.counter, &sealed.ciphertext)
            .unwrap();
        assert_eq!(opened, b"quantum safe transport payload");
    }

    #[test]
    fn pq_hybrid_handshake_rejects_tampered_ciphertext() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();

        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);

        let msg1 = ini.write_message(b"certA").unwrap();
        let _ = res.read_message(&msg1).unwrap();
        let mut msg2 = res.write_message(b"certB").unwrap();

        msg2[10] ^= 0x01;
        let err = ini.read_message(&msg2);
        assert!(
            err.is_err(),
            "tampered msg2 must fail handshake verification"
        );
    }

    #[test]
    fn pq_handshake_read_message_rejects_truncated_message() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();

        let (mut ini, mut res) = test_handshake_pair_with_keys(&init_kp, &resp_kp);

        let msg1 = ini.write_message(b"certA").unwrap();
        assert!(res.read_message(&msg1[..10]).is_err());

        // A failed read_message aborts that handshake state.
        // Use a fresh pair to test initiator rejection of truncated msg2.
        let (mut ini2, mut res2) = test_handshake_pair_with_keys(&init_kp, &resp_kp);
        let msg1_2 = ini2.write_message(b"certA").unwrap();
        let _ = res2.read_message(&msg1_2).unwrap();
        let msg2 = res2.write_message(b"certB").unwrap();

        let truncated = vec![0u8; FLIGHT_2_BASE_LEN - 1];
        assert!(ini2.read_message(&truncated).is_err());
        assert!(ini2.read_message(&msg2[..FLIGHT_2_BASE_LEN - 1]).is_err());
    }

    #[test]
    fn session_check_replay_is_non_committing() {
        let (a, mut b) = crate::test_session_pair();
        assert!(b.check_replay(1));
        assert!(b.check_replay(1));

        let sealed = a.seal_with_counter(1, b"hello").unwrap();
        let opened = b.open(sealed.counter, &sealed.ciphertext).unwrap();
        assert_eq!(opened, b"hello");

        assert!(!b.check_replay(1));
    }

    #[test]
    fn pq_decaps_key_zeroize_clears_state() {
        let (_, mut dk) = generate_pq_keypair();
        assert!(dk.0.is_some());
        use zeroize::Zeroize;
        dk.zeroize();
        assert!(dk.0.is_none());
    }

    #[test]
    fn test_pq_encaps_and_ciphertext_debug_and_from_bytes() {
        use std::str::FromStr;

        let (ek, dk) = generate_pq_keypair();
        let dbg_ek = format!("{:?}", ek);
        assert!(dbg_ek.contains("PqEncapsKey"));

        let ct_vec = vec![0x77u8; PqKemAlgorithm::MlKem768.ciphertext_len()];
        let ct = PqCiphertext::from(ct_vec.as_slice());
        let dbg_ct = format!("{:?}", ct);
        assert!(dbg_ct.contains("PqCiphertext"));

        // Test PqDecapsKey::from_bytes length checks
        assert!(PqDecapsKey::from_bytes(PqKemAlgorithm::MlKem512, &[0u8; 10]).is_err());
        assert!(PqDecapsKey::from_bytes(PqKemAlgorithm::MlKem768, &[0u8; 10]).is_err());
        assert!(PqDecapsKey::from_bytes(PqKemAlgorithm::MlKem1024, &[0u8; 10]).is_err());

        // Test PqDecapsKey::from_bytes exact length works
        let dk_bytes = dk.to_bytes();
        assert!(PqDecapsKey::from_bytes(PqKemAlgorithm::MlKem768, &dk_bytes).is_ok());

        // Test pq_decapsulate_to_slice length checks
        let mut ss_out = [0u8; 32];
        let correct_ct = vec![0u8; PqKemAlgorithm::MlKem768.ciphertext_len()];
        let wrong_ct = vec![0u8; 10];
        let wrong_dk = vec![0u8; 10];

        // wrong dk, right ct
        assert_eq!(
            pq_decapsulate_to_slice(
                PqKemAlgorithm::MlKem768,
                &wrong_dk,
                &correct_ct,
                &mut ss_out
            ),
            Err(CryptoError::Handshake)
        );
        // right dk, wrong ct
        assert_eq!(
            pq_decapsulate_to_slice(PqKemAlgorithm::MlKem768, &dk_bytes, &wrong_ct, &mut ss_out),
            Err(CryptoError::Handshake)
        );
        // both wrong
        assert_eq!(
            pq_decapsulate_to_slice(PqKemAlgorithm::MlKem768, &wrong_dk, &wrong_ct, &mut ss_out),
            Err(CryptoError::Handshake)
        );

        // Test PqKemAlgorithm methods & traits
        assert_eq!(
            PqKemAlgorithm::MlKem512.kdf_context(),
            "yip-compat-mlkem512-v1"
        );
        assert_eq!(
            PqKemAlgorithm::MlKem768.kdf_context(),
            "yip-compat-mlkem768-v1"
        );
        assert_eq!(
            PqKemAlgorithm::MlKem1024.kdf_context(),
            "yip-compat-mlkem1024-v1"
        );

        assert_eq!(PqKemAlgorithm::MlKem512.as_str(), "mlkem512");
        assert_eq!(PqKemAlgorithm::MlKem768.as_str(), "mlkem768");
        assert_eq!(PqKemAlgorithm::MlKem1024.as_str(), "mlkem1024");

        assert_eq!(format!("{}", PqKemAlgorithm::MlKem512), "mlkem512");
        assert_eq!(format!("{}", PqKemAlgorithm::MlKem768), "mlkem768");
        assert_eq!(format!("{}", PqKemAlgorithm::MlKem1024), "mlkem1024");

        assert_eq!(
            PqKemAlgorithm::from_str("mlkem512").unwrap(),
            PqKemAlgorithm::MlKem512
        );
        assert_eq!(
            PqKemAlgorithm::from_str("mlkem768").unwrap(),
            PqKemAlgorithm::MlKem768
        );
        assert_eq!(
            PqKemAlgorithm::from_str("mlkem1024").unwrap(),
            PqKemAlgorithm::MlKem1024
        );
        assert!(PqKemAlgorithm::from_str("unknown").is_err());

        // Handshake algorithm getter & remote_pq_ek
        let kp1 = generate_keypair();
        let kp2 = generate_keypair();
        let hs_512 =
            Handshake::initiator_with_kem(&kp1.private, &kp2.public, PqKemAlgorithm::MlKem512)
                .unwrap();
        assert_eq!(hs_512.algorithm(), PqKemAlgorithm::MlKem512);
        let hs_768 =
            Handshake::initiator_with_kem(&kp1.private, &kp2.public, PqKemAlgorithm::MlKem768)
                .unwrap();
        assert_eq!(hs_768.algorithm(), PqKemAlgorithm::MlKem768);
        let hs_1024 =
            Handshake::initiator_with_kem(&kp1.private, &kp2.public, PqKemAlgorithm::MlKem1024)
                .unwrap();
        assert_eq!(hs_1024.algorithm(), PqKemAlgorithm::MlKem1024);

        let ek_resp = vec![0x33u8; PqKemAlgorithm::MlKem768.encaps_key_len()];
        let init_inner = InitiatorHandshake::new_with_algo(
            PqKemAlgorithm::MlKem768,
            &kp1.private,
            &kp2.public,
            &ek_resp,
            &[0u8; 32],
            &[],
        )
        .unwrap();
        assert_eq!(init_inner.remote_pq_ek(), &ek_resp[..]);
    }

    #[test]
    fn test_public_identity_cannot_derive_pq_decaps_key() {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();
        let mut res = Handshake::responder(&resp_kp.private).unwrap();
        let resp_ek = res.local_pq_ek().unwrap();
        let mut ini = Handshake::initiator_with_remote_pq_ek(
            &init_kp.private,
            &resp_kp.public,
            resp_ek.as_bytes(),
        )
        .unwrap();

        // Initiator writes Flight 1
        let flight_1 = ini.write_message(b"hello post-quantum").unwrap();

        // Passive attacker attempts to reconstruct decapsulation key using ONLY resp_kp.public
        let mut attacker_hasher = blake3::Hasher::new_derive_key(PQ_KEM_STATIC_KEY_CONTEXT_V2);
        attacker_hasher.update(&resp_kp.public);
        attacker_hasher.update(PqKemAlgorithm::MlKem768.as_str().as_bytes());
        let mut seed = [0u8; 64];
        attacker_hasher.finalize_xof().fill(&mut seed);
        let (_forged_ek, forged_dk) =
            generate_pq_keypair_from_seed_for_algo(PqKemAlgorithm::MlKem768, &seed);
        seed.zeroize();

        // Real responder decapsulates flight 1 successfully
        let res_payload = res.read_message(&flight_1).unwrap();
        assert_eq!(res_payload, b"hello post-quantum");

        // Attacker attempting to decrypt Flight 1 using reconstructed dk from public identity fails (GHSA-cw9q-4c58-hv9p)
        let attacker_responder = ResponderHandshake::new_with_algo(
            PqKemAlgorithm::MlKem768,
            &[0x99u8; 32],
            resp_ek.as_bytes(),
            &[0u8; 32],
            &[],
        )
        .unwrap();
        let forged_dk_bytes = Zeroizing::new(forged_dk.to_bytes());
        let mut attacker_hs = Handshake {
            role: HandshakeRole::Responder(Box::new((attacker_responder, forged_dk_bytes))),
        };
        assert!(attacker_hs.read_message(&flight_1).is_err());
    }

    #[test]
    fn test_register_and_lookup_test_peer_key() {
        let pubk = [0x55; 32];
        let privk = [0x66; 32];
        assert_eq!(lookup_test_peer_key(&pubk), None);
        register_test_peer_key(pubk, privk);
        assert_eq!(lookup_test_peer_key(&pubk), Some(privk));
        assert_eq!(lookup_test_peer_key(&[0x77; 32]), None);
    }

    #[test]
    fn test_initiator_without_remote_pq_ek_unknown_peer_fails() {
        let local_priv = [0x11; 32];
        let unknown_peer_pub = [0x99; 32];
        let res = Handshake::initiator_with_kem_and_pq_ek(
            &local_priv,
            &unknown_peer_pub,
            PqKemAlgorithm::MlKem768,
            None,
        );
        assert!(matches!(res, Err(CryptoError::Handshake)));
    }

    #[test]
    fn test_session_reserve_counters_advances_and_prevents_mutation() {
        let (k_send, k_recv) = ([0x33u8; 32], [0x44u8; 32]);
        let mut session = Session::from_raw_keys(&k_send, &k_recv, 10, 2).unwrap();
        assert_eq!(session.send_counter(), 10);
        assert!(!session.started());

        // First reservation of 5 counters with stride 2:
        // Expected start: 10, advances by 5 * 2 = 10, new send_counter: 20
        let start1 = session.reserve_counters(5).unwrap();
        assert_eq!(start1, 10);
        assert_ne!(start1, 0);
        assert_ne!(start1, 1);
        assert_eq!(session.send_counter(), 20);
        assert!(session.started());

        // Second reservation of 3 counters:
        // Expected start: 20, advances by 3 * 2 = 6, new send_counter: 26
        let start2 = session.reserve_counters(3).unwrap();
        assert_eq!(start2, 20);
        assert_ne!(start2, 0);
        assert_ne!(start2, 1);
        assert_eq!(session.send_counter(), 26);

        // Counter overflow test
        let mut overflow_session =
            Session::from_raw_keys(&k_send, &k_recv, u64::MAX - 2, 2).unwrap();
        assert!(matches!(
            overflow_session.reserve_counters(2),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn test_session_commit_replay_updates_window_and_rejects_replays() {
        let (k_send, k_recv) = ([0x55u8; 32], [0x66u8; 32]);
        let mut session = Session::from_raw_keys(&k_send, &k_recv, 0, 1).unwrap();

        // Check before commit: should be accepted
        assert!(session.check_replay(42));
        assert!(session.check_replay(100));

        // Commit 42 into the window
        session.commit_replay(42);

        // Immediately after commit: 42 MUST be rejected as replay
        assert!(
            !session.check_replay(42),
            "counter 42 must be rejected after commit_replay"
        );
        assert_eq!(session.replay_latest(), 42);

        // Commit 100 into the window
        session.commit_replay(100);
        assert!(
            !session.check_replay(100),
            "counter 100 must be rejected after commit_replay"
        );
        assert_eq!(session.replay_latest(), 100);
    }

    #[test]
    fn independent_pq_seeds_produce_distinct_encaps_keys() {
        let kp = generate_keypair();
        let seed1 = generate_pq_seed();
        let seed2 = generate_pq_seed();
        assert_ne!(&*seed1, &[0u8; 64]);
        assert_ne!(&*seed2, &[0u8; 64]);
        assert_ne!(&*seed1, &*seed2);

        for algo in [
            PqKemAlgorithm::MlKem512,
            PqKemAlgorithm::MlKem768,
            PqKemAlgorithm::MlKem1024,
        ] {
            let hs1 = Handshake::responder_with_kem_and_seed(&kp.private, &seed1, algo).unwrap();
            let hs2 = Handshake::responder_with_kem_and_seed(&kp.private, &seed2, algo).unwrap();
            let ek1 = hs1.local_pq_ek().unwrap();
            let ek2 = hs2.local_pq_ek().unwrap();
            assert_ne!(
                ek1.as_bytes(),
                ek2.as_bytes(),
                "same X25519 private key with distinct seeds must yield distinct ML-KEM keys ({algo:?})"
            );
            let (ek_legacy, _) = derive_pq_keypair(&kp.private, algo);
            assert_ne!(ek1.as_bytes(), ek_legacy.as_bytes());
            assert_ne!(ek2.as_bytes(), ek_legacy.as_bytes());
        }
    }

    #[test]
    fn responder_with_kem_and_seed_accepts_seed_ek_and_rejects_legacy_ek() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let pq_seed = generate_pq_seed();

        for algo in [
            PqKemAlgorithm::MlKem512,
            PqKemAlgorithm::MlKem768,
            PqKemAlgorithm::MlKem1024,
        ] {
            let (ek_seed, _) = generate_pq_keypair_from_seed_for_algo(algo, &pq_seed);
            let (ek_legacy, _) = derive_pq_keypair(&resp_kp.private, algo);
            assert_ne!(ek_seed.as_bytes(), ek_legacy.as_bytes());

            // 1. Handshake with the seed-derived ek succeeds.
            let mut ini_ok = Handshake::initiator_with_remote_pq_ek(
                &init_kp.private,
                &resp_kp.public,
                ek_seed.as_bytes(),
            )
            .unwrap();
            let mut res_ok =
                Handshake::responder_with_kem_and_seed(&resp_kp.private, &pq_seed, algo).unwrap();

            let msg1 = ini_ok.write_message(b"ping").unwrap();
            assert_eq!(res_ok.read_message(&msg1).unwrap(), b"ping");
            let msg2 = res_ok.write_message(b"pong").unwrap();
            assert_eq!(ini_ok.read_message(&msg2).unwrap(), b"pong");

            let mut s_ini = ini_ok.into_session().unwrap();
            let mut s_res = res_ok.into_session().unwrap();
            let sealed = s_ini.seal(b"seeded-session").unwrap();
            assert_eq!(
                s_res.open(sealed.counter, &sealed.ciphertext).unwrap(),
                b"seeded-session"
            );

            // 2. Handshake using the legacy X25519-derived ek fails against the seeded responder.
            let mut ini_legacy = Handshake::initiator_with_remote_pq_ek(
                &init_kp.private,
                &resp_kp.public,
                ek_legacy.as_bytes(),
            )
            .unwrap();
            let mut res_seeded =
                Handshake::responder_with_kem_and_seed(&resp_kp.private, &pq_seed, algo).unwrap();
            let msg1_legacy = ini_legacy.write_message(b"ping").unwrap();
            assert!(
                res_seeded.read_message(&msg1_legacy).is_err(),
                "responder_with_kem_and_seed must reject handshake encapsulated to legacy X25519-derived ek ({algo:?})"
            );
        }
    }
}
