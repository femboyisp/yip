//! AEAD session management, directional transport ciphers, sliding replay windows, and rekeying.
//!
//! Provides [`Session`], [`SessionPair`], [`ChaCha20Poly1305Cipher`], and [`ReplayWindow`].
//! Transport sessions are established from completed Noise handshakes via `split()`
//! and support monotonic sequence counters and 120s epoch rekeying via BLAKE3 ratchet (domain tag `0x04`).

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use zeroize::{Zeroize, Zeroizing};

use crate::symmetric::SymmetricState;
use crate::CryptoError;

/// Noise ChaChaPoly nonce: 4 zero bytes ++ 8-byte little-endian counter.
pub fn noise_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

/// Standard profile replay window parameters (1 KB bitmap).
pub const REPLAY_WINDOW_BITS_STANDARD: u64 = 8_192;
pub const REPLAY_WORDS_STANDARD: usize = 128;

/// HighThroughput profile replay window parameters (16 KB bitmap).
pub const REPLAY_WINDOW_BITS_HIGH_THROUGHPUT: u64 = 131_072;
pub const REPLAY_WORDS_HIGH_THROUGHPUT: usize = 2048;

/// PerClass profile replay window parameters (64 byte bitmap).
pub const REPLAY_WINDOW_BITS_PER_CLASS: u64 = 512;
pub const REPLAY_WORDS_PER_CLASS: usize = 8;

/// Number of past counters the replay window tracks behind the latest in HighThroughput mode.
pub const REPLAY_WINDOW_BITS: u64 = REPLAY_WINDOW_BITS_HIGH_THROUGHPUT;
pub const REPLAY_WORDS: usize = REPLAY_WORDS_HIGH_THROUGHPUT;

/// Sizing profile for the sliding replay window bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayProfile {
    /// 1 KB bitmap tracking 8,192 bits behind the latest seen counter.
    /// Fits tightly into L1/L2 cache for standard latency-critical connections.
    Standard,
    /// 16 KB bitmap tracking 131,072 bits behind the latest seen counter.
    /// Designed for multi-gigabit multi-core pipelines absorbing high burst jitter.
    HighThroughput,
    /// 64 byte bitmap, for one of a session's many counter classes.
    PerClass,
}

impl ReplayProfile {
    /// Number of past counters tracked behind the latest counter.
    #[inline]
    pub const fn bits(self) -> u64 {
        match self {
            Self::Standard => REPLAY_WINDOW_BITS_STANDARD,
            Self::HighThroughput => REPLAY_WINDOW_BITS_HIGH_THROUGHPUT,
            Self::PerClass => REPLAY_WINDOW_BITS_PER_CLASS,
        }
    }

    /// Number of 64-bit words in the circular ring bitmap.
    #[inline]
    pub const fn words(self) -> usize {
        match self {
            Self::Standard => REPLAY_WORDS_STANDARD,
            Self::HighThroughput => REPLAY_WORDS_HIGH_THROUGHPUT,
            Self::PerClass => REPLAY_WORDS_PER_CLASS,
        }
    }
}

/// A replay window's ring of words: in place for [`ReplayProfile::PerClass`],
/// which a session has 840 of, and on the heap for the larger profiles.
#[derive(Clone)]
enum Bitmap {
    Inline([u64; REPLAY_WORDS_PER_CLASS]),
    Heap(Box<[u64]>),
}

impl Bitmap {
    fn new(words: usize) -> Self {
        if words == REPLAY_WORDS_PER_CLASS {
            Self::Inline([0; REPLAY_WORDS_PER_CLASS])
        } else {
            Self::Heap(vec![0u64; words].into_boxed_slice())
        }
    }
}

impl std::ops::Deref for Bitmap {
    type Target = [u64];

    fn deref(&self) -> &[u64] {
        match self {
            Self::Inline(words) => words,
            Self::Heap(words) => words,
        }
    }
}

impl std::ops::DerefMut for Bitmap {
    fn deref_mut(&mut self) -> &mut [u64] {
        match self {
            Self::Inline(words) => words,
            Self::Heap(words) => words,
        }
    }
}

/// A wide sliding replay window over a monotonic `u64` counter using a circular word ring.
#[derive(Clone)]
pub struct ReplayWindow {
    profile: ReplayProfile,
    latest: u64,
    bitmap: Bitmap,
    started: bool,
    /// Grows from `Standard` to `HighThroughput` before it first reuses a slot.
    grows: bool,
    /// The lowest word any committed counter fell in.
    low_word: u64,
}

impl ReplayWindow {
    /// Create a replay window with the default `HighThroughput` profile (16 KB / 131,072 bits).
    pub fn new() -> Self {
        Self::new_with_profile(ReplayProfile::HighThroughput)
    }

    /// A `Standard` window (1 KB) that grows to `HighThroughput` (16 KB) once
    /// traffic would make it reuse a slot: before then it still holds every
    /// counter it accepted, so growing loses none of them. An idle session
    /// stays small; a busy one gets the wide window.
    pub fn growing() -> Self {
        Self {
            grows: true,
            ..Self::new_with_profile(ReplayProfile::Standard)
        }
    }

    /// Create a replay window configured with a specific sizing profile.
    pub fn new_with_profile(profile: ReplayProfile) -> Self {
        let words = profile.words();
        Self {
            profile,
            latest: 0,
            bitmap: Bitmap::new(words),
            started: false,
            grows: false,
            low_word: 0,
        }
    }

    /// Current sizing profile of the replay window.
    pub fn profile(&self) -> ReplayProfile {
        self.profile
    }

    /// Heap bytes this window holds outside itself.
    pub fn heap_bytes(&self) -> usize {
        match &self.bitmap {
            Bitmap::Inline(_) => 0,
            Bitmap::Heap(words) => std::mem::size_of_val(&**words),
        }
    }

    /// Returns true if this replay window has committed at least one counter.
    pub fn started(&self) -> bool {
        self.started
    }

    /// Dynamically promote window capacity to `HighThroughput` (16 KB / 131,072 bits).
    /// Preserves all previously seen counters without dropping replay protection.
    pub fn promote_to_high_throughput(&mut self) {
        if self.profile == ReplayProfile::HighThroughput {
            return;
        }
        let old_words = self.bitmap.len();
        let new_words = ReplayProfile::HighThroughput.words();
        let mut new_bitmap = Bitmap::new(new_words);

        if self.started {
            let latest_word = self.latest / 64;
            let start_word = latest_word.saturating_sub((old_words - 1) as u64);
            for w in start_word..=latest_word {
                let old_idx = (w as usize) & (old_words - 1);
                let new_idx = (w as usize) & (new_words - 1);
                new_bitmap[new_idx] = self.bitmap[old_idx];
            }
        }

        self.profile = ReplayProfile::HighThroughput;
        self.bitmap = new_bitmap;
    }

    #[inline]
    fn word_idx(&self, counter: u64) -> usize {
        ((counter / 64) as usize) & (self.bitmap.len() - 1)
    }

    #[inline]
    fn bit_mask(counter: u64) -> u64 {
        crate::replay_math::bit_mask(counter)
    }

    /// Whether `counter`, at most `latest`, is in a word the ring has reused. The
    /// word of `latest` is only partly filled, so this starts before a counter is
    /// `bits` behind.
    #[inline]
    fn is_too_old(&self, counter: u64) -> bool {
        crate::replay_math::is_too_old(self.latest, counter, self.bitmap.len() as u64)
    }

    /// Would `counter` be accepted right now? Read-only - does not mutate state.
    pub fn check(&self, counter: u64) -> bool {
        if !self.started {
            return true;
        }
        if counter > self.latest {
            true
        } else {
            if self.is_too_old(counter) {
                return false;
            }
            let idx = self.word_idx(counter);
            let mask = Self::bit_mask(counter);
            (self.bitmap[idx] & mask) == 0
        }
    }

    /// Record `counter` as seen, advancing the window. Must be preceded by check().
    pub fn commit(&mut self, counter: u64) {
        if !self.started {
            self.started = true;
            self.latest = counter;
            self.low_word = counter / 64;
            let idx = self.word_idx(counter);
            self.bitmap[idx] = Self::bit_mask(counter);
            return;
        }

        if counter > self.latest {
            // Grow while the ring still holds every counter it accepted:
            // before this one would reuse the slot of the lowest of them.
            if self.grows && counter / 64 - self.low_word >= self.bitmap.len() as u64 {
                self.grows = false;
                self.promote_to_high_throughput();
            }
            let diff = counter - self.latest;
            let window_bits = self.profile.bits();
            let total_words = self.bitmap.len();
            if diff >= window_bits {
                // Large leap: clear entire bitmap
                self.bitmap.fill(0);
            } else {
                // Clear any words in the circular ring that were overtaken
                let old_word = self.latest / 64;
                let new_word = counter / 64;
                if new_word > old_word {
                    let words_to_clear = ((new_word - old_word) as usize).min(total_words);
                    for w in 1..=words_to_clear {
                        let idx = ((old_word + w as u64) as usize) & (total_words - 1);
                        self.bitmap[idx] = 0;
                    }
                }
            }
            self.latest = counter;
            let idx = self.word_idx(counter);
            self.bitmap[idx] |= Self::bit_mask(counter);
        } else {
            if !self.is_too_old(counter) {
                let idx = self.word_idx(counter);
                self.bitmap[idx] |= Self::bit_mask(counter);
                self.low_word = self.low_word.min(counter / 64);
            }
        }
    }

    /// Convenience helper to check and commit a counter in one step.
    /// Used by test harnesses and benchmark suites.
    pub fn check_and_set(&mut self, counter: u64) -> bool {
        if self.check(counter) {
            self.commit(counter);
            true
        } else {
            false
        }
    }

    /// Returns the greatest counter accepted so far (or 0 if unstarted).
    pub fn latest(&self) -> u64 {
        self.latest
    }

    /// Returns the minimum counter that could be accepted without being rejected as too old.
    pub fn floor(&self) -> u64 {
        if !self.started {
            0
        } else {
            let oldest_word = (self.latest / 64).saturating_sub(self.bitmap.len() as u64 - 1);
            oldest_word * 64
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// ChaCha20-Poly1305 AEAD cipher supporting zero-copy in-place encryption and decryption
/// directly within pre-allocated network packet buffers (such as AF_XDP UMEM chunks).
pub struct ChaCha20Poly1305Cipher {
    key: LessSafeKey,
}

impl std::fmt::Debug for ChaCha20Poly1305Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChaCha20Poly1305Cipher")
            .finish_non_exhaustive()
    }
}

/// Overwrite the stack below the caller, further down than making a key
/// reaches.
#[inline(never)]
fn clear_stack() {
    std::hint::black_box(&mut [0u8; 16 * 1024]);
}

/// Erase the key when the cipher goes: see [`ChaCha20Poly1305Cipher::erase`].
/// Clearing or replacing a slot that holds a cipher (`slot = None`,
/// `slot = new`) drops the old one where it lies, so it is erased in place.
impl Drop for ChaCha20Poly1305Cipher {
    fn drop(&mut self) {
        self.erase();
    }
}

impl ChaCha20Poly1305Cipher {
    /// Creates a new cipher instance from a 32-byte symmetric key.
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Self::key_from(&key),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "32-byte array is always valid for ChaCha20-Poly1305"
    )]
    fn key_from(key: &[u8; 32]) -> LessSafeKey {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
            .expect("32-byte key is valid for ChaCha20-Poly1305");
        LessSafeKey::new(unbound)
    }

    /// Overwrite this cipher's key schedule, where it lies, with an all-zero
    /// key's. ring keeps the raw key inside `LessSafeKey` and never scrubs
    /// it, so this is the only way to reach those bytes.
    ///
    /// Best effort: it reaches only this cipher's own memory. Copies made
    /// before (a cipher moved by value, a key on a stack frame since
    /// returned, an allocation freed and not yet reused) are out of reach.
    pub fn erase(&mut self) {
        // ring's key type has room for larger keys, and what this one leaves
        // unused is copied along from the stack: clear that first.
        clear_stack();
        self.overwrite();
    }

    /// Never inlined: its frame must lie where [`clear_stack`]'s was.
    #[inline(never)]
    fn overwrite(&mut self) {
        self.key = Self::key_from(&[0; 32]);
        // Keep the compiler from dropping the store as dead before a free.
        std::hint::black_box(&self.key);
    }

    /// Seal plaintext in-place inside `buf[..plaintext_len]`, writing the 16-byte Poly1305
    /// authentication tag immediately following the ciphertext into `buf[plaintext_len..plaintext_len + 16]`.
    ///
    /// The buffer must have capacity of at least `plaintext_len + 16` bytes.
    /// Returns the total sealed ciphertext length (`plaintext_len + 16`).
    pub fn seal_in_place(
        &self,
        counter: u64,
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, CryptoError> {
        let total_len = plaintext_len.checked_add(16).ok_or(CryptoError::Decrypt)?;
        if buf.len() < total_len {
            return Err(CryptoError::Decrypt);
        }
        let (in_out, tag_out) = buf[..total_len].split_at_mut(plaintext_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(noise_nonce(counter), Aad::empty(), in_out)
            .map_err(|_| CryptoError::Decrypt)?;
        tag_out.copy_from_slice(tag.as_ref());
        Ok(total_len)
    }

    /// Open and authenticate ciphertext in-place inside `buf[..sealed_len]`.
    ///
    /// Expects the 16-byte Poly1305 authentication tag at the end of the ciphertext:
    /// `buf[sealed_len - 16..sealed_len]`.
    /// Returns the decrypted plaintext length (`sealed_len - 16`).
    pub fn open_in_place(
        &self,
        counter: u64,
        buf: &mut [u8],
        sealed_len: usize,
    ) -> Result<usize, CryptoError> {
        if sealed_len < 16 || buf.len() < sealed_len {
            return Err(CryptoError::Decrypt);
        }
        let plain = self
            .key
            .open_in_place(noise_nonce(counter), Aad::empty(), &mut buf[..sealed_len])
            .map_err(|_| CryptoError::Decrypt)?;
        Ok(plain.len())
    }

    /// Open and authenticate ciphertext in-place, verifying against a sliding anti-replay window.
    ///
    /// The replay window is checked before AEAD decryption and committed only upon
    /// successful authentication.
    pub fn open_in_place_with_window(
        &self,
        counter: u64,
        buf: &mut [u8],
        sealed_len: usize,
        replay: &mut ReplayWindow,
    ) -> Result<usize, CryptoError> {
        if !replay.check(counter) {
            return Err(CryptoError::Replay);
        }
        let plain_len = self.open_in_place(counter, buf, sealed_len)?;
        replay.commit(counter);
        Ok(plain_len)
    }
}

/// Rekey a 32-byte transport key using BLAKE3 in keyed mode with domain tag `0x04`.
///
/// Implements 120s epoch rekeying for forward secrecy.
pub fn rekey_transport_key(current_key: &[u8; 32]) -> [u8; 32] {
    SymmetricState::rekey(current_key)
}

/// Step a 32-byte control-plane key using BLAKE3 in keyed mode with domain tag `0x05`.
///
/// The same construction as [`rekey_transport_key`] on a separate chain, so the
/// control and data chains never share a key.
pub fn rekey_control_key(current_key: &[u8; 32]) -> [u8; 32] {
    SymmetricState::rekey_with_tag(current_key, 0x05)
}

/// The first step of a control key (step 0 to 1), with the step-0 data key of
/// the same direction mixed in: BLAKE3 keyed with `ctrl` over
/// `[0x05] || data`.
///
/// The step-0 control keys derive from a key that is kept for the whole epoch
/// (the wire `auth_key`); mixing in the data key, which is erased at its own
/// first step, cuts every later control key off from it. Steps after the
/// first are plain [`rekey_control_key`].
pub fn rekey_control_key_mixed(ctrl: &[u8; 32], data: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(ctrl);
    hasher.update(&[0x05]);
    hasher.update(data);
    let mut next = [0u8; 32];
    hasher.finalize_xof().fill(&mut next);
    next
}

/// Bit 63 of an AEAD counter: carries `step & 1` of the key that sealed it.
///
/// Counters never reach 2^63, so the bit is free, and as part of the nonce it is
/// authenticated: a flipped bit makes the packet fail to open.
pub const PHASE_BIT: u64 = 1 << 63;

/// Split a wire counter into the plain counter (bit 63 cleared) and its phase.
#[inline]
pub fn split_wire_counter(wire: u64) -> (u64, bool) {
    (wire & !PHASE_BIT, wire & PHASE_BIT != 0)
}

/// A wire counter: `counter` with [`PHASE_BIT`] set when `phase` is true.
#[inline]
fn phased(counter: u64, phase: bool) -> u64 {
    if phase {
        counter | PHASE_BIT
    } else {
        counter & !PHASE_BIT
    }
}

/// Directional AEAD transport ciphers derived from the Noise handshake `split()` output.
///
/// Contains directional [`ChaCha20Poly1305Cipher`] instances for transmission and reception,
/// along with zeroizing storage of current transport key bytes for 120s epoch rekeying.
pub struct SessionPair {
    /// Directional send cipher engine.
    pub send: ChaCha20Poly1305Cipher,
    /// Directional receive cipher engine.
    pub recv: ChaCha20Poly1305Cipher,
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    /// The receive key of the step before the current one, held briefly after a
    /// step so that packets sealed just before it still open.
    recv_prev: Option<(ChaCha20Poly1305Cipher, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for SessionPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionPair")
            .field("send", &self.send)
            .field("recv", &self.recv)
            .finish_non_exhaustive()
    }
}

impl SessionPair {
    /// Create a new session pair from 32-byte send and receive transport keys.
    pub fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            send: ChaCha20Poly1305Cipher::new(send_key),
            recv: ChaCha20Poly1305Cipher::new(recv_key),
            send_key: Zeroizing::new(send_key),
            recv_key: Zeroizing::new(recv_key),
            recv_prev: None,
        }
    }

    /// Construct from raw 32-byte key references.
    pub fn from_raw_keys(k_send: &[u8; 32], k_recv: &[u8; 32]) -> Self {
        Self::new(*k_send, *k_recv)
    }

    /// Current send key.
    pub fn send_key(&self) -> &[u8; 32] {
        &self.send_key
    }

    /// Current receive key.
    pub fn recv_key(&self) -> &[u8; 32] {
        &self.recv_key
    }

    /// Rekey the send cipher using BLAKE3 tag `0x04`.
    pub fn rekey_send(&mut self) {
        let mut next = rekey_transport_key(&self.send_key);
        self.send = ChaCha20Poly1305Cipher::new(next);
        self.send_key = Zeroizing::new(next);
        next.zeroize();
    }

    /// Rekey the recv cipher using BLAKE3 tag `0x04`.
    pub fn rekey_recv(&mut self) {
        let mut next = rekey_transport_key(&self.recv_key);
        self.recv = ChaCha20Poly1305Cipher::new(next);
        self.recv_key = Zeroizing::new(next);
        next.zeroize();
    }

    /// Rekey both send and receive ciphers using BLAKE3 tag `0x04`.
    pub fn rekey(&mut self) {
        self.rekey_send();
        self.rekey_recv();
    }

    /// Convert into a full stateful [`Session`] with anti-replay tracking.
    pub fn into_session(self, start_counter: u64, stride: u64) -> Session {
        Session::from_session_pair(self, start_counter, stride)
    }
}

/// A sealed frame: the AEAD ciphertext plus the explicit nonce it was sealed
/// under. The caller carries `counter` on the wire so the peer can `open`.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// The explicit AEAD nonce assigned to this frame.
    pub counter: u64,
    /// The AEAD ciphertext (plaintext length + 16-byte tag).
    pub ciphertext: Vec<u8>,
}

/// Number of counter classes a session's replay window is split into, by residue.
///
/// A sender with several shards gives each its own residue, and they advance at
/// different rates. In a single window a quiet shard's counters would soon be too
/// old. This is a multiple of every shard count from 1 to 8, so no two shards
/// share a class.
const REPLAY_CLASSES: u64 = 840;

/// The window of one class, which holds its counters divided by the class count, on its own
/// cache lines so that shards receiving different classes do not contend.
#[repr(align(128))]
struct ReplayClass(Mutex<ReplayWindow>);

/// The replay window of a session's receive keys, shared by every [`Session`]
/// that holds them.
///
/// When worker shards each open packets of the same session, a counter must be
/// accepted once across all of them, whichever shard a datagram reaches.
///
/// It also records whether any shard moved data under these keys
/// ([`Session::note_data`]), which decides whether an idle session needs a
/// rekey.
#[derive(Clone)]
pub struct SharedReplay {
    classes: Arc<[ReplayClass]>,
    data: Arc<DataActivity>,
}

#[derive(Default)]
struct DataActivity {
    ever: AtomicBool,
    worker_pending: AtomicBool,
}

impl SharedReplay {
    /// For a peer whose shard count is not known: one small window per
    /// residue of [`REPLAY_CLASSES`], which suits any count from 1 to 8.
    fn new() -> Self {
        Self::with_classes(REPLAY_CLASSES, || {
            ReplayWindow::new_with_profile(ReplayProfile::PerClass)
        })
    }

    /// For a peer that sends from `shards` worker shards, shard `i` using the
    /// counters `i, i + shards, ...`: one [`ReplayWindow::growing`] window per
    /// shard, about 1 KB each while idle. A count outside 1 to 8 gets
    /// [`SharedReplay::new`]'s layout.
    ///
    /// A count lower than the peer's real one only drops a slow shard's
    /// packets as too old; it never accepts a counter twice.
    pub fn for_peer_shards(shards: u8) -> Self {
        match shards {
            1..=8 => Self::with_classes(u64::from(shards), ReplayWindow::growing),
            _ => Self::new(),
        }
    }

    fn with_classes(count: u64, window: impl Fn() -> ReplayWindow) -> Self {
        Self {
            classes: (0..count)
                .map(|_| ReplayClass(Mutex::new(window())))
                .collect(),
            data: Arc::default(),
        }
    }

    /// How many classes the counters are split into.
    #[inline]
    fn class_count(&self) -> u64 {
        self.classes.len() as u64
    }

    fn lock(class: &ReplayClass) -> MutexGuard<'_, ReplayWindow> {
        // A window is never left half-updated by a panic.
        class.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn window(&self, counter: u64) -> MutexGuard<'_, ReplayWindow> {
        Self::lock(&self.classes[(counter % self.class_count()) as usize])
    }

    #[inline]
    fn check(&self, counter: u64) -> bool {
        self.window(counter).check(counter / self.class_count())
    }

    /// Record `counter`, or return `false` if it was recorded since it was
    /// checked, by another shard.
    #[inline]
    fn commit(&self, counter: u64) -> bool {
        self.window(counter)
            .check_and_set(counter / self.class_count())
    }

    /// The windows that have recorded anything, with their residues.
    fn started(&self) -> impl Iterator<Item = (u64, MutexGuard<'_, ReplayWindow>)> {
        (0..self.class_count())
            .zip(self.classes.iter().map(Self::lock))
            .filter(|(_, w)| w.started())
    }

    fn latest(&self) -> u64 {
        self.started()
            .map(|(class, w)| w.latest() * self.class_count() + class)
            .max()
            .unwrap_or(0)
    }

    fn floor(&self) -> u64 {
        self.started()
            .map(|(class, w)| w.floor() * self.class_count() + class)
            .min()
            .unwrap_or(0)
    }

    /// Whether a clone of these windows is held elsewhere.
    pub fn is_shared(&self) -> bool {
        Arc::strong_count(&self.classes) > 1
    }

    /// Whether `other` is these same windows.
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.classes, &other.classes)
    }

    /// Heap bytes of the windows: their classes, and anything those hold.
    pub fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(&*self.classes)
            + self
                .classes
                .iter()
                .map(|c| Self::lock(c).heap_bytes())
                .sum::<usize>()
    }

    /// Whether both handles refer to the same window.
    pub fn same_window(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.classes, &other.classes)
    }
}

impl std::fmt::Debug for SharedReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedReplay")
    }
}

/// An established AEAD session. Seals outgoing frames under a monotonic counter
/// and opens incoming frames out of order, rejecting replays.
///
/// Built around directional [`ChaCha20Poly1305Cipher`] engines keyed by Noise `split()`
/// transport keys and supports 120s epoch rekeying via BLAKE3 ratchet (tag `0x04`).
pub struct Session {
    pair: SessionPair,
    send_counter: u64,
    stride: u64,
    replays: SharedReplay,
    sealed_any: bool,
    send_step: u64,
    recv_step: u64,
}

impl Session {
    /// Construct a session directly from raw 32-byte send and receive keys,
    /// with an explicit start counter and stride increment (e.g. for worker sharding).
    pub fn from_raw_keys(
        k_send: &[u8; 32],
        k_recv: &[u8; 32],
        start_counter: u64,
        stride: u64,
    ) -> Result<Self, CryptoError> {
        let pair = SessionPair::from_raw_keys(k_send, k_recv);
        Ok(Self::from_session_pair(pair, start_counter, stride))
    }

    /// Construct a session from an established [`SessionPair`].
    pub fn from_session_pair(pair: SessionPair, start_counter: u64, stride: u64) -> Self {
        let stride = if stride == 0 { 1 } else { stride };
        Session {
            pair,
            send_counter: start_counter,
            stride,
            replays: SharedReplay::new(),
            sealed_any: false,
            send_step: 0,
            recv_step: 0,
        }
    }

    /// This session's replay window, to give with [`use_replay`](Self::use_replay)
    /// to another session that holds the same keys.
    pub fn share_replay(&self) -> SharedReplay {
        self.replays.clone()
    }

    /// Whether another holder (a shard, a crypto worker) shares these replay
    /// windows: replacing them then would split one counter space in two.
    pub fn replay_is_shared(&self) -> bool {
        self.replays.is_shared()
    }

    /// Whether `other` holds these same replay windows.
    pub fn shares_replay_with(&self, other: &Session) -> bool {
        self.replays.is_same(&other.replays)
    }

    /// Heap bytes of the receive keys' replay windows.
    pub fn replay_heap_bytes(&self) -> usize {
        self.replays.heap_bytes()
    }

    /// Reject any counter already accepted by a session sharing `replay`.
    pub fn use_replay(&mut self, replay: SharedReplay) {
        self.replays = replay;
    }

    /// Access the underlying directional [`SessionPair`].
    pub fn pair(&self) -> &SessionPair {
        &self.pair
    }

    /// Access mutable reference to the underlying [`SessionPair`].
    pub fn pair_mut(&mut self) -> &mut SessionPair {
        &mut self.pair
    }

    /// Consume into the underlying [`SessionPair`].
    pub fn into_pair(self) -> SessionPair {
        self.pair
    }

    /// Current send transport key.
    pub fn send_key(&self) -> &[u8; 32] {
        self.pair.send_key()
    }

    /// Current receive transport key.
    pub fn recv_key(&self) -> &[u8; 32] {
        self.pair.recv_key()
    }

    /// Rekey the send cipher using BLAKE3 tag `0x04`.
    pub fn rekey_send(&mut self) {
        self.pair.rekey_send();
    }

    /// Rekey the receive cipher using BLAKE3 tag `0x04`.
    pub fn rekey_recv(&mut self) {
        self.pair.rekey_recv();
    }

    /// Rekey both send and receive transport keys using BLAKE3 tag `0x04`.
    pub fn rekey(&mut self) {
        self.pair.rekey();
    }

    /// The step the send key has been ratcheted to ([`Self::advance_send_to`]).
    pub fn send_step(&self) -> u64 {
        self.send_step
    }

    /// The step the receive key has been ratcheted to ([`Self::advance_recv_to`]).
    pub fn recv_step(&self) -> u64 {
        self.recv_step
    }

    /// The counter as it goes on the wire and into the AEAD nonce: `counter`
    /// with [`PHASE_BIT`] set when the send step is odd.
    #[inline]
    pub fn wire_counter(&self, counter: u64) -> u64 {
        phased(counter, self.send_step & 1 == 1)
    }

    /// The phase of the current receive step.
    #[inline]
    fn recv_phase(&self) -> bool {
        self.recv_step & 1 == 1
    }

    /// `counter` as sealed under the current receive step.
    #[inline]
    fn recv_wire_counter(&self, counter: u64) -> u64 {
        phased(counter, self.recv_phase())
    }

    /// Ratchet the send key forward to `step`, one BLAKE3 step (tag `0x04`) at
    /// a time, erasing each key it leaves. Does nothing if `step` is not ahead.
    pub fn advance_send_to(&mut self, step: u64) {
        for _ in self.send_step..step {
            self.pair.rekey_send();
        }
        self.send_step = self.send_step.max(step);
    }

    /// Ratchet the receive key forward to `step`. Does nothing if `step` is not
    /// ahead.
    ///
    /// An advance of exactly one keeps the key it leaves as `previous`, for
    /// packets sealed just before the step; any other advance keeps none. An
    /// earlier `previous` is erased either way.
    pub fn advance_recv_to(&mut self, step: u64) {
        if step <= self.recv_step {
            return;
        }
        if step == self.recv_step + 1 {
            let prev_key = self.pair.recv_key.clone();
            let prev = ChaCha20Poly1305Cipher::new(*prev_key);
            self.pair.rekey_recv();
            self.pair.recv_prev = Some((prev, prev_key));
        } else {
            self.pair.recv_prev = None;
            for _ in self.recv_step..step {
                self.pair.rekey_recv();
            }
        }
        self.recv_step = step;
    }

    /// Erase the receive key of the previous step, if one is held: both the
    /// key bytes and the cipher's copy of them, in place (see
    /// [`ChaCha20Poly1305Cipher::erase`]).
    pub fn drop_previous_recv(&mut self) {
        self.pair.recv_prev = None;
    }

    /// Open one frame received under the plain `counter` with phase bit `phase`,
    /// enforcing replay protection on the plain counter.
    ///
    /// The key is the current step's if `phase` matches it, else the previous
    /// step's if still held, else (only with `allow_next`) the next step's,
    /// derived for this packet and erased after. The receive step never moves.
    pub fn open_phased(
        &mut self,
        counter: u64,
        phase: bool,
        ciphertext: &[u8],
        allow_next: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut buf = ciphertext.to_vec();
        let plain_len =
            self.open_phased_in_place(counter, phase, &mut buf, ciphertext.len(), allow_next)?;
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// [`Self::open_phased`] into a caller-owned reusable buffer.
    pub fn open_phased_into(
        &mut self,
        counter: u64,
        phase: bool,
        ciphertext: &[u8],
        allow_next: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        out.clear();
        out.extend_from_slice(ciphertext);
        match self.open_phased_in_place(counter, phase, out, ciphertext.len(), allow_next) {
            Ok(plain_len) => {
                out.truncate(plain_len);
                Ok(())
            }
            Err(e) => {
                out.clear();
                Err(e)
            }
        }
    }

    /// The shared open path: replay check on the plain counter, AEAD under the
    /// phased nonce with the key [`Self::open_phased`] chooses, then commit.
    fn open_phased_in_place(
        &mut self,
        counter: u64,
        phase: bool,
        buf: &mut [u8],
        sealed_len: usize,
        allow_next: bool,
    ) -> Result<usize, CryptoError> {
        let counter = counter & !PHASE_BIT;
        if !self.replays.check(counter) {
            return Err(CryptoError::Replay);
        }
        let next;
        let cipher = if phase == self.recv_phase() {
            &self.pair.recv
        } else if let Some((prev, _)) = &self.pair.recv_prev {
            prev
        } else if allow_next {
            let mut k = rekey_transport_key(&self.pair.recv_key);
            next = ChaCha20Poly1305Cipher::new(k);
            k.zeroize();
            &next
        } else {
            return Err(CryptoError::Decrypt);
        };
        let plain_len = cipher.open_in_place(phased(counter, phase), buf, sealed_len)?;
        if !self.replays.commit(counter) {
            return Err(CryptoError::Replay);
        }
        Ok(plain_len)
    }

    /// Record that data (not control) moved under these keys. Shared by every
    /// shard holding the session; a relaxed load first, so the per-packet
    /// cost after the first packet is a read of the shared flag.
    #[inline]
    pub fn note_data(&self) {
        if !self.replays.data.ever.load(Ordering::Relaxed) {
            self.replays.data.ever.store(true, Ordering::Relaxed);
        }
    }

    /// Whether any shard recorded data under these keys ([`Self::note_data`]).
    pub fn carried_data(&self) -> bool {
        self.replays.data.ever.load(Ordering::Relaxed)
    }

    /// Record traffic from a worker for the shard that schedules rekeys.
    /// Coalesce a burst into one notification without a write per packet.
    #[inline]
    pub fn note_worker_data(&self) {
        let pending = &self.replays.data.worker_pending;
        if !pending.load(Ordering::Relaxed) {
            self.note_data();
            pending.store(true, Ordering::Relaxed);
        }
    }

    /// Whether any worker moved data since the rekey owner last checked.
    /// Only that owner consumes the hint. No other state is published with it.
    pub fn take_worker_data(&self) -> bool {
        let pending = &self.replays.data.worker_pending;
        pending.load(Ordering::Relaxed) && pending.swap(false, Ordering::Relaxed)
    }

    /// Returns true if this session has processed traffic (sent or received frames).
    pub fn started(&self) -> bool {
        self.sealed_any || self.replays.started().next().is_some()
    }

    /// Reconfigure the send counter and stride increment for this session.
    ///
    /// # Errors
    /// Returns `Err(CryptoError::Replay)` if this session has already processed traffic,
    /// preventing replay protection corruption (GHSA-c9px-46f5-763p).
    pub fn set_stride(&mut self, start_counter: u64, stride: u64) -> Result<(), CryptoError> {
        if self.started() {
            return Err(CryptoError::Replay);
        }
        let stride = if stride == 0 { 1 } else { stride };
        if self.send_counter == 0 {
            self.send_counter = start_counter;
        } else {
            let rem = self.send_counter % stride;
            let target_rem = start_counter % stride;
            let diff = if rem <= target_rem {
                target_rem - rem
            } else {
                stride - (rem - target_rem)
            };
            self.send_counter = self.send_counter.saturating_add(diff);
        }
        self.stride = stride;
        Ok(())
    }

    /// The current nonce stride increment.
    pub fn stride(&self) -> u64 {
        self.stride
    }

    /// The current send counter.
    pub fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// Reserve a contiguous block of `count` send counters, returning the starting counter.
    ///
    /// Advances the internal `send_counter` by `count * stride` to allocate sequence
    /// space for multi-packet batch sealing or multi-threaded worker dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Decrypt`] if advancing the counter would overflow `u64`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use yip_crypto::Session;
    ///
    /// let k_send = [0x42u8; 32];
    /// let k_recv = [0x24u8; 32];
    /// let mut session = Session::from_raw_keys(&k_send, &k_recv, 100, 1).unwrap();
    ///
    /// let start = session.reserve_counters(4).unwrap();
    /// assert_eq!(start, 100);
    /// assert_eq!(session.send_counter(), 104);
    /// ```
    pub fn reserve_counters(&mut self, count: u64) -> Result<u64, CryptoError> {
        self.sealed_any = true;
        let start = self.send_counter;
        let advance = count.checked_mul(self.stride).ok_or(CryptoError::Decrypt)?;
        self.send_counter = self
            .send_counter
            .checked_add(advance)
            .ok_or(CryptoError::Decrypt)?;
        Ok(start)
    }

    /// Seal one inner frame, assigning it the next send counter.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Sealed, CryptoError> {
        self.sealed_any = true;
        let counter = self.send_counter;
        let total_len = plaintext
            .len()
            .checked_add(16)
            .ok_or(CryptoError::Decrypt)?;
        // Room for the tag from the start: growing would free a copy.
        let mut buf = Vec::with_capacity(total_len);
        buf.extend_from_slice(plaintext);
        buf.resize(total_len, 0);
        self.pair
            .send
            .seal_in_place(self.wire_counter(counter), &mut buf, plaintext.len())?;
        self.send_counter = self
            .send_counter
            .checked_add(self.stride)
            .ok_or(CryptoError::Decrypt)?;
        Ok(Sealed {
            counter,
            ciphertext: buf,
        })
    }

    /// Open one inner frame received under explicit `counter`, enforcing replay protection.
    ///
    /// The replay window is checked read-only *before* AEAD, then committed only
    /// *after* the frame authenticates.
    pub fn open(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.open_phased(counter, self.recv_phase(), ciphertext, false)
    }

    /// Check whether `counter` is valid within the anti-replay window without committing it.
    #[inline]
    pub fn check_replay(&self, counter: u64) -> bool {
        self.replays.check(counter)
    }

    /// Commit `counter` into the anti-replay window.
    ///
    /// Marks `counter` as seen in the session's sliding replay window bitmap,
    /// preventing replay attacks. Callers typically test `counter` with
    /// [`check_replay`](Self::check_replay) prior to decrypting, and call `commit_replay`
    /// only after payload authentication succeeds.
    ///
    /// # Example
    ///
    /// ```rust
    /// use yip_crypto::Session;
    ///
    /// let k_send = [0x42u8; 32];
    /// let k_recv = [0x24u8; 32];
    /// let mut session = Session::from_raw_keys(&k_send, &k_recv, 0, 1).unwrap();
    ///
    /// assert!(session.check_replay(42));
    /// session.commit_replay(42);
    /// assert!(!session.check_replay(42));
    /// ```
    #[inline]
    pub fn commit_replay(&mut self, counter: u64) {
        self.replays.commit(counter);
    }

    /// Record `counter` in the replay window, returning `false` if it was
    /// already recorded: by another session sharing the window (another shard)
    /// since this one checked it, for instance. A packet whose commit fails
    /// must not be delivered.
    #[inline]
    #[must_use]
    pub fn try_commit_replay(&mut self, counter: u64) -> bool {
        self.replays.commit(counter)
    }

    /// Returns the greatest counter seen by the anti-replay window.
    pub fn replay_latest(&self) -> u64 {
        self.replays.latest()
    }

    /// Returns the lowest counter acceptable by the anti-replay window without being too old.
    pub fn replay_floor(&self) -> u64 {
        self.replays.floor()
    }

    /// Seal into a caller-owned reusable buffer (no per-call allocation).
    pub fn seal_into(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<u64, CryptoError> {
        self.sealed_any = true;
        let counter = self.send_counter;
        let total_len = plaintext
            .len()
            .checked_add(16)
            .ok_or(CryptoError::Decrypt)?;
        out.clear();
        out.resize(total_len, 0);
        out[..plaintext.len()].copy_from_slice(plaintext);
        self.pair
            .send
            .seal_in_place(self.wire_counter(counter), out, plaintext.len())?;
        self.send_counter = self
            .send_counter
            .checked_add(self.stride)
            .ok_or(CryptoError::Decrypt)?;
        Ok(counter)
    }

    /// Seal one inner frame under an explicit counter, without mutating internal counter.
    /// This allows multi-threaded workers sharing a single peer connection to seal
    /// concurrently using nonces dispensed from a ChunkedNonceDispenser.
    pub fn seal_with_counter(&self, counter: u64, plaintext: &[u8]) -> Result<Sealed, CryptoError> {
        let total_len = plaintext
            .len()
            .checked_add(16)
            .ok_or(CryptoError::Decrypt)?;
        let mut buf = vec![0u8; total_len];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        self.pair
            .send
            .seal_in_place(self.wire_counter(counter), &mut buf, plaintext.len())?;
        Ok(Sealed {
            counter,
            ciphertext: buf,
        })
    }

    /// Seal into a caller-owned reusable buffer under an explicit counter.
    pub fn seal_into_with_counter(
        &self,
        counter: u64,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let total_len = plaintext
            .len()
            .checked_add(16)
            .ok_or(CryptoError::Decrypt)?;
        out.clear();
        out.resize(total_len, 0);
        out[..plaintext.len()].copy_from_slice(plaintext);
        self.pair
            .send
            .seal_in_place(self.wire_counter(counter), out, plaintext.len())?;
        Ok(())
    }

    /// Open one inner frame received under explicit counter against a caller-provided replay window.
    pub fn open_with_window(
        &self,
        counter: u64,
        ciphertext: &[u8],
        replay: &mut ReplayWindow,
    ) -> Result<Vec<u8>, CryptoError> {
        if !replay.check(counter) {
            return Err(CryptoError::Replay);
        }
        let mut buf = ciphertext.to_vec();
        let plain_len = self.pair.recv.open_in_place(
            self.recv_wire_counter(counter),
            &mut buf,
            ciphertext.len(),
        )?;
        replay.commit(counter);
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// Open into a caller-owned reusable buffer under explicit counter against a caller-provided replay window.
    pub fn open_into_with_window(
        &self,
        counter: u64,
        ciphertext: &[u8],
        replay: &mut ReplayWindow,
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if !replay.check(counter) {
            return Err(CryptoError::Replay);
        }
        out.clear();
        out.extend_from_slice(ciphertext);
        let plain_len =
            self.pair
                .recv
                .open_in_place(self.recv_wire_counter(counter), out, ciphertext.len())?;
        replay.commit(counter);
        out.truncate(plain_len);
        Ok(())
    }

    /// Open into a caller-owned reusable buffer (no per-call allocation).
    pub fn open_into(
        &mut self,
        counter: u64,
        ciphertext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        self.open_phased_into(counter, self.recv_phase(), ciphertext, false, out)
    }

    /// Seal plaintext in-place inside `buf[..plaintext_len]`, writing the 16-byte Poly1305
    /// authentication tag immediately following the ciphertext into `buf[plaintext_len..plaintext_len + 16]`.
    ///
    /// The buffer must have capacity of at least `plaintext_len + 16` bytes.
    /// Returns the explicit counter assigned to this frame.
    pub fn seal_in_place(
        &mut self,
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<u64, CryptoError> {
        self.sealed_any = true;
        let counter = self.send_counter;
        self.pair
            .send
            .seal_in_place(self.wire_counter(counter), buf, plaintext_len)?;
        self.send_counter = self
            .send_counter
            .checked_add(self.stride)
            .ok_or(CryptoError::Decrypt)?;
        Ok(counter)
    }

    /// Open and authenticate ciphertext in-place inside `buf[..sealed_len]`, enforcing anti-replay.
    ///
    /// Expects the 16-byte Poly1305 authentication tag at the end of the ciphertext:
    /// `buf[sealed_len - 16..sealed_len]`.
    /// Returns the decrypted plaintext length (`sealed_len - 16`).
    pub fn open_in_place(
        &mut self,
        counter: u64,
        buf: &mut [u8],
        sealed_len: usize,
    ) -> Result<usize, CryptoError> {
        self.open_phased_in_place(counter, self.recv_phase(), buf, sealed_len, false)
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    /// A session's replay windows live in their classes: no allocation per class.
    /// Up to 8 sending shards never push each other's counters out of the window,
    /// however unevenly they send. With 16 they do: why yipd runs at most 8.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri, and checks no unsafe code")]
    fn a_busy_shard_starves_a_quiet_one_only_above_eight_shards() {
        let quiet_accepted = |shards: u64| {
            (1..shards).all(|quiet| {
                let replay = SharedReplay::new();
                // The last 840 packets of 60,000 reach every class the busy shard uses.
                for k in 60_000 - REPLAY_CLASSES..60_000 {
                    assert!(replay.commit(k * shards));
                }
                replay.commit(quiet)
            })
        };
        for shards in 2..=8 {
            assert!(quiet_accepted(shards), "{shards} shards");
        }
        assert!(!quiet_accepted(16));
    }

    #[test]
    fn shared_replay_keeps_each_class_bitmap_inline() {
        let replay = SharedReplay::new();
        let classes = REPLAY_CLASSES as usize * std::mem::size_of::<ReplayClass>();
        assert_eq!(std::mem::size_of::<ReplayClass>(), 128);
        assert_eq!(replay.heap_bytes(), classes);
    }

    /// A class whose window moved to the heap adds that window's bytes.
    #[test]
    fn shared_replay_counts_a_class_window_on_the_heap() {
        let replay = SharedReplay::new();
        let classes = REPLAY_CLASSES as usize * std::mem::size_of::<ReplayClass>();
        SharedReplay::lock(&replay.classes[0]).promote_to_high_throughput();
        assert_eq!(
            replay.heap_bytes(),
            classes + REPLAY_WORDS_HIGH_THROUGHPUT * 8
        );
    }

    #[test]
    fn heap_bytes_counts_a_boxed_bitmap() {
        let w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_STANDARD * 8);
        let w = ReplayWindow::new_with_profile(ReplayProfile::PerClass);
        assert_eq!(w.heap_bytes(), 0);
    }
}

#[cfg(test)]
mod growing_tests {
    use super::*;

    const SMALL_BITS: u64 = REPLAY_WORDS_STANDARD as u64 * 64;

    #[test]
    fn a_growing_window_starts_small() {
        let w = ReplayWindow::growing();
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_STANDARD * 8);
    }

    /// In-order traffic grows the window before it reuses a slot, and every
    /// counter it accepted is still refused afterwards.
    #[test]
    fn a_busy_window_grows_and_still_refuses_what_it_saw() {
        let mut w = ReplayWindow::growing();
        let end = SMALL_BITS * 3;
        for c in 0..end {
            assert!(w.check_and_set(c), "fresh counter {c} refused");
        }
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_HIGH_THROUGHPUT * 8);
        for c in 0..end {
            assert!(!w.check_and_set(c), "replayed counter {c} accepted");
        }
    }

    /// An early counter, its slot about to be reused, is still refused once
    /// the window has grown past it: growing never forgets.
    #[test]
    fn growing_keeps_counters_the_small_window_held() {
        for early in [0, 1, 63, 64, SMALL_BITS - 1] {
            let mut w = ReplayWindow::growing();
            assert!(w.check_and_set(early));
            // The first counter whose word would reuse `early`'s slot.
            let reuse = (early / 64 + REPLAY_WORDS_STANDARD as u64) * 64;
            assert!(w.check_and_set(reuse));
            assert_eq!(w.heap_bytes(), REPLAY_WORDS_HIGH_THROUGHPUT * 8);
            assert!(
                !w.check_and_set(early),
                "replay of {early} accepted after growing"
            );
            assert!(!w.check(early));
        }
    }

    /// A reordered counter below the first one seen is kept through growing.
    #[test]
    fn growing_keeps_a_reordered_counter_below_the_first() {
        let mut w = ReplayWindow::growing();
        assert!(w.check_and_set(4_000));
        assert!(w.check_and_set(10));
        assert!(w.check_and_set(10 + SMALL_BITS));
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_HIGH_THROUGHPUT * 8);
        assert!(!w.check_and_set(10), "replay of 10 accepted after growing");
        assert!(!w.check_and_set(4_000));
    }

    /// A jump of more than the small window, as the first move, grows before
    /// clearing.
    #[test]
    fn a_large_leap_grows_and_still_refuses_what_it_saw() {
        let mut w = ReplayWindow::growing();
        assert!(w.check_and_set(5));
        assert!(w.check_and_set(5 + SMALL_BITS * 4));
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_HIGH_THROUGHPUT * 8);
        assert!(!w.check_and_set(5), "replay of 5 accepted after a leap");
    }

    /// A counter older than any the window saw, and older than its floor once
    /// grown and slid, is refused as too old.
    #[test]
    fn a_grown_window_slides_like_a_high_throughput_one() {
        let mut w = ReplayWindow::growing();
        let big = REPLAY_WORDS_HIGH_THROUGHPUT as u64 * 64;
        assert!(w.check_and_set(0));
        assert!(w.check_and_set(SMALL_BITS * 2));
        assert!(w.check_and_set(big * 3));
        assert!(!w.check_and_set(0));
        assert!(!w.check_and_set(SMALL_BITS * 2));
    }

    /// A window grows only when it must: in-order traffic that still fits in
    /// 1 KB leaves it at 1 KB, wherever the counters start.
    #[test]
    fn a_window_that_still_fits_stays_small() {
        for start in [0, 64 * 1_000_000 + 5] {
            let mut w = ReplayWindow::growing();
            for c in start..start + SMALL_BITS - 64 {
                assert!(w.check_and_set(c));
            }
            assert_eq!(w.heap_bytes(), REPLAY_WORDS_STANDARD * 8, "start {start}");
        }
    }

    /// A plain Standard window never grows.
    #[test]
    fn a_standard_window_does_not_grow() {
        let mut w = ReplayWindow::new_with_profile(ReplayProfile::Standard);
        for c in 0..SMALL_BITS * 3 {
            w.check_and_set(c);
        }
        assert_eq!(w.heap_bytes(), REPLAY_WORDS_STANDARD * 8);
    }
}

#[cfg(test)]
mod sized_tests {
    use super::*;

    /// Counters of `shards` sender shards, shard `i` sending `i, i + n, ...`,
    /// shard 0 fastest and the last slowest: in the order they are sent.
    fn sent(shards: u64, rounds: u64) -> Vec<u64> {
        let mut next: Vec<u64> = (0..shards).collect();
        let mut out = Vec::new();
        for round in 0..rounds {
            for shard in 0..shards {
                // Shard `s` sends on one round in `s * 50 + 1`.
                if round % (shard * 50 + 1) == 0 {
                    out.push(next[shard as usize]);
                    next[shard as usize] += shards;
                }
            }
        }
        out
    }

    /// Sized to the peer's shards, every counter is accepted once however
    /// unevenly the shards send, and refused after.
    #[test]
    fn sized_to_the_peer_accepts_each_counter_once() {
        for shards in 1..=8u8 {
            let replay = SharedReplay::for_peer_shards(shards);
            let counters = sent(u64::from(shards), 40_000);
            for &c in &counters {
                assert!(replay.check(c), "shards={shards}: fresh {c} refused");
                assert!(replay.commit(c), "shards={shards}: fresh {c} refused");
            }
            for &c in &counters {
                assert!(!replay.check(c), "shards={shards}: replay of {c} accepted");
                assert!(!replay.commit(c), "shards={shards}: replay of {c} accepted");
            }
        }
    }

    /// One window per shard: 128 bytes and a growing window each, so an idle
    /// single-shard peer costs about 1 KB, against 107,520 bytes unsized.
    #[test]
    fn sized_replay_is_small() {
        let one = SharedReplay::for_peer_shards(1);
        assert_eq!(one.heap_bytes(), 128 + REPLAY_WORDS_STANDARD * 8);
        let eight = SharedReplay::for_peer_shards(8);
        assert_eq!(eight.heap_bytes(), 8 * (128 + REPLAY_WORDS_STANDARD * 8));
    }

    /// A count this version cannot size for keeps one class per residue of 840.
    #[test]
    fn an_unsizable_count_keeps_the_840_classes() {
        for shards in [0u8, 9, 255] {
            let replay = SharedReplay::for_peer_shards(shards);
            assert_eq!(replay.heap_bytes(), SharedReplay::new().heap_bytes());
        }
    }

    /// Sized for fewer shards than the peer has, a slow shard's counters fall
    /// behind and are dropped as too old, but no counter is accepted twice.
    #[test]
    fn a_wrong_size_drops_but_never_accepts_a_replay() {
        let replay = SharedReplay::for_peer_shards(1);
        let counters = sent(4, 40_000);
        let accepted: Vec<u64> = counters
            .iter()
            .copied()
            .filter(|&c| replay.commit(c))
            .collect();
        assert!(accepted.len() < counters.len(), "expected some drops");
        for c in accepted {
            assert!(!replay.commit(c), "replay of {c} accepted");
        }
    }

    /// A session knows whether its replay windows are shared, and with whom.
    #[test]
    fn a_session_knows_who_shares_its_replay() {
        let (_, mut one) = crate::test_session_pair();
        let (_, mut other) = crate::test_session_pair();
        one.use_replay(SharedReplay::for_peer_shards(2));
        other.use_replay(SharedReplay::for_peer_shards(2));
        assert!(!one.replay_is_shared() && !one.shares_replay_with(&other));
        other.use_replay(one.share_replay());
        assert!(one.replay_is_shared() && one.shares_replay_with(&other));
    }

    /// A session reports its replay windows' size, and follows a sized one.
    #[test]
    fn a_session_reports_its_replay_size() {
        let (_, mut session) = crate::test_session_pair();
        assert_eq!(
            session.replay_heap_bytes(),
            SharedReplay::new().heap_bytes()
        );
        session.use_replay(SharedReplay::for_peer_shards(1));
        assert_eq!(session.replay_heap_bytes(), 128 + REPLAY_WORDS_STANDARD * 8);
    }

    /// A clone shares the windows; a fresh layout does not.
    #[test]
    fn a_clone_shares_the_windows() {
        let replay = SharedReplay::for_peer_shards(2);
        assert!(!replay.is_shared());
        let clone = replay.clone();
        assert!(replay.is_shared() && replay.is_same(&clone));
        assert!(!replay.is_same(&SharedReplay::for_peer_shards(2)));
        drop(clone);
        assert!(!replay.is_shared());
    }

    /// `latest` and `floor` use the sized class count.
    #[test]
    fn latest_and_floor_follow_the_class_count() {
        let replay = SharedReplay::for_peer_shards(2);
        assert!(replay.commit(7));
        assert!(replay.commit(10));
        assert_eq!(replay.latest(), 10);
        assert_eq!(replay.floor(), 0);
    }
}

#[cfg(test)]
mod seal_buffer_tests {
    /// The buffer sealed in place has room for the tag from the start: one
    /// that grew after the copy would leave the plaintext in freed memory.
    #[test]
    fn a_sealed_frames_buffer_never_moves() {
        let (mut a, mut b) = crate::test_session_pair();
        for len in [0, 30, 1000, 2040] {
            let sealed = a.seal(&vec![7; len]).unwrap();
            assert_eq!(sealed.ciphertext.len(), len + 16);
            assert_eq!(sealed.ciphertext.capacity(), len + 16, "grown at {len}");
            let opened = b.open(sealed.counter, &sealed.ciphertext).unwrap();
            assert_eq!(opened, vec![7; len]);
        }
    }
}

#[cfg(kani)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
pub mod kani_proofs {
    use super::{ReplayProfile, ReplayWindow};

    #[kani::proof]
    #[kani::unwind(10)]
    pub fn verify_replay_window_commit_and_duplicate_rejection() {
        let mut win = ReplayWindow::new_with_profile(ReplayProfile::PerClass);
        // Bound counters to 2 full wraparounds of the 8-word (512-bit) PerClass
        // ring so CBMC stays fast while exercising every word, bit, wraparound,
        // forward/backward, and too-old boundary.
        let c1: u64 = kani::any();
        let c2: u64 = kani::any();
        kani::assume(c1 < 1024);
        kani::assume(c2 < 1024);

        assert!(win.check(c1));
        win.commit(c1);
        assert!(
            !win.check(c1),
            "committed counter must be rejected as duplicate"
        );

        let c2_was_accepted = win.check(c2);
        kani::cover!(c2 > c1, "forward advance");
        kani::cover!(c2 < c1 && c2_was_accepted, "in-window backward commit");
        kani::cover!(c2 < c1 && !c2_was_accepted, "too-old backward counter");
        kani::cover!(c2 == c1, "exact duplicate");

        if c2_was_accepted {
            // Re-affirm `grows = false` concretely after the symbolic bitmap
            // write in `commit(c1)` so CBMC symex does not explore the dead
            // `promote_to_high_throughput` branch (which allocates 16 KB).
            assert!(!win.grows);
            win.grows = false;
            win.commit(c2);
            assert!(!win.check(c2), "second committed counter must be rejected");
            // c1 must remain rejected whether it is still in-window or evicted as too old.
            assert!(
                !win.check(c1),
                "first counter must never become accepted again"
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    pub fn verify_replay_window_too_old_rejected() {
        let mut win = ReplayWindow::new_with_profile(ReplayProfile::PerClass);
        let latest: u64 = kani::any();
        let old: u64 = kani::any();
        let words = ReplayProfile::PerClass.words() as u64;
        kani::assume(latest / 64 >= words);
        kani::assume(old <= latest);
        kani::assume(latest / 64 - old / 64 >= words);

        win.commit(latest);
        kani::cover!(
            latest / 64 - old / 64 == words,
            "exact too-old word boundary"
        );
        kani::cover!(latest / 64 - old / 64 > words, "strictly older than window");
        assert!(
            !win.check(old),
            "counter outside ring window must be rejected"
        );
    }
}
