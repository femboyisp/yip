# yip Security Specification & Cryptographic Threat Model

This document is the authoritative security specification, active anti-DPI defense guide, and formal cryptographic threat model for `yip`. It details the post-quantum hybrid handshake, authenticated encryption pipeline, epoch ratcheting mechanism, active censorship-circumvention architecture, multi-engine DPI validation suite, and system threat boundaries.

For deployment architectures and quick-start tutorials, see [01-getting-started.md](01-getting-started.md).
For configuration syntax and runtime flags, see [02-configuration.md](02-configuration.md).
For internal subsystem architecture and datapath engines, see [03-architecture.md](03-architecture.md).
For automated benchmarks, performance analysis, and tuning, see [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md).

---

## Table of Contents

- [1. Executive Security Summary & Cryptographic Primitives](#1-executive-security-summary--cryptographic-primitives)
  - [Cryptographic Suite Overview](#cryptographic-suite-overview)
  - [Security Invariants & Design Principles](#security-invariants--design-principles)
- [2. Post-Quantum Hybrid Handshake Architecture](#2-post-quantum-hybrid-handshake-architecture)
  - [Protocol Composition: Noise-IKpsk2 + ML-KEM-768](#protocol-composition-noise-ikpsk2--ml-kem-768)
  - [Cryptographic Primitives & Key Sizes](#cryptographic-primitives--key-sizes)
  - [Native Post-Quantum Handshake Key Derivation](#native-post-quantum-handshake-key-derivation)
  - [Handshake Sizes and Fragmentation](#handshake-sizes-and-fragmentation)
  - [FIPS 203 §7.2 Modulus Verification & IND-CCA2 Security](#fips-203-72-modulus-verification--ind-cca2-security)
  - [Harvest-Now-Decrypt-Later (HNDL) Resistance](#harvest-now-decrypt-later-hndl-resistance)
- [3. Authenticated Encryption & Anti-Replay Subsystem](#3-authenticated-encryption--anti-replay-subsystem)
  - [Data-Plane AEAD: ChaCha20-Poly1305](#data-plane-aead-chacha20-poly1305)
  - [Explicit Monotonic Nonce Construction](#explicit-monotonic-nonce-construction)
  - [131,072-Bit Adaptive Sliding Window](#131072-bit-adaptive-sliding-window)
  - [Check-Before-Commit Invariant (Anti-DoS)](#check-before-commit-invariant-anti-dos)
- [4. 120-Second Epoch Ratchet & Memory Hygiene](#4-120-second-epoch-ratchet--memory-hygiene)
  - [Continuous Forward Secrecy & Cadence](#continuous-forward-secrecy--cadence)
  - [15-Second Dual-Receive Grace Overlap](#15-second-dual-receive-grace-overlap)
  - [Idempotent Rekey Handshake Resumption](#idempotent-rekey-handshake-resumption)
  - [Zeroization & Secure Memory Erasure](#zeroization--secure-memory-erasure)
- [5. Active Censorship-Resistance Architecture](#5-active-censorship-resistance-architecture)
  - [Keyed Header Protection & SipHash-CTR Keystream](#keyed-header-protection--siphash-ctr-keystream)
  - [SipHash-1-3 Authentication Pre-Filter (Fast Rejection)](#siphash-1-3-authentication-pre-filter-fast-rejection)
  - [Obfuscation Envelope (`yip-obf`)](#obfuscation-envelope-yip-obf)
  - [Authentic uTLS Browser Fingerprinting (`yip-utls`)](#authentic-utls-browser-fingerprinting-yip-utls)
  - [Xray-REALITY TLS 1.3 Certificate Borrowing & Splicing](#xray-reality-tls-13-certificate-borrowing--splicing)
- [6. Continuous 5-Engine DPI Test Oracle Verification](#6-continuous-5-engine-dpi-test-oracle-verification)
  - [DPI Inspection Landscape & Engine Matrix](#dpi-inspection-landscape--engine-matrix)
  - [Evaluation Pipeline & Test Modes](#evaluation-pipeline--test-modes)
  - [Pass/Fail Invariants & Statistical Thresholds](#passfail-invariants--statistical-thresholds)
- [7. Formal Threat Model & Security Boundaries](#7-formal-threat-model--security-boundaries)
  - [System Assets](#system-assets)
  - [Adversary Profiles & Capabilities](#adversary-profiles--capabilities)
  - [In-Scope Security Guarantees](#in-scope-security-guarantees)
  - [Explicit Out-of-Scope Non-Goals](#explicit-out-of-scope-non-goals)
- [8. Cryptographic Asset Ledger & Algorithm Summary](#8-cryptographic-asset-ledger--algorithm-summary)
- [9. Trust-Model Comparison: `yip` vs. OpenZiti & Netmaker](#9-trust-model-comparison-yip-vs-openziti--netmaker)

---

## 1. Executive Security Summary & Cryptographic Primitives

`yip` is an encrypted overlay network and transport layer engineered specifically for untrusted, hostile, and actively censored network environments. Its security architecture combines post-quantum cryptographic primitives and keyed, signature-free wire framing to achieve robust confidentiality, authentication, and censorship circumvention.

### Cryptographic Suite Overview

The table below summarizes the core cryptographic primitives employed across `yip`:

| Layer | Protocol / Primitive | Standard / Specification | Key / State Size | Security Objective |
| :--- | :--- | :--- | :--- | :--- |
| **PQ Hybrid Handshake** | Noise-IKpsk2 + ML-KEM-768 (Default) | [Noise Protocol Framework](https://noiseprotocol.org/), [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) | X25519: 32 B, ML-KEM-768: 1184 B / 1088 B | 1-RTT mutual authentication, PFS, HNDL quantum resistance |
| **Symmetric AEAD** | ChaCha20-Poly1305 | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) | Key: 32 B, Nonce: 12 B, Tag: 16 B | Data-plane confidentiality, integrity, and authenticity |
| **Anti-Replay Window** | Sliding Bitmap Ring | Ring Buffer (131,072 bits) | HighThroughput: 16 KB, Standard: 1 KB | Zero false positives, monotonic upper bound tracking |
| **Session Ratchet** | Epoch Rekeying (96–120 s) | In-band ephemeral rekey | 15 s dual-receive grace window | Bounded key lifetime, forward secrecy against late compromise |
| **Header Protection** | SipHash-CTR Keystream | [SipHash](https://131002.net/siphash/) CTR mode | Key: 16 B, Header Mask: 15 B | Wire signature elimination, uniform randomness |
| **Pre-Filter MAC** | SipHash-1-3 Tag | SipHash-1-3 streaming MAC | Key: 16 B, Tag: 8 B (64-bit) | Cheap MAC check (16.7 ns at 63 B, Zen4, isolated bench) drops unauthorized probes before AEAD |
| **Obfuscation Envelope** | `yip-obf` Masking | SipHash-2-4 CTR + BLAKE3 | Nonce: 8 B, Key: 16 B | Anti-DPI entropy normalization, packet-length hiding |
| **uTLS Emulation** | Chrome 150 Profile (REALITY relay dial) | [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701) (GREASE), TLS 1.3 | JA4 matches a Chrome 150 capture; JA3 varies per connection (extension order shuffled, as Chrome does) | ClientHello fingerprint of Chrome 150 |
| **TLS Trojan / Relay** | Xray-REALITY Splicing | TLS 1.3 Certificate Borrowing | X25519: 32 B, Poly1305 Tag: 16 B | Active probe redirection via transparent TCP splicing |
| **Node Identity & CA** | Ed25519 Signatures | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) | Public Key: 32 B, Sig: 64 B | Offline CA-signed member authorization and gossip identity |

### Security Invariants & Design Principles

The architecture enforces five fundamental security invariants across all implementations:

1. **Defense in Depth via Hybrid Construction**: Every session derivation combines classical elliptic-curve Diffie-Hellman (X25519) with lattice-based post-quantum encapsulation (ML-KEM-768 by default, supporting ML-KEM-1024 and ML-KEM-512). Reading a recorded session without either node's private keys requires breaking **both** hardness assumptions. Forward secrecy, for when those keys are stolen later, rests on X25519 alone ([guarantee 2](#7-formal-threat-model--security-boundaries)).
2. **No Fixed Wire Signatures with `obf_psk`**: With `obf_psk` set, every datagram is masked, so no static magic numbers, packet-type tags or constant protocol identifiers appear on the wire. Without `obf_psk`, handshake datagrams start with a plaintext 1-byte packet type (see Message 1 below) and handshake fragments with type `5`. Data packets then start with a type byte too, and their AEAD counter and object size are readable; their `yip-wire` header is keystream-masked either way ([layout](03-architecture.md#frame-layout--header-fields)).
3. **Fail-Closed Processing**: Any packet failing authentication, tampering checks, modulus verification, or anti-replay validation is discarded immediately with zero error responses emitted to the network, preventing oracle side-channels.
4. **Denial-of-Service Asymmetry Protection**: Inexpensive operations always precede expensive operations. Cheap 64-bit SipHash-1-3 verification (16.7 ns for the MAC at 63 B in an isolated bench) and read-only anti-replay checks reject unauthorized probes before triggering costly AEAD decryptions or cryptographic state allocations.
5. **Memory Hygiene by Default**: All sensitive memory (decapsulation keys, intermediate shared secrets, symmetric keys) is wrapped in [`zeroize::Zeroizing`](https://docs.rs/zeroize) and scrubbed immediately after consumption or upon session retirement.

---

## 2. Post-Quantum Hybrid Handshake Architecture

### Protocol Composition: Noise-IKpsk2 + ML-KEM-768

The control plane implements a post-quantum hybrid cryptographic handshake implemented in [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs). It integrates the bespoke post-quantum extended **PQNoise-IKpsk2** protocol (`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3`, also supporting `MLKEM1024` and `MLKEM512`) with NIST FIPS 203 **ML-KEM** and native BLAKE3 keyed XOF ratchets:

- **IK (Initiator knows Responder static key beforehand)**: The initiator possesses the responder's static public key prior to initiating the handshake (configured via certificate or rendezvous record). The initiator encrypts its own static identity key in the first flight, preserving initiator identity confidentiality against passive eavesdroppers.
- **ML-KEM in Message 1 (`skem`)**: the initiator encapsulates against the responder's static ML-KEM encapsulation key (`pq_public_key`) and mixes the 32-byte shared secret ($ss_{pq}$) into the chaining key with `MixKey` before encrypting the Message 1 payload. **psk2**: Message 2 ends with a `psk` token (`mix_key_and_hash(psk)`) ([`crates/yip-crypto/src/handshake.rs`](../crates/yip-crypto/src/handshake.rs)).

```
Initiator (Node A)                                        Responder (Node B)
Static Key: s_A, Public: s_A.pub                          Static Key: s_B, ML-KEM (ek_B, dk_B)
------------------------------------------------------------------------------------------
Generate ephemeral e_A (X25519)
Noise Tokens: e, es, s, ss
Encapsulate against ek_B (pq_public_key):
  (ct, ss_pq) = pq_encaps(ek_B), ek_B checked c_i < 3329
MixKey(ss_pq) -> k_3
Payload under k_3: form byte || TAI64N ts (12 B) || cert (if any)
       Message 1: HandshakeInit (1 + 1,184 + 13 + 16 B mac1 = 1,214 B, + cert)
                       ---------------------------------->
                                                          Noise Tokens: e, es, s, ss
                                                          Decapsulate: ss_pq = pq_decaps(dk_B, ct)
                                                          MixKey(ss_pq) -> k_3, open payload
                                                          Generate ephemeral e_B (X25519)
                                                          Noise Tokens: e, ee, se, psk
                                                          Payload: cert || seen address (if any)
       Message 2: HandshakeResp (1 + 48 B, + payload)
                       <----------------------------------
Noise Tokens: e, ee, se, psk
Decrypt Message 2 payload
Split(): (CipherState_Tx, CipherState_Rx)                 Split(): (CipherState_Rx, CipherState_Tx)
```

### Cryptographic Primitives & Key Sizes

```
+-------------------------------------------------------------------------------+
|                      Post-Quantum Handshake Components                        |
+-------------------------------------------------------------------------------+
| Classical Diffie-Hellman:        X25519 (Curve25519, RFC 7748)                |
|   - Public Key Size:             32 bytes                                     |
|   - Private Key Size:            32 bytes                                     |
+-------------------------------------------------------------------------------+
| Post-Quantum KEM:                NIST FIPS 203 ML-KEM-768 (Default)           |
|   - Encapsulation Key (ek_B):    1,184 bytes (ML-KEM-768)                     |
|   - Decapsulation Key (dk_B):    2,400 bytes (held in Zeroizing memory)       |
|   - Ciphertext (ct):             1,088 bytes                                  |
|   - Shared Secret (ss_pq):       32 bytes                                     |
|   - Supported Variants:          ML-KEM-1024 (Cat 5), ML-KEM-512 (Cat 1)      |
+-------------------------------------------------------------------------------+
| Symmetric Cipher & Hash:         ChaCha20-Poly1305 AEAD + BLAKE3 Hash         |
|   - Handshake Cipher:            ChaCha20-Poly1305 (RFC 8439)                 |
|   - Transcript Hash:             BLAKE3 (32 bytes)                            |
|   - AEAD Tag Size:               16 bytes                                     |
+-------------------------------------------------------------------------------+
```

### Native Post-Quantum Handshake Key Derivation

Standard integrations of post-quantum KEMs into Noise often introduce a protocol deadlock or require awkward outer-frame envelopes. `yip` eliminates this via native **`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3`** (with full support for `MLKEM1024` and `MLKEM512`):
1. The Initiator encapsulates against the Responder's known static ML-KEM encapsulation key ($rs_{\text{MLKEM\_EK}}$), generating $(ct, ss_{\text{KEM}})$.
2. The Initiator transmits $ct$ (1,088 bytes for ML-KEM-768; 1,568 bytes for ML-KEM-1024; 768 bytes for ML-KEM-512) directly in Flight 1 following the ephemeral key $e_i$ and encrypted static key $s_i$.
3. The KEM shared secret $ss_{\text{KEM}}$ is ratcheted directly into the chaining key $ck$ via a single-pass BLAKE3 Keyed XOF (`MixKey`), deriving cipher key $k_3$.
4. The Initiator's application payload (or admission certificate) is encrypted under $k_3$ with an authenticated Poly1305 AEAD tag over $ad = h$. This guarantees that $ct$ and $ss_{\text{KEM}}$ are cryptographically authenticated before the Responder commits state.
5. Upon receiving Flight 1, the Responder parses $e_i$, computes $DH(e_i, rs)$, decrypts $s_i$, computes $DH(s_i, rs)$, decapsulates $ss_{\text{KEM}} = \text{pq\_decapsulate}(dk, ct)$ directly on the stack, ratchets $ck$, and verifies the Flight 1 payload MAC.
6. In Flight 2, the Responder generates fresh ephemeral $e_r$, computes $DH(e_r, e_i)$ and $DH(e_r, s_i)$, ratchets the pre-shared key via BLAKE3 XOF (`MixKeyAndHash`), encrypts the response payload, and calls `Split()` to derive transport keys.

### Handshake Sizes and Fragmentation

A handshake flight larger than 1,400 bytes (or the transport's own limit) is split into `HandshakeFrag` packets (`handshake_frag_len_for` in [`bin/yipd/src/peer_manager/mod.rs`](../bin/yipd/src/peer_manager/mod.rs)). With `obf_psk`, handshakes are padded up to `OBF_MTU_BUDGET = 1420` bytes where they fit. Sizes below are from `yip-crypto`'s `FLIGHT_1_BASE_LEN` / `FLIGHT_2_BASE_LEN` plus yipd's 1-byte packet type, and for Message 1 the payload's form byte and timestamp and the trailing `mac1` (handshake v2, #566); a membership certificate adds its own length, which varies.

#### Message 1 (Initiator $\to$ Responder): 1,214 Bytes for ML-KEM-768, plus the Certificate

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Packet Type (1 B)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                 Noise Ephemeral Public Key e_A (32 B)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Encrypted Static Public Key s_A + Poly1305 Tag (48 B)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   ML-KEM Ciphertext                           +
|        ct (1,088 B for ML-KEM-768 / 1,568 B for ML-KEM-1024)   |
|                   (768 B for ML-KEM-512)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Encrypted Payload: Form (1 B) + TAI64N (12 B) + Cert (if any)|
|                       + Poly1305 Tag (16 B)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            mac1 (16 B, keyed from the responder's key)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
Without a cert:
- mlkem768 (Default): 1 + 32 + 48 + 1,088 + 13 + 16 + 16 = 1,214 Bytes
- mlkem1024: 1 + 32 + 48 + 1,568 + 13 + 16 + 16 = 1,694 Bytes (fragmented)
- mlkem512: 1 + 32 + 48 + 768 + 13 + 16 + 16 = 894 Bytes
A retry with a cookie (HandshakeInitCookie, #566) adds the 24-byte cookie
twice: in the clear after the type byte, and inside the payload.
```

#### Message 2 (Responder $\to$ Initiator): 49 Bytes, plus Certificate and Seen Address When Membership Is On

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Packet Type (1 B)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                 Noise Ephemeral Public Key e_B (32 B)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Encrypted Payload (Responder Cert) + Poly1305 (16+ B)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
Message 2 base: 1 + 32 + 16 = 49 Bytes (OBF_MTU_BUDGET is 1,420 B)
```

### FIPS 203 §7.2 Modulus Verification & IND-CCA2 Security

The responder's ML-KEM encapsulation key ($ek_B$, from `pq_public_key`) is checked before the initiator encapsulates against it, in [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs) according to NIST FIPS 203 Section 7.2 (`ByteDecode_12`):
- The first $384k$ bytes of $ek_B$ (1,152 for ML-KEM-768) encode $256k$ polynomial coefficients, each represented by a 12-bit integer packed across 3 bytes per 2 coefficients:
  $$d_0 = \text{chunk}[0] \mid ((\text{chunk}[1] \& 0\text{x0F}) \ll 8)$$
  $$d_1 = (\text{chunk}[1] \gg 4) \mid (\text{chunk}[2] \ll 4)$$
- The modulus check verifies that **every** 12-bit coefficient strictly satisfies `d_i < 3329` (the prime modulus `q = 3329`).
- If any coefficient `d_i >= 3329`, the handshake aborts immediately with `CryptoError::Handshake`.
- Furthermore, ML-KEM guarantees **IND-CCA2** (Indistinguishability under Adaptive Chosen Ciphertext Attack) security via Fujisaki-Okamoto transformation with implicit rejection: an adversary who modifies bits in $ct$ cannot force an observable error oracle; decapsulation deterministically outputs a pseudorandom secret derived from the decapsulation key's internal rejection seed, causing subsequent AEAD authentication to fail indistinguishably from a random transmission error.

### Harvest-Now-Decrypt-Later (HNDL) Resistance

State-level intelligence agencies and adversaries routinely record petabytes of encrypted transit traffic on transatlantic cables and IXPs under the "Harvest-Now, Decrypt-Later" (HNDL) doctrine. When a Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm becomes operational, recorded classical sessions using standard Diffie-Hellman (Curve25519 or NIST P-256) or RSA will be decrypted retrospectively.

`yip` neutralizes HNDL attacks through its dual-entropy hybrid design:
- The session key derivation binds both the classical Diffie-Hellman shared secret ($ss_{dh} = \text{X25519}(e_A, e_B)$) and the quantum-resistant lattice shared secret ($ss_{pq} = \text{ML-KEM}(ek_B, ct)$) into the native PQNoise BLAKE3 keyed XOF ratchet.
- Even if a quantum adversary retrospectively solves the discrete logarithm problem on Curve25519, the session keys remain protected by the Module Learning With Errors (M-LWE) lattice problem of ML-KEM.
- Conversely, if a future mathematical advance identifies unexpected structure in ML-KEM lattices, the 128-bit classical security margin of Curve25519 remains fully intact.

---

## 3. Authenticated Encryption & Anti-Replay Subsystem

### Data-Plane AEAD: ChaCha20-Poly1305

Once the PQNoise handshake completes, transport keys are extracted directly via `split()` (`Tag 0x03` BLAKE3 Keyed XOF) and installed into `ring`'s assembly-optimized ChaCha20-Poly1305 implementation ([`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs)).

- **Cipher**: ChaCha20 stream cipher with 20 rounds (RFC 8439).
- **Authenticator**: Poly1305 one-time authenticator evaluating a polynomial over the Galois field $\text{GF}(2^{130} - 5)$ with a 128-bit authenticating tag.
- **Hardware Acceleration**: `ring` picks its AVX2 or SSE code on x86_64 and NEON on aarch64 at run time.
- **Inner Frame Sealing**: The plaintext packet is authenticated and encrypted in-place; the 16-byte Poly1305 authentication tag is appended to the ciphertext.

### Explicit Monotonic Nonce Construction

To prevent nonce reuse (which catastrophically compromises ChaCha20 confidentiality and Poly1305 integrity), `yip` enforces explicit monotonic counters:
- **Nonce Size**: 12 bytes (96 bits) per RFC 8439 and the Noise convention.
- **Structure**: 4 zero bytes followed by an 8-byte (64-bit) little-endian packet counter:
  $$\text{Nonce} = [0\text{x}00, 0\text{x}00, 0\text{x}00, 0\text{x}00] \parallel \text{counter}_{64\text{-bit LE}}$$
- **Counter Progression**: Monotonically increments for every transmitted packet. With a 64-bit counter space, transmitting 100 million packets per second continuously would require over 5,800 years before counter exhaustion.
- **Worker Sharding Stride**: With several worker shards, shard $i$ of $n$ uses the counters $i, i + n, i + 2n \dots$ (with four shards, shard 0 uses $0, 4, 8 \dots$ and shard 1 uses $1, 5, 9 \dots$), preventing cross-thread lock contention while strictly preserving global uniqueness.

### 131,072-Bit Adaptive Sliding Window

Network transport over the internet routinely subjects UDP datagrams to packet reordering, delay jitter, and bursts. To distinguish legitimate out-of-order packets from malicious replays, `yip` maintains circular bitmap sliding windows (`ReplayWindow` in [`crates/yip-crypto/src/session.rs`](../crates/yip-crypto/src/session.rs)):

```
                        Sliding Replay Window Bitmap
+-------------------------------------------------------------------------------+
| Window Capacity: 131,072 bits (2,048 x u64 words = 16 KB)                     |
| Upper Bound:     latest = Monotonically highest authenticated counter seen    |
| Valid Range:     [latest - 131,071 ... latest]                                |
+-------------------------------------------------------------------------------+

          Old Counter               In-Window Counter          Future Counter
          (diff >= 131,072)          (diff < 131,072)          (counter > latest)
     <-----------------------|------------------------------|--------------------->
          REJECT (Late)           Check Bit at Word Ring          ACCEPT (Advance)
                                  0 -> ACCEPT & SET              Advance latest,
                                  1 -> REJECT (Duplicate)        Shift Word Ring
```

- **HighThroughput Profile**: Allocates 2,048 `u64` words (16 KB), providing an anti-replay window of **131,072 packets**. This allows multi-gigabit pipelines to absorb deep network reordering buffers without packet loss.
- **Standard Profile**: Allocates 128 `u64` words (1 KB), providing an 8,192-packet window optimized for L1/L2 cache locality on memory-constrained nodes.
- **Dynamic Promotion**: A growing window starts at the `Standard` size and is enlarged to `HighThroughput` just before it would first reuse a slot, keeping what it has recorded.
- **Per-Shard Windows**: When the peer says how many shards it sends from (1 to 8), each of them gets a window of its own, so a counter is looked up in window $c \bmod n$ at position $\lfloor c / n \rfloor$. If the count is not known, 840 small windows of 512 bits stand in. The windows are shared by all of this node's worker shards, each behind its own short lock, so a counter is accepted once whichever shard receives it.

### Check-Before-Commit Invariant (Anti-DoS)

A subtle vulnerability in naive anti-replay implementations is the "state exhaustion DoS": if the sliding window commits a counter *before* authenticating the packet, an unauthenticated attacker can inject forged packets with inflated sequence numbers ($C_{\text{forge}} \gg C_{\text{latest}}$), leapfrog the window forward, and starve legitimate packets.

`yip` strictly enforces the **Check-Before-Commit** invariant in [`crates/yip-crypto/src/session.rs`](../crates/yip-crypto/src/session.rs):

```mermaid
flowchart TD
    A["Inbound Encrypted Datagram (Counter C)"] --> B{"ReplayWindow::check(C)"}
    B -- "False (Too Old / Duplicate)" --> C["Drop Datagram: CryptoError::Replay"]
    B -- "True (In-Window or Ahead)" --> D["Verify Poly1305 AEAD Tag (open_in_place)"]
    D -- "Tag Verification Failed" --> E["Drop Datagram: CryptoError::Decrypt<br/>(Window State Unmodified)"]
    D -- "Tag Verified Successfully" --> F["ReplayWindow::commit(C)<br/>(Advance Upper Bound & Set Bit)"]
    F --> G["Deliver Decrypted Plaintext to TUN Interface"]
```

1. **Step 1 (Read-Only Check)**: `replay.check(counter)` verifies that the counter is not a duplicate and falls within the active window. This check is purely read-only and does not mutate memory.
2. **Step 2 (AEAD Decryption)**: The payload is decrypted and the Poly1305 tag is verified.
3. **Step 3 (Atomic Commit)**: Only if the Poly1305 tag verifies with 100% cryptographic certainty is `replay.commit(counter)` invoked. If tag verification fails, the packet is discarded immediately; the replay window remains completely untouched.

---

## 4. 120-Second Epoch Ratchet & Memory Hygiene

### Continuous Forward Secrecy & Cadence

Even with strong authenticated encryption, holding static session keys indefinitely introduces risk: a physical memory dump, side-channel attack, or cryptographic compromise of a long-lived key would expose all historic traffic transmitted under that key.

`yip` implements an autonomous **120-Second Epoch Ratchet** governed by [`bin/yipd/src/epoch.rs`](../bin/yipd/src/epoch.rs). An epoch that has carried data is rekeyed once it is 96–120 s old (the configured interval, `YIP_REKEY_INTERVAL_MS`, shortened by up to 20% per session so peers do not rekey in lockstep), whether or not data is still flowing. An epoch that has carried only keepalives, loss feedback and membership gossip is rekeyed after 8–10 minutes instead (`IDLE_REKEY_MS`), and at once if data starts moving after the interval has passed. These handshakes are what recovers a session after a key compromise. Each rekey is an in-band ephemeral rekey:
- Rekeying executes a fresh Noise-IKpsk2 handshake with fresh ephemeral X25519 keys and a fresh ML-KEM shared secret, encapsulated to the responder's long-lived ML-KEM key.
- Completely new transport encryption and decryption keys are derived.
- Rekeying occurs in the background while user traffic continues to transmit without interruption.

Between handshakes, both sides also step their keys on the epoch clock. Every 96-120 s (the same per-session interval) each data key and each control/gossip key is replaced by a one-way BLAKE3 hash of itself (domain tags `0x04` for data, `0x05` for control). The old key is kept for 15 s so reordered packets still open, then zeroized. Bit 63 of the AEAD counter carries the step's low bit, so the receiver knows which key a packet used. When both peers run this version, every data and control key a session uses, idle or not, is therefore replaced within about 120 s of its last use, and a key stolen later cannot open traffic sent under an earlier one. The first control step also mixes in that direction's step-0 data key, so from step 1 on no gossip key can be derived from the long-lived `auth_key`. Both sides exchange a 3-byte `Capabilities` control frame each epoch; while idle it takes the place of a keepalive, so an idle session sends no extra datagrams. An older peer never sends it, never steps, and drops the frame, so the pair keeps working without ratcheting. Its keys then last until the next full handshake, up to about 10 minutes while idle. This includes the Android `yip_core` engine.

The step clock counts time the system spent suspended (`CLOCK_BOOTTIME` on Linux), so a laptop that sleeps keeps its steps in line with its peer's. If the clocks still fall out of line by more than the 15 s grace (a paused VM, say), packets stop opening. Three failures over two seconds, with none opening between, make the epoch ask for a new handshake, once. This holds for a peer reached directly and for one reached through the relay. The handshake starts both clocks again. A peer gets at most one such handshake every 120 s, so packets spoofed from its address cannot force them back to back. A request made sooner waits until the 120 s have passed.

The ratchet gives forward secrecy only. A hash chain can be run forward, so an attacker who steals a key can read everything sent under it and under every later key until the next full handshake. There is no post-compromise security between handshakes. Limits:
- Keys step only once both peers have confirmed it in the epoch's `Capabilities` exchange. With an older peer they never do.
- Gossip sent during an epoch's first step (its first 96-120 s) stays recoverable from `auth_key`. `auth_key` lives until the epoch is replaced: about 2 minutes while data flows, up to about 10 minutes idle, plus a 15 s grace. An epoch that carries data is replaced at about its first step, so most of its gossip is sent at step 0.
- The header-protection, coverage-auth and obfuscation keys are not ratcheted. They reveal packet types and lengths, not payloads.
- Keys are erased in place where yip holds them, including ring's copy inside each cipher. Copies the compiler or allocator left elsewhere are out of reach.

### 15-Second Dual-Receive Grace Overlap

If both ends switched keys at the same instant, packets sealed under the old key that are still in flight would fail to open at a receiver that has already moved to the new one.

`yip` keeps the old epoch open for receiving for **15 s** after a switch (`PREVIOUS_EPOCH_GRACE_MS = 15_000` in [`bin/yipd/src/epoch.rs`](../bin/yipd/src/epoch.rs)):

```
             epoch N carries data ... rekey handshake completes (age 96-120 s)
             |                                  |
Epoch N:     [========= TX + RX ================][ RX only, 15 s ][retired]
Epoch N+1:                                      [========= TX + RX ==========>
```

1. **Rekey**: once an epoch that has carried data is 96–120 s old (`REKEY_INTERVAL_MS = 120_000`, shortened per session by `rekey_interval_for`), a rekey handshake runs in the background while traffic keeps flowing. One also starts when data has gone out for 15 s with nothing authentic coming back (a restarted peer has lost the session). If both sides start one at once, only that of the side with the smaller public key goes on.
2. **Switch**: the initiator switches outbound to epoch $N+1$ when the handshake completes (`promote_from_rekey`); the responder switches when it first sees traffic under $N+1$ (`promote_next`).
3. **Grace**: for the next 15 s the old epoch stays as receive-only `previous`, so datagrams sealed under $N$ that arrive late or reordered still open.
4. **Retirement**: after the 15 s the old epoch is dropped and its keys are zeroized.

The in-epoch key steps described above use the same 15 s window (`PHASE_GRACE_MS` in [`bin/yipd/src/dataplane.rs`](../bin/yipd/src/dataplane.rs)).

### Idempotent Rekey Handshake Resumption

Under lossy network conditions, handshake response datagrams can be dropped, leading the initiator to retransmit the rekey `HandshakeInit`. A responder that blindly mints a new session on every retransmission would create mismatched cryptographic state with an initiator that locked onto the first reply.

To guarantee deterministic convergence, `EpochSet` records the initiator's ephemeral public key and the exact byte-level `HandshakeResp` in `NextEpoch` ([`bin/yipd/src/epoch.rs`](../bin/yipd/src/epoch.rs)). When a duplicate `HandshakeInit` with an identical ephemeral key is received, the responder resends the cached response verbatim without altering internal session state, preventing desynchronization.

### Zeroization & Secure Memory Erasure

Cryptographic key material residing in unscrubbed RAM is vulnerable to cold-boot attacks, memory scrapers, core dumps, and post-termination extraction. `yip` implements strict memory hygiene using the `zeroize` framework:

- **ML-KEM Private Decapsulation Key**: The node's static decapsulation key `PqDecapsKey` (1,632, 2,400 or 3,168 bytes for ML-KEM-512, 768 or 1024) is kept in memory while `yipd` runs, since every handshake it answers needs it, and is overwritten with zeroes when it is dropped ([`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs)).
- **Post-Quantum Shared Secret**: The intermediate 32-byte secret $ss_{pq}$ returned by `pq_encapsulate` and `pq_decapsulate` is stored in `Zeroizing<[u8; 32]>` buffers. They are mixed into the handshake's chaining key (`mix_key`) and zeroized when dropped.
- **Session Transport Keys**: When an epoch expires and its `DataPlane` is dropped, the ChaCha20-Poly1305 symmetric keys and SipHash header protection keys are scrubbed from heap and stack memory before memory deallocation.

---

## 5. Active Censorship-Resistance Architecture

Modern deep packet inspection (DPI) middleboxes (e.g., the Great Firewall of China, Rostelecom TSPU, Iran DCI) do not merely eavesdrop; they deploy real-time statistical classifiers, protocol decoders, and automated active probing systems. `yip` provides a multi-tiered active circumvention subsystem to defeat both passive classification and active probing.

### Keyed Header Protection & SipHash-CTR Keystream

Traditional VPN protocols (including WireGuard, OpenVPN, and IPsec) expose fixed packet structures: WireGuard exposes a 1-byte message type (`0x01`, `0x02`, `0x03`, `0x04`) and 3-byte reserved zeroes, while OpenVPN exposes static opcodes. DPI firewalls easily identify and drop these packets using simple heuristic rules.

`yip` masks the header of every data frame via **Keyed Header Protection** ([`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs)):

```
             yip-wire Frame Format (23+ Bytes, after the packet-type byte)
+-------------------------------------------------------------------------------+
| Bytes 0..15:     Protected Header (XOR-masked via SipHash-CTR keystream)     |
|   - [0..8]       conn_tag (64-bit epoch-rotating session identifier)          |
|   - [8..10]      object_id (16-bit pipelined FEC object index)                |
|   - [10..14]     payload_id (32-bit Reed-Solomon symbol descriptor)           |
|   - [14..15]     flags (8-bit control flags)                                  |
+-------------------------------------------------------------------------------+
| Bytes 15..N-8:   Payload: AEAD counter (8 B), object size (4 B), then a       |
|                  symbol of the ChaCha20-Poly1305 ciphertext                   |
+-------------------------------------------------------------------------------+
| Bytes N-8..N:    Authentication Tag (64-bit SipHash-1-3 coverage-auth tag)    |
+-------------------------------------------------------------------------------+
```

1. **Header Masking**: The 15-byte logical header (`conn_tag`, `object_id`, `payload_id`, `flags`) is XOR-masked with a keystream generated by SipHash in counter mode under `hp_key`, seeded by the datagram's 8-byte authentication tag:
   $$\text{Block}_0 = \text{SipHash13}(hp\_key, \text{tag} \parallel 0_{\text{u32}})$$
   $$\text{Block}_1 = \text{SipHash13}(hp\_key, \text{tag} \parallel 1_{\text{u32}})$$
   $$\text{Mask} = (\text{Block}_0 \parallel \text{Block}_1)[0..15]$$
   Each direction of a session has its own `hp_key` and its own coverage-auth key, derived from the sender's first data key.
2. **Entropy Indistinguishability**: To any observer without `hp_key`, the first 15 bytes are indistinguishable from uniform random noise. The mask changes with the 8-byte tag, so it differs from datagram to datagram. The packet-type byte, the counter and the object size are not covered: hiding those takes `obf_psk`, which masks the whole datagram.

### SipHash-1-3 Authentication Pre-Filter (Fast Rejection)

Before passing incoming datagrams to the cryptographic AEAD engine, `yip` evaluates a 64-bit coverage-authentication tag computed by `SipHasher13` over the header and payload ([`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs)).

Benchmark results from [`crates/yip-bench/mac-candidates-58.md`](../crates/yip-bench/mac-candidates-58.md) demonstrate why SipHash-1-3 is selected:

| Datagram Size | Candidate Algorithm | VPS AMD EPYC (ns) | Dev Zen4 (ns) | CPU Overhead Reduction |
| :---: | :---: | :---: | :---: | :---: |
| **63 Bytes** | **SipHash-1-3** | **31.8 ns** | **16.7 ns** | **-37% CPU vs SipHash-2-4** |
| 63 Bytes | SipHash-2-4 | 50.5 ns | 25.1 ns | Baseline |
| 63 Bytes | BLAKE3 (keyed) | 104.0 ns | 65.5 ns | +106% CPU (slower due to setup) |
| **1,415 Bytes** | **SipHash-1-3** | **420.0 ns** | **241.0 ns** | **-45% CPU vs SipHash-2-4** |
| 1,415 Bytes | SipHash-2-4 | 758.0 ns | 433.0 ns | Baseline |
| 1,415 Bytes | BLAKE3 (keyed) | 1,888.0 ns | 1,223.0 ns | +149% CPU |

- **Cheap Probe Dropping**: Unauthorized scanning probes, fuzzing packets, and blind replay attacks fail the MAC check before any ChaCha20-Poly1305 work. The MAC itself costs **16.7 ns** (Zen4) / **31.8 ns** (EPYC) at 63 B in the isolated `mac_candidates` bench; the full receive path costs more.
- **Constant-Time Verification**: The authentication tag comparison uses `subtle::ConstantTimeEq`, preventing timing side-channel attacks.

### Obfuscation Envelope (`yip-obf`)

For deployments subjected to aggressive UDP entropy analysis, the transport envelope in [`crates/yip-obf/src/lib.rs`](../crates/yip-obf/src/lib.rs) wraps data frames with dynamic padding and randomized keystreams:
- **Per-Datagram Nonce**: Every obfuscated packet begins with an 8-byte cryptographic random nonce drawn from the OS CSPRNG.
- **SipHash-2-4 Masking**: The packet type and 16-bit body length fields are encrypted via SipHash-CTR keyed with `derive_key(psk)`.
- **Randomized Padding**: Trailing random bytes pad the datagram up to `OBF_MTU_BUDGET = 1420` (handshakes; data packets get modest padding as room permits), which makes packet lengths less regular.
- **Junk Datagram Injection**: Support for injecting decoy `JUNK_TYPE` frames during idle periods, frustrating passive statistical timing and packet interval classifiers.

### Authentic uTLS Browser Fingerprinting (`yip-utls`)

On TLS transports, network middleboxes inspect the TLS `ClientHello` handshake for signs of custom VPN software. Go-based or naive TLS clients produce distinctive extension lists, cipher orderings, and elliptic curve choices easily identified by JA3 and JA4 fingerprinting.

`yip` incorporates `yip-utls` ([`crates/yip-utls/src/lib.rs`](../crates/yip-utls/src/lib.rs)), a TLS client engine that crafts a Chrome 150 `ClientHello` for the REALITY relay dial (`rendezvous=reality://`). (`transport=tls` uses BoringSSL with GREASE, Chrome's group list and ALPN `h2`/`http/1.1`; its fingerprint is not checked against Chrome.)
- **GREASE Injection (RFC 8701)**: Generates valid GREASE (Generate Random Extensions And Sustain Extensibility) values in cipher suites, extension lists, supported groups, and ALPN tokens.
- **Extension Contents and Order**: The 16 real extensions carry the same contents as a Chrome 150 capture, including the `X25519MLKEM768` key share. Their order is shuffled per connection (Fisher-Yates), with one GREASE extension first and one last, because modern Chrome also permutes its extension order. A fixed order would be easier to fingerprint ([`crates/yip-utls/src/hello.rs`](../crates/yip-utls/src/hello.rs)).
- **ALPN & Cipher Suites**: Negotiates `h2` and `http/1.1` with Chrome's prioritized TLS 1.3 and TLS 1.2 cipher suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`).
- **Fingerprint Verification**: A unit test ([`crates/yip-utls/tests/ja_diff.rs`](../crates/yip-utls/tests/ja_diff.rs), using [`crates/yip-utls/src/ja.rs`](../crates/yip-utls/src/ja.rs)) locks the crafted `ClientHello`'s JA4 to a real Chrome 150 capture and checks that its JA3 differs between connections. Only JA4 matches Chrome; JA3 is order-sensitive and changes with every connection, as real Chrome's does.

### Xray-REALITY TLS 1.3 Certificate Borrowing & Splicing

Even with accurate browser fingerprinting, censors deploy **active probers**: upon detecting a suspicious TLS connection, the censor connects directly to the server's IP address to verify if a valid, trusted web server answers. If the server presents a self-signed certificate, an invalid domain, or terminates the connection abruptly, the IP address is blocked.

`yip` implements **Xray-REALITY TLS 1.3 Certificate Borrowing** in [`bin/yip-rendezvous/src/reality.rs`](../bin/yip-rendezvous/src/reality.rs) and [`bin/yip-rendezvous/src/tls_front.rs`](../bin/yip-rendezvous/src/tls_front.rs):

```mermaid
flowchart TD
    Client["Inbound TCP Connection (TLS ClientHello)"] --> Peek["Peek First TLS Record (tls_front.rs)"]
    Peek --> Auth{"Verify REALITY Auth Seal<br/>(legacy_session_id + X25519 ECDH)"}

    Auth -- "Valid Seal & Fresh Timestamp" --> RouteTunnel["Terminate TLS Trojan Front<br/>Route Traffic to yip Overlay Mesh"]

    Auth -- "Invalid Seal / Active Prober / Scanner" --> Splice["Transparent TCP Splicing Engine"]
    Splice --> Decoy["Forward to Real Destination<br/>(e.g., Apple, Microsoft, Cloudflare CDN)"]
    Decoy --> ProberResponse["Prober Completes Genuine TLS Handshake<br/>Receives 100% Authentic CA-Signed Cert"]
```

1. **Decoy Domain Certificate Borrowing**: The server is configured with a high-reputation target domain (e.g., `gateway.icloud.com`, `learn.microsoft.com`). The relay does not need the private key of the target domain.
2. **Stealth Authentication Seal**: Authenticated `yip` clients embed a 32-byte cryptographic authentication seal in the `legacy_session_id` field of their TLS `ClientHello`. The seal is encrypted under a symmetric key derived from an ephemeral X25519 Diffie-Hellman between the client's key share and the relay's private REALITY key.
3. **Replay Defense (`reality_replay`)**: The relay tracks all received authentication seals for as long as their timestamps could still be accepted (the clocks may differ by `REALITY_SKEW_MIN = 10` minutes either way) using [`bin/yip-rendezvous/src/reality_replay.rs`](../bin/yip-rendezvous/src/reality_replay.rs). Replayed or expired seals are rejected.
4. **Transparent TCP Splicing**:
   - If the seal is **valid and fresh**, the connection is handled by the `yip` rendezvous/tunnel engine.
   - If the seal is **invalid, missing, or malformed** (the signature of an active DPI probe or port scanner), the relay connects via raw TCP to the authentic destination server (`dest`, e.g. Apple or Microsoft CDN) and transparently splices the connection.
   - The relay replays the exact buffered `ClientHello` bytes to the destination server and pipes bidirectional traffic between the prober and the authentic web server.
   - The active prober observes a genuine, valid X.509 certificate signed by a public CA, complete with authentic HTTP/2 responses. The prober cannot distinguish the `yip` node from the real web service.

> [!TIP]
> **Clever Fox Tip: Burrowing Past Active Probers**
> When a suspicious firewall probes your endpoint, yip doesn't drop the connection or serve a fishy self-signed certificate. Instead, like a clever fox diving into a familiar burrow, yip transparently splices the prober into an authentic web server (such as Apple or Microsoft CDN). The prober sees genuine CA certs and valid HTTP/2 responses, completely unaware that an encrypted mesh was ever there.

---

## 6. Continuous 5-Engine DPI Test Oracle Verification

To catch regressions that would make yip traffic easy to classify, `yip` includes an automated multi-engine test oracle ([`bin/yipd/tests/run-multi-dpi-oracle.sh`](../bin/yipd/tests/run-multi-dpi-oracle.sh)). It runs five open-source engines with their stock rules on short netns captures. Passing it means these engines, as configured in CI, do not flag the captures; it is not a test against commercial or nation-state DPI equipment.

### DPI Inspection Landscape & Engine Matrix

The oracle checks each capture with five DPI engines. CI uses a pinned nDPI commit, Ubuntu's `suricata` and `tshark` packages with their default configuration (no extra rule set such as ET Open is fetched), Zeek's stock `local` policy, and Cisco Talos's digest-pinned `snort3` container with its built-in `wizard`/`ssl` inspectors:

```
+-------------------------------------------------------------------------------+
|                       Multi-Engine DPI Evaluation Suite                       |
+-------------------------------------------------------------------------------+
| 1. nDPI (ntop)                   Open-Source Deep Packet Inspection Library   |
|   - Inspection Methods:          Protocol signatures, entropy analysis,       |
|                                  statistical payload modeling, risk flags.    |
|   - Threat Detections:           "WireGuard", "OpenVPN", "Obfuscated Traffic",|
|                                  "Suspicious Entropy", "VPN / Proxy".         |
+-------------------------------------------------------------------------------+
| 2. Zeek (formerly Bro)           Enterprise Network Security Monitor          |
|   - Inspection Methods:          Protocol state machine parsing, flow logs,   |
|                                  anomaly detection, connection tracking.      |
|   - Threat Detections:           Protocol violations, unrecognized binary UDP |
|                                  streams, SSL/TLS validation anomalies.       |
+-------------------------------------------------------------------------------+
| 3. Suricata                      Open-Source IDS / IPS Engine                 |
|   - Inspection Methods:          Rule-based signature matching (stock rules),  |
|                                  protocol decoders, flow inspection.          |
|   - Threat Detections:           Anomalous TLS certificates, known VPN ports, |
|                                  tunnel signature alerts.                     |
+-------------------------------------------------------------------------------+
| 4. Wireshark / tshark            Protocol Dissector & Packet Analyzer         |
|   - Inspection Methods:          Full packet dissection tree, protocol        |
|                                  hierarchy analysis, heuristic decoders.      |
|   - Threat Detections:           Dissection of WireGuard/IPsec/OpenVPN,       |
|                                  malformed packet alerts.                     |
+-------------------------------------------------------------------------------+
| 5. Snort 3 (Cisco Talos)         Next-Generation Intrusion Prevention System  |
|   - Inspection Methods:          Stream reassembly, wizard protocol binding,  |
|                                  built-in SSL/TLS inspector, JSON alerts.     |
|   - Threat Detections:           VPN/tunnel alerts, unexpected protocol       |
|                                  classification, inspector anomalies.         |
+-------------------------------------------------------------------------------+
```

### Evaluation Pipeline & Test Modes

The test oracle evaluates PCAP traffic captures across all four supported `yip` transport modes:

```
+-------------------------------------------------------------------------------+
| Mode             Target Transport     Expected Classification                 |
+-------------------------------------------------------------------------------+
| raw-obf          UDP, obf_psk set     nDPI "Unknown", tshark "data/udp"       |
|                                       No VPN alert, no Obfuscated Traffic risk|
+-------------------------------------------------------------------------------+
| quic             transport=quic       nDPI and tshark: QUIC                   |
|                  (no obf_psk)         No VPN, entropy or obfuscation risk     |
+-------------------------------------------------------------------------------+
| tls              transport=tls        TLS with the configured SNI             |
|                  (BoringSSL, no obf)  No VPN, entropy or obfuscation risk     |
+-------------------------------------------------------------------------------+
| relay            rendezvous=tls://    TLS, no VPN classification              |
|                  relay, obf_psk set                                           |
+-------------------------------------------------------------------------------+
```

### Pass/Fail Invariants & Statistical Thresholds

The CI job ([`bin/yipd/tests/run-multi-dpi-oracle.sh`](../bin/yipd/tests/run-multi-dpi-oracle.sh)) fails on any `FAIL` verdict and on any engine skipped in CI. The checks, simplified:

```mermaid
flowchart TD
    PCAP["PCAP Traffic Capture"] --> RunNDPI["Run nDPI (ndpiReader)"]
    PCAP --> RunTshark["Run Wireshark (tshark)"]
    PCAP --> RunSuricata["Run Suricata IDS"]
    PCAP --> RunZeek["Run Zeek Network Monitor"]
    PCAP --> RunSnort["Run Snort 3 IPS"]

    RunNDPI --> ChkNDPI{"nDPI Rules:<br/>1. Expected protocol (Unknown / QUIC / TLS)<br/>2. No WireGuard, OpenVPN, Tor or proxy match<br/>3. No 'Obfuscated Traffic' / 'Susp Entropy' risk (quic, tls only)"}
    ChkNDPI -- "Violation Detected" --> Fail["FAIL CI BUILD"]
    ChkNDPI -- "Pass" --> Pass1["nDPI PASS"]

    RunTshark --> ChkTshark{"tshark Rules:<br/>1. No VPN-type dissector<br/>2. Expected protocol in hierarchy (data/udp, quic, tls)<br/>3. SNI present (tls)"}
    ChkTshark -- "Violation Detected" --> Fail
    ChkTshark -- "Pass" --> Pass2["tshark PASS"]

    RunSuricata --> ChkSuri{"Suricata Rules (stock):<br/>Zero alerts; app_proto as expected"}
    ChkSuri -- "Alert Generated" --> Fail
    ChkSuri -- "Pass" --> Pass3["Suricata PASS"]

    RunZeek --> ChkZeek{"Zeek Rules (local policy):<br/>No tunnel/VPN notice; expected service in conn.log"}
    ChkZeek -- "Anomaly Detected" --> Fail
    ChkZeek -- "Pass" --> Pass4["Zeek PASS"]

    RunSnort --> ChkSnort{"Snort 3 (wizard + ssl):<br/>Zero alerts; SSL identified on tls/relay"}
    ChkSnort -- "Alert or Mismatch" --> Fail
    ChkSnort -- "Pass" --> Pass5["Snort 3 PASS"]

    Pass1 & Pass2 & Pass3 & Pass4 & Pass5 --> Success["CI VERIFICATION SUITE PASSED"]
```

- **What fails CI**: a VPN classification or dissector, any Suricata or Snort 3 alert, a Zeek notice naming a tunnel, VPN or anomaly, or the wrong protocol for the mode.
- **Risks CI accepts** (as the script shows):
  - raw-obf: nDPI's `Susp Entropy` risk is not gated (the nDPI-only oracle, `run-ndpi-oracle.sh`, reports it as expected, since any encrypted payload has high entropy). The flow only has to be `Unknown`.
  - relay: neither the `Obfuscated Traffic` nor the `Susp Entropy` risk is gated; only TLS classification and no VPN match are checked.
  - quic: Suricata, Zeek, and Snort 3 pass whether they see QUIC or plain UDP.
  - Zeek's `weird.log` is not read, and for tls a missing `ssl.log` is not an error.
  - No engine compares the JA3/JA4 fingerprint or the server certificate with a real browser session or the real `dest`.
  - Captures are short netns runs (a ping across the tunnel), not long or bulk flows, so flow-level statistical classifiers are not exercised.
- **Scope**: raw-obf and relay run with `obf_psk` set; quic and tls run without it (they cannot be combined with it). The REALITY relay dial has its own CI test (`run-netns-reality-5d.sh`), not this oracle.

---

## 7. Formal Threat Model & Security Boundaries

To maintain rigorous security guarantees, `yip` defines an explicit threat model specifying assets, adversary profiles, in-scope mitigations, and out-of-scope non-goals.

### System Assets

The system is designed to safeguard five core assets:

1. **User Payload Data**: All inner IPv4 and IPv6 traffic flowing between peer applications across the overlay tunnel.
2. **Peer Identity Confidentiality**: Long-term cryptographic public keys, CA certificates, and overlay IP allocations.
3. **Session Keying Material**: Ephemeral private keys ($e_A, e_B$), the static ML-KEM decapsulation key ($dk_B$), its shared secrets ($ss_{pq}$), and active AEAD transport keys ($k_{\text{send}}, k_{\text{recv}}$).
4. **Traffic Metadata & Timing**: Packet lengths, inter-packet arrival times, burst signatures, and protocol fingerprints.
5. **Overlay Routing & Mesh Integrity**: Self-certifying address assignment, membership gossip state, and relay routing tables.

### Adversary Profiles & Capabilities

The threat model evaluates four distinct adversary tiers:

```
+-------------------------------------------------------------------------------+
| Adversary Profile        Capabilities & Operational Vectors                   |
+-------------------------------------------------------------------------------+
| ADV-1: Passive           - Full passive capture of all transit traffic.       |
| Eavesdropper             - ISP, IXP, or transit AS wiretap.                   |
| (ISP / Cable Tap)        - Unlimited storage for retrospective cryptanalysis. |
|                          - Flow timing, packet size, and bandwidth analysis.  |
+-------------------------------------------------------------------------------+
| ADV-2: Active            - Man-in-the-middle (MITM) on physical network paths.|
| Network Attacker         - Arbitrary packet injection, alteration, & drops.   |
| (Rogue Router / LAN)     - Packet replay and deliberate reordering.           |
|                          - Path MTU manipulation and ICMP blackholing.        |
+-------------------------------------------------------------------------------+
| ADV-3: Quantum           - Harvest-Now, Decrypt-Later (HNDL) archive capacity.|
| Adversary                - Future access to a Cryptographically Relevant      |
| (CRQC State Actor)         Quantum Computer (CRQC) running Shor's algorithm.  |
|                          - Ability to solve discrete logarithms on Curve25519.|
+-------------------------------------------------------------------------------+
| ADV-4: Nation-State      - Deep Packet Inspection (DPI) middleboxes on links. |
| Censorship Middlebox     - Protocol fingerprinting (JA3, JA4, TLS extensions).|
| (Great Firewall / Censor)- Active probing: sends forged or probe handshakes   |
|                            to server IP/ports to detect VPN servers.          |
|                          - Statistical entropy & packet-size clustering.      |
+-------------------------------------------------------------------------------+
```

### In-Scope Security Guarantees

Against the adversaries detailed above, `yip` formally provides the following guarantees:

1. **Confidentiality & Authenticity against ADV-1 and ADV-2**: All payload traffic is encrypted and authenticated via ChaCha20-Poly1305. Any modified, truncated, or forged packet is discarded with zero plaintext leakage.
2. **Forward Secrecy, and Confidentiality of Recorded Traffic against ADV-3**:
   - *Without a quantum computer:* stealing a node's long-term keys at time $T_1$ does not reveal traffic recorded at $T_0 < T_1$, because each handshake uses ephemeral X25519 keys that are then erased.
   - *With a quantum computer that breaks X25519:* recorded traffic stays confidential as long as the ML-KEM private key of the node that answered the handshake stays secret. That key is long-lived, so this is not post-quantum forward secrecy: whoever has both the quantum computer and that key can read recorded sessions. Closing this needs an ephemeral ML-KEM key in the handshake, which yip does not have yet.
3. **Replay & Reordering Immunity against ADV-2**: The 131,072-bit sliding replay window rejects duplicate and late-arriving packets with zero false positives. The check-before-commit invariant prevents forged sequence numbers from causing denial-of-service starvation.
4. **Key Compromise Impersonation (KCI) Protection**: Noise-IKpsk2 guarantees that an adversary who compromises initiator Node A's static private key **cannot** complete a handshake with Node A as the uncompromised Node B: the session keys also need B's private key.
5. **Initiator Identity Concealment against ADV-1**: Initiator static public keys and CA certificates are encrypted under the ephemeral Diffie-Hellman key before transmission in Message 1; a passive observer cannot learn the identity of the node establishing the tunnel.
6. **Active Probing Resistance against ADV-4**: Probes sent to a `yip` endpoint by someone who does not know the node's public key are silently dropped (UDP mode): every Init must end in a `mac1` keyed from that key before anything, even a handshake cookie, is sent back (#566). In REALITY TLS mode they are spliced to authentic decoy web servers. What the cookie path still answers: an on-path observer who captured a genuine Init and replays it gets a cookie reply while the responder is past its handshake load threshold, at most 8 times at once and then once per 250 ms for each captured Init, and past that 2 at once, then 1 a second, from each address and port (a replayed Init past its 8 sightings is not counted toward the threshold, so one capture cannot push the node past it; many different captures, or real load, can), and, on a node without `obf_psk` (or with `YIP_HANDSHAKE_COOKIE_ON_STALE=on`), also when the replay is refused as stale. The reply is never larger than the Init. With `obf_psk` and below the load threshold, the cookie path sends nothing for a replayed Init.
7. **DPI Signature Invariance against ADV-4**: Elimination of static magic bytes, SipHash-CTR header protection, `obf_psk` masking, and a Chrome 150 `ClientHello` (JA4 match) for the REALITY dial remove the fixed signatures DPI rules match on. The multi-engine oracle checks this against five open-source engines with stock rules; it does not show that no classifier can identify `yip` flows (see [section 6](#6-continuous-5-engine-dpi-test-oracle-verification) for what is checked).

### DNS: Who Is Trusted with What

The DNS stub ([configuration](02-configuration.md#dns-mesh-names-and-the-hosts-resolver)) is off by default. When it runs:

- **The local configuration** decides whether the host uses the stub, and its `split_dns` rules win over the controller's for the same domain and every name under it.
- **The CA** vouches for device names pinned in certificates. Other names come from the controller or from the devices themselves and only ever resolve to an address of a mesh member, under the mesh's own suffix.
- **The controller** may choose nameservers only for the domains listed in `control_accept_split_dns`, by default none. For a listed domain it is fully trusted: it can send those queries, and with them any login or mail for hosts under that domain, to a server of its choice. List the organisation's own domains, never one you use for anything else.
- **Upstream servers** are those the host already used. Replies are matched by address, port, a random ID and the question, but plain DNS is not authenticated; `yipd` neither adds nor checks DNSSEC.
- **Other machines** get no answer from the stub, mesh members included, unless `dns_allow_cidrs` lists them.

### Explicit Out-of-Scope Non-Goals

To maintain realistic engineering boundaries, the following threats are explicitly out of scope:

1. **Compromised Host Endpoints**: If an adversary obtains root access, kernel execution privileges, or arbitrary memory inspection capabilities on the host running `yipd`, the adversary can read plaintext packets before encryption or extract active keys from memory. Host security is the responsibility of the host operating system.
2. **Anonymity & Mix-Net Routing (Tor Alternative)**: `yip` is a secure VPN and overlay network, **not** an anonymous communication network like Tor or I2P. Direct peer-to-peer mesh connections reveal the public IP addresses of participating peers to each other. Users requiring sender/receiver unlinkability must route traffic through multi-hop anonymizing overlays.
3. **Traffic Volume & Flow-Correlation without Padding**: While `yip` provides packet padding and junk datagram insertion, an adversary capable of simultaneously observing traffic entering and leaving a node can perform statistical traffic correlation (packet timing and volume correlation) if padding (`traffic_defense`) is disabled.
4. **Compromised Private Root CA & Threshold Quorum Defense**:
   - *Offline Single CA*: If the private signing key of an offline `yip-ca` is compromised, an adversary can issue valid certificates for rogue nodes. CA keys must be maintained offline in secure enclaves or hardware security modules (HSMs).
   - *Decentralized Threshold CA (*t*-of-*n* FROST)*: To eliminate single-point-of-compromise risks in online networks, `yip-ca` distributes signing authority across *n* independent signer daemons using RFC 9591 FROST over Ed25519. An adversary must compromise at least *t* signers simultaneously to reconstruct the root scalar or forge credentials; compromising fewer than *t* signers yields zero cryptographic advantage.
   - *VM Snapshot Nonce Reuse Protection*: Signers manage single-use signing nonces inside an `EphemeralNonceVault` held in locked memory (`mlock`, left out of core dumps, zeroed when spent and when the signer stops) tied to a 128-bit CSPRNG `boot_epoch_id` and consumed via `take_once()`, so a signer refuses nonce slots from before a restart. It does not protect against a restored VM snapshot, which restores the vault and its `boot_epoch_id` with it.
   - *Proactive Mobile Adversary Defense & Refresh Fencing*: Library-level zero-knowledge polynomial share refreshing (`bin/yip-ca/src/threshold/refresh.rs`; not yet wired to an online refresh CLI or RPC) updates all signers' key shares without altering the group public key, invalidating past compromised shares against slow-moving adaptive attackers (hardened against CVE-2025-58359). `proactive_refresh` verifies every refreshed share via `verify_refreshed_shares` (per-share round-2 verification plus degree-`(t-1)` polynomial consistency and group-key reconstruction checks across `n - t + 1` subsets of size `t`) and returns `ThresholdError::VerifiableAbort` identifying the culprit `Identifier` on any mismatch. Both `RoastCoordinator` (`begin_refresh` / `complete_refresh` / `abort_refresh`) and `SignerState` (`apply_refresh_epoch`) fence active rounds, drain and zeroize pre-refresh nonces and commitments, rotate `boot_epoch_id`, and reject stale `refresh_epoch` requests before burning any nonce.
   - *Static vs. Adaptive Corruption Bounds*: Standard FROST(Ed25519, SHA-512) EUF-CMA proofs hold under **static (non-adaptive) corruption** in the ROM/AGM assuming one-more discrete logarithm. Adaptive adversaries that dynamically corrupt signers mid-session are mitigated operationally through bounded ephemeral nonce pools (`VAULT_CAPACITY = 32`), `mlock`'d/zeroized nonce slabs, periodic proactive share refresh with epoch fencing, and threshold invariance checks.
   - *Byzantine Liveness via ROAST*: The coordinator's signing loop employs the Robust Asynchronous Schnorr Threshold state machine. If up to *n* - *t* signers stall, crash, or submit malformed shares, `verify_signature_share` pinpoint-identifies the culprit, reassigns the signing package to an alternate responsive signer, and issues the certificate without liveness degradation.

### Clock-Skew Responder Cookie Fallback & Formal Combiner Verification

- **Clock-skew responder cookie fallback (`bin/yipd/src/peer_manager/handshake.rs`, #566 / #493):** When an authenticated `HandshakeInit` (valid `mac1`) misses the responder's `boot_floor_ts` timestamp window — for example from an embedded/OpenWrt router without an RTC or a waking mobile peer — `answer_stale_init` can issue a stateless responder-cookie challenge (on nodes without `obf_psk` or with `YIP_HANDSHAKE_COOKIE_ON_STALE=on`). Answering with a valid cookie admits the peer via `InitTs::ByCookie` without lowering the anti-replay watermark (`max(last, boot_floor_ts, ts)`) and spends all cookies issued up to that point so captured Inits cannot be replayed.
- **Noise-IK + ML-KEM combiner & transcript binding:** `SymmetricState::mix_key` (keyed BLAKE3, domain tag `0x01`) chains each X25519 DH secret and ML-KEM shared secret into `ck`, and `SymmetricState::split()` derives `(k_send, k_recv)` exclusively from `ck` (domain tag `0x03`). `SymmetricState::mix_hash` binds the static public keys, ephemeral public keys, and ML-KEM encapsulation keys/ciphertexts into `h` as AEAD associated data authenticating handshake payloads — distinct from X-Wing's direct `ck` combiner (`SHA3-256(ss_M || ss_X || ct_X || pk_X)`). Ephemeral initiator ML-KEM keys and ProVerif symbolic verification are tracked separately under #620.
- **Hybrid credential forward compatibility:** `Cert` tag `TAG_HYBRID_MLDSA65_CREDENTIAL = 7` is reserved in `crates/yip-membership/src/cert.rs` for future hybrid Ed25519 + ML-DSA-65 credentials (#493, #504); unknown tags are preserved and covered by the CA signature.

---

## 8. Cryptographic Asset Ledger & Algorithm Summary

The table below provides a quick reference to all cryptographic algorithms, key lengths, buffer sizes, and source code references across the repository:

| Functional Block | Algorithm / Standard | Key / Token Size | Source Code Reference | Primary Security Objective |
| :--- | :--- | :--- | :--- | :--- |
| **PQ KEM** | NIST FIPS 203 ML-KEM-768 (Default) | `ek`: 1,184 B, `dk`: 2,400 B, `ct`: 1,088 B, `ss`: 32 B | [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs) | Quantum-safe key encapsulation (also ML-KEM-1024 & ML-KEM-512) |
| **Modulus Check** | FIPS 203 §7.2 ByteDecode_12 | Modulus $q = 3329$ | [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs) | Input validation, attack prevention |
| **Classical DH** | X25519 (RFC 7748) | 32 B Public, 32 B Private | [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs) | Classical 128-bit Diffie-Hellman |
| **Noise Pattern** | `PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3` | Transcript: 32 B | [`crates/yip-crypto/src/handshake.rs`](../crates/yip-crypto/src/handshake.rs) | 1-RTT mutual authentication & KDF (also ML-KEM-1024 & ML-KEM-512) |
| **Data AEAD** | ChaCha20-Poly1305 (RFC 8439) | Key: 32 B, Nonce: 12 B, Tag: 16 B | [`crates/yip-crypto/src/session.rs`](../crates/yip-crypto/src/session.rs) | Inner payload confidentiality & integrity |
| **Replay Window** | Monotonic Circular Bit Ring | 131,072 bits (16 KB) / 8,192 bits (1 KB) | [`crates/yip-crypto/src/session.rs`](../crates/yip-crypto/src/session.rs) | Anti-replay with zero false positives |
| **Wire Codec** | SipHash-CTR Keystream | Key: 16 B, Header: 15 B | [`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs) | Keyed header protection |
| **Wire Tag** | SipHash-1-3 MAC | Key: 16 B, Tag: 8 B (64 bits) | [`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs) | Unauthorized probe pre-filter (16.7 ns MAC at 63 B, isolated bench) |
| **Epoch Ratchet** | Rekey Schedule (96–120 s / 15 s Grace) | Overlap: 15,000 ms (`PREVIOUS_EPOCH_GRACE_MS`) | [`bin/yipd/src/epoch.rs`](../bin/yipd/src/epoch.rs) | Continuous forward secrecy, 15 s receive grace |
| **Obfuscation** | `yip-obf` Envelope Masking | Nonce: 8 B, Key: 16 B | [`crates/yip-obf/src/lib.rs`](../crates/yip-obf/src/lib.rs) | DPI entropy & length randomization |
| **Browser Mimicry** | Chrome 150 TLS Profile | JA4 match (JA3 varies per connection) | [`crates/yip-utls/src/hello.rs`](../crates/yip-utls/src/hello.rs) | Censorship bypass via browser mimicry |
| **REALITY Front** | TLS 1.3 Certificate Borrowing | Auth Seal: 32 B in `legacy_session_id` | [`bin/yip-rendezvous/src/reality.rs`](../bin/yip-rendezvous/src/reality.rs) | Active probe redirection via TCP splicing |
| **CA Signatures** | Ed25519 (RFC 8032) | Public: 32 B, Signature: 64 B | [`crates/yip-membership/src/cert.rs`](../crates/yip-membership/src/cert.rs) | Node authorization without online PKI |
| **Threshold CA** | RFC 9591 FROST(Ed25519, SHA-512) | Group PK: 32 B, Share: 32 B, Sig: 64 B | [`bin/yip-ca/src/threshold/mod.rs`](../bin/yip-ca/src/threshold/mod.rs) | *t*-of-*n* decentralized issuance & ROAST quorum |
| **Self-Cert IPv6** | BLAKE3 Key Derivation (`fd00::/8`) | 128-bit IPv6 Address | [`bin/yipd/src/addr.rs`](../bin/yipd/src/addr.rs) | Cryptographic anti-spoofing overlay IP |

---

## 9. Trust-Model Comparison: `yip` vs. OpenZiti & Netmaker

OpenZiti, Netmaker, and `yip` all target zero-trust overlay networking, but they sit at different points in the control-plane, cryptographic, and data-plane design space:

| Dimension | OpenZiti (`ziti` + `ziti-edge-tunnel`) | Netmaker (`netmaker` + `netclient`) | `yip` (`yipd` + `yip-ca`) |
| :--- | :--- | :--- | :--- |
| **Control & Trust Root** | Centralized Controller + X.509 PKI (classical ECDSA/RSA) issuing edge identities and policy ACLs | Centralized REST API + external MQTT broker (`mosquitto`) distributing WireGuard keys and ACLs | Offline root CA or decentralized **RFC 9591 FROST *t*-of-*n* Threshold CA** (ROAST Byzantine-resilient quorum) |
| **Data-Plane Topology** | Controller + Edge Router fabric (traffic traverses edge router(s) for dial/bind mediation) | Direct P2P WireGuard mesh (kernel `wg` managed by `netclient`) with optional relay/egress gateway | **Direct P2P mesh** with rendezvous-coordinated UDP hole punching (no STUN; NAT classification against the relay and port prediction for predictable symmetric NATs) + optional blind encrypted relay fallback |
| **Key Exchange & PQ** | Classical TLS/mTLS (X.509 certificates; no built-in ML-KEM hybrid) | Classical X25519 Noise_IK (standard WireGuard; no built-in ML-KEM hybrid) | **Hybrid Post-Quantum Noise** (`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3`) |
| **Addressing & Anti-Spoofing** | Service-level DNS/IP interception (`intercept.v1` / `host.v1`) via `ziti-edge-tunnel` | Control-plane assigned IPv4/IPv6 with WireGuard `AllowedIPs` cryptokey routing | Cryptographic `fd00::/8` IPv6 (`BLAKE3-120`) + signed-cert/static IPv4 routing with strict ingress RPF |
| **Loss Resilience** | TCP/TLS transport over underlay: vulnerable to TCP-over-TCP head-of-line blocking under packet loss | Unmitigated UDP/WireGuard: inner TCP collapses under 1–10% underlay loss | UDP datagram plane with **in-flight Cauchy RS-FEC** (`GF(256)`); see [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md) for measured goodput under loss |
| **DPI / Censorship Resistance** | Standard TLS 1.3 ALPN/SNI handshakes (identifiable by active TLS probing unless fronted) | Standard WireGuard UDP headers/handshake (easily fingerprinted by DPI) | Keyed SipHash-CTR header mask, `yip-obf` masking, Chrome TLS profile, and **REALITY** splice-on-probe |
