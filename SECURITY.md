# Security Policy

yip is a VPN — its whole job is security. Treat it accordingly. If you rely on it
in a threat-model where compromise is dangerous, read the honest accounting below first.

## Reporting a vulnerability

> [!CAUTION]
> Do not open a public issue for a security vulnerability.

Report privately via GitHub's [private vulnerability
reporting](https://github.com/femboyisp/yip/security/advisories/new), or email the maintainer
at the address in the repo profile. Include enough to reproduce (affected version/commit,
config, and a description or PoC). We'll acknowledge, work a fix, and credit you unless you'd
rather stay anonymous. There is no bounty program.

## Supported versions

| Version | Supported |
| :--- | :--- |
| 0.3.x | Yes |
| < 0.3.0 | No, please upgrade |

Fixes land on `main` and are tagged for release.

## What yip protects

- **Confidentiality + integrity**: ChaCha20-Poly1305 AEAD over a Noise-IK session, per-direction keys, a sliding replay window, and a one-way key ratchet. With a peer running this version, every data and control key a session uses, idle or not, is replaced within about 120 s of its last use (15 s grace for reordered packets). With an older peer, including the Android `yip_core` engine, keys are not stepped: they last until the next full handshake, up to about 10 minutes while idle. The ratchet gives forward secrecy only (see [the threat model](docs/04-security-and-threat-model.md#continuous-forward-secrecy--cadence) for what it does not cover). A full post-quantum handshake also runs within 120 s of data, or every 10 minutes while idle, which is what recovers a session after a key compromise.
- **Post-Quantum Security Margin**: Single-RTT hybrid key exchange pairing NIST FIPS 203 ML-KEM-768 by default (ML-KEM-512 and ML-KEM-1024 selectable with `kem=`) with classical X25519 Diffie-Hellman to defeat Harvest-Now, Decrypt-Later (HNDL) attacks.
- **Decentralized Root Authority**: Optional RFC 9591 FROST(Ed25519, SHA-512) threshold CA with ROAST asynchronous coordination, preprocessed 1-RTT nonces, and single-use nonce vaults in locked memory (`mlock`, left out of core dumps) bound to a per-boot epoch so a signer refuses nonces from before a restart (no protection against a restored VM snapshot), to eliminate single-point-of-compromise root key theft.
- **Identity & Admission**: Mesh membership requires CA-signed certificates; handshake admission checks static keys; TAI64N monotonic timestamps prevent replay and endpoint-hijacking; endpoint roaming follows only authenticated packets; and rendezvous registration is cryptographically authenticated.
- **Traffic Analysis Defense (DAITA)**: Discrete packet-length bucketing, stochastic multi-packet cover traffic bursts during idle periods, and bounded egress micro-jitter delay queues prevent statistical flow analysis.
- **Content-DPI Resistance**: No fixed wire bytes or constant offsets when `obf_psk` is set; tested in CI against a 5-engine DPI oracle (nDPI, tshark, Suricata, Zeek, Snort 3) with stock rules, where raw obfuscated traffic is Unknown to nDPI but still trips its Suspicious Entropy risk (accepted in CI); an Xray-REALITY transport presents a Chrome-like TLS 1.3 ClientHello (JA4 matches Chrome) for hostile networks and splices unauthorized probers to authentic decoy servers.

## What yip does *not* protect — read this

- **Physical Peer IP Concealment**: yip is a peer-to-peer overlay network, not an anonymizing mix-net like Tor. Connected nodes authenticate directly and see each other's physical IP addresses.
- **Ratchet limits**: Keys step only once both peers have confirmed it in the epoch's capability exchange. Gossip sent during an epoch's first 96-120 s stays recoverable from the epoch's `auth_key`, which lives until the epoch is replaced: about 2 minutes while data flows, up to about 10 minutes idle, plus a 15 s grace. An epoch that carries data is replaced at about its first step, so most gossip it carries is sent at step 0. The header-protection, coverage-auth and obfuscation keys are not ratcheted; they reveal packet types and lengths, not payloads. There is no post-compromise security between full handshakes. On Linux the step clock counts time suspended; if the peers' steps still fall out of line, they force a new handshake. See [the threat model](docs/04-security-and-threat-model.md#continuous-forward-secrecy--cadence).
- **No independent commercial audit**: The implementation uses audited cryptographic primitives (`ring`, `blake3`, `ml-kem`, `frost-ed25519`), but the full protocol composition and daemon have not yet undergone an external third-party commercial audit.

If a documented limitation above matters to your threat model, that's a reason to plan accordingly — but a *new* way to break the stated guarantees is exactly what we want to hear about privately.
