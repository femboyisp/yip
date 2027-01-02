# Handshake v3 symbolic check

This model checks one completed, honest exchange for [#620](https://github.com/femboyisp/yip/issues/620).
It covers part of the protocol verification work in
[#493](https://github.com/femboyisp/yip/issues/493).

## Run

With [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/) on `PATH`,
run the following from the repository root (also automated in
[`.github/workflows/proverif.yml`](../../.github/workflows/proverif.yml)):

```sh
verify/handshake-v3/check.sh
```

The check requires three results in order. It fails on inconclusive results,
missing queries or a model that cannot complete.

| Query | Expected | Meaning |
| --- | --- | --- |
| No observer knowledge of `outbound` | true | The initiator's send key stays secret in the model. |
| No observer knowledge of `inbound` | true | The responder's send key stays secret in the model. |
| No completed exchange with a known record | **false** | ProVerif found a completed exchange where the observer has both flights and the disclosed keys. |

The third result guards against a vacuous proof. Both payload checks and
static identity verification must pass, the final transcript hashes must
match, and both peers must agree on two distinct directional keys before
the completion event can occur. The public record must include all the
inputs disclosed below. To inspect the full output, run
`proverif verify/handshake-v3/handshake.pv`.

## Exchange and assumptions

[handshake.pv](handshake.pv) follows the cryptographic flights in
[handshake.rs](../../crates/yip-crypto/src/handshake.rs) and the key schedule in
[symmetric.rs](../../crates/yip-crypto/src/symmetric.rs). It models a fixed v3
suite and prologue. The initiator binds its fresh ML-KEM public key into
the transcript before sealing the first payload. The responder encapsulates
to that key. Both peers mix the second ciphertext into the transcript and
its shared secret into the chaining key after the two response DH steps and
before the PSK step.

A public output records each flight. The other peer reads the same fields
directly, so the observer can record and compute with outputs but has no
input path to modify the exchange. After completion the observer receives
both static X25519 keys, both long-term ML-KEM private keys, the PSK and
both X25519 ephemeral private keys. This makes all classical DH contributions
available without modeling any particular computing capability. The model
assumes erasure of the initiator's ephemeral ML-KEM private key, the fresh
encapsulation coins and intermediate secrets. It assumes no disclosure of
the live session keys. Both example payloads are public.

ML-KEM is idealized with one correct decapsulation rule. DH has the usual
shared-secret symmetry. Authenticated decryption requires the matching key
and associated data. Each domain and output slice of the keyed BLAKE3
schedule is represented by a distinct ideal function. These assumptions
do not establish a computational security bound for the concrete combiner.

The queries cover recorded traffic in this single exchange only. They
exclude active network interference, concurrent sessions, retries, replay
handling, wire encoding, cookies, fragmentation, failure paths and
implementation-level erasure. They do not establish secrecy of the first
payload after key disclosure. Independent review of the protocol and its
implementation remains necessary.
