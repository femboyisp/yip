# Decentralized Threshold CA Example & Quickstart

This directory contains reference configurations and an operational guide for deploying an online, distributed **Threshold Certificate Authority** (*t*-of-*n*) using RFC 9591 FROST (Flexible Round-Optimized Schnorr Threshold) signatures over Ed25519.

---

## Architecture Overview

Unlike the offline single-key CA model where an operator holds the master private key on an air-gapped machine, the decentralized threshold CA distributes signing shares across *n* independent signer daemons:

```text
               ┌────────────────────────────────────────────────────────┐
               │              Online Coordinator Gateway                │
               │               `yip-ca serve --role coordinator`        │
               │             (Listens on 0.0.0.0:4443 / WAN)            │
               └───────────▲───────────────────────────▲────────────────┘
                           │                           │
              Plain TCP    │ Persistent                │ Persistent
              (no encryp-  │ Nonce Stock               │ Nonce Stock
                           ▼                           ▼
            ┌────────────────────────────┐  ┌────────────────────────────┐
            │       Signer Daemon 1      │  │       Signer Daemon 2      │
            │ `yip-ca serve --role signer│  │ `yip-ca serve --role signer│
            │   (KeyPackage Share 1)     │  │   (KeyPackage Share 2)     │
            │  Policy Engine & Nonces    │  │  Policy Engine & Nonces    │
            └────────────────────────────┘  └────────────────────────────┘
                           ▲
                           │ Single-Round 1-RTT Enrollment / Renewal
                           │
             ┌─────────────┴────────────────────────────┐
             │            Enrolling Mesh Node           │
             │        `yip-ca enroll` or `yipd`         │
             │    (Background 70% TTL Auto-Renewal)     │
             └──────────────────────────────────────────┘
```

### Key Properties
- **Standard Ed25519 Certificates**: FROST signatures aggregate linearly into standard 64-byte Ed25519 signatures. Mesh nodes, root sets, and verifiers validate threshold-issued certificates identically to single-signer certificates with zero wire-format changes.
- **Single-Round (1-RTT) Online Enrollment**: Signers pre-generate nonce commitment pools (`frost_ed25519::round1::preprocess`) and register them with the coordinator, eliminating Round 1 commitment exchange at enrollment time.
- **Asynchronous Fault Tolerance (ROAST)**: Certificate issuance succeeds as long as any *t* of *n* signers respond, even if *n* - *t* signers are offline, high-latency, or malicious.
- **Single-Use Nonce Vault**: Ephemeral nonces are held in locked memory (`mlock`, left out of core dumps, zeroed when spent and when the signer stops), removed on single-use consumption (`take_once`), and bound to 128-bit CSPRNG boot epochs, so a signer refuses nonces from before a restart. A restored VM snapshot restores the vault too, so this is not snapshot-rollback protection.
- **Automated Lifecycle**: Nodes running `yipd` automatically monitor certificate lifetime and renew in the background at ≥ 70% of TTL.

---

## 1. Key Generation (2-of-3 Quorum)

Generate a 2-of-3 threshold key set using `yip-ca dealer-gen`:

```bash
mkdir -p /etc/yip/ca-shares
yip-ca dealer-gen --threshold 2 --signers 3 --out-dir /etc/yip/ca-shares
```

This creates:
- `pubkey_package.json`: Contains the group verifying key (`threshold_ca_public`; put it in member configs as `ca_public=`, since yipd has no `threshold_ca_public` key) and individual signer verification keys. Distribute this to the coordinator and all signers.
- `signer_1.json`, `signer_2.json`, `signer_3.json`: Private `KeyPackage` shares. **Distribute exactly one file to each respective signer host and keep them secret (`chmod 0600`)**.

Take note of the printed group public key, for example:
```text
threshold_ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
generated 2-of-3 keys in /etc/yip/ca-shares
```

---

## 2. Launching the Coordinator

On the coordinator host (e.g. `198.51.100.10:4443`):

```bash
yip-ca serve \
  --role coordinator \
  --bind 0.0.0.0:4443 \
  --threshold 2 \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000
```

`ADMIN_PUB` is `ca_public=` from `yip-ca genkey > /etc/yip/ca-admin.key`, run
once on an administrator machine: that key signs the bootstrap tokens that let
a node get its first certificate. Without `--admin-pubkey` the CA renews
certificates but refuses first enrolments. Give every signer the same
`--admin-pubkey` and `--max-ttl`.

The coordinator will open a TCP socket, wait for signers to connect and register commitment pools, and serve incoming enrollment requests.

Each signer proves that it holds its key share before the coordinator accepts it. That covers the start of the connection only, and the traffic is not encrypted, so carry it over a network you trust.

---

## 3. Launching Signer Daemons

On each signer host, connect outbound to the coordinator. Signers maintain a live pool of single-use nonces and independently evaluate local signing policies:

```bash
# On Signer Host 1:
yip-ca serve \
  --role signer \
  --coordinator 198.51.100.10:4443 \
  --key /etc/yip/ca-shares/signer_1.json \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000

# On Signer Host 2:
yip-ca serve \
  --role signer \
  --coordinator 198.51.100.10:4443 \
  --key /etc/yip/ca-shares/signer_2.json \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000

# On Signer Host 3:
yip-ca serve \
  --role signer \
  --coordinator 198.51.100.10:4443 \
  --key /etc/yip/ca-shares/signer_3.json \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000
```

---

## 4. Client Enrollment

A new node needs a bootstrap token from the administrator.

On the machine that holds the administrator key, make a bootstrap token for
the node. The token names the node's public key and its certificate signing
key (`ca_public=` from the node's `yip-ca genkey`), the network and
(optionally) its overlay address; it is signed by the administrator key and expires (here
after an hour):
```sh
yip-ca genkey > /etc/yip/ca-admin.key        # once: ca_private= is the admin key, ca_public= goes to --admin-pubkey
yip-ca issue-token \
  --network f11a8e0df8fa6352eeb62192de7ece47 \
  --node "$NODE_PUB" \
  --node-sign "$SIGN_PUB" \
  --node-ipv4 10.42.0.7/24 \
  --valid-secs 3600 < /etc/yip/ca-admin.key
```

On the node:

```bash
# Generate node keys if not already created
yipd --genkey > /etc/yip/node.key
yip-ca genkey > /etc/yip/member-sign.key

NODE_PUB=$(grep '^public=' /etc/yip/node.key | cut -d= -f2)
SIGN_PUB=$(grep '^ca_public=' /etc/yip/member-sign.key | cut -d= -f2)    # give this to the administrator for the token
SIGN_PRIV=$(grep '^ca_private=' /etc/yip/member-sign.key | cut -d= -f2)
TOKEN=...   # the token= value from issue-token

# Request a signed certificate from the threshold quorum
yip-ca enroll \
  --server 198.51.100.10:4443 \
  --client-key "$SIGN_PRIV" \
  --member "$NODE_PUB" \
  --network f11a8e0df8fa6352eeb62192de7ece47 \
  --token "$TOKEN" \
  --out /etc/yip/node.cert
```
On NixOS, write it to `/var/lib/yip/node.cert` instead and set
`services.yip.certFile = "/var/lib/yip/node.cert";` (passed to `yipd` as
`--cert`, overriding `cert=`), after `install -d -m 0700 /var/lib/yip` if the
service has not run yet: see the renewal notes below for why a renewing node's certificate
cannot live in `environment.etc`.

`--client-key` is the node's certificate signing key (`ca_private=` from the
node's own `yip-ca genkey`). The certificate carries exactly the token's
address, leased at the time the token was issued: to move an address to
another node, issue that node a new token; the old holder enrolling again
with its old token does not take it back. `issue-token` prints that time
(`issued_at=`), read from the clock of the machine that issues the token, so
"the later token wins" holds only while that clock is right; the CA also
refuses a token issued more than about four minutes ahead of its own clock.
Two tokens for one address issued in the same second tie, and the address
then has no owner until one certificate expires or is replaced, so issue the
new one at least a second after the old. Renewal needs no token: `yipd` (or
`yip-ca enroll --renew /etc/yip/node.cert`) presents the current, still-valid certificate, and the CA
issues one with the same keys, address and routes (for at most the CA's
`--max-ttl`). Only certificates the online CA issued renew online, and it
never grants advertised routes: a certificate with routes comes from
`yip-ca sign-cert` and is renewed the same way, offline.

---

## 5. Configuring yipd for Zero-Touch Background Renewal

In `/etc/yip/yipd.conf`, specify `ca_public` and `threshold_ca_server`:

```ini
local_private=50b522bb0b57e7eb133e9b11b5275ea011cf8c3f4e24eb37452d192131b0e01c
local_public=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
local_pq_seed=<128-hex-char local_pq_seed= from /etc/yip/node.key>
listen=0.0.0.0:443
device=yip0

# Mesh PKI Settings
ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert=/etc/yip/node.cert
roots=/etc/yip/network.roots
member_sign_private=c22239d00522843313aa03a662e8f0cb6abb7889f8f103510ebb5dee0e924857
network_id=f11a8e0df8fa6352eeb62192de7ece47

# Online Threshold CA Coordinator
threshold_ca_server=198.51.100.10:4443
```

When `threshold_ca_server` is present:
- `yipd` checks its certificate every 5 s.
- Once 70% of its lifetime has passed, `yipd` renews it with the coordinator on a thread of its own; the data plane keeps forwarding meanwhile. A renewal that fails (or takes over 30 s) is retried after 5 s, doubling to 5 min, with jitter, and each distinct error is logged once.
- The connection to the CA is not authenticated, so `yipd` installs the new certificate only if it verifies against `ca_public` for this node's keys, keeps its tags, is newer than the current one and has not expired. It then saves it over the `cert=` file atomically (temporary file, fsync, rename, mode 0600); a symlinked `cert=` is written through to the file it names. `yipd` needs write access to that file and its directory: the shipped systemd unit and NixOS module allow `/etc/yip` (`ReadWritePaths`) and the state directory `/var/lib/yip` (`StateDirectory=yip`), so add any other directory the same way; if it cannot save, it keeps using the new certificate until it restarts and says why in `yipd cert status`. A certificate given inline (`cert=<hex>`) is not saved.
- So the certificate must be a writable file, not one a configuration manager owns. On NixOS, a `/etc/yip/node.cert` from `environment.etc` is a symlink into the read-only Nix store: every save fails, the renewed certificate is kept only in memory, and a restart loads the old one again. Set `services.yip.certFile = "/var/lib/yip/node.cert"` there (the module passes it as `yipd --cert`, which overrides `cert=` and saves renewals to that path), and put the first certificate in it once. Without the module, point `cert=` at such a file or pass `--cert <path>` yourself.
- With more than one shard (the default for a mesh node on a multi-core host), shard 0 renews.
- Metrics: `yip_cert_not_after_seconds`, `yip_cert_renewals_total` and `yip_cert_renewal_failures_total`.

---

## 6. Runtime Inspection & Manual Rotation

You can inspect certificate status or trigger an immediate renewal through the UNIX domain control socket:

```bash
# Query active certificate lifetime and renewal state
sudo yipd cert status

# Output:
# Certificate Status:
#   Not Before:        1797029303
#   Not After:         1797634103
#   TTL Remaining:     604800s
#   Renewal Threshold: 423360s (70% TTL)
#   Threshold CA:      configured
#   Renewal:           idle
#   Renewed:           0 time(s) since start
# (and "Last Renewal Error" / "Not Saved" lines when there is one)

# Renew now, whatever the lifetime left; waits for the result (at most ~35 s)
sudo yipd cert renew

# Output:
# Renewing with the threshold CA...
# ✓ certificate renewed
#   New Not After: 1797634160
```

---

## 7. Upgrading an Online CA from 0.2.x

A 0.2.x CA signed every request (GHSA-7q72-p7pv-c63w). First decide whether
anyone you do not trust could reach the coordinator's port.

**If they could:** re-key. A certificate obtained through the flaw is signed
by the old group key and keeps renewing on a fixed CA. Run a new
`yip-ca dealer-gen`, start the 0.3.0 coordinator and signers with it, put the
new `ca_public` on every node, and re-enrol every node with a bootstrap token.
The order of upgrades does not matter then.

**If they could not**, upgrade in this order:

1. **Upgrade every `yipd` node, and restart them all together:** a 0.3.0
   node cannot connect to one still on 0.2.x. A 0.3.0 node still renews
   against the 0.2.x CA, presenting its current certificate.
2. **Upgrade the coordinator and every signer together**, all to 0.3.0, with
   the same `--admin-pubkey` and `--max-ttl`. A 0.2.x signer and a 0.3.0
   coordinator (or the reverse) do not mix.
3. **Check the old certificates' lifetimes.** A renewal asks for the old
   certificate's lifetime, capped at the CA's `--max-ttl` (default 30 days).

Certificates from 0.2.1 or earlier do not say when they were first issued,
and renewing one does not add it. For a device name that several members
want, their holders rank last until you re-issue their certificates: a
certificate enrolled with a bootstrap token, or signed with
`yip-ca sign-cert`, carries the time. It is the token's issue time, or for
`sign-cert` today, so the member is still behind everyone issued earlier;
`sign-cert --first-issued` with the old certificate's `not_before` keeps its
place (docs/02-configuration.md, "Device names").

Two things wait until step 2 is done:

- **New nodes.** A 0.2.x CA cannot read a bootstrap token, so `yip-ca enroll
  --token` against it fails ("early eof").
- **Nodes still on 0.2.x.** A 0.3.0 CA refuses their renewals (they send no
  real credential). Such a node logs the refusal and, once its certificate
  expires, needs a bootstrap token.

**Tokens from a pre-release build.** A bootstrap token records when it was
issued, which becomes the lease time of the node's address. A token made by
an earlier development build of `yip-ca issue-token` (from `main` before
0.3.0; no released version issued tokens) lacks it and is refused: issue a
new one. Certificates already issued, and their renewals, are unaffected.
