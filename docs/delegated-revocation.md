# Revoking a mesh member before certificate expiry

The optional revocation path covers one CA-backed mesh per controller process.
Use it to end a member's active sessions and refuse renewal. Deleting a
controller row alone still removes only controller-managed access.

## What each process holds

Each signer approves a revocation key for a specific network. The coordinator
collects a threshold signature on a six-hour delegation and refreshes it
every three hours. Signers reconstruct the statement from their own
configuration. Only the controller has the delegate's private key. It can
sign revocations but cannot issue membership certificates.

Peers verify both signatures against their existing CA pins. Either the
member public key or the record signing key matches a revocation. The cutoff
covers certificates first issued at or before that second. Renewal preserves
the original issue time. To readmit a member, issue a new bootstrap token
after the cutoff. Wait until the next second before issuing it.

## Set up a self-hosted mesh

Upgrade the CA processes, controller and peers first. Earlier daemons do
not enforce notices, and a signed map carrying notices uses a distinct
signing context. Keep existing short certificate lifetimes as a fallback.

1. Set `mesh` to the controller mesh ID and `network` to the CA network
   ID as 32 hex digits. For a mesh without a separate signed root set,
   these are the same. Set `ca_public` to the threshold CA's public key.
2. Provision an empty, access-controlled state directory. Set `state`
   to its local path on each machine. All processes must see the same
   files and atomic renames. Only the controller writes `revoked.bin`.
   Only the coordinator writes `delegation.bin`. Signers need read
   access to the journal. Keep all signing shares, bootstrap keys and
   the controller's delegate key outside this directory. Use separate
   service accounts and restrict write access to the publishers.
3. Create the journal once on a new installation. Back it up with the
   controller database. Restoring an old or empty journal loses cutoffs.
   The CA refuses issuance if the configured file is missing or invalid.

```sh
# Run as the owner of the journal. Grant the signers read access separately.
(umask 077 && set -C && : > "$state/revoked.bin")
```

4. On the controller, set `key` to an unused private file path and
   generate a separate Ed25519 key. This uses the key generator only.
   The file contains the 64-character seed in hex. Distribute only the
   public half to the coordinator and each signer.

```sh
(
  umask 077
  set -C
  pair=$(yip-ca genkey) || exit 1
  printf '%s\n' "$pair" | sed -n 's/^ca_private=//p' > "$key" || exit 1
  printf '%s\n' "$pair" | sed -n 's/^ca_public=//p'
)
```

5. Set `delegate_public` to that public half. Append the following
   arguments to the existing `yip-ca serve` command on the coordinator
   and every signer.

```sh
--revocations "$state" --network "$network" --revocation-delegate "$delegate_public"
```

6. Wait for `delegation.bin`. Append these arguments to `yip-ctrl serve`.

```sh
--revocations "$state" --revocation-mesh "$mesh" --revocation-key "$key" --revocation-ca "$ca_public"
```

7. Enrol each peer with a pinned CA, a ticket carrying a bootstrap token,
   and a writable state directory. A controller-enrolled CA peer can
   discover peers through the network map without a seed root. The
   controller needs an uploaded certificate for the enrolled node.
   For revocation it verifies the certificate against the configured
   CA, network and both registered public keys. An expired certificate
   still identifies the enrolment, so revocation works even if the
   node never uploaded its renewal. The daemon submits its current
   certificate on startup and reconnect, then uploads renewals on the
   next controller heartbeat. It retries failed uploads in the background.
   An unchanged upload leaves the mesh revision alone.

## Revoke a node

Use an authenticated connection to the admin API. Set `controller` to
the trusted HTTPS URL, `node` to the controller node ID, and `token_file`
to the administrator's token file.

```sh
printf 'Authorization: Bearer %s\n' "$(cat "$token_file")" |
  curl --fail --header @- --request POST --data '' \
    "$controller/v1/admin/meshes/$mesh/nodes/$node/revoke"
```

The response reports the mesh revision. The controller writes the
journal before publishing the removal. If a later database operation
fails, the durable cutoff still applies. Retry the removal and check
the journal on both the controller and CA hosts. If the controller
publishes the journal but cannot sync the directory, it reports the
failure and keeps the published cutoffs in all subsequent updates.

A reconnect at the current revision receives a signed update containing
the notices even when no peers have changed. This lets a peer forward
existing cutoffs under a renewed delegation.

A connected daemon verifies the notice before processing any new
peers in the same update. It drops affected sessions and forwards
the notice over established tunnels. Three initial pushes are spaced
250 ms apart. Later version summaries let a peer ask for notices it
missed. Peers keep accepted cutoffs beside the certificate in
`<cert>.revocations`. A background writer saves the latest complete journal
while the daemon enforces the cutoffs in memory. It logs a failed save and
retries every five seconds. On orderly shutdown the daemon waits for the
writer and makes a final attempt to save any pending cutoffs. After a
crash or persistent storage failure the local file can lag until the
controller or another peer resends the notices. On reconnect the controller
can attest an old cutoff under a new delegation without moving that cutoff.

## Limits and verification

- Keep clocks synchronized. Receivers tolerate up to five minutes of
  clock skew for delegation validity, cutoffs and journal receipts.
  The controller stops issuing notices at the grant's signed expiry.
  After the receiver's tolerance expires, a new recipient needs a
  refreshed grant. A fully isolated peer relies on certificate expiry.
- This first implementation needs a trusted, consistent journal shared
  between the controller and the CA. It is unsuitable for independent
  replicas without that storage. The journal holds 4,096 distinct key
  pairs and refuses a further pair when full. It never silently removes
  live cutoffs. Seed root changes still use the signed root set.
- On Linux, run the following from the repository root with the
  namespace tools installed. The test starts a temporary two-of-three
  CA and three peers, blocks the controller connection for two peers,
  and checks the last successful echoes against 250 ms and 2 s. It
  also checks signed journal delivery and connectivity between the
  remaining members.

```sh
cargo build --release -p yipd -p yip-ca -p yip-ctrl
sudo unshare -n bash bin/yipd/tests/run-netns-delegated-revocation.sh \
  target/release/yipd target/release/yip-ca target/release/yip-ctrl
```
