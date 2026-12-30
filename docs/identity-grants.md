# Identity grants

Install grants on a controller-managed L3 mesh to restrict which peers can
see each other and which IP packets can enter their TUN interfaces. Upgrade
the controller and every receiver **before** installing the first policy.
Ensure every receiver pins its controller signing key. Current enrollments
do this automatically. Set `control_public` on older installations.
An older signed-map reader cannot verify a frame containing ingress rules
and may continue using a previously cached view.

A mesh without a policy retains its existing visibility and packet behavior.
An installed policy starts with **deny all**. A matching grant adds access.
Replacing it with `{"grants":[]}` removes all controller-managed peer access.
There is no implicit reset to an unmanaged mesh. Plan for console access if
the controller is reachable only through the mesh.

## Test a policy locally

The [example](../examples/grants.json) uses readable node IDs for local
assertions. Replace those labels everywhere with actual `node_id` values
from the admin nodes endpoint before installation. Display names are
mutable and do not confer permissions.

```sh
cargo build --locked -p yipd --bin yip
target/debug/yip policy test examples/grants.json
```

The command needs no controller credentials or running daemon. In CI use
`yip policy test <file>` after installing the binary. It exits unsuccessfully
on malformed JSON, unknown fields, invalid selectors, failed assertions or
a missing or empty test list. Installation also checks any supplied tests.

| Field | Meaning |
| --- | --- |
| `identities` | Map node IDs to administrative `user`, `groups` and `tags` values. All three are optional. |
| `src` | List of `user:name`, `group:name`, `tag:name`, `node:id` or `*` selectors. |
| `dst` | List of `node:id`, `tag:name`, IPv4 or IPv6 CIDRs, `subnet:CIDR` or `*` selectors. CIDRs are normalized to the network address before routes are advertised. |
| `ip` | List of `tcp:443`, `udp:53`, inclusive ranges such as `tcp:8000-8010`, `tcp:*`, `udp:*`, `icmp`, `icmp6` or `*` for every supported protocol. TCP and UDP destination ports are always in the range 1–65535. |
| `ssh` | Add TCP destination port 22. SSH account and login checks still apply. |
| `route_via` | Allow the matching service on approved routes. A subnet selector restricts each route to its intersection with the grant. Nodes must still accept the route locally. |
| `oidc` | Require OIDC for a matching edge-to-origin TCP route. An edge integration must separately authorize the exact domain and route. A matching OIDC requirement always wins. |
| `tests` | Assert a source node ID, destination node ID or IP address, one concrete `ip` service or `ssh`, and the expected `allow` boolean. Optional `route_via` and `oidc` assertions check those capabilities. |

Each grant needs a matching source, destination and service. There is no
implicit return-traffic rule. **Grant replies explicitly.** The example
permits TCP replies to a range of ephemeral ports and also permits new TCP
traffic to those ports. Choose the narrowest appropriate reverse grant.
Address assertions check CIDR selectors. They cannot prove route ownership,
current enrollment, endpoint reachability or local route acceptance.

## Install and replace grants

Use the controller's existing admin bearer token over a trusted HTTPS route
or a loopback connection. Keep the authorization header in a private file.
Here `CTRL` is the controller base URL and `MESH` is its mesh ID.

```sh
base="$CTRL/v1/admin/meshes/$MESH"
curl --fail --header @admin-header "$base/nodes"
curl --fail --header @admin-header "$base/policy"
yip policy test policy.json
curl --fail --header @admin-header -X PUT --data-binary @policy.json "$base/policy"
```

GET returns `null` until the first installation. PUT replaces the entire
policy in one transaction and returns the mesh revision. The controller
checks both the 16,384-rule limit per receiver and the 16 MiB signed
snapshot budget before committing changes to policy, enrollment, certificates,
routes or DNS. It reserves space for the longest endpoint and rule encodings,
key rotation, relay changes and all 4,096 revocation notices the signer
can append. It includes the largest records the projection could contain,
even when a separate visibility ACL hides some peers. A change
can therefore be refused before the current snapshot reaches 16 MiB.
A refusal leaves the previous revision intact.

Only the controller and the local CLI evaluate selectors. A small typed
grant evaluator keeps packet handling independent of a policy interpreter
and shares the same assertion logic across the two tools. An existing
visibility ACL can still hide a pair. Otherwise a grant in either direction
allows the two nodes to discover each other. The controller restricts
presence updates and subnet advertisements to the same projection. A
signed snapshot carries visible peers and the receiving rules together.

Each daemon indexes the flat table by authenticated source public key.
After source-address validation, the receiver checks destination prefix,
protocol and destination port before writing to TUN. The check also applies
to recovered and batched packets and worker shards. The receiver drops
unrecognized protocols, malformed headers, IP fragments, IPv4 options,
IPv6 extension headers and TAP frames when grants are active. Inspect
`yip_ingress_denied_total` on the receiver's metrics endpoint. Connected
nodes consume updates from the existing sync stream. A disconnected node
retains its last verified policy until it receives a newer snapshot.

## Verify the receiving path

```sh
cargo run --locked --release -p yip-verify --example ingress_filter
cargo build --locked --release -p yipd -p yip-ctrl
sudo python3 bin/yipd/tests/run-netns-policy.py target/release/yipd target/release/yip-ctrl
```

The benchmark alternates a last-rule match and a miss for 256 authenticated
sources and checks heap allocation counters. The Linux test creates two
peers and a controller on an isolated bridge. Both peers send two UDP flows.
The test alternates which port can reach TUN, checks the receiver's denial
counter, and times the first delivery on each newly enabled port against
a 250 ms deadline.
