# HTTPS ingress with yip-edge

Run `yip-edge` on a public Linux host next to its enrolled `yipd`. Each
origin also runs `yipd`. The public client needs only HTTPS. The controller
assigns an exact domain to an edge and an origin in one mesh. The edge
opens sockets bound to its configured tunnel, using the origin's assigned
overlay address. It has no arbitrary URL or host override.

## Prepare the two nodes

Build with `cargo build --locked --release -p yipd -p yip-ctrl -p yip-edge`.
Keep the `yip` and `yipd` binaries together. Enroll both nodes in a
[controller-managed mesh](../../docs/02-configuration.md). Use HTTPS for
the controller, with `control_ca` or `--control-ca` for a private CA.
Plain HTTP is accepted only on loopback.

Use one mesh and one `yipd` device per edge process. Let the edge connect
to the service on the origin's overlay address and TCP port. The service
must listen on that address, and the origin firewall must accept the
edge's overlay traffic. Keep each node's enrollment file private. The
edge process needs read access to its own enrollment, including its node
signing key. Run it under the same trust boundary as that node's daemon.

Arrange DNS for the name to point at the public edge. Route TCP 443 to
its TLS listener. HTTP-01 also needs TCP 80. No inbound mapping at the
origin is required.

## Reserve the domain

An administrator sends an authenticated request to the controller. Use
the enrolled node IDs from their state files. For
example, to reserve `app.example.org` for a plaintext HTTP service on the
origin's TCP port 8080, use this request body.

```json
{
  "edge": "<edge-node-id>",
  "origin": "<origin-node-id>",
  "port": 8080,
  "mode": "http",
  "oidc": false
}
```

Save it as `grant.json`. With the controller URL in `CTRL`, mesh ID in
`MESH` and the admin authorization header in a private curl header file
`ADMIN_HEADER`, send the grant.

```sh
curl --fail --header "@$ADMIN_HEADER" --json @grant.json --request PUT \
  "$CTRL/v1/admin/meshes/$MESH/edge-grants/app.example.org"
```

A domain belongs to one grant across the controller. Names are
case-insensitive ASCII DNS names. Use A-labels for internationalized
names. Wildcards and addresses are rejected. To withdraw a grant,
send an authenticated DELETE to the same URL. To change the binding,
withdraw it first and activate the replacement from the new origin.
Deleting either node also removes the grant.

If the mesh has a policy, it must permit TCP from the edge to the
origin on this port. With stateless ingress filtering, grant the
reverse TCP traffic from the origin to the edge's ephemeral port range
as well. An empty policy denies access. Either the route
or a matching policy grant can require OIDC. A mesh without a policy
still requires the administrator's exact route grant.

## Start the edge

For a certificate already issued to the domain, put the full PEM chain
with the leaf first and its matching PEM key on the edge. Run
`yip-edge /etc/yip/edge.json` with a configuration like this.

```json
{
  "listen": "0.0.0.0:443",
  "state": "/etc/yip/yip0.ctrl",
  "device": "yip0",
  "certificates": {
    "app.example.org": {
      "chain": "/etc/yip/app-chain.pem",
      "key": "/etc/yip/app-key.pem"
    }
  }
}
```

Relative paths resolve against the process's working directory.
The optional `control_ca` names the
controller CA bundle. Static certificates are checked on activation
and reloaded once a minute. Configured names use lowercase. Missing
or expired certificates leave that name unavailable.

### Automatic issuance

The optional top-level `acme` object handles terminating routes without
a static certificate. Use a dedicated private cache directory per ACME
directory. It holds the account and each domain's certificate and
private key. The edge creates new cache directories with mode 0700 on
Unix. Check permissions on existing directories. Account and key files
are replaced atomically. Accept
the selected CA's terms before setting `terms_of_service_agreed`. The
following example uses a placeholder directory URL.

```json
{
  "directory": "https://ca.example.org/directory",
  "cache": "/var/lib/yip-edge",
  "terms_of_service_agreed": true,
  "challenge": {"type": "http-01", "listen": "0.0.0.0:80"}
}
```

The optional `ca_file` points to a private CA bundle for the ACME
directory. Replace `challenge` with one of the following when needed.

- `{"type":"tls-alpn-01"}` uses the normal TLS listener and a dedicated
  certificate presented only during validation with `acme-tls/1`.
- `{"type":"dns-01","hook":"/etc/yip/acme-dns"}` runs an executable
  directly. The arguments are `present _acme-challenge.<name> <value>`
  and `cleanup _acme-challenge.<name> <value>`. Install a hook that
  publishes only the supplied TXT value, waits for propagation and
  removes only that value at cleanup. Each invocation has a 90-second
  limit. Keep provider credentials with the hook.

Each name orders and renews independently. The edge checks at least
hourly and schedules renewal when two thirds of the certificate lifetime
has elapsed. Failed orders back off from 30 seconds to an hour, with
shorter waits close to expiry. DNS propagation and public CA turnaround
affect the time until first use.

### Protect a domain with OIDC

Configure a dedicated loopback oauth2-proxy instance in OIDC mode for
each protected domain. Configure that instance with the trusted issuer,
client, allowed identities and a distinct cookie secret. Use HTTPS
redirect URL `https://app.example.org/oauth2/callback`, secure host-only
cookies with the default `_oauth2_proxy` name, the default `/oauth2`
prefix and an upstream that returns a static response. Keep the proxy
off public interfaces. Add this top-level member to the edge config.

```json
{"oidc":{"app.example.org":"127.0.0.1:4180"}}
```

The proxy handles browser sign-in and verifies the session. The edge
forwards the start and callback requests to that proxy. It allows the
application request only when the proxy's `/oauth2/auth` endpoint
returns HTTP 202. The edge forwards refreshed session cookies from
that response to the browser, including split cookies. A 401 starts login
at the site root. Application cookies stay separate from proxy cookies.
Keep the proxy mapping in place if dropping the sign-in requirement.
This keeps existing proxy cookies and pending callbacks away from the
application. A missing or unreachable proxy blocks protected requests.

## Activate from the origin

```sh
yip expose http 8080 --domain app.example.org
```

Omit `--domain` only if a single grant matches the node, mode and port.
Use `--device` to choose another tunnel, `--state` for a custom enrollment
path (default `/etc/yip/<device>.ctrl`), and `--control-ca` for a private
controller CA. On Linux the CLI starts a cold path from the origin using
one empty UDP datagram to the edge's overlay discard port over the named
device. It prints the URL after controller activation. DNS and certificate
readiness are independent.

For end-to-end TLS, reserve mode `tls` with the origin's TLS port and
run `yip expose tls 8443 --domain app.example.org`. The origin serves its
own certificate. The edge passes through the complete ClientHello and
subsequent bytes. An OIDC requirement disables passthrough for that
route because the edge cannot inspect the application requests.

The edge refreshes routes with signed requests approximately once a
second. An expired ten-second lease or a withdrawn grant stops new and
in-flight requests for that route. A failed origin connection leaves
other sites and both listeners running. Terminating routes currently
serve HTTP/1.1 with one request per connection. Use TLS passthrough for
protocols that need upgrades. Both modes close a connection after 60
seconds without a successful read or write on the public socket. Active
transfers can continue past that limit.

## Isolated integration test

The test creates a disposable local CA and ACME test server, two
origins behind NAT, a public edge and a real controller. The DNS hook
uses a temporary file. No public ACME call, DNS change or external
network is needed. Linux must allow unprivileged user namespaces,
network namespaces, TUN and nftables NAT. Install iproute2, nftables,
socat, jq, curl, OpenSSL, Python 3 and Python cryptography 40 or later.

```sh
for solver in http-01 tls-alpn-01 dns-01; do
  ACME_CHALLENGE=$solver bash bin/yip-edge/tests/run-netns-edge.sh target/release
done
```

The test measures idle RSS before activating a route and checks the
time to a verified HTTPS response with a fresh certificate. It also
checks the second origin's static certificate, passthrough, isolation
after an outage and withdrawal of one route.
Set `TEST_SAME_PORT=1` to make both origins bind the same UDP port
behind their shared NAT.

With the policy controller and daemon from #374, set `TEST_POLICY=1`
to install node grants and require OIDC midway through the run. The
first origin fails closed without a configured proxy, the second stays
reachable and withdrawing the requirement restores the first.
