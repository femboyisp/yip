# yip Operational Troubleshooting & Diagnostic Runbook

This guide is the authoritative operational runbook, diagnostic workflow reference, and triage guide for `yip` and `yipd`. It covers end-to-end failure isolation across Linux networking primitives, kernel privileges, cryptographic handshakes, NAT traversal, path MTU discovery (PMTUD), and deep packet inspection (DPI) censorship filters.

For deployment and initial configuration, refer to:
- [01-getting-started.md](01-getting-started.md): System requirements, installation, and init service setups.
- [02-configuration.md](02-configuration.md): Comprehensive configuration reference (`yipd.conf`).
- [03-architecture.md](03-architecture.md): Datapath pipeline, kernel bypass, and crypto engine.
- [04-security-and-threat-model.md](04-security-and-threat-model.md): Threat model, zero-trust admission, and censorship resistance.
- [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md): Hardware tuning, microbenchmarks, and scaling.

---

## Table of Contents

- [1. Diagnostic Triage Tree](#1-diagnostic-triage-tree)
  - [Operational Triage Flowchart](#operational-triage-flowchart)
  - [Structured Diagnostic Workflow](#structured-diagnostic-workflow)
- [2. Five Core Failure Symptoms & Step-by-Step Remediation](#2-five-core-failure-symptoms--step-by-step-remediation)
  - [Symptom 1: Tunnel Interface (yip0) Fails to Appear / Permission Denied / EPERM](#symptom-1-tunnel-interface-yip0-fails-to-appear--permission-denied--eperm)
  - [Symptom 2: Peer Session Fails to Establish / Noise Handshake Timeout / 100% Loss](#symptom-2-peer-session-fails-to-establish--noise-handshake-timeout--100-loss)
  - [Symptom 3: NAT Traversal Stalls / Endpoint Stuck Behind Symmetric NAT](#symptom-3-nat-traversal-stalls--endpoint-stuck-behind-symmetric-nat)
  - [Symptom 4: Packet Loss, TCP Stalls, or Path MTU Blackholing](#symptom-4-packet-loss-tcp-stalls-or-path-mtu-blackholing)
  - [Symptom 5: DPI Middlebox RST Injection, Censorship Filtering, or Port Blocking](#symptom-5-dpi-middlebox-rst-injection-censorship-filtering-or-port-blocking)
- [3. CLI Diagnostic Command Cheat Sheet](#3-cli-diagnostic-command-cheat-sheet)
  - [Control Socket Telemetry (yipctl)](#control-socket-telemetry-yipctl)
  - [Systemd & Kernel Journal Telemetry](#systemd--kernel-journal-telemetry)
  - [Network & Driver Inspection (ip / ss)](#network--driver-inspection-ip--ss)
- [4. Operational Log Signature Reference](#4-operational-log-signature-reference)

---

## 1. Diagnostic Triage Tree

When diagnosing connectivity issues, do not guess or randomly toggle transport modes. Follow the structured triage paths in the decision tree below:

### Operational Triage Flowchart

```mermaid
flowchart TD
    Start["Issue Reported: Tunnel Down or Traffic Stalled"] --> Check1{"Check 1: Does yip0 interface exist?"}

    Check1 -- "No" --> C1_Diag["Inspect daemon startup logs & device permissions"]
    C1_Diag --> Fix1["Remedy: /dev/net/tun access, CAP_NET_ADMIN, systemd sandboxing"]

    Check1 -- "Yes" --> Check2{"Check 2: Control socket responds to 'yipctl status'?"}

    Check2 -- "No" --> C2_Diag["Verify daemon process liveness & socket permissions"]
    C2_Diag --> Fix2["Remedy: Restart daemon, fix /run/yipd socket path permissions"]

    Check2 -- "Yes" --> Check3{"Check 3: Is Peer State 'established' in 'yipctl peers'?"}

    Check3 -- "No / handshaking" --> C3_Diag["Examine Noise handshake, keys, clock skew & CA certs"]
    C3_Diag --> Fix3["Remedy: Keypair match, chrony NTP sync, underlay UDP firewall"]

    Check3 -- "Yes" --> Check4{"Check 4: Is underlay path direct or stuck behind symmetric NAT?"}

    Check4 -- "Stuck / High Jitter" --> C4_Diag["Test rendezvous reachability & reported endpoints"]
    C4_Diag --> Fix4["Remedy: Enable blind relay fallback, check rendezvous UDP reachability"]

    Check4 -- "Direct / Relay OK" --> Check5{"Check 5: ICMP ping passes, but bulk TCP transfers stall?"}

    Check5 -- "Yes" --> C5_Diag["Diagnose Path MTU blackholing with do-not-fragment probes"]
    C5_Diag --> Fix5["Remedy: Lower tunnel MTU to 1360/1280, apply TCP MSS clamping"]

    Check5 -- "No (ICMP dropped or RST injected)" --> Check6{"Check 6: DPI middlebox RST injection or SNI censorship?"}

    Check6 -- "Yes" --> C6_Diag["Analyze packets for active probing or middlebox TCP RSTs"]
    C6_Diag --> Fix6["Remedy: Switch to REALITY TLS mimicry, rotate decoy SNI, enable DAITA"]

    Check6 -- "No" --> Healthy["Overlay Fully Operational"]
```

### Structured Diagnostic Workflow

1. **Check 1: Interface & Permissions**
   Verify that the virtual network device (`yip0` or custom configured device) has been provisioned and brought up by the Linux kernel:
   ```bash
   ip -d link show yip0
   ```
   If the command outputs `Device "yip0" does not exist`, jump to [Symptom 1](#symptom-1-tunnel-interface-yip0-fails-to-appear--permission-denied--eperm).

2. **Check 2: Control Socket & Daemon Liveness**
   Confirm that `yipd` is running and its IPC domain socket is accepting commands:
   ```bash
   yipctl status
   ```
   The packaged services open the control socket at `/run/yipd/yip.sock` (`--control-default`); a `yipd` run by hand opens one only when `control_socket=` or `--control <path>` (after the config file) is set. If the connection is refused or the socket is missing, check those, then inspect process status with `systemctl status yipd` and jump to [Symptom 1](#symptom-1-tunnel-interface-yip0-fails-to-appear--permission-denied--eperm).

3. **Check 3: Handshake & Peer Session Establishment**
   Inspect active peer sessions and cryptographic states:
   ```bash
   yipctl peers
   ```
   Check whether the state is `established` or stuck in `handshaking`/`idle`. Check the `CERT` column to confirm whether zero-trust admission rejected the peer. If unestablished, proceed to [Symptom 2](#symptom-2-peer-session-fails-to-establish--noise-handshake-timeout--100-loss).

4. **Check 4: NAT Traversal & Endpoint Resolution**
   Inspect the active endpoint and transport mechanism reported by `yipctl peers --json`. If peers behind carrier-grade NAT (CGNAT) or symmetric NAT cannot reach each other via rendezvous-coordinated hole punching, proceed to [Symptom 3](#symptom-3-nat-traversal-stalls--endpoint-stuck-behind-symmetric-nat).

5. **Check 5: Datapath & MTU Health**
   Test basic round-trip latency and small packet transmission:
   ```bash
   ping -6 -c 4 <PEER_OVERLAY_IP>
   ```
   If small ICMP packets succeed, but HTTP requests, SSH sessions, or iperf3 bulk transfers stall or freeze, proceed to [Symptom 4](#symptom-4-packet-loss-tcp-stalls-or-path-mtu-blackholing).

6. **Check 6: Anti-DPI & Censorship Circumvention**
   If UDP packets are completely dropped by stateful firewalls (such as the Great Firewall or corporate enterprise firewalls), or TCP connections to the tunnel endpoint receive injected TCP RST packets immediately after the TLS ClientHello, proceed to [Symptom 5](#symptom-5-dpi-middlebox-rst-injection-censorship-filtering-or-port-blocking).

---

## 2. Five Core Failure Symptoms & Step-by-Step Remediation

### Symptom 1: Tunnel Interface (yip0) Fails to Appear / Permission Denied / EPERM

#### Observed Indicators
- `yipd` exits during startup. Without the rights to create the interface:
  ```text
  Error: Custom { kind: Other, error: Io(Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" }) }
  ```
  When `/dev/net/tun` is missing:
  ```text
  Error: Custom { kind: Other, error: Io(Os { code: 2, kind: NotFound, message: "No such file or directory" }) }
  ```
- With `driver=xdp`, a failed AF_XDP setup is a warning, not an exit: see [AF_XDP](#af_xdp-driverxdp).
- Command `ip link show dev yip0` returns `Device "yip0" does not exist`.

#### Root Causes
1. **Missing or Misconfigured `/dev/net/tun` Device Node:** The character device `/dev/net/tun` (major 10, minor 200) does not exist in containerized environments or lacks read/write permissions for the daemon user.
2. **Missing Linux Capabilities:** Running unprivileged without `CAP_NET_ADMIN` (required for TUN/TAP device creation and routing table manipulation) and `CAP_NET_RAW` (required for raw packet captures). BPF offloads need `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_IPC_LOCK` (as does the opt-in AF_XDP data path, `driver=xdp`, #537).
3. **Restrictive systemd Security Sandboxing:** A systemd service file configured with `PrivateDevices=yes` isolates `/dev/` and prevents the process from opening `/dev/net/tun`.
4. **`RLIMIT_MEMLOCK` Exhaustion:** The kernel enforces a ceiling on locked memory (`mlock`). io_uring buffers and AF_XDP UMEM pools (`driver=xdp`) require pinned physical pages that fail when `LimitMEMLOCK` is default (often 64 KiB).

#### Step-by-Step Remediation

##### Step 1.1: Verify Device Node Existence and Ownership
Ensure the TUN module is loaded and the device node exists with proper permissions:
```bash
# Verify kernel module
lsmod | grep tun || sudo modprobe tun

# Verify device node
ls -la /dev/net/tun
```
Expected output:
```text
crw-rw-rw- 1 root root 10, 200 Oct 26 12:00 /dev/net/tun
```
If missing, recreate it:
```bash
sudo mkdir -p /dev/net
sudo mknod /dev/net/tun c 10 200
sudo chmod 0666 /dev/net/tun
```

##### Step 1.2: Grant Explicit Linux Ambient Capabilities
If running `yipd` as a non-root dedicated service user (e.g., `yip`), assign capabilities directly to the binary using file capabilities (then run `yipctl` with `--server-user yip`, see [Control Socket Telemetry](#control-socket-telemetry-yipctl)):
```bash
sudo setcap 'cap_net_admin,cap_net_raw,cap_ipc_lock,cap_bpf,cap_net_bind_service+ep' /usr/local/bin/yipd
```
Verify assigned capabilities:
```bash
getcap /usr/local/bin/yipd
```

##### Step 1.3: Configure systemd Drop-In Overrides
If managing `yipd` via systemd, create a service override to adjust sandboxing and memory locks:
```bash
sudo systemctl edit yipd
```
Insert the following configuration block:
```ini
[Service]
# Allow access to /dev/net/tun and network devices
DeviceAllow=/dev/net/tun rw
PrivateDevices=no

# Capabilities for the TUN device, AF_XDP, ports below 1024 and (CAP_CHOWN)
# handing the control socket to the yip group
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_CHOWN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_IPC_LOCK CAP_NET_BIND_SERVICE

# Unlock locked memory limit for AF_XDP UMEM registration & io_uring
LimitMEMLOCK=infinity

# Runtime directory for the control socket under /run/yipd (/run/yipd/yip.sock)
RuntimeDirectory=yipd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
```
Apply and restart the service:
```bash
sudo systemctl daemon-reload
sudo systemctl restart yipd
```

##### Step 1.4: Unlock Memory Limits in Interactive Shells
If launching `yipd` manually from a test shell with AF_XDP or io_uring:
```bash
ulimit -l unlimited
yipd /etc/yip/yipd.conf
```

---

### Symptom 2: Peer Session Fails to Establish / Noise Handshake Timeout / 100% Loss

**Check the running builds first.** The [draft v3 handshake](03-architecture.md#handshake-wire-message-breakdown) in this tree cannot connect to the v2 handshake in 0.3.0. Restart both endpoints on matching builds. Check client apps as well as daemons. On plain UDP, a default v3 Init without a certificate spans two `HandshakeFrag` datagrams. Both must arrive before the responder can process the Init.

#### Observed Indicators
- `yipctl peers` reports peer state `handshaking` or `idle`, with `--` under `RTT`.
- Overlay ping gets no reply (`ping -6 -c 4 <PEER_MESH_IPV6>` reports 100% packet loss), and `yipctl ping <PEER_MESH_IPV6>` does not probe a peer without a session and exits with status 1.
- Daemon journal (`journalctl -u yipd`) displays:
  ```text
  peer_manager: stale/replayed Init refused (freshness gate)
  peer_manager: stale/replayed Init refused (boot floor gate)
  peer_manager: responder cert rejected
  ```

#### Root Causes
1. **Public Key / Node Address Mismatch:** Host A's configuration specifies a `public_key` that does not correspond to Host B's active private key.
2. **Initiator Clock Behind:** The Noise-IK Init carries the initiator's TAI64N timestamp. The responder refuses an Init whose timestamp is not newer than the last one it accepted from that peer, or (for the first) not newer than its own boot time minus 5 s (`stale/replayed Init refused`). There is no fixed skew window: an initiator whose clock is behind the responder's boot time, or went back, is refused until it catches up. Since #566 a node without `obf_psk` answers such an Init with a cookie, and the initiator's retry gets in (`Init outside the timestamp window admitted by cookie`), costing one round trip per handshake while the clock stays behind. With `obf_psk` this is off by default (`YIP_HANDSHAKE_COOKIE_ON_STALE=on` turns it on), so fix the clock. Relayed handshakes never get the cookie. A different case is a peer that started after an Init toward it was built (boot time minus 5 s is later than the Init's timestamp): the initiator rebuilds an unanswered Init during both initial handshakes and rekeys. Normally it does so about 4, 12, 28 and 60 s into the attempt. A cookie rebuild or delayed retry moves the next refresh later. If the peer starts more than 5 s after the last rebuild, it waits for the next attempt (#568, #605).
3. **Firewall Blocking Underlay UDP Port:** The underlay transit port (default `443/udp`) is dropped by cloud security groups (AWS VPC Security Groups, GCP Firewall Rules), `iptables`, or `nftables`. Note that `yipd` natively selects port 443 to blend with HTTPS traffic and evade blocks on standard VPN ports.
4. **Zero-Trust CA Admission Failure:** If mesh certificates (`ca_public`) are configured, a peer presenting an expired or untrusted Ed25519 node certificate is rejected immediately (`peer_manager: responder cert rejected`).

#### Step-by-Step Remediation

##### Step 2.1: Validate Cryptographic Public Keys and Derived Addresses
Check the public key on Host B:
```bash
# Extract public key from Host B's config or yipctl
yipctl status
```
Verify that Host B's hex public key matches the entry in Host A's `/etc/yip/yipd.conf`:
```ini
[peer]
public_key=<HOST_B_HEX_PUBLIC_KEY>
endpoint=198.51.100.10:443
```
Verify the self-certifying IPv6 address derived from the public key:
```bash
yipd --addr <HOST_B_HEX_PUBLIC_KEY>
```
Confirm this matches the IPv6 address you are pinging.

##### Step 2.2: Verify and Synchronize System Clocks (NTP)
Check system clock status and synchronization source:
```bash
timedatectl status
```
Ensure NTP service is active and the clock is synchronized (`System clock synchronized: yes`).
If using `chrony`:
```bash
chronyc tracking
chronyc sources -v
```
If using `systemd-timesyncd`:
```bash
systemctl restart systemd-timesyncd
journalctl -u systemd-timesyncd -e --no-pager
```

> [!IMPORTANT]
> The handshake replay guard refuses an Init whose timestamp is not newer than the last one accepted from that peer, or is earlier than the responder's boot floor (`boot_floor_ts`, boot time minus 5 s). A responder without `obf_psk` (or with `YIP_HANDSHAKE_COOKIE_ON_STALE=on`) lets such an initiator in after one extra round trip with a cookie (#566); otherwise the Init is dropped silently and the clock must be fixed.

##### Step 2.3: Verify Underlay Transit Reachability with Packet Captures
On the listening host (Host B), inspect incoming UDP traffic on the listening port:
```bash
sudo tcpdump -nn -i any udp port 443
```
On the initiator host (Host A), send a manual probe or trigger a re-handshake:
```bash
# Test raw UDP reachability
nc -u -z -v -w 3 198.51.100.10 443
```
If no packets arrive in `tcpdump` on Host B:
- Check host firewall:
  ```bash
  sudo ufw status
  sudo iptables -L -n -v | grep 443
  sudo nft list ruleset | grep 443
  ```
- Allow incoming UDP port:
  ```bash
  sudo iptables -A INPUT -p udp --dport 443 -j ACCEPT
  ```

##### Step 2.4: Check Zero-Trust Certificate Admission
If using PKI node certificates in mesh mode, inspect daemon logs for signature verification failures or expiry:
```bash
journalctl -u yipd -e --no-pager | grep -E "cert rejected|bad cert|expired"
```
If the certificate is expired or rejected, re-issue the certificate with `yip-ca sign-cert`:
```bash
yip-ca sign-cert \
  --member <MEMBER_PUBLIC_KEY> \
  --member-sign <MEMBER_SIGN_PUBLIC_KEY> \
  --network <NETWORK_ID_32HEX> \
  --days 365 \
  --ca-private <CA_PRIVATE_KEY> > /etc/yip/node.cert
```

---

### Symptom 3: NAT Traversal Stalls / Endpoint Stuck Behind Symmetric NAT

#### Observed Indicators
- Endpoint displays dynamic address with rapid port hopping, or the peer never moves from `handshaking` to an established direct path.
- `yipctl peers` shows the peer stuck in `handshaking` with no RTT (`--`).

#### Root Causes
1. **Symmetric NAT / Address-and-Port-Dependent Mapping:** Both endpoints sit behind symmetric CGNAT gateways that allocate a new external port for every distinct destination IP/port combination. Two such peers cannot punch a direct path, and go to the relay at once, unless one signed a public endpoint (a forwarded port) or another exception in [NAT classification and port prediction](02-configuration.md#nat-classification-and-port-prediction) applies.
2. **Unreachable Rendezvous Server:** The configured rendezvous coordinator is unreachable due to DNS failure, port filtering, or server downtime.
3. **UDP Binding Timeout:** The NAT gateway drops UDP translation state faster than yipd's idle keepalive (about every 25 s) refreshes it.

#### Step-by-Step Remediation

##### Step 3.0: Check the NAT Classification
```bash
yipctl nat
```
It shows the NAT type this node found against its UDP relay (mapping and filtering) and every probe behind it. Two `symmetric` peers go to the relay at once; `yipctl peers --json` reports that peer's `path` as `relay`.

##### Step 3.1: Inspect JSON Control Telemetry
Query detailed peer status via JSON:
```bash
yipctl peers --json
```
Inspect the output fields:
```json
{
  "public_key": [127, 42, ...],
  "endpoint": "198.51.100.5:41234",
  "node_addr": "<PEER_MESH_IPV6>",
  "state": "handshaking",
  "transport": "None",
  "path": "pending",
  "rtt_ms": null
}
```
(`public_key` is a byte array; the excerpt leaves out the counters. `path` is `pending` until a session is up, then `direct`, `punched` or `relay`.)

##### Step 3.2: Verify Rendezvous Server Reachability
Check whether the rendezvous server resolves and responds to UDP/TCP probes:
```bash
# Test DNS resolution
getent hosts rdv.example.com

# Test UDP reachability to rendezvous coordinator
nc -u -z -v -w 3 rdv.example.com 443
```

##### Step 3.3: Keepalives
yipd sends an idle keepalive on every session about every 25 s (`IDLE_KEEPALIVE_MS`, `bin/yipd/src/dataplane.rs`); there is no config key to change it. If a NAT drops UDP state faster than that, use a rendezvous server so the relay path is available (Step 3.4).

##### Step 3.4: Enable Blind Relay Fallback
When direct UDP hole-punching fails (for example with symmetric NAT on both sides), the relay fallback needs a rendezvous server. With `rendezvous=` set, `yipd` tries a direct handshake for 3 s, then hole punching for 5 s, and then relays encrypted ciphertext through the rendezvous node without revealing keys or payload. Two peers both behind symmetric NATs go to the relay at once. A relayed handshake that ends unanswered (after 90 s) is followed by an attempt that tries the peer's address first again. There is no separate switch for the fallback:

> [!TIP]
> **Clever Fox Tip: Nimble Tunneling Around Symmetric NATs**
> Symmetric NATs try to trap you by randomizing outbound ports for every new destination. When direct hole-punching cannot find an open path, yip doesn't give up: it burrows through via blind relaying. The relay forwards your packets without ever possessing your session keys, keeping the data completely private while punching through otherwise impassable carrier networks.

```ini
rendezvous=198.51.100.5:51821
obf_psk=<same 64-hex PSK as the rendezvous server>
```
Restart `yipd` to establish the relay tunnel:
```bash
sudo systemctl restart yipd
yipctl peers
```
The TRANSPORT column will now show `Relay` for that peer.
See [Scenario B](02-configuration.md#scenario-b-dynamic-nat-traversal-hole-punching--blind-relay) for a full two-node example.

---

### Symptom 4: Packet Loss, TCP Stalls, or Path MTU Blackholing

#### Observed Indicators
- ICMP pings succeed with minimal latency:
  ```bash
  ping -6 -c 3 <PEER_MESH_IPV6>
  # 3 packets transmitted, 3 received, 0% packet loss
  ```
- SSH sessions connect, but freeze immediately when running `ls -la /usr/bin` or displaying large text output.
- HTTP/HTTPS downloads hang indefinitely after initial TLS negotiation.
- `iperf3 -c <PEER_MESH_IPV6>` achieves zero throughput or drops to a few kilobytes per second.

#### Root Causes
1. **Encapsulation Overhead Exceeding Physical Underlay MTU:** Standard Ethernet MTU is 1500 bytes. For a non-obfuscated, single-symbol (`K = 1`) raw-UDP data packet, `yip` has an **exact fixed overhead** of **52 bytes of UDP payload** (**80 bytes over IPv4**, **100 bytes over IPv6**):

   | Component | IPv4 | IPv6 | Notes |
   | :--- | ---: | ---: | :--- |
   | Outer IP header | 20 B | 40 B | |
   | Outer UDP header | 8 B | 8 B | |
   | `PacketType` byte (`Data` / `SteeredData`) | 1 B | 1 B | |
   | `yip-wire` frame header (`HEADER_LEN`) | 15 B | 15 B | |
   | `wire_counter` (`u64`) | 8 B | 8 B | |
   | `object_size` (`u32`) | 4 B | 4 B | |
   | Inner AEAD tag (ChaCha20-Poly1305) | 16 B | 16 B | |
   | `yip-wire` authentication tag (`TAG_LEN`, SipHash-1-3) | 8 B | 8 B | |
   | **Exact fixed raw-UDP overhead** | **80 B** | **100 B** | **Guaranteed by unit test** |

   - **Default `mtu = 1400`:** Fits `1500 - 100 = 1400` bytes cleanly over IPv6 standard Ethernet (and `1420` over IPv4-only Ethernet).
   - **PPPoE (1492 B underlay):** Exact maximum unfragmented MTU is **`1392`** (IPv6) or **`1412`** (IPv4).
   - **Obfuscation (`obf_psk` enabled):** Replaces the 1-byte `PacketType` with the 11-byte `yip-obf` envelope (`MIN_ENVELOPE = 11`), adding **+10 bytes** fixed minimum (**90 B IPv4 / 110 B IPv6**) before any random or bucket padding.
   - **Nested protocols (e.g., VXLAN inside `yip`):** Because `yip`'s raw-UDP overhead is fixed at 80 B (IPv4) / 100 B (IPv6), compute the inner overlay MTU deterministically as `underlay_mtu - yip_overhead - nested_overhead`. For example, running VXLAN (50 B over IPv4 or 70 B over IPv6) inside a default `mtu = 1400` `yip` tunnel yields an exact inner VXLAN MTU of `1350` (IPv4 VXLAN) or `1330` (IPv6 VXLAN).

   If the overlay interface is set to `mtu = 1500`, transmitted outer packets will be `1580` bytes (IPv4) or `1600` bytes (IPv6), causing outer fragmentation or silent packet drops on transit paths that discard oversized frames.
2. **Path MTU Discovery (PMTUD) Blackholing:** Upstream transit routers drop fragmented packets and filter ICMP `Fragmentation Needed` (ICMPv4 Type 3, Code 4) or `Packet Too Big` (ICMPv6 Type 2) messages. As a result, TCP senders never scale down their Maximum Segment Size (MSS).

#### Step-by-Step Remediation

##### Step 4.1: Perform Do-Not-Fragment Sweep to Identify Exact Path MTU
Run a binary search with do-not-fragment (`-M do` / `-M dont`) ICMP probes across the overlay:

```bash
# IPv6: 1352 B ICMP payload + 8 B ICMPv6 + 40 B IPv6 = 1400 B inner packet (1500 B outer IPv6)
ping -6 -M do -s 1352 <PEER_MESH_IPV6>

# PPPoE (1492 B underlay): 1344 B payload + 48 B = 1392 B inner packet (1492 B outer IPv6)
ping -6 -M do -s 1344 <PEER_MESH_IPV6>

# Step down further if transit underlay is smaller (e.g. 1280 B cellular/mobile)
ping -6 -M do -s 1232 <PEER_MESH_IPV6>
```
Notice the largest payload size $S$ that completes with 0% loss. The maximum safe overlay MTU is $S + 48$ for IPv6 (40 B IPv6 + 8 B ICMPv6) or $S + 28$ for IPv4 (20 B IPv4 + 8 B ICMPv4).

##### Step 4.2: Configure Exact Overlay MTU in yip Configuration
Open `/etc/yip/yipd.conf` and set the exact MTU for your underlay (comments go on their own lines):

```ini
device=yip0
# Standard Ethernet (1500 B): 1400 (default, 1500 - 100 B IPv6) or 1420 (IPv4-only)
# PPPoE (1492 B):             1392 (IPv6) or 1412 (IPv4)
# Cloud VPC (GCP 1460 B):     1360 (IPv6) or 1380 (IPv4)
# Cellular / mobile underlay: 1280
mtu=1392
```
Or apply dynamically to the running interface:
```bash
sudo ip link set dev yip0 mtu 1360
```

##### Step 4.3: Apply TCP MSS Clamping via Netfilter
To prevent TCP connections from negotiating segment sizes larger than the overlay tunnel MTU, clamp the TCP SYN MSS automatically at the firewall:

###### Using iptables:
```bash
# Clamp MSS for traffic traversing the yip0 interface
sudo iptables -t mangle -A FORWARD -o yip0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
sudo ip6tables -t mangle -A FORWARD -o yip0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# Clamp MSS for locally generated traffic
sudo iptables -t mangle -A POSTROUTING -o yip0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
sudo ip6tables -t mangle -A POSTROUTING -o yip0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
```

###### Using nftables:
```nft
table inet filter {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        oifname "yip0" tcp flags syn tcp option maxseg size set rt mtu
    }
}
```

##### Step 4.4: Verify Forward Error Correction Recovery
Check if Reed-Solomon FEC is actively recovering loss caused by marginal MTU fragmentation:
```bash
yipctl peers
```
Examine the `FEC PARITY` and `FEC RECOVERED` columns. If `FEC RECOVERED` keeps climbing, packets are being lost in transit and rebuilt from parity.

##### Step 4.5: Look for Bit Errors Below the Tunnel (`yipctl bert`)
A damaged tunnel packet is dropped (by the UDP checksum, or else the AEAD), so
inside the tunnel bit errors look like any other loss. `yipctl bert` measures
the path below the tunnel. Set `bert_allow=true` on the peer, then run on this
node:
```bash
yipctl bert <PEER> --duration 30
```
The test stream competes with the traffic on the path, user traffic included,
at the rate you ask for (default 2000 kbit/s): keep the rate low on a busy or
metered link. Ctrl-C stops the test at both ends; if the client that
started it is gone, run `yipctl bert --stop` on either node.

It prints (all but the sent count and the sender's figures as counted by
the peer, which this node cannot verify):
- the sender's packets, time taken, achieved rate and send errors (sends the
  socket refused, not counted as path loss);
- packets received, lost, errored and header-errored (both copies of the test
  header damaged), duplicated and reordered;
- the bits tested and bit errors, and the BER with one-sided 95% lower and
  upper bounds (about `3 / bits` as the upper bound when no error is seen).
  The BER leaves header-errored packets out. Errors in bursts make the
  bounds too narrow, and the report says so;
- errored bits per packet (1, 2-7, 8-63, 64+), errored and severely errored
  seconds (a second with at least 30% errored or lost packets), and bursts;
- the peer's interface-wide `rx_crc_errors`/`rx_frame_errors` changes during
  the test ("not available" where they cannot be read). They count drops of
  any traffic on that interface, not only the test's.

How to read it:
- **Errored packets** point at the link itself.
- **Loss with a BER of 0 is inconclusive.** Ethernet, Wi-Fi and LTE check
  each frame and drop a damaged one before UDP sees it, so on those links bit
  errors show up as loss, not as errored packets. The loss may be damage or
  congestion. A rising NIC CRC counter on the peer points at damage.
- With `--transport udplite`, the kernel drops a packet whose test header is
  damaged, so header damage shows as loss there; only the PRBS payload is
  tested.

The test is one-way: run it from the other node for the reverse direction.

---

### Symptom 5: DPI Middlebox RST Injection, Censorship Filtering, or Port Blocking

#### Observed Indicators
- Connection to remote node works for several seconds or minutes, then suddenly drops completely with zero inbound packets.
- TCP connections reset with `Connection reset by peer` immediately after the initial TLS ClientHello handshake.
- DPI engines (e.g., nDPI, Suricata, Zeek) classify wire traffic as `Unknown / Suspicious Protocol` or detect protocol entropy anomalies.

#### Root Causes
1. **Fixed UDP Port Blocking or Protocol Inspection:** While `yipd` natively binds port `443` to blend with HTTPS/QUIC traffic and evade standard VPN port blocks (like `51820`), restrictive censors or deep packet inspection middleboxes may drop raw UDP on port 443 unless it conforms to standard QUIC handshakes, or filter non-standard UDP protocols entirely.
2. **Decoy Domain SNI Mismatch or Target Blocked:** When using TLS / REALITY mimicry (`transport=tls`, or `rendezvous=reality://...`), the configured SNI domain (`tls_sni=`, or `sni=` in the `reality://` URL) is blocked, does not support TLS 1.3, or negotiates an unexpected ALPN.
3. **Active Prober Detection:** Censors replay captured handshakes or probe open ports with random payloads. Without REALITY authorization, unauthorized probes reveal the daemon.
4. **Traffic Analysis & Flow Shaping Heuristics:** Advanced DPI middleboxes detect packet size distributions, burst entropy, and inter-arrival timing patterns consistent with encrypted tunnels.

#### Step-by-Step Remediation

##### Step 5.1: Test REALITY Decoy Domain Reachability
Verify that the decoy domain specified in your configuration supports TLS 1.3 and is directly reachable from the client host:
```bash
curl -Iv https://gateway.icloud.com
```
Ensure that:
1. HTTP status code is valid (e.g., `200 OK` or `404 Not Found`).
2. Protocol is negotiated as TLS 1.3 (`SSL connection using TLSv1.3`).
3. Certificate is issued by a major public Certificate Authority.

If the decoy domain is unreachable or throttled in the client's geographic region, pick an alternate high-reputation domain (e.g., `swdist.apple.com`, `dl.google.com`, `cdnjs.cloudflare.com`).

##### Step 5.2: Switch Transport Mode to REALITY TLS Mimicry with uTLS Fingerprinting
REALITY runs through a `yip-rendezvous` relay started with `--listen-tcp`, `--reality-dest`, `--reality-server-name`, `--reality-private-key` and `--reality-short-id` (see [Scenario C](02-configuration.md#scenario-c-censorship-circumvention-transport-reality--utls--daita)). On the client, set in `/etc/yip/yipd.conf` (one `key=value` per line; inline comments are not supported):

```ini
rendezvous=reality://relay.example.org:443?pbk=<relay-public-key-hex64>&sid=0123456789abcdef&sni=gateway.icloud.com&verify=on
obf_psk=<same 64-hex PSK as the relay>
traffic_defense=balanced
```
When an unauthenticated scanner or DPI prober connects to the relay's TCP port, the relay splices the connection to the real `--reality-dest` server, so the scanner sees that server's TLS 1.3 certificate chain.

There is no browser-profile setting: the crafted `ClientHello` always uses the built-in Chrome 150 profile (JA4 matches a Chrome 150 capture; the extension order is shuffled per connection, so JA3 varies).

##### Step 5.3: Enable Dynamic Adaptive Traffic Shaping (DAITA)
To prevent statistical machine learning classification (e.g., Random Forest or CNN models classifying traffic by packet size and timing):

```ini
# traffic_defense: off, balanced (alias low) or paranoid (alias max); requires obf_psk
obf_psk=<64-hex PSK>
traffic_defense=balanced
defense_buckets=128,512,1024,1400
defense_cover_interval_ms=500
```

##### Step 5.4: Validate Against the Local Multi-Engine DPI Oracle
Before deploying into production in hostile network environments, run the repository's automated DPI test oracle against your `yipd` build. It needs root (it builds netns tunnels and captures them itself), or use `--pcap-dir <dir>` to check captures you already have:
```bash
sudo ./bin/yipd/tests/run-multi-dpi-oracle.sh /usr/local/bin/yipd ndpiReader /tmp/dpi-results
```
It writes `/tmp/dpi-results/verdict-summary.md`, one row per mode (raw/obf, quic, tls, relay) with a `PASS`, `FAIL` or `SKIP` verdict from each engine (nDPI, tshark, Suricata, Zeek, Snort 3). Expect raw/obf to be `Unknown` to nDPI, quic to be QUIC, and tls and relay to be TLS. A pass means these five engines, with their stock rules, do not flag those short captures; see [the oracle section of 04-security-and-threat-model.md](04-security-and-threat-model.md#6-continuous-5-engine-dpi-test-oracle-verification) for the risks it accepts.

---

## 3. CLI Diagnostic Command Cheat Sheet

The `yipctl` command-line utility communicates directly with the running `yipd` instance via its local UNIX domain socket (`/run/yipd/yip.sock`, or the path given with `-c`). The packaged service files open it (`--control-default /run/yipd/yip.sock`; if it cannot be opened, yipd logs an error and runs without it); a yipd run by hand opens it only when its config sets `control_socket=` or it is given `--control <path>`. `yipctl` checks which user runs the server (`SO_PEERCRED`) and uses the socket only when that is root or the calling user. When yipd runs as its own user (for example `yip`, as in [Step 1.2](#step-12-grant-explicit-linux-ambient-capabilities)), name that user: `yipctl status --server-user yip` (a name or a uid). There is no config or environment default for it, and the socket file's owner does not count.

### Control Socket Telemetry (`yipctl`)

| Command | Description |
| :--- | :--- |
| `yipctl status` | Daemon version, device, mesh name and DNS zone, mesh IPv6 (and mesh IPv4 if leased), public key, listen port, network ID, CA gating, uptime, configured peer count and relays; with a controller, whether its network map is verified; the NAT type once it has been classified; and warnings (unrouted prefixes, routes, ring drops) when there are any. |
| `yipctl status --json` | The same status as JSON. |
| `yipctl peers` | Table of peers: mesh address (and name or alias), endpoint, RTT (`--` when not measured), state, transport, certificate status, TX / RX bytes, FEC parity and FEC-recovered packets. |
| `yipctl peers --json` | The peer list as JSON, with byte and packet counters. |
| `yipctl top` | Redraws a dashboard every 500 ms: TX/RX rate bars and totals, then the peer table. |
| `yipctl top -i <ms>` | The same at another refresh interval (`--interval`, milliseconds). |
| `yipctl ping <PEER>` | Sends echo probes (1 to 20, one every 200 ms) over the peer's encrypted session and prints each reply's round trip, or a timeout. A peer without a session is not probed. Exit status 0 if any reply came back, 1 otherwise. Peers older than 0.3.0 do not answer. |
| `yipctl bert <PEER>` | Bit error rate test of the underlay path to a peer (it must set `bert_allow=true`): bit errors, BER with one-sided 95% bounds, lost packets kept apart from errored ones, errors per packet, errored seconds and the peer's interface-wide NIC CRC counters. Ctrl-C, or `yipctl bert --stop [ID]` from any client on either node, stops it at both ends. See Step 4.5. |
| `yipctl trace <PEER>` | Sends one echo probe and reports the hop to the peer (direct, or through its relay) with the measured round trip. Exit status 0 if the peer answered, 1 otherwise. |
| `yipctl nat` | The NAT type this node found against its UDP relay (mapping and filtering) and every probe behind it. |
| `yipctl peer add <KEY> [<ENDPOINT>]` | Admits a peer into the running daemon without a restart. The peer uses the daemon's `transport=`; naming a transport is refused and adds nothing. |
| `yipctl peer rm <KEY>` | Evicts a peer from the runtime table and immediately tears down active session epochs. |
| `yipctl peer set-transport <KEY> <TRANSPORT>` | Refused: every peer uses the daemon's `transport=` (change it and restart). An unknown peer is reported as `unknown peer`. |
| `yipctl fec set [-p PRESET] [-r PCT]` | Sets the FEC preset and parity floor on every shard. `-r` alone means `custom` at that percentage; a preset with a percentage other than its own is refused (`low` 5, `hostile` 30, `adaptive` none). `off` sends no parity at any loss. `--k`/`--m` were removed: the codec sizes each block itself. `fec status` shows the loss recovery rate as `n/a` until there has been a loss, and the ratio of `adaptive` as `adaptive`. |
| `yipctl daita set ...` | Changes the traffic-analysis defence on every shard, with the checks a config file gets: an enabled defence needs `obf_psk` and raw UDP, buckets are 64-1420 bytes. Buckets with no preset, on a node without a defence, turn on bucket padding only (as `defense_buckets=` does in the config). On a sharded node, DAITA engines and cover traffic run on shard 0 only (about 1 in N of each peer's packets); `daita set` and `daita status` say so. Bucket padding and jitter apply on every shard. |
| `yipctl split set ...` | Changes the split-tunnel CIDR rules on every shard. Traffic they keep out of the tunnel is **dropped** (counted as `Blocked`), not routed outside it. In include mode a known peer's mesh address (its IPv6, or its IPv4 in the mesh subnet) is never blocked; exclude mode refuses CIDRs that overlap the mesh's own ranges. Domain and app rules are refused, and so is an enabled include list with no CIDRs, and `split set` on a TAP (`mode=l2`) node. |
| `yipctl reload` | Re-reads the config file. Keys a running node cannot apply (`obf_psk`, `transport`, `mtu`, `shards`, ...) keep their running values and are listed under restart required; a traffic defence the running daemon cannot run is listed under skipped, with the reason. With `--json` the exit status is non-zero when the reload failed. |
| `yipctl rename <label>` | Renames this node's device label in memory, until restart (set `device_name=` to keep it). The answer says whom it reached: the connected peers it was announced to, or this node only without a membership directory. Refused for a name the CA pinned. `status` marks the DNS zone `(not served: DNS is off)`, or `(not served: DNS is on but not listening, see the log)` when its bind failed. |
| `yipctl xdp set <MODE>` | Reattaches the AF_XDP program on a `driver=xdp` daemon (any `shards=`); `offload` is refused, and so is every mode when `driver=xdp` is not in use. `xdp status` shows values it does not measure yet as `unknown`. |
| `yipctl addr <HEX_PUBKEY>` | Offline: prints the mesh IPv6 address derived from a node's public key (`fd` followed by 15 bytes of a BLAKE3 hash of the key, in `fd00::/8`). `--addr` also works. |
| `yipctl genkey` | Offline: prints a new X25519 key pair, an ML-KEM seed and its public key as `private=`, `public=`, `local_pq_seed=` and `pq_public=` lines (ML-KEM-768 unless `--kem` names another). `--genkey` also works. |

#### Shape of `yipctl status` Output
Placeholders in angle brackets; lines for unset features are left out (`format_cli_status` in [`bin/yipd/src/control.rs`](../bin/yipd/src/control.rs)).
```text
● yipd v<version>
  Device:     yip0
  Name:       <device name>
  DNS Zone:   <network_name>.<dns_suffix>
  Mesh IPv6:  <mesh IPv6>
  Public Key: <hex public key>
  Listen:     :<port>
  CA Gating:  Off (no membership directory; peers by static key)
  Uptime:     <h>h <m>m <s>s
  Peers:      <n> configured
```
With a membership directory the CA line reads `Enforced (CA-signed membership certificates)`.

#### Columns of `yipctl peers`
`PEER` (mesh IPv6, with the peer's name and its source, or the alias, in parentheses), `ENDPOINT` (`none` when unknown), `RTT` (`<n> ms`, or `--`), `STATE` (`established`, `handshaking` or `idle`), `TRANSPORT` (`Direct UDP`, `QUIC` or `TLS` for a direct session, `Relay` for a relayed one, `None` without a session), `CERT` (`static key`, `CA valid` or `CA invalid`), `TX / RX`, `FEC PARITY` (the current parity share for bulk traffic, in percent; `0%` on a clean link with `adaptive`, with `off`, or without a session) and `FEC RECOVERED` (`<n> pkts`). A peer with routed prefixes gets an extra `allowed_ips:` line.

---

### Systemd & Kernel Journal Telemetry

| Command | Purpose |
| :--- | :--- |
| `journalctl -u yipd -f` | Follow live daemon log messages in real-time. |
| `journalctl -u yipd -e --no-pager` | Jump to the most recent errors and crash traces. |
| `journalctl -u yipd -S "1 hour ago" \| grep -i "error"` | Filter errors occurring within the past hour. |
| `systemctl restart yipd` | Restart the daemon and reinitialize devices. |
| `systemctl status yipd` | Check daemon PID, memory usage, cgroup limits, and exit codes. |

---

### Network & Driver Inspection (`ip` / `ss`)

#### AF_XDP (`driver=xdp`)
`driver=xdp` (or `xdp=true`, `--xdp`) is opt-in (#537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU. At startup `yipd` prints one line. When the data path is up:

```text
yipd: driver=xdp (xdp_mode=<mode>): AF_XDP data path on <if>: <n> RX queues, <2048|4096>-byte chunks, sockets bound in <copy|zero-copy> mode (<multi-buffer|single-buffer>[, need-wakeup]), XDP program attached in <generic|native> mode (<frags-aware|single-buffer program[; frags-aware refused: <error>]>[; native refused: <error>]), <n> frames per TX kick[ (zero-copy bind refused: <error>)]; queues by shard: ...
```

`single-buffer` means the kernel or driver refused `XDP_USE_SG` (before Linux 6.6, or a zero-copy driver without multi-buffer): frames longer than a chunk then go through the kernel socket. If native mode fails to attach with `Numerical result out of range` on a jumbo-MTU link, the kernel refused the frags-aware program (before Linux 5.18) and the driver will not take a single-buffer program at that MTU; lower the MTU or use `xdp_mode=generic`.

Each resolved next hop gets a line `yipd: driver=xdp: frames to <peer> go to <mac> ...`. If setup fails, the line is `yipd: warning: driver=xdp (xdp_mode=<mode>): AF_XDP setup on <if> failed: <step>: <OS error>; no XDP program is attached and tunnel traffic uses the kernel UDP socket`. `xdp_ifname=` (or `YIP_XDP_IFNAME`) and `xdp_mode=` without `driver=xdp` are ignored, whatever the shard count or transport, with one line such as `yipd: warning: xdp_ifname=<if>, xdp_mode=<mode> ignored: ...`.

Check what the rings carry and what fell back to the kernel socket:

```bash
yipctl xdp status          # ring RX/TX, kernel ring counters, kernel-socket fallbacks, rejected frames
YIP_XDP_DEBUG=1 yipd ...   # also prints AF_XDP vs kernel-socket counts every 10 s
```

`tcpdump` on the underlay interface does not show tunnel datagrams the AF_XDP path sends or receives; count them with `yipctl xdp status` instead.

While `yipd` runs, `ip -d link show dev <if>` shows its XDP program (`xdpgeneric` or `xdp`, `prog/xdp`). After `yipd` stops (including on SIGTERM or SIGINT) it must be gone:

```bash
# Shows no "xdp", "xdpgeneric" or "prog/xdp" line once yipd has stopped
ip -d link show dev eth0
```

A program left behind comes from a `yipd` killed without detaching it (`SIGKILL`, an OOM kill), on a kernel where the program was attached over netlink rather than through a BPF link (an older `yipd`, before #529, also left one behind like this). It takes tunnel datagrams for the listen port that nothing reads. Remove it:

```bash
sudo ip link set dev eth0 xdp off   # or: xdpgeneric off
```

#### Socket & Port Binding Verification
Verify that `yipd` has bound the expected underlay UDP/TCP ports:

```bash
# Check listening UDP sockets
ss -ulpn | grep yipd

# Check listening TCP sockets (for TLS / REALITY listener)
ss -tlpn | grep yipd
```

#### Routing Table & Address Verification
Check the mesh routes on `yip0`:

```bash
# Verify interface IP
ip -6 addr show dev yip0

# Verify overlay routing table entries
ip -6 route show dev yip0
# Expected: the node's own /128, a /128 per configured peer and any IPv6
# allowed_ips prefixes; plus fd00::/8 when cert, rendezvous or roots is set
# (see the IPv6 /128 addressing note in 02-configuration.md)
```

---

## 4. Operational Log Signature Reference

The table below maps log lines `yipd` and its subsystems emit (`<...>`, `N`, `M` and `R` mark text filled in at run time, and a trailing `: <error>` is left off; the rest is as printed) to immediate operational root causes and corrective actions:

| Log Signature | Subsystem | Root Cause | Immediate Action |
| :--- | :--- | :--- | :--- |
| `peer_manager: stale/replayed Init refused (freshness gate)` | `peer_manager` | Peer's handshake timestamp is earlier than or equal to the last accepted timestamp (clock skew or replay attack). | Sync clocks using `chronyc -a makestep` or restart `systemd-timesyncd`. Without `obf_psk` (or with `YIP_HANDSHAKE_COOKIE_ON_STALE=on`) the Init is answered with a cookie and the retry gets in (#566). |
| `peer_manager: stale/replayed Init refused (boot floor gate)` | `peer_manager` | Peer's timestamp is older than local node boot timestamp. | Verify remote host system clock is not set to epoch zero or running behind. Without `obf_psk` (or with `YIP_HANDSHAKE_COOKIE_ON_STALE=on`) the Init is answered with a cookie and the retry gets in (#566). |
| `peer_manager: dropped N Init(s) without this node's mac1; ...` | `peer_manager` | Inits that do not end in the `mac1` keyed from this node's public key (#566): a peer on a version from before it, or one configured with another public key for this node. Logged at most once a minute with the count; also counted in `yip_handshake_init_bad_mac1_total`. | Upgrade the peer, and check the public key it has for this node. A steady trickle from unknown sources is scanning and needs nothing. |
| `peer_manager: responder cert rejected` | `peer_manager` | Remote node certificate failed Ed25519 root CA signature verification or has expired. | Reissue peer certificate with `yip-ca` or verify root public key configuration. |
| `peer_manager: failed to start handshake: <error>` | `peer_manager` | Building the handshake Init failed locally (an error from `yip-crypto`, for example a malformed peer ML-KEM key); nothing was sent. | Check the peer's `public_key` and `pq_public_key`. |
| `relay_client: resolving relay <host>:<port> failed` | `relay_client` | DNS lookup failed for configured rendezvous server. | Verify `/etc/resolv.conf`, test with `dig +short <host>`, or use explicit IP. |
| `relay_client(reality): REALITY handshake to <sni> failed` | `relay_client` | Decoy SNI domain rejected connection, does not support TLS 1.3, or altered key. | Test decoy with `curl -Iv https://<sni>` or choose an alternative high-reputation domain. |
| `relay_client: socketpair backpressure, dropping a datagram` | `relay_client` | Dataplane event loop cannot keep pace with ingress relay socket rate. | Enable CPU core pinning or increase channel ring buffer capacity. |
| `warning: yip-ctrl roots pull: yip-ctrl sent rev N but this relay already applied rev M; refusing it as a replay` | `yip-rendezvous` | The relay saved a higher manifest revision (`<roots-dir>/.ctrl-rev`) than the controller sent, usually because `yip-ctrl` was restored from a backup (or the answer was an on-path replay). Logged once a minute. The relay keeps serving what it has and asks from its saved rev; a current `yip-ctrl` then raises its rev to it and sends a full snapshot. | Nothing; if it repeats, check the controller is current and reachable, or delete `<roots-dir>/.ctrl-rev` and restart the relay to force a full resync. |
| `warning: yip-ctrl roots pull: refused manifest: manifest is a delta built on another revision than this relay asked from` | `yip-rendezvous` | A delta signed for another state than the relay's (a replay from another timeline, or a crossed request). | Nothing: the relay asks for a full snapshot next. Repeated, it points at an on-path replay; use `https://`. |
| `warning: yip-ctrl roots pull: controller answered 429; retrying` | `yip-rendezvous` | The relay keeps pulling without acknowledging (no or a stale `tag`), and the controller paces such pulls (1 s doubling to 30 s). | Usually transient after a restore. If it persists, check `<roots-dir>/.ctrl-rev` is writable. |
| `yip-ctrl: relay R asked for revision N without this controller's tag for it; sending a full snapshot` | `yip-ctrl` | Relay `R` asked from rev `N` without the tag this controller drew for it: the controller was restored from a backup (that rev is from the lost timeline), the rev is too old to be remembered, or the relay sent no tag. Logged once per relay and rev. The relay gets a full snapshot and its next pull acknowledges normally. | None. If it repeats for the same relay with new revs, check that relay's `yip-rendezvous` is the same release as `yip-ctrl`. |
| `yip-ctrl: relay R asked for revision N, ahead of this controller (restored from a backup?); raised its revision to N and sending a full snapshot` | `yip-ctrl` | Relay `R` applied revision `N` on a timeline this controller lost (it was restored from a backup). | Nothing: the relay applies the full snapshot at once and acknowledges from then on. |
| `warning: yip-ctrl: refused roots for network <id>: <reason>` | `yip-rendezvous` | The relay refused a network's root set chain (pin conflict, wrong genesis for a self-certifying id, lower version). The network is reported to the controller as failed. | Check the chain uploaded to `yip-ctrl`; for a legacy-id network whose CA legitimately changed, run `yip-rendezvous --roots-dir <dir> --unpin <id>` on that relay. |
| `yipd: refusing the controller's relay list: <why>; keeping the current relays` | `yipd` | The controller sent a relay list the node will not use (empty, more than two entries, TLS/REALITY, unresolvable or non-unicast address). | The node keeps its last good list; fix the relay `uri` in `yip-ctrl`. |
| `warning: failed to set mtu <mtu> on <dev>` | `tunnel` | Configured MTU exceeds physical parent interface MTU or disallowed by kernel. | Ensure MTU is $\ge 576$ and $\le$ physical link MTU; run `ip link set dev <dev> mtu <mtu>`. |

---

## Next Steps

- If your tunnel is operational but performance requires optimization, consult [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md) for CPU affinity and AF_XDP tuning.
- For complete syntax and advanced directives for all configuration blocks, see [02-configuration.md](02-configuration.md).
- To understand packet layout, state machines, and zero-trust protocol primitives, review [03-architecture.md](03-architecture.md) and [04-security-and-threat-model.md](04-security-and-threat-model.md).
