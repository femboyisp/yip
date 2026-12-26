# Migrating from WireGuard to yip

This guide provides a practical, step-by-step walkthrough for migrating existing Linux WireGuard tunnels (`wg0.conf`, `wg-quick`) to `yip` (`yipd.conf`).

---

## 1. Why Migrate from WireGuard to yip?

While WireGuard revolutionized VPN technology with its Noise IK handshake and minimal codebase, modern network reality imposes severe constraints on traditional tunnels:

1. **In-Flight Loss Immunity**: WireGuard treats all packet drops as congestion signals, throttling TCP goodput by 98%+ under minor 1%–5% loss. `yip` computes Cauchy Reed-Solomon forward error correction in-flight. On an AWS `us-east-1` ↔ `us-west-2` path at 5% injected loss, TCP goodput was 68.65 Mbit/s for yip against 0.8 Mbit/s for WireGuard (median of 24 runs). On a clean path yip is slower: 214.9 against 401.15 Mbit/s single-stream.
2. **Post-Quantum Forward Secrecy**: WireGuard's static Curve25519 keys are vulnerable to store-now-decrypt-later adversaries. `yip` implements NIST FIPS 203 ML-KEM-768/1024/512 hybrid handshakes out of the box.
3. **Censorship & DPI Resistance**: WireGuard headers and fixed handshakes are trivially fingerprinted and filtered by state firewalls. `yip` provides 4 anti-DPI armor modes, including authentic Chrome TLS 1.3 mimicry (`yip-utls`).
4. **Built-in NAT Traversal**: WireGuard requires static public IPs or manual port forwarding. `yip` learns its public address from peers' handshake reports (#527; there is no STUN client) and falls back to blind relays.
5. **No Kernel Module Requirement**: `yip` runs in userspace with standard Linux sockets (`epoll` + GSO/GRO), with no out-of-tree kernel module or eBPF loader.

---

## 2. Configuration Translation Reference

The following table maps standard WireGuard configuration directives directly to their `yip` equivalents:

| WireGuard (`/etc/wireguard/wg0.conf`) | yip (`/etc/yip/yipd.conf`) | Description & Notes |
| :--- | :--- | :--- |
| `[Interface]` | Global Section (top-level) | Global daemon directives |
| `PrivateKey = <32-byte-base64>` | `local_private = <64-character-hex>` | Node secret key (converted to hex) |
| *(Derived Public Key)* | `local_public = <64-character-hex>` | Node public key (extracted from `yipd --genkey`) |
| `ListenPort = 51820` | `listen = 0.0.0.0:443` | `yip` defaults to port 443 to evade DPI port blocks |
| `Address = 10.0.0.1/24` | `ipv4 = 10.0.0.1/24` (or `yip-ca --ipv4-pool`) | Optional local IPv4 address; IPv6 `fd00::/8` is derived cryptographically |
| `MTU = 1420` | Automatic (1280–1420) | `yip` automatically negotiates optimal MTU |
| `[Peer]` | `[peer]` | Peer definition block |
| `PublicKey = <32-byte-base64>` | `public_key = <64-character-hex>` | Remote peer public identity (in hex) |
| `Endpoint = 198.51.100.2:51820` | `endpoint = 198.51.100.2:443` | Remote peer UDP endpoint |
| `AllowedIPs = 0.0.0.0/0, ::/0` | *Not supported yet* | A full tunnel is not installed: that traffic leaves by the host's own route ([details](02-configuration.md#full-tunnels-are-not-supported-yet)) |
| `AllowedIPs = 10.0.0.2/32` | `allowed_ips = 10.0.0.2/32` (or cert `node_ipv4`) | Per-peer IPv4 routing + strict ingress RPF |
| `AllowedIPs = 192.168.1.0/24` | `allowed_ips = 192.168.1.0/24` in `[peer]` | Subnet routing. There is no `route_mode` key: `yipd` refuses it, like any unknown key |
| `PersistentKeepalive = 25` | Handled automatically | `yip` sends adaptive heartbeats dynamically |
| *(None / Classical only)* | `kem = mlkem768` | NIST FIPS 203 hybrid post-quantum KEM (`mlkem768`, `mlkem1024`, `mlkem512`) |

---

## 3. Key Format Conversion

WireGuard encodes its 32-byte Curve25519 keys in base64. `yip` uses standard 64-character hexadecimal encoding.

### Convert WireGuard Base64 Key to yip Hex
To convert an existing 32-byte WireGuard key to hex:

```bash
# Convert base64 private or public key to hex
echo "<base64-key>" | base64 -d | xxd -p -c 32
```

### Generate Native yip Keypair
Alternatively, generate a fresh native `yip` keypair:

```bash
yipd --genkey > /etc/yip/node.key
chmod 600 /etc/yip/node.key

# View generated keys and self-certifying overlay IPv6 address
cat /etc/yip/node.key
yipd --addr $(grep '^public=' /etc/yip/node.key | cut -d= -f2)
```

---

## 4. Side-by-Side Configuration Examples

### Example 1: Point-to-Point VPS Interconnect

#### Before: WireGuard (`/etc/wireguard/wg0.conf` on Host A)
```ini
[Interface]
PrivateKey = YH5...=
Address = 10.10.0.1/24
ListenPort = 51820

[Peer]
PublicKey = 8fK...=
Endpoint = 203.0.113.2:51820
AllowedIPs = 10.10.0.2/32
PersistentKeepalive = 25
```

#### After: yip (`/etc/yip/yipd.conf` on Host A)
```ini
local_private = 2f2b5880cc15f29f826e876f5396c6f418e2366b73b415c5441f152b23c0334d
local_public  = 4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50
local_pq_seed = <128-hex-char local_pq_seed= from Host A yipd --genkey>
kem           = mlkem768
listen        = 0.0.0.0:443
device        = yip0

[peer]
public_key    = 6ed3f82ba6450cd14ec52509deb42a87c6a8d2fa91a5a145f2ddcfdb0d675d12
pq_public_key = <2368-hex-char pq_public= from Host B yipd --genkey>
endpoint      = 203.0.113.2:443
```

---

### Example 2: Client to Internet Gateway (Exit Node): not supported

**Not supported in v0.3.0.** `AllowedIPs = 0.0.0.0/0, ::/0` with `wg-quick` sends all of the client's traffic through the gateway. yipd does not do that yet (#573): it withholds these routes and warns. If you write `allowed_ips = 0.0.0.0/0, ::/0`, the tunnel to the peer comes up, but the default routes are not installed: **internet traffic keeps leaving by the client's own route, outside the tunnel**, and `yipctl status` says so. The same goes for two `/1` halves and for lists like "everything except one host". `route_mode` is not a `yipd` config key, and `yipd` refuses unknown keys, so a config with `route_mode = "ExitNode"` does not start (`unknown config key 'route_mode'`).

Keep WireGuard for this use until yip supports it. If an older yip version did this for you, see [what may stop working when you upgrade](02-configuration.md#full-tunnels-are-not-supported-yet).

---

## 5. Service & CLI Command Migration

| Operation | WireGuard | yip |
| :--- | :--- | :--- |
| **Start Service** | `sudo systemctl start wg-quick@wg0` | `sudo systemctl start yipd` |
| **Enable on Boot** | `sudo systemctl enable wg-quick@wg0` | `sudo systemctl enable yipd` |
| **Stop Service** | `sudo systemctl stop wg-quick@wg0` | `sudo systemctl stop yipd` |
| **Inspect Status** | `sudo wg show` | `yipctl status` |
| **Inspect Peer RTT** | `ping 10.10.0.2` | `yipctl ping <peer-pubkey>` |
| **Generate Keys** | `wg genkey \| tee private.key \| wg pubkey` | `yipd --genkey > node.key` |
| **Reload Config** | `wg syncconf wg0 <(wg-quick strip wg0)` | `sudo yipctl reload` |

---

## 6. Verifying the Migration

After starting `yipd`:

1. **Check Service Telemetry**:
   ```bash
   yipctl status
   ```
   Verify that the peer session state is `Established`, noting the negotiated RTT and active driver engine (`epoll` or `io_uring`).

2. **Verify Loss Resilience**:
   Test throughput using `iperf3`:
   ```bash
   # Server (Host B)
   iperf3 -s

   # Client (Host A)
   iperf3 -c <peer-overlay-ip> -t 10
   ```

3. **Validate In-Flight Parity Protection**:
   Inject artificial packet loss on the underlying transport using `tc-netem`:
   ```bash
   sudo tc qdisc add dev eth0 root netem loss 5%
   ```
   Re-run `iperf3`. WireGuard drops to a few Mbit/s or less; `yip` keeps far more throughput than WireGuard under loss, though less than on a clean link (EC2 medians at 5% loss: 68.65 against 0.8 Mbit/s).
