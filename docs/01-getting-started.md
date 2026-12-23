# Getting Started with yip

This guide walks through system requirements, installation workflows, production init service integration, and a complete end-to-end tutorial to establish your first encrypted, forward-error-corrected `yip` tunnel between two Linux hosts.

For comprehensive configuration directives and wire protocol internals, refer to:
- [migrating-from-wireguard.md](migrating-from-wireguard.md): Direct mapping guide for migrating existing Linux WireGuard tunnels to yip.
- [configuration.md](configuration.md): Exhaustive configuration syntax and option reference.
- [architecture.md](architecture.md): System architecture, packet pipeline, and crypto engine.
- [user-guide.md](user-guide.md): Advanced topologies, NAT traversal, and mesh operation.

---

## Table of Contents

- [1. Prerequisites & System Assumptions](#1-prerequisites--system-assumptions)
  - [Supported Platforms](#supported-platforms)
  - [Privileges & Linux Capabilities](#privileges--linux-capabilities)
  - [Kernel Requirements Matrix](#kernel-requirements-matrix)
- [2. Installation Methods](#2-installation-methods)
  - [Option A: Automated POSIX Installer](#option-a-automated-posix-installer)
  - [Option B: Pre-Compiled Binaries via cargo-binstall](#option-b-pre-compiled-binaries-via-cargo-binstall)
  - [Option C: Building from Source](#option-c-building-from-source)
  - [Option D: Container / Docker Deployment](#option-d-container--docker-deployment)
  - [Option E: Embedding as a Rust SDK / Library](#option-e-embedding-as-a-rust-sdk--library)
  - [Control Utility Symlink (yipctl)](#control-utility-symlink-yipctl)
- [3. Init Service Integration](#3-init-service-integration)
  - [systemd](#systemd)
  - [OpenRC](#openrc)
  - [runit](#runit)
- [4. End-to-End First Tunnel Tutorial](#4-end-to-end-first-tunnel-tutorial)
  - [Topology Overview](#topology-overview)
  - [Step 1: Generate Node Keypairs](#step-1-generate-node-keypairs)
  - [Step 2: Derive Mesh IPv6 Addresses](#step-2-derive-mesh-ipv6-addresses)
  - [Step 3: Configure Host A](#step-3-configure-host-a)
  - [Step 4: Configure Host B](#step-4-configure-host-b)
  - [Step 5: Start the Daemon](#step-5-start-the-daemon)
  - [Step 6: Configure Network Interfaces & Addressing](#step-6-configure-network-interfaces--addressing)
  - [Step 7: Verify Connectivity & Telemetry](#step-7-verify-connectivity--telemetry)
- [5. Zero-Trust Mesh with yip-ca](#5-zero-trust-mesh-with-yip-ca)
  - [Step 1: Initialize the Offline Root CA](#step-1-initialize-the-offline-root-ca)
  - [Step 2: Generate Node Keys](#step-2-generate-node-keys)
  - [Step 3: Issue Member Certificates](#step-3-issue-member-certificates)
  - [Step 4: Create and Sign the Bootstrap Root Set](#step-4-create-and-sign-the-bootstrap-root-set)
  - [Step 5: Configure Mesh Node](#step-5-configure-mesh-node)
  - [Step 6: Start and Verify Dynamic Mesh Convergence](#step-6-start-and-verify-dynamic-mesh-convergence)
- [6. Troubleshooting & Common Pitfalls](#6-troubleshooting--common-pitfalls)

---

## 1. Prerequisites & System Assumptions

### Supported Platforms

`yip` is built specifically for Linux kernel networking primitives (TUN/TAP, multi-queue sockets, vectorized I/O and io_uring; and an opt-in, experimental AF_XDP data path, #531):

- **Target OS**: Linux (glibc 2.31+ or musl 1.2+); FreeBSD 14+ and OpenBSD 7.6+ natively, with the portable data path (see [FreeBSD and OpenBSD](#freebsd-and-openbsd))
- **Architectures**:
  - `x86_64` (AMD64 / Intel 64) with AVX2 support recommended for hardware-accelerated Reed-Solomon FEC
  - `aarch64` (ARM64 / ARMv8-A+) with NEON vector instructions
  - `armv7` (ARM 32-bit with VFPv4/NEON)

### Privileges & Linux Capabilities

`yipd` creates virtual network interfaces (`/dev/net/tun`) and binds raw / low-numbered network ports. While running as `root` is supported, running unprivileged with bounded Linux capabilities is recommended for production security:

| Capability | Purpose |
| :--- | :--- |
| `CAP_NET_ADMIN` | Create, configure, and manipulate TUN/TAP devices and interface IP addresses |
| `CAP_NET_RAW` | Bind raw network sockets and construct low-overhead frames |
| `CAP_BPF` | Load and attach eBPF programs for socket steering and packet classification |
| `CAP_IPC_LOCK` | Lock memory pages (`mlock`) for io_uring buffers (and, once #531 lands, AF_XDP UMEM rings) |

> [!IMPORTANT]
> **Locked Memory Limit (`LimitMEMLOCK` / `ulimit -l`):**
> The io_uring datapath allocates non-swappable pinned memory buffers (as does the AF_XDP data path, `driver=xdp`: 16 MiB per RX queue, #531). Ensure your user environment or service unit sets locked memory to unlimited (`LimitMEMLOCK=infinity` in systemd or `ulimit -l unlimited` in shell profiles).

To assign capabilities to the binary directly on systems without init capability management:

```sh
sudo setcap 'cap_net_admin,cap_net_raw,cap_bpf,cap_ipc_lock+ep' /usr/local/bin/yipd
```

### Kernel Requirements Matrix

`yip` dynamically scales its socket transport depending on the host kernel version:

| Kernel Version | Datapath Driver | Capability / Feature Set |
| :--- | :--- | :--- |
| **Linux 5.15+** | Vectorized Sockets | Baseline datapath. Uses `recvmmsg(2)` and `sendmmsg(2)` with `UDP_SEGMENT` Generic Segmentation Offload (GSO). |
| **Linux 6.1+** *(Recommended)* | `io_uring` | Asynchronous completion rings for socket I/O. |
| *Planned (#531)* | `AF_XDP` (copy mode and zero-copy) | Not implemented yet: `driver=xdp` attaches no XDP program and runs on the kernel UDP socket. |

---

## 2. Installation Methods

### Distribution Packages

Every [release](https://github.com/femboyisp/yip/releases) carries packages for x86_64, aarch64 and armv7, built from the same static binaries as the tarballs and listed in its `SHA256SUMS`. They install `yipd`, `yip-ca`, `yip-rendezvous` and `yip-ctrl` to `/usr/bin`, the service files (systemd units, or OpenRC scripts on Alpine), an empty `/etc/yip/` and an example config at `/usr/share/yip/example.config`. Nothing is enabled or started: write `/etc/yip/yipd.conf` first. To run `yip-rendezvous`, first choose how nodes register by uncommenting one line in `/etc/default/yip-rendezvous` (`/etc/conf.d/yip-rendezvous` on Alpine): signed registrations with `--roots` and `--network-id` (recommended), or `--allow-unsigned`. Until you do, the service exits at once and says so. On OpenWrt the same choice is a commented `list arg` block in `/etc/config/yip-rendezvous`. To run the `yip-ctrl` coordination service, write an admin token of 16 characters or more to `/etc/yip-ctrl/admin-token`, owned `root:yip-ctrl` with mode `0440`, and enable `yip-ctrl`. It runs as the unprivileged `yip-ctrl` user the packages create, listens on `127.0.0.1:8080` with its database in `/var/lib/yip-ctrl` (owned by that user, `0700`), and takes further `serve` flags from `YIP_CTRL_ARGS` in `/etc/default/yip-ctrl` (`/etc/conf.d/yip-ctrl` on Alpine). Without the token it exits at once. Run the admin commands as the same user, so the database files stay its own: `sudo -u yip-ctrl yip-ctrl mesh create --db /var/lib/yip-ctrl/ctrl.db --name prod`. Installed from the tarball with `install.sh` as root (or through `sudo`/`doas`), the installer creates the `yip-ctrl` user (`useradd`, or BusyBox `adduser -S` on Alpine), `/etc/yip-ctrl` (`root:yip-ctrl`, `0750`) and `/var/lib/yip-ctrl` (`yip-ctrl`, `0700`) when it installs the services; otherwise it prints the commands to do so. If `yip-ctrl` once ran as root, files it left in `/var/lib/yip-ctrl` are root's. The systemd unit hands them back itself (`StateDirectory=`). The OpenRC and runit services and `install.sh` do not: they hand over a root-owned directory itself, but they refuse to start or finish while anything in it is not owned by `yip-ctrl`, and list the entries, with any unusual character in a name shown as `?`. The service user can write there, so a file it swapped for a hard link to `/etc/shadow` must never be chowned automatically, and the names it chose are never put into a command. Stop the service and any other `yip-ctrl` process and move away anything listed that you do not recognise. Then run the repair it prints, as root. The first command stops unless `fs.protected_hardlinks` is 1: otherwise the service user can hard-link a root file, and once root replaces that file (as `passwd` renames a new `/etc/shadow` into place) the planted link is the old file's only link and looks like a database. Without it, inspect each file by hand instead. The second command locks `yip-ctrl` out of the directory, so nothing can be swapped for a hard link under the third. The third hands over only root's single-link regular files named `ctrl.db`, `ctrl.db-*`, `ctrl.db.netmap-key` or `relay.key`:

```sh
[ "$(sysctl -n fs.protected_hardlinks 2>/dev/null)" = 1 ] || { echo "fs.protected_hardlinks is not 1; inspect each file by hand"; exit 1; }
chown -h root:root /var/lib/yip-ctrl && chmod 0700 /var/lib/yip-ctrl
find /var/lib/yip-ctrl -xdev -maxdepth 1 -type f -links 1 -user root \( -name ctrl.db -o -name 'ctrl.db-*' -o -name ctrl.db.netmap-key -o -name relay.key \) -exec chown yip-ctrl:yip-ctrl {} +
chown -h yip-ctrl:yip-ctrl /var/lib/yip-ctrl
```

Anything still listed afterwards (a hard link, say) is not `yip-ctrl`'s to have: remove it. A root-owned `lost+found`, as on a dedicated mount, is left alone. The runit service also checks for the admin token, as OpenRC does, and retries every 10 s while it is missing instead of every second.

The packages are not signed yet, so each package manager needs to be told to accept them. Check them against `SHA256SUMS` first.

| Distribution | Install |
| :--- | :--- |
| Debian, Ubuntu | `sudo apt install ./yip_<version>-1_amd64.deb` |
| Fedora, RHEL, openSUSE | `sudo dnf install --nogpgcheck ./yip-<version>-1.x86_64.rpm` |
| Alpine | `sudo apk add --allow-untrusted ./yip_<version>-r1_x86_64.apk` |
| Arch | the release's `PKGBUILD` (AUR package `yip-bin`): `makepkg -si` |

Then:

```sh
sudo cp /usr/share/yip/example.config /etc/yip/yipd.conf   # and edit it
sudo systemctl enable --now yipd                            # Alpine: rc-update add yipd && rc-service yipd start
```

### Nix and NixOS

The repository is a flake (x86_64-linux, aarch64-linux). It builds yip from source, BoringSSL included:

```sh
nix run github:femboyisp/yip -- --version
nix profile install github:femboyisp/yip
```

The package ships the systemd units with the `sysusers.d` and `tmpfiles.d` files for the `yip-ctrl` user and its directories. On NixOS they apply when the package is in `systemd.packages` with `systemd.sysusers.enable = true`; otherwise declare `users.users.yip-ctrl` (a system user in group `yip-ctrl`, home `/var/lib/yip-ctrl`) yourself.

On NixOS, the flake's module runs `yipd` (and optionally `yip-rendezvous`) with the same capabilities and sandboxing as the systemd units in `contrib/systemd/`:

```nix
{
  inputs.yip.url = "github:femboyisp/yip";

  outputs = { nixpkgs, yip, ... }: {
    nixosConfigurations.router = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        yip.nixosModules.default
        {
          services.yip.enable = true;
          # Holds the node's private key: keep it out of the Nix store.
          services.yip.configFile = "/etc/yip/yipd.conf";
          # services.yip.rendezvous.enable = true;
          # It must say how nodes register (the build fails otherwise):
          # services.yip.rendezvous.extraArgs = [ "--listen-udp" "0.0.0.0:443"
          #   "--roots" "/etc/yip/roots.pem" "--network-id" "<32 hex digits>" ];
        }
      ];
    };
  };
}
```

A node that renews its certificate online (`threshold_ca_server=`) saves each renewed certificate over its certificate file, so that file must be one `yipd` can write. Don't manage it with `environment.etc`: that makes `/etc/yip/node.cert` a symlink into the read-only Nix store. Every save then fails, the renewed certificate is kept only in memory, a restart loads the old one again, and `yipd cert status` shows the save error. Set `services.yip.certFile` instead; the module passes it to `yipd` as `--cert`, which overrides the config's `cert=` (and logs both paths at startup if the config sets one), and the module's state directory `/var/lib/yip` (`StateDirectory=yip`) is writable:

```nix
services.yip.certFile = "/var/lib/yip/node.cert";
```

Put the first certificate there once, for example `install -d -m 0700 /var/lib/yip` and then `yip-ca enroll --out /var/lib/yip/node.cert` (systemd creates the directory only when the unit first starts; see [examples/threshold-ca](../examples/threshold-ca/README.md)). The file must exist when `yipd` starts. With a coordination service (`control_url=`), `--cert` also wins over a certificate saved by enrolment, so the file must hold the node's certificate first. `certFile` defaults to `null`: no `--cert` is passed and the config's `cert=` is used as before.

Without the module (or with a `certFile` of `null`), do the same by hand: point `cert=` in your own config at a writable file such as `/var/lib/yip/node.cert`, or start `yipd` with `--cert <path>`.

### OpenWrt

Releases also carry OpenWrt packages, built in the OpenWrt SDK from the same static binaries: `.ipk` for OpenWrt 24.10 (opkg) and `.apk` for 25.12. There are two packages: `yip` (`yipd`, `yip-ca`, a procd init script and `/etc/config/yip`, depending on `kmod-tun`) and `yip-rendezvous`. `yip-ctrl` is not packaged for OpenWrt; run the coordination service on a server (it is in the release tarballs). Each is built for these package architectures:

| Package architecture | Example devices |
| :--- | :--- |
| `x86_64` | x86 routers, VMs |
| `aarch64_cortex-a53` | MediaTek Filogic (most Wi-Fi 6/7 routers) |
| `aarch64_cortex-a72` | Raspberry Pi 4 |
| `aarch64_generic` | other 64-bit ARM (`armsr`) |
| `arm_cortex-a7_neon-vfpv4` | Qualcomm IPQ40xx |
| `arm_cortex-a9_vfpv3-d16` | Marvell mvebu (Turris Omnia, WRT AC) |

`grep DISTRIB_ARCH /etc/openwrt_release` prints the router's architecture. MIPS routers are not covered.

```sh
# OpenWrt 24.10
opkg update && opkg install ./openwrt-yip_<version>-r1_<arch>.ipk
# OpenWrt 25.12 (unsigned, like the other packages: check SHA256SUMS first)
apk update && apk add --allow-untrusted ./openwrt-yip_<version>-r1_<arch>.apk

cp /etc/yip/example.config /etc/yip/yipd.conf   # and edit it
uci set yip.main.enabled=1 && uci commit yip
service yipd enable && service yipd start
```

`/etc/yip/` and `/etc/config/yip` are kept across sysupgrade. To route through the mesh, add the TUN device (`device=`, `yip0` by default) to a firewall zone, for example a `yip` zone forwarding to and from `lan`, and allow the `listen=` UDP port in from `wan`.

### Option A: Automated POSIX Installer

The official installer detects your architecture, verifies SHA-256 release checksums, places binaries in `/usr/local/bin`, seeds configuration examples in `/etc/yip/`, and registers init services for detected init managers ([install.sh](../install.sh)):

```sh
curl -fsSL https://raw.githubusercontent.com/femboyisp/yip/main/install.sh | sh
```

To run non-interactively or customize destination paths:

```sh
curl -fsSL https://raw.githubusercontent.com/femboyisp/yip/main/install.sh | \
  BINDIR=/usr/local/bin CONFDIR=/etc/yip INIT_SYSTEM=systemd sh
```

### Option B: Pre-Compiled Binaries via cargo-binstall

If you have Rust tools and [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall) installed:

```sh
cargo binstall yipd yip-ca yip-rendezvous yip-ctrl
```

### Option C: Building from Source

#### Build Prerequisites
- **Rust Toolchain**: Stable 1.85+ (`rustup update stable`)
- **C Compiler & Build Tools**: `gcc` or `clang`, `make`, `cmake` (required by BoringSSL bindings in the TLS mimicry engine), and `musl-tools` if targeting static musl binaries.

#### Clone and Compile

```sh
# 1. Clone repository
git clone https://github.com/femboyisp/yip.git
cd yip

# 2. Compile release binaries with all workspace members
cargo build --release --workspace

# 3. Install binaries to system path
sudo install -m 0755 target/release/yipd /usr/local/bin/yipd
sudo install -m 0755 target/release/yip-ca /usr/local/bin/yip-ca
sudo install -m 0755 target/release/yip-rendezvous /usr/local/bin/yip-rendezvous
sudo install -m 0755 target/release/yip-ctrl /usr/local/bin/yip-ctrl

# 4. Prepare configuration directory
sudo mkdir -p /etc/yip
sudo cp example.config /etc/yip/yipd.conf.example
```

> [!TIP]
> **Clever Fox Tip: Always Build in Release Mode**
> Always compile with `--release`. Unoptimized debug builds run the Galois field GF(256) Reed-Solomon matrix routines in software without SIMD autovectorization, resulting in substantially higher CPU latency.

### Option D: Container / Docker Deployment

For containerized environments, run `yipd` with network administration privileges and TUN device access:

```sh
docker run -d \
  --name yipd \
  --restart unless-stopped \
  --network host \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  --cap-add=BPF \
  --cap-add=IPC_LOCK \
  --device /dev/net/tun:/dev/net/tun \
  -v /etc/yip:/etc/yip:ro \
  ghcr.io/femboyisp/yip:latest
```

### Option E: Embedding as a Rust SDK / Library

To integrate `yip` directly into your Rust services or network daemons, add the facade crate:

```sh
cargo add yip-mesh --features full
```

Or cherry-pick specific components in your `Cargo.toml`:

```toml
[dependencies]
yip-mesh = { version = "0.1", default-features = false, features = ["crypto", "transport", "wire"] }
```

### Control Utility Symlink (`yipctl`)

The `yipd` binary contains built-in daemon management and telemetry client commands. When invoked as `yipctl`, it automatically switches into client control mode. Create a symlink to enable `yipctl`:

```sh
sudo ln -sf /usr/local/bin/yipd /usr/local/bin/yipctl
```

You can now use `yipctl status`, `yipctl peers`, and `yipctl top` directly from your shell.

---

## 3. Init Service Integration

Production service configurations for `systemd`, `OpenRC`, and `runit` are provided in the [`contrib/`](../contrib/) directory.

### systemd

The provided systemd service file ([contrib/systemd/yipd.service](../contrib/systemd/yipd.service)) enforces strict sandbox protections and ambient capabilities:

```ini
[Unit]
Description=yip high-performance obfuscated mesh VPN daemon
After=network.target network-online.target
Wants=network-online.target
Documentation=https://github.com/femboyisp/yip

[Service]
Type=simple
ExecStart=/usr/local/bin/yipd /etc/yip/yipd.conf
Restart=always
RestartSec=3s

# Privileges and capabilities
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_IPC_LOCK
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_IPC_LOCK
LimitMEMLOCK=infinity

# Device permissions
DeviceAllow=/dev/net/tun rw

# Sandboxing and filesystem protection
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
PrivateTmp=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelLogs=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictNamespaces=false

# Runtime and configuration directories
RuntimeDirectory=yipd
ConfigurationDirectory=yip

[Install]
WantedBy=multi-user.target
```

#### Activation
```sh
sudo cp contrib/systemd/yipd.service /etc/systemd/system/yipd.service
sudo systemctl daemon-reload
sudo systemctl enable yipd
```

### OpenRC

For Alpine Linux and Gentoo systems using OpenRC ([contrib/openrc/yipd](../contrib/openrc/yipd)):

```sh
#!/sbin/openrc-run
name="yipd"
description="yip high-performance obfuscated mesh VPN daemon"

command="/usr/local/bin/yipd"
command_args="${YIPD_CONF:-/etc/yip/yipd.conf}"
supervisor="supervise-daemon"
capabilities="^cap_net_admin,^cap_net_raw,^cap_bpf,^cap_ipc_lock"

rc_ulimit="-l unlimited"

depend() {
	need net
	after firewall
	use dns
}

start_pre() {
	checkpath -d -m 0755 /run/yipd
	if [ ! -f "${command_args}" ]; then
		eerror "Config file ${command_args} not found!"
		return 1
	fi
}
```

#### Activation
```sh
sudo cp contrib/openrc/yipd /etc/init.d/yipd
sudo chmod 0755 /etc/init.d/yipd
sudo rc-update add yipd default
```

### FreeBSD and OpenBSD

`yipd` runs natively on FreeBSD and OpenBSD (#415). Build it from source
(`cargo build --release --locked`; FreeBSD needs `pkg install cmake gmake llvm`,
OpenBSD `pkg_add rust cmake gmake llvm`, for BoringSSL) and install the
binary as `/usr/local/bin/yipd`.

What differs from Linux:

- **Device.** `tun(4)`, L3 only: `device_kind=tap` is refused. On FreeBSD any
  name works (`device=yip0` clones `/dev/tun` and renames the interface). A
  name other than `tunN` that already exists is refused, including a device
  made beforehand with `ifconfig tun create name yip0`: yipd creates it
  itself (`ifconfig yip0 destroy` removes a leftover one).
  OpenBSD cannot rename interfaces, so use a `tunN` name (`device=tun0`);
  only `/dev/tun0`–`tun3` exist by default (`cd /dev && sh MAKEDEV tun4` for
  more). yipd removes only an interface it created: a `tunN` that was there
  before it started stays. On FreeBSD an interface yipd created goes when
  it stops: with its last close where the kernel has `TUNSTRANSIENT`,
  otherwise yipd destroys it on SIGTERM or SIGINT (`service yipd stop`).
- **Listening on `[::]`.** On FreeBSD `listen=[::]:443` takes IPv4 too, as
  on Linux (yipd clears `IPV6_V6ONLY`). OpenBSD's IPv6 sockets are always
  IPv6-only, so there `[::]` takes IPv6 only: listen on `0.0.0.0` for IPv4.
- **Path MTU.** yipd sets DF on its UDP socket (`IP_DONTFRAG`,
  `IPV6_DONTFRAG`) so its path MTU probes are lost rather than fragmented,
  and clears it for the datagrams that must get through (handshakes).
  OpenBSD has no IPv4 DF option: on an IPv4 socket there path MTU discovery
  is off and the symbol size stays at the 1120-byte floor (logged at start).
- **Addresses and routes** are set with `ifconfig` and `route`. A tun
  interface is point-to-point, so `ipv4=10.77.0.1/24` becomes the host
  address plus a route for `10.77.0.0/24` over the device. yipd never
  replaces or removes a route that is not the tunnel's: it looks each prefix
  up first (`route -n get`), leaves another interface's route alone (and
  logs once that it did), changes or deletes only the tunnel's own next hop,
  and touches nothing when the lookup fails or cannot be read.
- **Socket buffers.** yipd asks for 4 MiB send and receive buffers and
  takes less when the kernel refuses, logging one warning with the size it
  got. A small receive buffer drops bursts under load (`netstat -s -p udp`:
  "dropped due to full socket buffers").
  - FreeBSD grants about 89% of `kern.ipc.maxsockbuf` (the rest is mbuf
    overhead), so the 2 MiB default gives about 1.8 MiB. For the full
    4 MiB set at least 4.5 MiB; 8 MiB leaves room:
    `sysctl kern.ipc.maxsockbuf=8388608`, and the same line in
    `/etc/sysctl.conf`.
  - OpenBSD's limit is a fixed 2 MiB (`SB_MAX`, no sysctl), which yipd
    takes without a warning. `net.inet.udp.recvspace` and `sendspace` are
    only the defaults for sockets that do not ask, so yipd does not need
    them raised.
  - On a busy FreeBSD host also raise `net.inet.ip.intr_queue_maxlen` (256
    by default): past it, packets queued for local delivery are dropped
    (`netstat -Q`).
- **Data path.** The portable `recvmmsg`/`sendmmsg` poll loop, on `kqueue`.
  A send to a peer the kernel cannot reach right now (`EHOSTDOWN`,
  `EHOSTUNREACH`, `ENETUNREACH`, `ENETDOWN`) loses that datagram only.
  io_uring, AF_XDP (`driver=xdp`), UDP GSO/GRO, TUN offload and
  `SO_REUSEPORT` steering are Linux-only and fall back cleanly; there is one
  worker shard (`shards` above 1 is refused: a tun device has one queue).
  netmap(4) is a possible later fast path on FreeBSD.
- **Control socket** at `/var/run/yipd/yip.sock`. Roles work as on Linux:
  FreeBSD reads the peer's groups from `LOCAL_PEERCRED`; OpenBSD counts a
  supplementary group only when the group database lists the user in it and
  the connecting process still holds it (see
  [the control socket roles](02-configuration.md)). Create the groups
  with `pw groupadd yip; pw groupadd yip-operators` (FreeBSD) or
  `groupadd yip; groupadd yip-operators` (OpenBSD).
- **Exit routes are refused.** An exit route is a `/0` (`0.0.0.0/0`,
  `::/0`) or either `/1` half of one, from static `allowed_ips` or from the
  controller (`control_allow_exit`); nothing else counts, so a `/2` or
  longer is installed as usual. Keeping yipd's own traffic out of an exit
  needs underlay pinning the BSD route backend does not have yet, so yipd
  installs none: it logs once, and `yipctl status` shows, for each one,
  "exit is NOT active; traffic leaves by the normal route, outside the
  tunnel." The rest of the config still works.
- **Suspend.** OpenBSD's monotonic clock already counts suspended time, so
  the key ratchet needs no correction there. FreeBSD has no clock that
  separates suspended time, so yipd cannot see a suspend that its monotonic
  clock misses: after one longer than the ratchet grace, the first packets
  fail to open, and the desync detection rekeys the session (a pause of a
  few seconds, not an outage). yipd does not guess at suspends from the
  wall clock.

Service scripts:

```sh
# FreeBSD: contrib/freebsd/rc.d/yipd
install -m 0555 contrib/freebsd/rc.d/yipd /usr/local/etc/rc.d/yipd
sysrc yipd_enable=YES                 # config: /usr/local/etc/yip/yipd.conf
service yipd start

# OpenBSD: contrib/openbsd/rc.d/yipd
install -m 0555 contrib/openbsd/rc.d/yipd /etc/rc.d/yipd
rcctl enable yipd                     # config: /etc/yip/yipd.conf
rcctl start yipd
```

CI builds and tests both in VMs and runs a two-node tunnel smoke test
(`scripts/bsd-smoke.sh`).

### runit

For Void Linux or runit containers ([contrib/runit/yipd/run](../contrib/runit/yipd/run)):

```sh
#!/bin/sh
exec 2>&1

ulimit -l unlimited 2>/dev/null || true

mkdir -p /run/yipd
chmod 0755 /run/yipd

CONF="${YIPD_CONF:-/etc/yip/yipd.conf}"

exec /usr/local/bin/yipd "$CONF"
```

#### Activation
```sh
sudo mkdir -p /etc/sv/yipd
sudo cp contrib/runit/yipd/run /etc/sv/yipd/run
sudo chmod 0755 /etc/sv/yipd/run
sudo ln -s /etc/sv/yipd /var/service/
```

---

## 4. End-to-End First Tunnel Tutorial

This walkthrough sets up a direct, point-to-point encrypted tunnel between two distinct servers across the public internet.

### Topology Overview

```
+-----------------------------------+              +-----------------------------------+
|              HOST A               |              |              HOST B               |
| Public IP:  198.51.100.1          |              | Public IP:  203.0.113.2           |
| Overlay IP: fd00:1::1/64          | <==========> | Overlay IP: fd00:1::2/64          |
| Tunnel Dev: yip0 (L3 TUN)         |  Encrypted   | Tunnel Dev: yip0 (L3 TUN)         |
| Listen:     0.0.0.0:443           |     UDP      | Listen:     0.0.0.0:443           |
+-----------------------------------+              +-----------------------------------+
```

### Step 1: Generate Node Keypairs

`yip` uses Noise IKpsk2 with 25519 static keys (32-byte / 64 hex characters). Generate a fresh keypair on **both** Host A and Host B using `yipd --genkey` (or `yipctl genkey`):

#### On Host A:
```sh
yipd --genkey
```
*Example Output (with `pq_public` truncated for readability):*
```text
private=e81d76326087b220d3f237ef39aa4d91361ff55b7661005a7657d23d8c117d4a
public=7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a
pq_public=<2368-hex-char-mlkem768-encapsulation-key>
```

#### On Host B:
```sh
yipd --genkey
```
*Example Output (with `pq_public` truncated for readability):*
```text
private=50b522bb0b57e7eb133e9b11b5275ea011cf8c3f4e24eb37452d192131b0e01c
public=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
pq_public=<2368-hex-char-mlkem768-encapsulation-key>
```

> [!CAUTION]
> Never share or commit `private` keys. Store them in files readable only by `root` (mode `0600`).

---

### Step 2: Derive Mesh IPv6 Addresses

`yip` features self-certifying IPv6 addresses: a node's overlay address is derived directly from its public key (`0xfd || BLAKE3-KDF("yip-v2-overlay-ipv6-addr", pubkey)[..15]`). You can derive this address via `--addr`:

#### On Host A:
```sh
yipd --addr 7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a
# Output: fd88:e289:fa2e:4c29:8669:468a:7a3f:93bb
```

#### On Host B:
```sh
yipd --addr 9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
# Output: fd30:5fd1:5032:4e65:f368:54d7:4a23:c339
```

You can choose either standard custom ULA prefixes (such as `fd00:1::1/64`) or these self-certifying key addresses for your overlay. For this tutorial, we will assign `fd00:1::1/64` to Host A and `fd00:1::2/64` to Host B.

> [!TIP]
> **Clever Fox Tip: Self-Certifying Addressing**
> Because your overlay IPv6 is cryptographically bound to your public key, peers can verify your identity without consulting a centralized directory or authority. If an incoming packet doesn't match its cryptographic origin, yip quietly drops it in its tracks.

---

### Step 3: Configure Host A

Create the configuration file at `/etc/yip/yipd.conf` on **Host A**:

```ini
# /etc/yip/yipd.conf on Host A (198.51.100.1)

# Local identity
local_private=e81d76326087b220d3f237ef39aa4d91361ff55b7661005a7657d23d8c117d4a
local_public=7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a

# Post-quantum KEM parameter set: "mlkem768" (default), "mlkem1024", or "mlkem512"
kem=mlkem768

# Socket binding & network device
listen=0.0.0.0:443
device=yip0
device_kind=tun

# Local control socket
control_socket=/run/yipd/yipd.sock

# Remote peer: Host B
[peer]
public_key=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
pq_public_key=<pq_public-hex-from-Host-B-yipd-genkey>
endpoint=203.0.113.2:443
```

Secure the permissions:
```sh
sudo chmod 0600 /etc/yip/yipd.conf
```

---

### Step 4: Configure Host B

Create the matching configuration file at `/etc/yip/yipd.conf` on **Host B**:

```ini
# /etc/yip/yipd.conf on Host B (203.0.113.2)

# Local identity
local_private=50b522bb0b57e7eb133e9b11b5275ea011cf8c3f4e24eb37452d192131b0e01c
local_public=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21

# Post-quantum KEM parameter set: "mlkem768" (default), "mlkem1024", or "mlkem512"
kem=mlkem768

# Socket binding & network device
listen=0.0.0.0:443
device=yip0
device_kind=tun

# Local control socket
control_socket=/run/yipd/yipd.sock

# Remote peer: Host A
[peer]
public_key=7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a
pq_public_key=<pq_public-hex-from-Host-A-yipd-genkey>
endpoint=198.51.100.1:443
```

Secure the permissions:
```sh
sudo chmod 0600 /etc/yip/yipd.conf
```

---

### Step 5: Start the Daemon

#### Using systemd:
```sh
# On Host A and Host B
sudo systemctl restart yipd
sudo systemctl status yipd
```

#### Running in foreground (for testing/diagnostics):
```sh
sudo yipd /etc/yip/yipd.conf
```

Once started, `yipd` creates the virtual network interface `yip0`.

---

### Step 6: Configure Network Interfaces & Addressing

Assign the overlay IPv6 addresses and bring up the `yip0` interfaces:

#### On Host A:
```sh
sudo ip -6 addr add fd00:1::1/64 dev yip0
sudo ip link set yip0 up
```

#### On Host B:
```sh
sudo ip -6 addr add fd00:1::2/64 dev yip0
sudo ip link set yip0 up
```

*(Optional: If IPv4 overlay is preferred, you may assign `10.7.0.1/24` on Host A and `10.7.0.2/24` on Host B).*

---

### Step 7: Verify Connectivity & Telemetry

#### 1. Check Daemon State
Query the local daemon status via `yipctl status`:

```sh
sudo yipctl status
```
*Output:*
```text
Daemon Status: RUNNING
Interface:     yip0 (tun)
Listen:        0.0.0.0:443
Active Peers:  1
Worker Shards: 1
```

#### 2. Inspect Connected Peers & FEC Telemetry
Inspect handshake status, session counters, and Reed-Solomon recovery metrics:

```sh
sudo yipctl peers
```
*Output:*
```text
PEER: 9b49ffeb4566b53a...
  Endpoint:       203.0.113.2:443 (Direct)
  Handshake:      Completed (authenticated via PQNoise_IKpsk2)
  Rekey:          In 114s (epoch 1)
  Tx Packets:     42 (6.2 KiB)
  Rx Packets:     38 (5.8 KiB)
  FEC Data/Par:   (8, 2)
  Recovered Pkts: 0
```

#### 3. Test Overlay Connectivity
Ping Host B from Host A over the encrypted tunnel:

```sh
ping6 -c 4 fd00:1::2
```
*Output:*
```text
PING fd00:1::2(fd00:1::2) 56 data bytes
64 bytes from fd00:1::2: icmp_seq=1 ttl=64 time=14.2 ms
64 bytes from fd00:1::2: icmp_seq=2 ttl=64 time=13.9 ms
64 bytes from fd00:1::2: icmp_seq=3 ttl=64 time=14.1 ms
64 bytes from fd00:1::2: icmp_seq=4 ttl=64 time=14.0 ms

--- fd00:1::2 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3004ms
rtt min/avg/max/mdev = 13.914/14.052/14.218/0.112 ms
```

#### 4. Real-time ANSI Telemetry Dashboard
Launch the interactive live terminal dashboard to observe throughput and real-time FEC packet recovery:

```sh
sudo yipctl top
```

---

## 5. Zero-Trust Mesh with yip-ca

In the point-to-point setup in Section 4, each node required an explicit `[peer]` block defining the remote public key and endpoint. While simple for two nodes, configuring and distributing static peer blocks across dozens or hundreds of nodes becomes an operational headache.

**Mesh mode solves this with zero-trust cryptographic admission.** Instead of maintaining static peer lists, nodes dynamically discover authorized members and establish point-to-point tunnels on demand. `yip` provides two CA models:
- **Model A: Offline Single-Key Root CA**: For air-gapped root-of-trust deployments where certificates and root sets are minted manually.
- **Model B: Decentralized Threshold CA (*t*-of-*n* FROST)**: For online, automated environments where signing authority is distributed across a quorum of independent signer daemons, with 1-RTT enrollment and automated background renewal in `yipd`.

```mermaid
flowchart TD
    subgraph Quorum ["Certificate Authority Options"]
        OfflineCA["Model A: Offline Single CA<br/>Air-gapped Master Key"]
        ThresholdCA["Model B: t-of-n Threshold CA<br/>RFC 9591 FROST Quorum"]
    end

    NodeA["Node A<br/>Holds node.cert"]
    NodeB["Node B<br/>Holds node.cert"]
    Roots["network.roots<br/>Lists Bootstrap Seed Nodes"]

    OfflineCA -.->|"Issue Cert / Sign Roots"| NodeA & NodeB & Roots
    ThresholdCA -.->|"Online 1-RTT Enroll / Renew"| NodeA & NodeB

    NodeA -- "Boot & Load roots" --> Roots
    NodeB -- "Boot & Load roots" --> Roots

    NodeA <-->|"Authenticated Gossip<br/>(TAI64N Timestamped)"| NodeB
    NodeA <===>|"Dynamic Encrypted Tunnel<br/>(PQNoise-IK + RS-FEC)"| NodeB
```

---

### Model A: Offline Root CA Workflow

#### Step 1: Initialize the Offline Root CA

Run `yip-ca genkey` on a secure management machine (or offline workstation) to generate the root CA keypair:

```sh
yip-ca genkey > /etc/yip/ca.key
```

*Example Output:*
```text
ca_private=2b4a919864d4a8e2eefb4081cb96e95c1d70e8f3956960cfdfca00ec063bc97a
ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
```

> [!CAUTION]
> The `ca_private` key never needs to live on any running mesh node. Keep it securely stored on an administrative machine or encrypted backup volume. Only the `ca_public` key is placed on mesh nodes.

### Step 2: Generate Node Keys

Each mesh node requires two cryptographic keypairs:
1. **Noise Identity Keypair** (X25519) for tunnel encryption:
   ```sh
   yipd --genkey > /etc/yip/node.key
   ```
2. **Gossip Record Signing Keypair** (Ed25519) for authenticated membership announcements:
   ```sh
   yip-ca genkey > /etc/yip/member-sign.key
   ```

Extract the public keys for registration:
```sh
NODE_PUB=$(grep '^public=' /etc/yip/node.key | cut -d= -f2)
SIGN_PUB=$(grep '^ca_public=' /etc/yip/member-sign.key | cut -d= -f2)
```

### Step 3: Issue Member Certificates

Using the offline CA, issue a signed membership certificate for the node. Define a unique 16-byte (32 hex characters) `network_id` for your private mesh (e.g. `f11a8e0df8fa6352eeb62192de7ece47`):

```sh
yip-ca sign-cert \
  --member "$NODE_PUB" \
  --member-sign "$SIGN_PUB" \
  --network f11a8e0df8fa6352eeb62192de7ece47 \
  --days 365 \
  --ca-private 2b4a919864d4a8e2eefb4081cb96e95c1d70e8f3956960cfdfca00ec063bc97a > /etc/yip/node.cert
```

If you want automatic IPv4 mesh addressing in addition to the default cryptographic `fd00::/8` IPv6 overlay, pass `--ipv4-pool 10.42.0.0/24` (or `--node-ipv4 10.42.0.1/24` and `--advertise-routes 192.168.10.0/24`) to `yip-ca sign-cert`. `yipd` automatically configures the cert's IPv4 address onto `yip0` and enforces per-peer IPv4 routing and ingress RPF.

Place the generated `/etc/yip/node.cert` on the member node with permissions `0644`.

### Step 4: Create and Sign the Bootstrap Root Set

Mesh nodes need at least one stable bootstrap peer to join the gossip network. Create a seed file (e.g. `roots.in`) listing, for each seed node, its public key, reachable endpoint, and ML-KEM public key (the `public=` and `pq_public=` lines `yipd --genkey` printed for it):

```text
# Format: <node_public_key_hex> <ip:port> [<pq_public_hex>]
bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb 198.51.100.1:443 <pq_public hex of the seed>
```

Give every seed its `pq_public` key: a member's first handshake to a seed is post-quantum and needs that key, and the seed's certificate only reaches the member over that first tunnel. Without the third column the member cannot reach the seed unless its config also has a `[peer]` for it with `pq_public_key`. A root set carrying keys needs yip 0.3.0 or later on every node.

Sign the root set with `yip-ca sign-roots`:

```sh
yip-ca sign-roots \
  --roots roots.in \
  --version 1 \
  --ca-private 2b4a919864d4a8e2eefb4081cb96e95c1d70e8f3956960cfdfca00ec063bc97a > /etc/yip/network.roots
```

Distribute `/etc/yip/network.roots` to all member nodes.

---

### Model B: Decentralized Threshold CA Workflow (FROST Ed25519)

In this model, no single machine holds the root private key. Instead, authority is partitioned across a *t*-of-*n* quorum of signer daemons.

#### Step 1: Generate Threshold Key Packages

Generate a 2-of-3 threshold quorum:
```sh
mkdir -p /etc/yip/ca-shares
yip-ca dealer-gen --threshold 2 --signers 3 --out-dir /etc/yip/ca-shares
```
*Output:*
- `pubkey_package.json`: Contains the group verifying key (`threshold_ca_public`). Distribute this to the coordinator and signers.
- `signer_1.json`, `signer_2.json`, `signer_3.json`: Private `KeyPackage` shares. Distribute exactly one file to each respective signer host (`chmod 0600`).

#### Step 2: Start Coordinator and Signer Daemons

On the coordinator host (e.g. `198.51.100.10:4443`):
```sh
yip-ca serve \
  --role coordinator \
  --bind 0.0.0.0:4443 \
  --threshold 2 \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000
```

`--admin-pubkey` is the public half of the administrator key that signs
bootstrap tokens (`ca_public=` from `yip-ca genkey`). Without it the CA renews
certificates but refuses every first enrolment. Give the coordinator and every
signer the same `--admin-pubkey` and `--max-ttl`: each signer checks every
request on its own.

On each of the three signer hosts (initiates an outbound persistent connection with preprocessed nonces):
```sh
yip-ca serve \
  --role signer \
  --coordinator 198.51.100.10:4443 \
  --key /etc/yip/ca-shares/signer_1.json \
  --pubkey /etc/yip/ca-shares/pubkey_package.json \
  --admin-pubkey "$ADMIN_PUB" \
  --max-ttl 2592000
```

#### Step 3: Enroll Member Node Online (1-RTT)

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

Then, on the node, request its certificate with the printed `token=` value:
```sh
yip-ca enroll \
  --server 198.51.100.10:4443 \
  --client-key "$SIGN_PRIV" \
  --member "$NODE_PUB" \
  --network f11a8e0df8fa6352eeb62192de7ece47 \
  --token "$TOKEN" \
  --out /etc/yip/node.cert
```
`--client-key` is the node's certificate signing key (`ca_private=` from the
node's own `yip-ca genkey`). The certificate carries exactly the token's
address. Renewal needs no token: `yipd` (or `yip-ca enroll --renew
/etc/yip/node.cert`) presents the current, still-valid certificate, and the CA
issues one with the same keys, address and routes (for at most the CA's
`--max-ttl`). Only certificates the online CA issued renew online, and it
never grants advertised routes: a certificate with routes comes from
`yip-ca sign-cert` and is renewed the same way, offline.

Upgrading an online CA from 0.2.x: upgrade the nodes first, then the
coordinator and all signers together, and re-key if untrusted hosts could
reach the coordinator. The steps are in
[`examples/threshold-ca/README.md`](../examples/threshold-ca/README.md#7-upgrading-an-online-ca-from-02x).

---

### Step 5: Configure Mesh Node

Create `/etc/yip/yipd.conf` on the member node. Note the complete absence of any `[peer]` blocks:

```ini
# /etc/yip/yipd.conf (Mesh Member Node)
local_private=50b522bb0b57e7eb133e9b11b5275ea011cf8c3f4e24eb37452d192131b0e01c
local_public=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
listen=0.0.0.0:443
device=yip0
device_kind=tun

# Post-quantum KEM parameter set: "mlkem768" (default), "mlkem1024", or "mlkem512"
kem=mlkem768

# Zero-Trust Mesh Directives (All 5 Required)
ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert=/etc/yip/node.cert
roots=/etc/yip/network.roots
member_sign_private=c22239d00522843313aa03a662e8f0cb6abb7889f8f103510ebb5dee0e924857
network_id=f11a8e0df8fa6352eeb62192de7ece47

# Optional: Threshold CA coordinator for automated 70% TTL background rotation
# threshold_ca_server=198.51.100.10:4443

# Optional: a rendezvous server and relay. Members behind NAT learn and
# publish their public address from their peers without one (list at least
# two seeds in the root set); a symmetric NAT still needs it.
rendezvous=198.51.100.5:443
```

### Step 6: Start and Verify Dynamic Mesh Convergence

Start the daemon:
```sh
sudo systemctl restart yipd
```

Check the log to confirm certificate and root set verification:
```sh
journalctl -u yipd -e --no-pager | grep membership
```
*Expected log:*
```text
membership: loaded node certificate for member 9b49ffeb4566b53a...
membership: loaded root set version 1 with 1 anchor(s)
membership: gossip session established with seed root
```

Query `yipctl peers` to observe peers joining the network via gossip:
```sh
sudo yipctl peers
```

When you send traffic to any member's self-certifying IPv6 address (e.g. `ping6 <peer-mesh-ip>`), `yipd` resolves the destination through its internal directory and establishes the tunnel automatically.

If running with `threshold_ca_server`, check certificate renewal status or trigger immediate rotation via the control socket:
```sh
sudo yipd cert status
sudo yipd cert renew
```

---

## 6. Troubleshooting & Common Pitfalls

### `Operation not permitted` / `TUNSETIFF` failure
- **Cause**: Lack of `CAP_NET_ADMIN` capability or running without sufficient permissions.
- **Remedy**: Run with `sudo` or grant `cap_net_admin,cap_net_raw+ep` to `/usr/local/bin/yipd`. Ensure `/dev/net/tun` exists and is accessible.

### `Failed to allocate UMEM / io_uring ring: Cannot allocate memory`
- **Cause**: Locked memory resource limit is too low (`RLIMIT_MEMLOCK`).
- **Remedy**: Set `LimitMEMLOCK=infinity` in the systemd service or execute `ulimit -l unlimited` prior to starting `yipd`.

### Handshake Timeout / No Packets Exchanged
- **Firewall Filtering**: Ensure UDP port `443` (or your configured `listen` port) is open in host firewalls (`ufw allow 443/udp` or `nftables` / `iptables`).
- **Endpoint Mismatch**: Verify that `endpoint` on Host A points to Host B's public reachable IP and vice versa.
- **Key Mismatch**: Double-check that Host A's `[peer] public_key` matches Host B's `local_public`.

### DPI Port Blocking & Protocol Mimicry
`yipd` natively uses port `443` as its default listen port to blend directly into HTTPS/QUIC web traffic and bypass restrictive middleboxes or firewalls that block standard VPN ports (such as `51820` or `1194`). If network firewalls perform stateful deep packet inspection beyond port filtering, enable the built-in TLS/QUIC mimicry transports documented in [02-configuration.md](02-configuration.md#anti-dpi-obfuscation--traffic-defense-obfuscation).

---

## Next Steps

- Explore [02-configuration.md](02-configuration.md) to enable **multi-core CPU sharding**, **anti-DPI TLS/REALITY mimicry**, and **DAITA traffic padding**.
- Learn about NAT-traversal, STUN hole-punching, and relay fallback in [02-configuration.md](02-configuration.md#rendezvous-relays--mesh-discovery-rendezvous).
- Review performance tuning and automated benchmarking scripts in [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md).
