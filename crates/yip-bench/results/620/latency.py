#!/usr/bin/env python3
"""Compare first-contact latency for two yipd executables on isolated Linux TUNs."""

import argparse
import contextlib
import csv
import hashlib
import heapq
import os
from pathlib import Path
import random
import select
import socket
import subprocess
import sys
import time

PEERS = ("a", "b")
DAEMON = ("127.0.0.1", 51820)
FORWARDER = ("127.0.0.2", 51820)
DELAY = 0.005
TIMEOUT = 8.0
INIT, RESP, DATA, FRAG, STEERED = 0, 1, 2, 5, 9


def isolated(inner):
    # PID 1 exiting destroys mounts, keys, daemons and network namespaces.
    if not inner:
        os.execvp(
            "unshare",
            [
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--propagation",
                "private",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                sys.executable,
                "-B",
                *sys.argv,
                "--inner",
            ],
        )
    if os.getpid() != 1 or os.geteuid() != 0 or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected a new user and network namespace")
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    os.umask(0o077)
    os.environ.update(TMPDIR="/run", HOME="/run", YIP_UDP_GSO="off")
    for name in PEERS:
        subprocess.run(["ip", "netns", "add", name], check=True)
        subprocess.run(["ip", "-n", name, "link", "set", "lo", "up"], check=True)
        subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                name,
                "sysctl",
                "-qw",
                "net.ipv6.conf.default.disable_ipv6=1",
            ],
            check=True,
        )


def udp(name, endpoint, stack):
    # Each socket stays in the namespace in which it was created.
    with open("/proc/self/ns/net", "rb") as here, open("/run/netns/" + name, "rb") as there:
        os.setns(there.fileno(), os.CLONE_NEWNET)
        try:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(endpoint)
            return sock
        finally:
            os.setns(here.fileno(), os.CLONE_NEWNET)


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def key(binary):
    lines = subprocess.check_output([binary, "--genkey"], text=True).splitlines()
    return dict(line.split("=", 1) for line in lines)


def start(binary, stack):
    keys = [key(binary), key(binary)]
    procs = []
    for i, name in enumerate(PEERS):
        local, remote = keys[i], keys[1 - i]
        config = Path("/run", name + ".conf")
        config.write_text(
            f"local_private={local['private']}\nlocal_public={local['public']}\n"
            f"local_pq_seed={local['local_pq_seed']}\npeer_public={remote['public']}\n"
            f"pq_public_key={remote['pq_public']}\nlisten={DAEMON[0]}:{DAEMON[1]}\n"
            f"peer_endpoint={FORWARDER[0]}:{FORWARDER[1]}\ndevice=yip0\nshards=1\n"
        )
        log = stack.enter_context(open(f"/run/{name}.log", "w"))
        proc = subprocess.Popen(
            ["ip", "netns", "exec", name, binary, config], stdout=log, stderr=log
        )
        stack.callback(stop, proc)
        procs.append(proc)
    for i, (name, proc) in enumerate(zip(PEERS, procs), 1):
        ip = ["ip", "-n", name]
        deadline = time.monotonic() + 5
        while subprocess.run([*ip, "link", "show", "yip0"], capture_output=True).returncode:
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"{name} did not create its TUN")
            time.sleep(0.01)
        subprocess.run([*ip, "addr", "add", f"10.23.0.{i}/24", "dev", "yip0"], check=True)
        subprocess.run([*ip, "link", "set", "yip0", "up"], check=True)
    time.sleep(0.05)
    if any(proc.poll() is not None for proc in procs):
        raise RuntimeError("daemon exited before the trial")


def trial(binary, seed, loss):
    # Receive complete datagrams on each private loopback. Both builds get
    # the same random draws by packet ordinal and direction, not byte count.
    # After a lost reply the responder may already send control traffic.
    # Keep that traffic from shifting the next handshake loss decision.
    handshake = [random.Random(f"{seed}:{d}") for d in ("ab", "ba")]
    other = [random.Random(f"{seed}:other:{d}") for d in ("ab", "ba")]
    with contextlib.ExitStack() as stack:
        wire = [udp(name, FORWARDER, stack) for name in PEERS]
        start(binary, stack)
        tx, rx = [udp(name, (f"10.23.0.{i}", 0), stack) for i, name in enumerate(PEERS, 1)]
        if select.select(wire, [], [], 0)[0]:
            raise RuntimeError("tunnel was not idle at trial start")
        payload = os.urandom(32)
        queue = []
        init_trace = []
        init_parts = init_drops = init_bytes = 0
        replies = reply_drops = reply_bytes = sent = dropped = 0
        first_init = first_data = delivered = None
        t0 = time.monotonic()
        tx.sendto(payload, rx.getsockname())
        deadline = t0 + TIMEOUT
        next_probe = deadline
        while (now := time.monotonic()) < deadline:
            while queue and queue[0][0] <= now:
                _, _, direction, packet = heapq.heappop(queue)
                wire[1 - direction].sendto(packet, DAEMON)
            if now >= next_probe:
                tx.sendto(payload, rx.getsockname())
                next_probe = now + 0.05
            wake = min(deadline, next_probe, queue[0][0] if queue else deadline)
            ready, _, _ = select.select([*wire, rx], [], [], max(0, wake - time.monotonic()))
            if rx in ready:
                delivered = time.monotonic()
                if rx.recvfrom(65535) != (payload, tx.getsockname()) or first_data is None:
                    raise RuntimeError("unexpected inner datagram")
                break
            for sock in ready:
                packet, sender = sock.recvfrom(65535)
                if not packet or sender != DAEMON:
                    raise RuntimeError("unexpected outer datagram")
                now = time.monotonic()
                direction = wire.index(sock)
                kind = packet[0]
                if kind == FRAG and len(packet) < 12:
                    raise RuntimeError("short handshake fragment")
                rng = handshake if kind in (INIT, RESP, FRAG) else other
                drop = rng[direction].random() < loss / 100
                sent += 1
                dropped += drop
                if kind == INIT or packet[:2] == bytes([FRAG, INIT]):
                    if direction != 0:
                        raise RuntimeError("unexpected reverse Init")
                    first_init = first_init or now
                    part = 0 if kind == INIT else packet[6]
                    if part == 0:
                        init_trace.append("")
                    if not init_trace or len(init_trace[-1]) != part:
                        raise RuntimeError("unexpected fragment order on sending socket")
                    init_trace[-1] += "x" if drop else "."
                    init_parts += 1
                    init_bytes += len(packet)
                    init_drops += drop
                elif kind == RESP or packet[:2] == bytes([FRAG, RESP]):
                    if direction != 1:
                        raise RuntimeError("unexpected reverse reply")
                    replies += 1
                    reply_bytes += len(packet)
                    reply_drops += drop
                elif direction == 0 and kind in (DATA, STEERED) and first_data is None:
                    first_data = now
                    # The first inner packet can itself be lost. Don't fill
                    # the pending TUN queue while the handshake is in flight.
                    next_probe = now + 0.05
                if not drop:
                    heapq.heappush(queue, (now + DELAY, sent, direction, packet))

        def ms(t):
            return "NA" if t is None else f"{1000*(t-t0):.3f}"

        return [
            seed,
            loss,
            len(init_trace),
            init_parts,
            init_drops,
            init_bytes,
            replies,
            reply_drops,
            reply_bytes,
            sent,
            dropped,
            ms(first_init),
            ms(first_data),
            ms(delivered),
            "/".join(init_trace),
        ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--pairs", type=int, default=32)
    parser.add_argument("--seed", type=int, default=62001)
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.pairs <= 0:
        parser.error("--pairs must be positive")
    arms = [
        (name, binary.resolve(strict=True))
        for name, binary in [("baseline", args.baseline), ("candidate", args.candidate)]
    ]
    isolated(args.inner)
    for name, binary in arms:
        print(name, hashlib.sha256(binary.read_bytes()).hexdigest(), file=sys.stderr)
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(
        "build seed loss_pct attempts init_parts init_drops init_bytes reply_parts reply_drops reply_bytes "
        "datagrams dropped first_init_ms first_data_ms delivered_ms init_trace".split()
    )
    ok = True
    for i in range(args.pairs):
        for loss in (0, 5, 10):
            for name, binary in (arms if i % 2 == 0 else reversed(arms)):
                row = trial(binary, args.seed + i, loss)
                writer.writerow([name, *row])
                sys.stdout.flush()
                if row[-2] == "NA" or not row[2] or not row[6]:
                    ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
