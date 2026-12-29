#!/usr/bin/env python3
"""Check peer-side grants and live updates on a private three-namespace LAN.

Usage: python3 bin/yipd/tests/run-netns-policy.py PATH_TO_YIPD PATH_TO_YIP_CTRL
Needs iproute2, curl, TUN and permission to create network namespaces.
"""
import http.client
import json
import os
from pathlib import Path
import queue
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

PORTS = (40501, 40502)
BUDGET_NS = 250_000_000


def probe(dst):
    """One copy per namespace. Send both flows and timestamp each delivery."""
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in PORTS]
    for sock, port in zip(sockets, PORTS):
        sock.bind(("0.0.0.0", port))
    while True:
        for sock, port in zip(sockets, PORTS):
            sock.sendto(str(time.monotonic_ns()).encode(), (dst, port))
        deadline = time.monotonic() + 0.005
        while time.monotonic() < deadline:
            ready, _, _ = select.select(sockets, [], [], max(0, deadline - time.monotonic()))
            for sock in ready:
                stamp, address = sock.recvfrom(128)
                if address[0] == dst:
                    print(time.monotonic_ns(), sock.getsockname()[1], int(stamp), flush=True)


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def wait_for(check, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if value := check():
                return value
        except (subprocess.CalledProcessError, OSError):
            pass
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for controller or peer startup")


def install(mesh, token_file, payload):
    # Timestamp the actual request in the controller namespace. Creating a
    # subprocess and switching namespaces are setup, outside the HTTP path.
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
    headers = {"Authorization": "Bearer " + Path(token_file).read_text(),
               "Content-Type": "application/json"}
    connection.connect()
    start = time.monotonic_ns()
    connection.request("PUT", f"/v1/admin/meshes/{mesh}/policy", body=payload, headers=headers)
    response = connection.getresponse()
    body = response.read()
    end = time.monotonic_ns()
    if response.status != 200:
        raise RuntimeError(f"HTTP {response.status}: {body!r}")
    print(json.dumps([start, end - start, json.loads(body)["revision"]]))


def exercise(yipd, ctrl, tmp, ns, children, created):
    a, b, controller = ns
    for name in ns:
        run("ip", "netns", "add", name)
        created.append(name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    root = ["ip", "-n", controller]
    run(*root, "link", "add", "lan", "type", "bridge")
    run(*root, "addr", "add", "192.0.2.254/24", "dev", "lan")
    run(*root, "link", "set", "lan", "up")
    for i, name in enumerate((a, b), 1):
        iface = f"peer{i}"
        run(*root, "link", "add", iface, "type", "veth", "peer", "name", "wan", "netns", name)
        run(*root, "link", "set", iface, "master", "lan")
        run(*root, "link", "set", iface, "up")
        run("ip", "-n", name, "addr", "add", f"192.0.2.{i}/24", "dev", "wan")
        run("ip", "-n", name, "link", "set", "wan", "up")

    def spawn(name, *args, pipe=False):
        with (tmp / f"{name}.log").open("a") as log:
            process = subprocess.Popen(["ip", "netns", "exec", name, *args],
                                       stdout=subprocess.PIPE if pipe else log, stderr=log, text=True)
        children.append(process)
        return process

    db = tmp / "controller.db"
    token = secrets.token_hex(24)
    token_file = tmp / "token"
    token_file.write_text(token)
    token_file.chmod(0o600)
    mesh = json.loads(run(ctrl, "mesh", "create", "--db", db, "--name", "test",
                          "--ipv4-cidr", "10.42.0.0/16"))["mesh_id"]
    ticket = json.loads(run(ctrl, "ticket", "create", "--db", db, "--mesh", mesh,
                            "--max-uses", "2"))["ticket"]
    spawn(controller, ctrl, "serve", "--db", db, "--listen", "0.0.0.0:8080",
          "--admin-token-file", token_file)

    def api(path, *args):
        return json.loads(run("ip", "netns", "exec", controller, "curl", "-sf", "--noproxy", "*",
                              "--max-time", "3", "-H", f"Authorization: Bearer {token}", *args,
                              f"http://127.0.0.1:8080/v1/admin/meshes/{mesh}/{path}"))

    wait_for(lambda: api("nodes") == [], 15)
    keys = {}
    for name in (a, b):
        fields = dict(line.split("=", 1) for line in run(yipd, "--genkey").splitlines() if "=" in line)
        keys[name] = fields["public"]
        conf = tmp / f"{name}.conf"
        pq = f"local_pq_seed={fields['local_pq_seed']}\n" if "local_pq_seed" in fields else ""
        conf.write_text(f"local_private={fields['private']}\nlocal_public={fields['public']}\n{pq}"
                        "device=yip0\nlisten=0.0.0.0:443\nmetrics_listen=127.0.0.1:9184\n"
                        "control_url=http://192.0.2.254:8080\ncontrol_insecure=true\n"
                        f"control_ticket={ticket}\ncontrol_state={tmp}/{name}.state\n"
                        f"control_socket={tmp}/{name}.sock\n")
        conf.chmod(0o600)
        spawn(name, yipd, conf)
    wait_for(lambda: len(api("nodes")) == 2, 25)
    nodes = {node["public_key"]: node for node in api("nodes")}

    def address(name):
        return nodes[keys[name]]["ipv4"].split("/")[0]

    def drops(name):
        metrics = run("ip", "netns", "exec", name, "curl", "--noproxy", "*", "-sf",
                      "--max-time", "3", "http://127.0.0.1:9184/metrics")
        return next(int(line.split()[1]) for line in metrics.splitlines()
                    if line.startswith("yip_ingress_denied_total "))

    wait_for(lambda: run("ip", "netns", "exec", a, "ping", "-c1", "-W1", address(b)), 35)
    deliveries = queue.Queue()

    def monitor(name, stream):
        for line in stream:
            deliveries.put((name, *map(int, line.split())))

    for name, other in ((a, b), (b, a)):
        process = spawn(name, sys.executable, __file__, "probe", address(other), pipe=True)
        threading.Thread(target=monitor, args=(name, process.stdout), daemon=True).start()

    # Confirm both flows reach both TUN devices before changing policy.
    ready = set()
    end = time.monotonic() + 10
    while len(ready) < 4 and time.monotonic() < end:
        name, _, port, _ = deliveries.get(timeout=2)
        ready.add((name, port))
    if len(ready) != 4:
        raise RuntimeError("initial unrestricted flows did not all arrive")

    for index, allowed in enumerate((40501, 40502, 40501, 40502)):
        before = {name: drops(name) for name in (a, b)}
        policy = {
            "identities": {node["node_id"]: {"groups": ["team"], "tags": ["service"]}
                           for node in nodes.values()},
            "grants": [{"src": ["group:team"], "dst": ["tag:service"], "ip": [f"udp:{allowed}"]}],
        }
        start, http_ns, revision = json.loads(run("ip", "netns", "exec", controller, sys.executable,
                                                  __file__, "install", mesh, token_file, json.dumps(policy)))
        first = {}
        steady = {a: 0, b: 0}
        deadline = start + BUDGET_NS
        while time.monotonic_ns() < deadline + BUDGET_NS:
            try:
                name, received, port, sent = deliveries.get(timeout=0.05)
            except queue.Empty:
                continue
            if sent < start:
                continue
            if port == allowed:
                first.setdefault(name, received - start)
                if sent >= deadline:
                    steady[name] += 1
            elif sent >= deadline:
                raise RuntimeError(f"revision {revision}: {name} accepted blocked port {port}, "
                                   f"sent at {sent - start} ns, HTTP {http_ns} ns")
        for name in (a, b):
            delta = drops(name) - before[name]
            if delta < 1 or steady[name] < 1:
                raise RuntimeError(f"{name}: missing receiving drops or allowed deliveries")
            # The first update narrows two working flows. Subsequent
            # updates enable a previously blocked flow on both receivers.
            if index and first[name] > BUDGET_NS:
                raise RuntimeError(f"{name}: propagation took {first[name]} ns")
            print(f"revision={revision} peer={name} udp={allowed} received={steady[name]} "
                  f"receiver_drops={delta} http_ns={http_ns} first_ns={first[name] if index else 'initial'}")
    print("PASS receiving grants and live updates")


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "install":
        return install(*sys.argv[2:])
    if len(sys.argv) == 3 and sys.argv[1] == "probe":
        return probe(sys.argv[2])
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    if os.geteuid() or not all(shutil.which(t) for t in ("ip", "ping", "curl")):
        sys.exit("requires root in a private namespace, iproute2, ping and curl")
    with tempfile.TemporaryDirectory(prefix="yip-policy-") as directory:
        tmp = Path(directory)
        ns = [f"yip374-{os.getpid()}-{suffix}" for suffix in "abc"]
        children, created = [], []
        try:
            exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), tmp, ns, children, created)
        except Exception:
            for log in sorted(tmp.glob("*.log")):
                print(log.name, *log.read_text().splitlines()[-10:], sep="\n", file=sys.stderr)
            raise
        finally:
            for process in children:
                process.kill()
                process.wait()
            for name in created:
                subprocess.run(["ip", "netns", "del", name], check=False)


if __name__ == "__main__":
    main()
