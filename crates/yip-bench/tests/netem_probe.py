#!/usr/bin/env python3
"""netem_probe.py — measure what a netem qdisc really does to a packet stream.

  netem_probe.py send <ip> <port> <n> <pps>
  netem_probe.py recv <ip> <port> <n> <idle_s>
  netem_probe.py loop <n> <pps>       both ends on 127.0.0.1 (netem on lo)

recv prints
  received=<k> of <n> lost_pct=<l> reordered_pct=<r> duplicates=<d>
lost_pct: % of the n sequence numbers that never arrived.
reordered_pct: % of the arrived packets that arrived before a packet with a
lower sequence number that also arrived (each such packet was overtaken, or
overtook; this is the share netem's `reorder` and jitter produce).
duplicates: extra copies of sequence numbers already received.
Each packet carries a CRC-32 of its sequence number: a packet netem's
`corrupt` changed is dropped here (loopback does not check UDP checksums),
and counts as lost.
"""
import socket, sys, threading, time, zlib


def send(ip, port, n, pps):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    pad = b"\x00" * 56
    interval, t = 1.0 / pps, time.perf_counter()
    for i in range(n):
        seq = i.to_bytes(4, "big")
        s.sendto(seq + zlib.crc32(seq).to_bytes(4, "big") + pad, (ip, port))
        t += interval
        d = t - time.perf_counter()
        if d > 0:
            time.sleep(d)


def reordered(order):
    """Packets in `order` (arrival order of distinct seqs) that arrived before
    some lower seq in `order`: arrival index below the count of lower seqs."""
    rank = {seq: i for i, seq in enumerate(sorted(order))}
    tree = [0] * (len(order) + 1)
    count = 0
    for seq in order:
        # lower seqs already arrived, by a Fenwick tree over ranks
        r, before = rank[seq], 0
        i = r
        while i > 0:
            before += tree[i]
            i -= i & -i
        if before < r:
            count += 1
        i = r + 1
        while i <= len(order):
            tree[i] += 1
            i += i & -i
    return count


def report(order, dups, n):
    k = len(order)
    lost = 100.0 * (n - k) / n if n else 0.0
    reo = 100.0 * reordered(order) / k if k else 0.0
    return f"received={k} of {n} lost_pct={lost:.3f} reordered_pct={reo:.3f} duplicates={dups}"


def recv(sock, n, idle, ready=None):
    sock.settimeout(idle)
    seen, order, dups = set(), [], 0
    if ready:
        ready.set()
    while True:
        try:
            data, _ = sock.recvfrom(2048)
        except socket.timeout:
            break
        if len(data) < 8 or zlib.crc32(data[:4]) != int.from_bytes(data[4:8], "big") or any(data[8:]):
            continue
        seq = int.from_bytes(data[:4], "big")
        if seq in seen:
            dups += 1
            continue
        seen.add(seq)
        order.append(seq)
    return report(order, dups, n)


def bound(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind((ip, port))
    return s


def main(argv):
    mode = argv[1]
    if mode == "send":
        send(argv[2], int(argv[3]), int(argv[4]), float(argv[5]))
    elif mode == "recv":
        print(recv(bound(argv[2], int(argv[3])), int(argv[4]), float(argv[5])))
    elif mode == "loop":
        n, pps = int(argv[2]), float(argv[3])
        sock = bound("127.0.0.1", 0)
        out, ready = {}, threading.Event()
        t = threading.Thread(target=lambda: out.update(r=recv(sock, n, 1.0, ready)))
        t.start()
        ready.wait()
        send("127.0.0.1", sock.getsockname()[1], n, pps)
        t.join()
        print(out["r"])
    elif mode == "selftest":
        assert reordered([0, 1, 2, 3]) == 0
        assert reordered([1, 0, 2, 3]) == 1          # 1 overtook 0
        assert reordered([3, 0, 1, 2]) == 1          # 3 overtook all three
        assert reordered([0, 2, 4, 1, 3]) == 2       # 2 and 4 arrived early
        assert report([0, 2, 1], 1, 4) == "received=3 of 4 lost_pct=25.000 reordered_pct=33.333 duplicates=1"
        print("netem_probe selftest: ok")
    else:
        sys.exit(f"unknown mode {mode}")


if __name__ == "__main__":
    main(sys.argv)
