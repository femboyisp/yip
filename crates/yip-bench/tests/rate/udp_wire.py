"""Measure pre-loss forward bytes in the wire namespace during UDP trials."""

import sys
import time
from pathlib import Path


def measure(counter, commands, output, clock=time.monotonic_ns):
    # Stay in the wire namespace for all reads. Starting a new interpreter
    # after the senders exit would charge its startup time to the transfer.
    samples = []
    for phase in ("setup", "start", "stop", "finish"):
        if commands.readline().strip() != phase:
            raise ValueError(f"expected wire marker {phase}")
        before = clock()
        total = int(counter.read_text(encoding="ascii"))
        timestamp = (before + clock()) // 2
        if total < 0 or (samples and total < samples[-1][1]):
            raise ValueError("invalid or reset wire counter")
        samples.append((timestamp, total))
        if phase != "finish":
            print(phase, file=output, flush=True)

    (_, setup), (start, first), (stop, last), (_, finish) = samples
    elapsed = stop - start
    if elapsed <= 0:
        raise ValueError("invalid wire interval")
    active = last - first
    mbps = active * 8000 / elapsed
    print("finish", f"{mbps:.2f}", active, elapsed, first - setup, finish - last,
          file=output, flush=True)


if __name__ == "__main__":
    counter = Path("/sys/class/net") / sys.argv[1] / "statistics/rx_bytes"
    try:
        measure(counter, sys.stdin, sys.stdout)
    except (OSError, ValueError) as error:
        sys.exit(f"invalid UDP wire measurement: {error}")
