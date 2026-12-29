#!/usr/bin/env python3
"""
reduce_high_rtt.py — Aggregate multi-run `run-iperf-compare.sh` JSONL/JSON outputs
at 100/200/300 ms RTT (issue #381).

Computes median goodput and run-to-run spread (min..max) per (rtt_ms, loss_pct, contender),
writes CSV + Markdown summary + deterministic OLED-theme SVG graph, and optionally flags
regressions against a baseline CSV from `main`.
"""

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

CONTENDER_COLORS = {
    "yip": "#ff6600",
    "wireguard": "#38bdf8",
    "wg": "#38bdf8",
    "wireguard-go": "#06b6d4",
    "wggo": "#06b6d4",
    "amneziawg": "#14b8a6",
    "awg": "#14b8a6",
    "tailscale": "#6366f1",
    "netbird": "#ec4899",
    "nebula": "#a855f7",
    "zerotier": "#eab308",
    "n2n": "#84cc16",
    "openziti": "#10b981",
    "openvpn": "#ef4444",
    "ovpn": "#ef4444",
    "netmaker": "#f97316",
}


def parse_float(val):
    if val is None or val == "" or str(val).upper() == "N/A":
        return None
    try:
        return float(val)
    except ValueError:
        return None


def load_runs(inputs):
    """Load JSON files produced by `run-iperf-compare.sh` (each tagged with rtt_ms)."""
    # key: (rtt_ms, loss_pct, contender) -> dict of lists
    grouped = defaultdict(lambda: {"tcp": [], "udp": [], "rtt": []})
    for spec in inputs:
        # Format: "<rtt_ms>:<path>"
        if ":" not in spec:
            raise ValueError(f"Expected <rtt_ms>:<json_path>, got: {spec}")
        rtt_str, path_str = spec.split(":", 1)
        rtt_ms = int(rtt_str)
        raw = Path(path_str).read_text(encoding="utf-8").strip()
        if not raw:
            continue
        # Support either JSON array, object with "records"/"results", or JSONL.
        records = []
        try:
            doc = json.loads(raw)
            if isinstance(doc, list):
                records = doc
            elif isinstance(doc, dict):
                records = doc.get("records") or doc.get("results") or []
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if line:
                    records.append(json.loads(line))

        for rec in records:
            # Focus on IPv4 records if ip_version is present (avoid double-counting v4+v6).
            if str(rec.get("ip_version", "4")) not in ("4", "ipv4"):
                continue
            contender = str(rec.get("contender", "")).strip()
            loss_pct = int(float(rec.get("loss_rate", 0)))
            if not contender:
                continue
            tcp = parse_float(rec.get("tcp_mbps"))
            udp = parse_float(rec.get("udp_mbps"))
            rtt = parse_float(rec.get("rtt_ms"))
            bucket = grouped[(rtt_ms, loss_pct, contender)]
            if tcp is not None:
                bucket["tcp"].append(tcp)
            if udp is not None:
                bucket["udp"].append(udp)
            if rtt is not None:
                bucket["rtt"].append(rtt)
    return grouped


def summarize(grouped):
    rows = []
    for (rtt_ms, loss_pct, contender), vals in sorted(
        grouped.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] != "yip", kv[0][2])
    ):
        tcps = sorted(vals["tcp"])
        udps = sorted(vals["udp"])
        rtts = sorted(vals["rtt"])
        if not tcps:
            continue
        med_tcp = statistics.median(tcps)
        min_tcp = tcps[0]
        max_tcp = tcps[-1]
        med_rtt = statistics.median(rtts) if rtts else float(rtt_ms)
        rows.append(
            {
                "rtt_ms": rtt_ms,
                "loss_pct": loss_pct,
                "contender": contender,
                "runs": len(tcps),
                "median_tcp_mbps": round(med_tcp, 2),
                "min_tcp_mbps": round(min_tcp, 2),
                "max_tcp_mbps": round(max_tcp, 2),
                "spread_tcp_mbps": round(max_tcp - min_tcp, 2),
                "median_udp_mbps": round(statistics.median(udps), 2) if udps else None,
                "median_rtt_ms": round(med_rtt, 2),
            }
        )
    return rows


def write_csv(rows, out_path):
    fieldnames = [
        "rtt_ms",
        "loss_pct",
        "contender",
        "runs",
        "median_tcp_mbps",
        "min_tcp_mbps",
        "max_tcp_mbps",
        "spread_tcp_mbps",
        "median_udp_mbps",
        "median_rtt_ms",
    ]
    with Path(out_path).open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in rows:
            if row["median_udp_mbps"] is None:
                row = {**row, "median_udp_mbps": "N/A"}
            w.writerow(row)


def format_markdown(rows, cc):
    lines = [
        f"### High-RTT Contender Loss Matrix (CC: `{cc}`)",
        "",
        "| RTT (ms) | Loss (%) | Contender | Runs | Median TCP (Mbps) | Spread min–max (Mbps) | Median UDP (Mbps) | Median RTT (ms) |",
        "|---:|---:|---|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        name = f"**{r['contender']}**" if r["contender"] == "yip" else r["contender"]
        med = f"**{r['median_tcp_mbps']:.1f}**" if r["contender"] == "yip" else f"{r['median_tcp_mbps']:.1f}"
        udp = r["median_udp_mbps"]
        udp_text = "N/A" if udp is None else f"{udp:.1f}"
        lines.append(
            f"| {r['rtt_ms']} | {r['loss_pct']}% | {name} | {r['runs']} | {med} | "
            f"{r['min_tcp_mbps']:.1f}–{r['max_tcp_mbps']:.1f} | {udp_text} | {r['median_rtt_ms']:.1f} |"
        )
    return "\n".join(lines) + "\n"


def render_svg(rows, out_path, title):
    """Render a deterministic OLED dark-theme grouped bar SVG of median TCP goodput."""
    width, height = 960, 420
    margin_l, margin_r, margin_t, margin_b = 70, 30, 55, 75
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    cells = sorted({(r["rtt_ms"], r["loss_pct"]) for r in rows})
    contenders = sorted({r["contender"] for r in rows}, key=lambda c: (c != "yip", c))
    lookup = {(r["rtt_ms"], r["loss_pct"], r["contender"]): r["median_tcp_mbps"] for r in rows}
    max_val = max((r["median_tcp_mbps"] for r in rows), default=1.0)
    max_val = max(max_val, 1.0)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        f'<rect width="{width}" height="{height}" fill="#000000"/>',
        f'<text x="{margin_l}" y="32" fill="#ededed" font-family="Inter, sans-serif" font-size="16" font-weight="600">{title}</text>',
    ]

    # Grid lines
    for step in range(5):
        frac = step / 4.0
        y = margin_t + plot_h * (1.0 - frac)
        val = max_val * frac
        parts.append(
            f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" stroke="#1f1f1f" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{margin_l - 8}" y="{y + 4:.1f}" fill="#a3a3a3" font-family="monospace" font-size="11" text-anchor="end">{val:.0f}</text>'
        )

    if cells and contenders:
        group_w = plot_w / len(cells)
        bar_w = max(4.0, (group_w * 0.78) / len(contenders))
        for ci, (rtt_ms, loss_pct) in enumerate(cells):
            gx = margin_l + ci * group_w + group_w * 0.11
            for ki, c in enumerate(contenders):
                v = lookup.get((rtt_ms, loss_pct, c), 0.0)
                bh = (v / max_val) * plot_h
                bx = gx + ki * bar_w
                by = margin_t + plot_h - bh
                color = CONTENDER_COLORS.get(c, "#737373")
                parts.append(
                    f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w - 1:.1f}" height="{bh:.1f}" fill="{color}"/>'
                )
            lx = margin_l + ci * group_w + group_w / 2.0
            parts.append(
                f'<text x="{lx:.1f}" y="{height - margin_b + 18}" fill="#ededed" font-family="monospace" font-size="11" text-anchor="middle">{rtt_ms}ms / {loss_pct}%</text>'
            )

    # Legend
    lx = margin_l
    ly = height - 22
    for c in contenders[:10]:
        color = CONTENDER_COLORS.get(c, "#737373")
        parts.append(f'<rect x="{lx}" y="{ly - 9}" width="10" height="10" fill="{color}"/>')
        parts.append(
            f'<text x="{lx + 14}" y="{ly}" fill="#a3a3a3" font-family="monospace" font-size="10">{c}</text>'
        )
        lx += 18 + len(c) * 7 + 12

    parts.append("</svg>\n")
    Path(out_path).write_text("\n".join(parts), encoding="utf-8")


def check_regressions(rows, baseline_csv, max_drop_pct):
    baseline = {}
    with Path(baseline_csv).open("r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["contender"] == "yip":
                baseline[(int(r["rtt_ms"]), int(r["loss_pct"]))] = float(r["median_tcp_mbps"])

    failures = []
    for r in rows:
        if r["contender"] != "yip":
            continue
        key = (r["rtt_ms"], r["loss_pct"])
        if key not in baseline or baseline[key] <= 0:
            continue
        base_val = baseline[key]
        drop_pct = ((base_val - r["median_tcp_mbps"]) / base_val) * 100.0
        if drop_pct > max_drop_pct:
            failures.append(
                f"REGRESSION rtt={r['rtt_ms']}ms loss={r['loss_pct']}%: "
                f"yip median {r['median_tcp_mbps']:.1f} Mbps vs baseline {base_val:.1f} Mbps "
                f"(-{drop_pct:.1f}% > {max_drop_pct:.1f}% limit)"
            )
    return failures


def main():
    ap = argparse.ArgumentParser(description="Aggregate high-RTT contender runs (#381)")
    ap.add_argument("--input", action="append", required=True, help="<rtt_ms>:<json_path>")
    ap.add_argument("--cc", default="cubic", help="TCP congestion control label")
    ap.add_argument("--csv", required=True, help="Output CSV path")
    ap.add_argument("--md", required=True, help="Output Markdown summary path")
    ap.add_argument("--svg", help="Optional output SVG graph path")
    ap.add_argument("--baseline-csv", help="Optional main-branch baseline CSV for regression check")
    ap.add_argument("--max-drop-pct", type=float, default=20.0, help="Max allowed regression %%")
    args = ap.parse_args()

    grouped = load_runs(args.input)
    rows = summarize(grouped)
    write_csv(rows, args.csv)
    md = format_markdown(rows, args.cc)
    Path(args.md).write_text(md, encoding="utf-8")
    print(md)

    if args.svg:
        render_svg(rows, args.svg, f"yip vs Contenders — High-RTT Loss Matrix ({args.cc})")

    if args.baseline_csv and Path(args.baseline_csv).exists():
        failures = check_regressions(rows, args.baseline_csv, args.max_drop_pct)
        if failures:
            for msg in failures:
                print(f"[fail] {msg}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
