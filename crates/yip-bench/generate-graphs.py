#!/usr/bin/env python3
"""
generate-graphs.py

Deterministic SVG benchmark charts for yip, drawn only from measured data:

  assets/bench-clean-matrix.svg       clean-path TCP throughput, every tunnel measured
  assets/bench-throughput-loss.svg    TCP goodput vs injected loss       (WAN run)
  assets/bench-fec-recovery.svg       effective loss vs injected loss    (WAN run)
  assets/bench-latency-jitter.svg     p99 RTT vs injected loss           (WAN run)
  assets/bench-multicore-scaling.svg  throughput vs worker shards        (scale run)

Sources:
  crates/yip-bench/wan/results/history.csv   written by wan/collect.sh
  crates/yip-bench/results/scale.csv         written by wan/run-scale-bench.sh

A tunnel appears in a chart only if the source has a row for it. No value is
filled in, interpolated or copied from elsewhere: a missing measurement is left
out, and a chart with no data says so. Every chart footer names the run (date,
hosts, yip commit) its numbers come from.

Standard library only. Output is byte-for-byte deterministic for a given input.
"""

import argparse
import csv
import math
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

FONT_SANS = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
FONT_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

# yip-www OLED palette
COLOR_BG = "#000000"
COLOR_SURFACE = "#060606"
COLOR_SURFACE_ELEVATED = "#0a0a0a"
COLOR_BORDER = "#1f1f1f"
COLOR_BORDER_SUBTLE = "#141414"
COLOR_GRID = "#141414"
COLOR_GRID_SUBTLE = "#0a0a0a"
COLOR_TEXT_MAIN = "#ededed"
COLOR_TEXT_MUTED = "#a3a3a3"
COLOR_TEXT_DIM = "#737373"
COLOR_YIP = "#ff6600"
COLOR_YIP_HOVER = "#ff7b1a"

# One fixed style per tunnel name, so a tunnel looks the same in every chart.
# (label, color, dasharray, stroke width)
TUNNEL_STYLE = {
    "yip":          ("yip", COLOR_YIP, "", 3.5),
    "yip-sharded":  ("yip (4 shards)", "#ffb070", "6,2", 3.0),
    "yip-obf":      ("yip (obfuscated)", "#ff8c42", "2,2", 2.4),
    "yip-quic":     ("yip (QUIC transport)", "#ffa366", "8,3", 2.4),
    "yip-uring":    ("yip (io_uring)", "#e65c00", "4,2", 2.4),
    "yip-xdp":      ("yip (AF_XDP, generic)", "#cc5200", "1,2", 2.4),
    "wireguard":    ("WireGuard (kernel)", "#38bdf8", "", 2.2),
    "wireguard-go": ("wireguard-go", "#06b6d4", "3,2", 1.8),
    "amneziawg":    ("AmneziaWG", "#14b8a6", "4,2", 1.8),
    "tailscale":    ("Tailscale", "#6366f1", "6,3", 1.8),
    "netbird":      ("NetBird", "#ec4899", "5,2", 1.8),
    "nebula":       ("Nebula", "#a855f7", "5,3", 1.8),
    "zerotier":     ("ZeroTier", "#eab308", "4,3", 1.8),
    "n2n":          ("n2n", "#84cc16", "3,3", 1.8),
    "openziti":     ("OpenZiti", "#10b981", "6,2", 1.8),
    "netmaker":     ("Netmaker", "#f472b6", "2,3", 1.8),
    "openvpn":      ("OpenVPN", "#ef4444", "2,2", 1.8),
    "baseline":     ("No tunnel (baseline)", "#737373", "4,4", 1.5),
}
# Drawing order: background series first, yip last (on top).
TUNNEL_ORDER = [
    "baseline", "openvpn", "netmaker", "n2n", "zerotier", "nebula", "openziti",
    "wireguard-go", "amneziawg", "netbird", "tailscale", "wireguard",
    "yip-xdp", "yip-uring", "yip-quic", "yip-obf", "yip-sharded", "yip",
]

IO_STYLE = {
    "recvmmsg": ("yip epoll + recvmmsg/GSO", "#38bdf8", "", 2.4),
    "io_uring": ("yip io_uring", "#00ff88", "5,3", 2.4),
    "af_xdp":   ("yip AF_XDP", COLOR_YIP, "", 3.2),
    "pipeline": ("yip threaded pipeline (x = workers)", "#f472b6", "5,3", 2.4),
    # All-core references, measured once (shards=0) and drawn flat.
    "wireguard": ("WireGuard (kernel, all cores)", "#38bdf8", "2,4", 1.6),
    "baseline":  ("No tunnel (all cores)", "#737373", "4,4", 1.5),
}

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_WAN_HISTORY = BENCH_DIR / "wan" / "results" / "history.csv"
DEFAULT_SCALE = BENCH_DIR / "results" / "scale.csv"


class SvgCanvas:
    def __init__(self, width: int = 880, height: int = 500):
        self.width = width
        self.height = height
        self.elements = []

    def rect(self, x: float, y: float, w: float, h: float, rx: float = 0.0,
             fill: str = "none", stroke: str = "none", stroke_width: float = 1.0,
             opacity: float = 1.0, extra_attrs: str = ""):
        attrs = [
            f'x="{x:.2f}"', f'y="{y:.2f}"',
            f'width="{w:.2f}"', f'height="{h:.2f}"',
            f'fill="{fill}"'
        ]
        if rx > 0:
            attrs.append(f'rx="{rx:.2f}"')
        if stroke != "none":
            attrs.extend([f'stroke="{stroke}"', f'stroke-width="{stroke_width:.2f}"'])
        if opacity < 1.0:
            attrs.append(f'opacity="{opacity:.2f}"')
        if extra_attrs:
            attrs.append(extra_attrs)
        self.elements.append(f'<rect {" ".join(attrs)}/>')

    def line(self, x1: float, y1: float, x2: float, y2: float,
             stroke: str, stroke_width: float = 1.0, stroke_dasharray: str = ""):
        attrs = [
            f'x1="{x1:.2f}"', f'y1="{y1:.2f}"',
            f'x2="{x2:.2f}"', f'y2="{y2:.2f}"',
            f'stroke="{stroke}"', f'stroke-width="{stroke_width:.2f}"'
        ]
        if stroke_dasharray:
            attrs.append(f'stroke-dasharray="{stroke_dasharray}"')
        self.elements.append(f'<line {" ".join(attrs)}/>')

    def text(self, x: float, y: float, content: str, fill: str = COLOR_TEXT_MAIN,
             font_size: int = 12, font_family: str = FONT_SANS,
             font_weight: str = "normal", text_anchor: str = "start",
             extra_attrs: str = ""):
        escaped = (
            content.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&apos;")
        )
        attrs = [
            f'x="{x:.2f}"', f'y="{y:.2f}"',
            f'fill="{fill}"',
            f'font-size="{font_size}"',
            f'font-family="{font_family}"',
            f'font-weight="{font_weight}"',
            f'text-anchor="{text_anchor}"'
        ]
        if extra_attrs:
            attrs.append(extra_attrs)
        self.elements.append(f'<text {" ".join(attrs)}>{escaped}</text>')

    def circle(self, cx: float, cy: float, r: float,
               fill: str, stroke: str = "none", stroke_width: float = 1.0):
        attrs = [
            f'cx="{cx:.2f}"', f'cy="{cy:.2f}"',
            f'r="{r:.2f}"',
            f'fill="{fill}"'
        ]
        if stroke != "none":
            attrs.extend([f'stroke="{stroke}"', f'stroke-width="{stroke_width:.2f}"'])
        self.elements.append(f'<circle {" ".join(attrs)}/>')

    def polyline(self, points: list[tuple[float, float]],
                 stroke: str, stroke_width: float = 2.0,
                 stroke_dasharray: str = ""):
        pts_str = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
        attrs = [
            f'points="{pts_str}"',
            'fill="none"',
            f'stroke="{stroke}"',
            f'stroke-width="{stroke_width:.2f}"',
            'stroke-linecap="round"',
            'stroke-linejoin="round"'
        ]
        if stroke_dasharray:
            attrs.append(f'stroke-dasharray="{stroke_dasharray}"')
        self.elements.append(f'<polyline {" ".join(attrs)}/>')

    def polygon(self, points: list[tuple[float, float]],
                 fill: str, opacity: float = 1.0):
        pts_str = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
        attrs = [
            f'points="{pts_str}"',
            f'fill="{fill}"',
            'stroke="none"'
        ]
        if opacity < 1.0:
            attrs.append(f'opacity="{opacity:.2f}"')
        self.elements.append(f'<polygon {" ".join(attrs)}/>')

    def badge(self, x: float | None = None, y: float = 0.0, text: str = "",
              right: float | None = None, bg_fill: str = COLOR_SURFACE_ELEVATED,
              border_color: str = COLOR_BORDER, text_color: str = COLOR_TEXT_MAIN,
              font_size: int = 11, font_weight: str = "bold",
              padding_x: float = 8.0, height: float = 22.0):
        char_w = 6.4 if font_weight == "bold" else 5.8
        w = len(text) * char_w + padding_x * 2.0
        if right is not None:
            actual_x = right - w
        elif x is not None:
            actual_x = x
        else:
            actual_x = 0.0

        self.rect(actual_x, y, w, height, rx=5.0, fill=bg_fill,
                  stroke=border_color, stroke_width=1.0)
        self.text(actual_x + w / 2.0, y + height * 0.70, text, fill=text_color,
                  font_size=font_size, font_family=FONT_SANS,
                  font_weight=font_weight, text_anchor="middle")
        return w

    def note_footer(self, x: float, y: float, text: str):
        bw = self.badge(x=x, y=y - 12.0, text="METHODOLOGY",
                        bg_fill=COLOR_SURFACE_ELEVATED, border_color=COLOR_BORDER,
                        text_color=COLOR_TEXT_MUTED, font_size=9, font_weight="bold",
                        padding_x=6.0, height=16.0)
        self.text(x + bw + 8.0, y, text,
                  fill=COLOR_TEXT_DIM, font_size=10.5, font_family=FONT_SANS)

    def render(self) -> str:
        lines = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {self.height}" width="100%" height="100%">',
            '  <defs>',
            '    <style>',
            '      text { text-rendering: geometricPrecision; }',
            '    </style>',
            '  </defs>',
            f'  <rect width="100%" height="100%" rx="10" fill="{COLOR_BG}" stroke="{COLOR_BORDER}" stroke-width="1.5"/>',
        ]
        for elem in self.elements:
            lines.append(f'  {elem}')
        lines.append('</svg>\n')
        return "\n".join(lines)



# ── data ────────────────────────────────────────────────────────────────────

def _num(v):
    """A measured number, or None for an empty / NA / unparsable cell."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def load_wan_run(path: Path):
    """The latest WAN run in history.csv: the trailing block of rows that share
    the last row's commit and host pair. Returns None if there is no data."""
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        return None
    key = (rows[-1]["commit"], rows[-1]["host_pair"])
    run = []
    for r in reversed(rows):
        if (r["commit"], r["host_pair"]) != key:
            break
        run.append(r)
    run.reverse()
    return {
        "rows": run,
        "commit": key[0],
        "hosts": key[1],
        "date": min(r["ts"] for r in run)[:10],
    }


def wan_loss_series(run, profile: str):
    """{tunnel: {loss_pct: value}} for one loss-sweep profile."""
    out = {}
    if run is None:
        return out
    for r in run["rows"]:
        if r["profile"] != profile or not r["param"].startswith("injected="):
            continue
        try:
            pct = int(r["param"][len("injected="):].removesuffix("pct"))
        except ValueError:
            continue
        v = _num(r["value"])
        if v is not None:
            out.setdefault(r["tunnel"], {})[pct] = v
    return out


def wan_value(run, tunnel: str, profile: str, param: str):
    if run is None:
        return None
    for r in run["rows"]:
        if r["tunnel"] == tunnel and r["profile"] == profile and r["param"] == param:
            return _num(r["value"])
    return None


def load_scale_run(path: Path):
    """The latest multi-core run in scale.csv (same rule as load_wan_run).
    Returns {"series": {io: {shards: gbit_s}}, ...} or None."""
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        return None
    key = (rows[-1]["commit"], rows[-1]["host_pair"], rows[-1]["instance_type"])
    run = []
    for r in reversed(rows):
        if (r["commit"], r["host_pair"], r["instance_type"]) != key:
            break
        run.append(r)
    series = {}
    for r in run:
        if r["metric"] != "gbit_s":
            continue
        v = _num(r["value"])
        if v is not None:
            series.setdefault(r["io"], {})[int(r["shards"])] = v
    if not series:
        return None
    return {
        "series": series,
        "commit": key[0],
        "hosts": key[1],
        "instance": key[2],
        "streams": sorted({r["streams"] for r in run}),
        "date": min(r["ts"] for r in run)[:10],
    }


def provenance(run, source: str) -> str:
    return f"Measured {run['date']} \u00b7 {run['hosts']} \u00b7 yip {run['commit']} \u00b7 {source}"


# ── layout helpers ──────────────────────────────────────────────────────────

WIDTH = 920
PLOT_LEFT = 80.0
PLOT_RIGHT = 890.0


def _fmt(v: float) -> str:
    if v >= 100:
        return f"{v:.0f}"
    if v >= 10:
        return f"{v:.1f}".rstrip("0").rstrip(".")
    return f"{v:.2f}".rstrip("0").rstrip(".")


def nice_linear_ticks(vmax: float, n: int = 6):
    if vmax <= 0:
        vmax = 1.0
    raw = vmax / n
    mag = 10 ** math.floor(math.log10(raw))
    step = next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)
    top = math.ceil(vmax / step) * step
    count = int(round(top / step))
    return [round(i * step, 6) for i in range(count + 1)]


def log_ticks(vmin: float, vmax: float):
    lo = math.floor(math.log10(vmin))
    hi = math.ceil(math.log10(vmax))
    if hi == lo:
        hi += 1
    ticks = []
    for e in range(lo, hi + 1):
        for m in (1, 2, 5):
            t = m * 10 ** e
            if 10 ** lo <= t <= 10 ** hi:
                ticks.append(round(t, 6))
    return ticks, 10 ** lo, 10 ** hi


def draw_header(canvas, title: str, subtitle: str):
    canvas.text(32.0, 34.0, title, fill=COLOR_TEXT_MAIN, font_size=16, font_weight="bold")
    canvas.text(32.0, 53.0, subtitle, fill=COLOR_TEXT_MUTED, font_size=10.5, font_family=FONT_MONO)


def draw_legend(canvas, items, top: float) -> float:
    """items: [(label, color, dash, width)]. Wraps to the plot width.
    Returns the y below the legend."""
    x, y = PLOT_LEFT, top
    for label, color, dash, width in items:
        w = len(label) * 6.4 + 40.0
        if x + w > PLOT_RIGHT and x > PLOT_LEFT:
            x, y = PLOT_LEFT, y + 20.0
        canvas.line(x, y, x + 18.0, y, stroke=color, stroke_width=width, stroke_dasharray=dash)
        canvas.circle(x + 9.0, y, 3.2, fill=color)
        canvas.text(x + 24.0, y + 4.0, label, fill=COLOR_TEXT_MAIN, font_size=10, font_weight="600")
        x += w
    return y + 22.0


def draw_footer(canvas, y: float, text: str):
    canvas.text(PLOT_LEFT, y, text, fill=COLOR_TEXT_DIM, font_size=10, font_family=FONT_MONO)


def placeholder_chart(title: str, message: str, how: str) -> str:
    canvas = SvgCanvas(width=WIDTH, height=220)
    draw_header(canvas, title, "No measured data in the repository yet")
    canvas.rect(PLOT_LEFT, 80.0, PLOT_RIGHT - PLOT_LEFT, 100.0, rx=6.0,
                fill=COLOR_SURFACE, stroke=COLOR_BORDER)
    canvas.text(WIDTH / 2.0, 122.0, message, fill=COLOR_TEXT_MUTED, font_size=12,
                text_anchor="middle")
    canvas.text(WIDTH / 2.0, 148.0, how, fill=COLOR_TEXT_DIM, font_size=10.5,
                font_family=FONT_MONO, text_anchor="middle")
    return canvas.render()


def line_chart(title, subtitle, series, styles, order, xs, x_label, y_label,
               footer, log=False, x_fmt=lambda x: f"{x}%", y_unit="", gaps=None):
    """series: {name: {x: y}}. Only names present in series are drawn.
    gaps: {name: {x: "void" | "failed"}}, steps that have no value on purpose.
    A line never runs across an x without a value: it breaks there, and a
    gap is marked with an "x" (and its word) on the x axis in the line's
    colour."""
    gaps = gaps or {}
    names = [n for n in order if n in series and series[n]]
    names += sorted(n for n in series if n not in order and series[n])
    legend_items = [styles.get(n, (n, COLOR_TEXT_MUTED, "", 1.6)) for n in reversed(names)]
    # A tunnel with no value at all because every step was void or failed is
    # listed, not left out.
    void_only = [n for n in order if n in gaps and gaps[n] and n not in names]
    void_only += sorted(n for n in gaps if gaps[n] and n not in order and n not in names)
    for n in void_only:
        label, color, dash, width = styles.get(n, (n, COLOR_TEXT_MUTED, "", 1.6))
        legend_items.append((f"{label} (all steps void)", color, dash, width))

    canvas = SvgCanvas(width=WIDTH, height=0)
    draw_header(canvas, title, subtitle)
    plot_top = draw_legend(canvas, legend_items, 80.0) + 8.0
    plot_bottom = plot_top + 300.0
    canvas.height = int(plot_bottom + 80.0)

    values = [v for n in names for v in series[n].values()]
    if log:
        positive = [v for v in values if v > 0] or [1.0]
        ticks, y_min, y_max = log_ticks(min(positive), max(positive))

        def to_y(v):
            v = max(v, y_min)
            norm = (math.log10(v) - math.log10(y_min)) / (math.log10(y_max) - math.log10(y_min))
            return plot_bottom - norm * (plot_bottom - plot_top)
    else:
        ticks = nice_linear_ticks(max(values) * 1.05 if values else 1.0)
        y_max = ticks[-1]

        def to_y(v):
            return plot_bottom - (v / y_max) * (plot_bottom - plot_top)

    for t in ticks:
        y = to_y(t)
        canvas.line(PLOT_LEFT, y, PLOT_RIGHT, y, stroke=COLOR_GRID, stroke_width=1.0)
        canvas.text(PLOT_LEFT - 8.0, y + 4.0, f"{_fmt(t)}{y_unit}", fill=COLOR_TEXT_MUTED,
                    font_size=10, font_family=FONT_MONO, text_anchor="end")

    n = len(xs)
    step = (PLOT_RIGHT - PLOT_LEFT) / (n - 1) if n > 1 else 0.0
    x_pos = {x: PLOT_LEFT + i * step for i, x in enumerate(xs)}
    for x in xs:
        canvas.line(x_pos[x], plot_top, x_pos[x], plot_bottom, stroke=COLOR_GRID, stroke_width=1.0)
        canvas.text(x_pos[x], plot_bottom + 18.0, x_fmt(x), fill=COLOR_TEXT_MUTED,
                    font_size=11, font_family=FONT_MONO, text_anchor="middle")

    canvas.text((PLOT_LEFT + PLOT_RIGHT) / 2.0, plot_bottom + 38.0, x_label,
                fill=COLOR_TEXT_MAIN, font_size=11, font_weight="600", text_anchor="middle")
    mid = (plot_top + plot_bottom) / 2.0
    canvas.text(24.0, mid, y_label, fill=COLOR_TEXT_MAIN, font_size=11, font_weight="600",
                text_anchor="middle", extra_attrs=f'transform="rotate(-90 24.00 {mid:.2f})"')

    for name in names:
        label, color, dash, width = styles.get(name, (name, COLOR_TEXT_MUTED, "", 1.6))
        pts = [(x_pos[x], to_y(series[name][x])) for x in xs if x in series[name]]
        run = []
        for x in xs + [None]:
            if x is not None and x in series[name]:
                run.append((x_pos[x], to_y(series[name][x])))
                continue
            if len(run) >= 2:
                canvas.polyline(run, stroke=color, stroke_width=width, stroke_dasharray=dash)
            run = []
        for x, why in sorted((x, w) for x, w in gaps.get(name, {}).items() if x in x_pos):
            gy = plot_bottom - 6.0 - 11.0 * (names.index(name) % 4)
            canvas.text(x_pos[x], gy, f"\u00d7 {why}", fill=color, font_size=9,
                        font_family=FONT_MONO, text_anchor="middle")
        primary = name in ("yip", "yip-sharded") or (name not in TUNNEL_STYLE and name == "af_xdp")
        for px, py in pts:
            canvas.circle(px, py, 4.5 if primary else 3.0, fill=color,
                          stroke=COLOR_BG, stroke_width=1.5)
        if name == "yip":
            for x in xs:
                if x in series[name]:
                    canvas.text(x_pos[x], to_y(series[name][x]) - 10.0, _fmt(series[name][x]),
                                fill=COLOR_YIP_HOVER, font_size=10, font_weight="bold",
                                text_anchor="middle")

    draw_footer(canvas, plot_bottom + 62.0, footer)
    return canvas.render()


# ── charts ──────────────────────────────────────────────────────────────────

WAN_SOURCE = "crates/yip-bench/wan/results/history.csv"
WAN_HOW = "Run crates/yip-bench/wan (aws-up.sh, provision.sh, run-wan-bench.sh, collect.sh)"


def _wan_subtitle(run, what: str) -> str:
    rtt = wan_value(run, "baseline", "latency", "idle")
    rtt_s = f", {rtt:.1f} ms idle RTT" if rtt is not None else ""
    return f"{run['hosts']}{rtt_s} \u00b7 {what}"


def generate_clean_matrix_chart(run) -> str:
    title = "Clean-Path TCP Throughput, Every Tunnel Measured"
    one = {}
    four = {}
    if run is not None:
        for r in run["rows"]:
            if r["profile"] != "tcp_throughput":
                continue
            v = _num(r["value"])
            if v is None:
                continue
            if r["param"] == "streams=1":
                one[r["tunnel"]] = v
            elif r["param"] == "streams=4":
                four[r["tunnel"]] = v
    tunnels = sorted(set(one) | set(four), key=lambda t: (-one.get(t, four.get(t, 0.0)), t))
    if not tunnels:
        return placeholder_chart(title, "No clean-path TCP rows in the latest WAN run.", WAN_HOW)

    row_h = 34.0
    plot_top = 104.0
    plot_bottom = plot_top + row_h * len(tunnels)
    canvas = SvgCanvas(width=WIDTH, height=int(plot_bottom + 70.0))
    draw_header(canvas, title, _wan_subtitle(run, "iperf3, 0% injected loss"))
    draw_legend(canvas, [("1 stream", COLOR_TEXT_MAIN, "", 6.0),
                         ("4 streams", COLOR_TEXT_DIM, "", 6.0)], 80.0)

    bar_left = PLOT_LEFT + 100.0
    bar_right = PLOT_RIGHT - 60.0
    vmax = max(list(one.values()) + list(four.values()))
    ticks = nice_linear_ticks(vmax)
    scale = (bar_right - bar_left) / ticks[-1]
    for t in ticks:
        x = bar_left + t * scale
        canvas.line(x, plot_top - 4.0, x, plot_bottom, stroke=COLOR_GRID, stroke_width=1.0)
        canvas.text(x, plot_bottom + 16.0, _fmt(t), fill=COLOR_TEXT_MUTED, font_size=10,
                    font_family=FONT_MONO, text_anchor="middle")
    canvas.text((bar_left + bar_right) / 2.0, plot_bottom + 34.0, "Mbit/s",
                fill=COLOR_TEXT_MAIN, font_size=11, font_weight="600", text_anchor="middle")

    for i, t in enumerate(tunnels):
        label, color, _, _ = TUNNEL_STYLE.get(t, (t, COLOR_TEXT_MUTED, "", 1.6))
        y = plot_top + i * row_h
        canvas.text(bar_left - 10.0, y + 18.0, label, fill=COLOR_TEXT_MAIN, font_size=11,
                    font_weight="bold" if t == "yip" else "600", text_anchor="end")
        if t in one:
            w = one[t] * scale
            canvas.rect(bar_left, y + 4.0, w, 12.0, rx=2.0, fill=color)
            canvas.text(bar_left + w + 6.0, y + 14.0, _fmt(one[t]), fill=COLOR_TEXT_MUTED,
                        font_size=10, font_family=FONT_MONO)
        if t in four:
            w = four[t] * scale
            canvas.rect(bar_left, y + 18.0, w, 10.0, rx=2.0, fill=color, opacity=0.45)
            canvas.text(bar_left + w + 6.0, y + 27.0, _fmt(four[t]), fill=COLOR_TEXT_DIM,
                        font_size=9, font_family=FONT_MONO)
    draw_footer(canvas, plot_bottom + 56.0, provenance(run, WAN_SOURCE))
    return canvas.render()


def wan_loss_pick(run, base: str):
    """The headline loss series: both directions (the "s" sweep: sloss_*)
    when the run has it, else A->B only (loss_*). Returns (series, both)."""
    both = wan_loss_series(run, "s" + base)
    if both:
        return both, True
    return wan_loss_series(run, base), False


def wan_loss_gaps(run, base: str, both: bool):
    """{tunnel: {loss_pct: "void" | "failed"}} for the sweep wan_loss_pick
    chose: steps voided by a check, and (for TCP figures) steps no TCP run
    survived."""
    prefix = ("s" if both else "") + base.split("_", 1)[0]
    kinds = {"void": "void"}
    if base.endswith(("goodput", "wire_cost")):
        kinds["failed"] = "failed"
    out = {}
    if run is None:
        return out
    for r in run["rows"]:
        k = r["profile"][len(prefix) + 1:] if r["profile"].startswith(prefix + "_") else None
        if k not in kinds or not r["param"].startswith("injected="):
            continue
        try:
            pct = int(r["param"][len("injected="):].removesuffix("pct"))
        except ValueError:
            continue
        out.setdefault(r["tunnel"], {})[pct] = kinds[k]
    return out


def _loss_where(both: bool, what: str) -> str:
    if both:
        return what + ", netem loss on each receiver's ingress, both directions, receive offloads off"
    return what + ", netem loss on the outer A\u2192B path"


def _loss_levels(series, gaps=None):
    return sorted({x for s in series.values() for x in s} | {x for g in (gaps or {}).values() for x in g})


def generate_throughput_loss_chart(run) -> str:
    title = "WAN TCP Goodput vs Injected Packet Loss"
    series, both = wan_loss_pick(run, "loss_goodput")
    gaps = wan_loss_gaps(run, "loss_goodput", both)
    if not series:
        return placeholder_chart(title, "No loss-sweep goodput rows in the latest WAN run.", WAN_HOW)
    return line_chart(
        title, _wan_subtitle(run, _loss_where(both, "iperf3 1 stream")),
        series, TUNNEL_STYLE, TUNNEL_ORDER, _loss_levels(series, gaps),
        "Injected packet loss on the outer path", "TCP goodput (Mbit/s, log scale)",
        provenance(run, WAN_SOURCE), log=True, gaps=gaps)


def generate_fec_recovery_chart(run) -> str:
    title = "Effective Loss Seen Inside the Tunnel"
    series, both = wan_loss_pick(run, "loss_effective")
    gaps = wan_loss_gaps(run, "loss_effective", both)
    if not series:
        return placeholder_chart(title, "No effective-loss rows in the latest WAN run.", WAN_HOW)
    return line_chart(
        title, _wan_subtitle(run, "ping loss through the tunnel vs loss injected outside it"
                             + (" (both directions, receive offloads off)" if both else "")),
        series, TUNNEL_STYLE, TUNNEL_ORDER, _loss_levels(series, gaps),
        "Injected packet loss on the outer path", "Packet loss inside the tunnel (%)",
        provenance(run, WAN_SOURCE), y_unit="%", gaps=gaps)


def generate_bench_latency_jitter(run) -> str:
    title = "p99 Round-Trip Time Under Packet Loss"
    series, both = wan_loss_pick(run, "loss_rtt_p99")
    gaps = wan_loss_gaps(run, "loss_rtt_p99", both)
    if not series:
        return placeholder_chart(title, "The latest WAN run has no per-loss RTT percentiles.", WAN_HOW)
    return line_chart(
        title, _wan_subtitle(run, "ping p99 through the tunnel, lost probes excluded"
                             + (" (both directions, receive offloads off)" if both else "")),
        series, TUNNEL_STYLE, TUNNEL_ORDER, _loss_levels(series, gaps),
        "Injected packet loss on the outer path", "p99 RTT (ms)",
        provenance(run, WAN_SOURCE), y_unit=" ms", gaps=gaps)


def generate_multicore_scaling_chart(scale) -> str:
    title = "yip Throughput vs Worker Shards"
    if scale is None:
        return placeholder_chart(title, "No multi-core scaling run in the repository yet.",
                                 "Run crates/yip-bench/wan/run-scale-bench.sh")
    xs = sorted({x for s in scale["series"].values() for x in s if x > 0})
    series = {}
    for io, pts in scale["series"].items():
        if 0 in pts and len(pts) == 1:  # all-core reference: flat across the sweep
            series[io] = {x: pts[0] for x in xs}
        else:
            series[io] = {x: v for x, v in pts.items() if x > 0}
    streams = "/".join(scale["streams"])
    return line_chart(
        title, f"{scale['hosts']} ({scale['instance']}) \u00b7 iperf3 {streams} streams through one tunnel",
        series, IO_STYLE, ["baseline", "wireguard", "pipeline", "recvmmsg", "io_uring", "af_xdp"], xs,
        "Worker shards (one core each)", "Throughput (Gbit/s)",
        f"Measured {scale['date']} \u00b7 {scale['hosts']} \u00b7 yip {scale['commit']} \u00b7 crates/yip-bench/results/scale.csv",
        x_fmt=lambda x: str(x))


# ── main ────────────────────────────────────────────────────────────────────

def build_targets(repo_root: Path):
    bench = repo_root / "crates" / "yip-bench"
    run = load_wan_run(bench / "wan" / "results" / "history.csv")
    scale = load_scale_run(bench / "results" / "scale.csv")
    assets = repo_root / "assets"
    return {
        assets / "bench-clean-matrix.svg": generate_clean_matrix_chart(run),
        assets / "bench-throughput-loss.svg": generate_throughput_loss_chart(run),
        assets / "bench-fec-recovery.svg": generate_fec_recovery_chart(run),
        assets / "bench-latency-jitter.svg": generate_bench_latency_jitter(run),
        assets / "bench-multicore-scaling.svg": generate_multicore_scaling_chart(scale),
    }


def main():
    parser = argparse.ArgumentParser(description="Deterministic SVG benchmark charts from measured data.")
    parser.add_argument("--check", action="store_true",
                        help="Fail if any committed chart differs from what the data produces.")
    parser.add_argument("--repo-root", type=Path, default=None,
                        help="Repository root (defaults to auto-detection).")
    args = parser.parse_args()
    repo_root = args.repo_root.resolve() if args.repo_root else BENCH_DIR.parent.parent

    targets = build_targets(repo_root)
    for path, content in targets.items():
        try:
            ET.fromstring(content)
        except ET.ParseError as e:
            print(f"Error: generated {path.name} is not valid XML: {e}", file=sys.stderr)
            sys.exit(1)

    if args.check:
        drift = False
        for path, expected in targets.items():
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                print(f"Check failed: {path} is missing or differs from the data", file=sys.stderr)
                drift = True
        if drift:
            sys.exit(1)
        print("OK: all benchmark charts match the measured data.")
        return

    for path, content in targets.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Generated {path}")


if __name__ == "__main__":
    main()
