#!/usr/bin/env python3
"""
generate-graphs.py

Deterministic vector SVG benchmark charts for yip, drawn only from measured data:
  1. assets/bench-throughput-loss.svg  TCP goodput vs injected loss (WAN runs)
  2. assets/bench-fec-recovery.svg     effective loss vs injected loss (WAN runs)
  3. assets/bench-clean-matrix.svg     clean-path TCP throughput, every tunnel
                                       of the latest run (wan/results/<run>/wan.csv)
  4. assets/bench-scaling.svg          throughput by worker threads (results/scale/scale.csv)

The loss charts read crates/yip-bench/wan/results/summary.csv (wan/reduce_runs.py
over every committed results/<run>/wan.csv) and plot the median of every run
with its min-max range. A run with the receiver-side loss sweep (#530: netem on
the receiver's ingress, checked at every step) is drawn from its own rows in
its results/<run>/wan.csv instead: summary.csv keeps only numbers, so it can't show a step
that was voided or failed, and the method is not comparable with the older
runs. Only tunnels that were measured are drawn; nothing is filled in.

Styled to match the yipmesh.tech (yip-www) production OLED dark theme.
Standard library only. Strict determinism (fixed-precision floats, sorted keys, no timestamps).
"""

import argparse
import csv
import math
import re
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

FONT_SANS = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
FONT_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

# yip-www OLED Black & Surface Palette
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

# yip Brand Accent Palette
COLOR_YIP = "#ff6600"          # Neon Fox Orange
COLOR_YIP_HOVER = "#ff7b1a"    # Bright Amber
COLOR_SUCCESS = "#00ff88"      # Optimal Green (Mesh Online)
COLOR_DANGER = "#ef4444"       # Danger Red

# Per-contender colours (a tunnel is drawn only when it was measured)
COLOR_WIREGUARD = "#38bdf8"    # Sky Blue (In-Tree Kernel wg0)
COLOR_TAILSCALE = "#6366f1"    # Indigo (Userspace Go + WireGuard)
COLOR_NETBIRD = "#ec4899"      # Hot Pink (Userspace Go + WireGuard)
COLOR_AMNEZIAWG = "#14b8a6"    # Teal (Kernel / Userspace AWG)
COLOR_WIREGUARD_GO = "#06b6d4" # Cyan (Userspace Go wg-go0)
COLOR_NEBULA = "#a855f7"       # Purple (Userspace Go Noise-IK)
COLOR_ZEROTIER = "#eab308"     # Amber Gold (Userspace C++)
COLOR_N2N = "#84cc16"          # Lime Green (Userspace C)
COLOR_OPENZITI = "#10b981"     # Emerald (Userspace C/Go Controller+Router+ziti-edge-tunnel)
COLOR_OPENVPN = "#ef4444"      # Crimson Red (Userspace OpenSSL tun0)
COLOR_BASELINE = "#737373"     # Slate Gray (Unencapsulated Baseline IP)

DEFAULT_WAN_SUMMARY = Path(__file__).resolve().parent / "wan" / "results" / "summary.csv"
BENCH_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_DIR / "wan"))
from reduce_runs import receiver_side as _rows_receiver_side  # noqa: E402
DEFAULT_WAN_RESULTS = BENCH_DIR / "wan" / "results"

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


def load_wan_summary(summary_path: Path, host_pair: str | None = None):
    """
    Reads crates/yip-bench/wan/results/summary.csv (written by
    wan/reduce_runs.py from every committed results/<run>/wan.csv) and returns
    the median, min and max of each tunnel's loss-sweep metrics for one host
    pair: the given one, or the one with the most recent run.

    Only tunnels that were measured appear. Nothing is filled in.
    """
    if not summary_path.exists():
        raise FileNotFoundError(f"WAN summary not found: {summary_path}")

    with summary_path.open("r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError("summary.csv is empty")

    if host_pair is None:
        host_pair = max(rows, key=lambda r: (r["last_ts"], r["host_pair"]))["host_pair"]
    rows = [r for r in rows if r["host_pair"] == host_pair]

    series = {"loss_goodput": {}, "loss_effective": {}}
    n_runs = 0
    base_rtt = None
    for r in rows:
        n_runs = max(n_runs, int(r["n"]))
        if r["tunnel"] == "baseline" and r["profile"] == "latency" and r["param"] == "idle":
            base_rtt = float(r["median"])
        param = r["param"]
        if r["profile"] in series and param.startswith("injected=") and param.endswith("pct"):
            try:
                pct = int(param[len("injected="):-len("pct")])
            except ValueError:
                continue
            series[r["profile"]].setdefault(r["tunnel"], {})[pct] = (
                float(r["median"]), float(r["min"]), float(r["max"]))

    return {
        "host_pair": host_pair,
        "n_runs": n_runs,
        "base_rtt": base_rtt,
        "goodput": series["loss_goodput"],
        "effective": series["loss_effective"],
    }


# Draw order (lowest first, yip on top), colour, dash pattern, width, legend label.
WAN_CURVES = [
    ("baseline", COLOR_BASELINE, "4,4", 1.5, "Baseline (No Tunnel)"),
    ("openvpn", COLOR_OPENVPN, "2,2", 1.8, "OpenVPN"),
    ("n2n", COLOR_N2N, "3,3", 1.6, "n2n (v3)"),
    ("zerotier", COLOR_ZEROTIER, "4,3", 1.6, "ZeroTier"),
    ("nebula", COLOR_NEBULA, "5,3", 1.6, "Nebula"),
    ("openziti", COLOR_OPENZITI, "6,2", 1.6, "OpenZiti"),
    ("wireguard-go", COLOR_WIREGUARD_GO, "3,2", 1.6, "WireGuard-Go"),
    ("amneziawg", COLOR_AMNEZIAWG, "4,2", 1.6, "AmneziaWG"),
    ("netbird", COLOR_NETBIRD, "5,2", 1.6, "NetBird"),
    ("tailscale", COLOR_TAILSCALE, "6,3", 1.6, "Tailscale"),
    ("wireguard", COLOR_WIREGUARD, "", 2.2, "WireGuard (In-Tree)"),
    ("yip", COLOR_YIP, "", 3.5, "yip (RS-FEC)"),
]


def _wan_chart(data: dict, profile_key: str, title: str, y_title: str,
               log_scale: bool, footer: str) -> str:
    """
    One loss-sweep chart: the median of every run at each injected loss step,
    with a vertical bar from the lowest to the highest run. Only measured
    tunnels are drawn or listed in the legend.
    """
    canvas = SvgCanvas(width=920, height=520)
    plot_left, plot_right = 75.0, 880.0
    plot_top, plot_bottom = 126.0, 430.0
    plot_width = plot_right - plot_left
    plot_height = plot_bottom - plot_top

    series = data.get(profile_key, {})
    curves = [c for c in WAN_CURVES if c[0] in series]
    loss_levels = sorted({pct for s in series.values() for pct in s}) or [0]
    n_pts = len(loss_levels)
    step = plot_width / (n_pts - 1) if n_pts > 1 else 0.0
    x_coords = [plot_left + i * step for i in range(n_pts)]

    rtt = data.get("base_rtt")
    rtt_txt = f", base RTT {rtt:.1f} ms (median)" if rtt is not None else ""
    canvas.text(32.0, 32.0, title, fill=COLOR_TEXT_MAIN, font_size=16, font_weight="bold")
    canvas.text(32.0, 50.0, f"{data.get('host_pair', 'host pair not recorded')}{rtt_txt}",
                fill=COLOR_TEXT_MUTED, font_size=10.5, font_family=FONT_MONO)
    canvas.badge(right=plot_right, y=24.0,
                 text=f"median of {data.get('n_runs', 0)} runs, bars show min-max",
                 bg_fill=COLOR_SURFACE_ELEVATED, border_color=COLOR_BORDER,
                 text_color=COLOR_TEXT_MUTED, font_size=11, font_weight="bold", height=24.0)

    # Legend, yip first, up to six per row.
    legend = list(reversed(curves))
    for row, items in enumerate((legend[:6], legend[6:])):
        cur_x = plot_left
        y = 74.0 + row * 22.0
        for _key, color, dash, width, label in items:
            canvas.line(cur_x, y, cur_x + 16.0, y, stroke=color,
                        stroke_width=width, stroke_dasharray=dash)
            canvas.circle(cur_x + 8.0, y, 3.2, fill=color)
            canvas.text(cur_x + 22.0, y + 4.0, label, fill=COLOR_TEXT_MAIN,
                        font_size=10, font_weight="600")
            cur_x += len(label) * 6.5 + 44.0

    all_vals = [v for s in series.values() for trip in s.values() for v in trip]
    if log_scale:
        lo = 0.1
        hi = max([1.0] + all_vals) * 1.2
        decades = range(math.floor(math.log10(lo)), math.ceil(math.log10(hi)) + 1)
        y_ticks = [m * 10 ** d for d in decades for m in (1, 2, 5) if lo <= m * 10 ** d <= hi]

        def val_to_y(val: float) -> float:
            v = max(val, lo)
            norm = (math.log10(v) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
            return plot_bottom - norm * plot_height

        def tick_label(t: float) -> str:
            return f"{t:g}"
    else:
        top = max([4.0] + all_vals)
        hi = math.ceil(top / 4.0) * 4.0
        y_ticks = [hi * i / 4.0 for i in range(5)]

        def val_to_y(val: float) -> float:
            return plot_bottom - (val / hi) * plot_height

        def tick_label(t: float) -> str:
            return f"{t:g}%"

    for tick in y_ticks:
        y = val_to_y(tick)
        canvas.line(plot_left, y, plot_right, y, stroke=COLOR_GRID, stroke_width=1.0)
        canvas.text(plot_left - 8.0, y + 4.0, tick_label(tick), fill=COLOR_TEXT_MUTED,
                    font_size=10, font_family=FONT_MONO, text_anchor="end")

    for i, pct in enumerate(loss_levels):
        x = x_coords[i]
        canvas.line(x, plot_top, x, plot_bottom, stroke=COLOR_GRID, stroke_width=1.0)
        canvas.text(x, plot_bottom + 18.0, f"{pct}%", fill=COLOR_TEXT_MUTED,
                    font_size=11, font_family=FONT_MONO, text_anchor="middle")

    canvas.text(plot_left + plot_width / 2.0, plot_bottom + 36.0,
                "Injected Network Loss (netem on outer egress)", fill=COLOR_TEXT_MAIN,
                font_size=11, font_weight="600", text_anchor="middle")
    canvas.text(24.0, plot_top + plot_height / 2.0, y_title, fill=COLOR_TEXT_MAIN,
                font_size=11, font_weight="600", text_anchor="middle",
                extra_attrs=f'transform="rotate(-90 24.00 {plot_top + plot_height / 2.0:.2f})"')

    for key, color, dash, width, _label in curves:
        pts_data = series[key]
        is_primary = key == "yip"
        pts = []
        for i, pct in enumerate(loss_levels):
            if pct not in pts_data:
                continue
            med, vmin, vmax = pts_data[pct]
            x = x_coords[i]
            canvas.line(x, val_to_y(vmin), x, val_to_y(vmax), stroke=color,
                        stroke_width=6.0 if is_primary else 3.0)
            pts.append((x, val_to_y(med)))
        if len(pts) >= 2:
            canvas.polyline(pts, stroke=color, stroke_width=width, stroke_dasharray=dash)
        for px, py in pts:
            canvas.circle(px, py, 4.5 if is_primary else 3.0, fill=color,
                          stroke=COLOR_BG, stroke_width=1.5)

    canvas.note_footer(plot_left, plot_bottom + 52.0, footer)
    return canvas.render()



# ── the latest run, from its own results/<run>/wan.csv ───────────────────────

def _num(v):
    """A measured number, or None for an empty / NA / unparsable cell."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


RUN_DIR_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")


def latest_run_csv(results_dir: Path):
    """The newest run's wan.csv: run folders are named by UTC timestamp, so
    the last by name. Each folder is one run, so two runs on the same commit
    and hosts are never read as one. A wan.csv with no rows (a run that
    stopped before measuring) is skipped. None if there is no run."""
    if not results_dir.is_dir():
        return None
    runs = sorted((d for d in results_dir.iterdir()
                   if RUN_DIR_RE.match(d.name) and (d / "wan.csv").is_file()), reverse=True)
    for d in runs:
        with (d / "wan.csv").open("r", encoding="utf-8", newline="") as f:
            if next(csv.DictReader(f), None) is not None:
                return d / "wan.csv"
    return None


def load_wan_run(path):
    """Every row of one run's wan.csv. Returns None if there is no data."""
    if path is None or not path.exists():
        return None
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        return None
    return {
        "rows": rows,
        "commit": rows[-1]["commit"],
        "hosts": rows[-1]["host_pair"],
        "date": min(r["ts"] for r in rows)[:10],
        "source": f"wan/results/{path.parent.name}/wan.csv",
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


def provenance(run, source: str) -> str:
    return f"Measured {run['date']} \u00b7 {run['hosts']} \u00b7 yip {run['commit']} \u00b7 {source}"


# ── layout helpers ──────────────────────────────────────────────────────────


# ── layout helpers for the per-run charts ───────────────────────────────────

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


def clip_top(points, top: float):
    """The parts of a line at or below the plot's top edge."""
    parts, cur = [], []
    for i, (x, y) in enumerate(points):
        if i and (y < top) != (points[i - 1][1] < top):
            px, py = points[i - 1]
            cur.append((px + (x - px) * (top - py) / (y - py), top))
            if y < top:
                parts.append(cur)
                cur = []
        if y >= top:
            cur.append((x, y))
    return parts + ([cur] if cur else [])


def line_chart(title, subtitle, series, styles, order, xs, x_label, y_label,
               footer, log=False, x_fmt=lambda x: f"{x}%", y_unit="", gaps=None, y_cap=None):
    """series: {name: {x: y}}. Only names present in series are drawn.
    gaps: {name: {x: "void" | "failed"}}, steps that have no value on purpose.
    A line never runs across an x without a value: it breaks there, and a
    gap is marked with an "x" (and its word) on the x axis in the line's
    colour.
    y_cap: where a linear y axis ends. A line above it leaves the plot at the
    top edge, and its values up there are written out."""
    gaps = gaps or {}
    names = [n for n in order if n in series and series[n]]
    names += sorted(n for n in series if n not in order and series[n])
    legend_items = [styles.get(n, (n, COLOR_TEXT_MUTED, "", 1.6)) for n in reversed(names)]
    # A tunnel with no value at all, because every step was void or failed, is
    # listed as having no valid steps, not left out.
    void_only = [n for n in order if n in gaps and gaps[n] and n not in names]
    void_only += sorted(n for n in gaps if gaps[n] and n not in order and n not in names)
    for n in void_only:
        label, color, dash, width = styles.get(n, (n, COLOR_TEXT_MUTED, "", 1.6))
        legend_items.append((f"{label} (no valid steps)", color, dash, width))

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
        top = max(values) * 1.05 if values else 1.0
        ticks = nice_linear_ticks(top if y_cap is None else min(top, y_cap))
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
        above = [x for x in xs if not log and series[name].get(x, 0.0) > y_max]
        run = []
        for x in xs + [None]:
            if x is not None and x in series[name]:
                run.append((x_pos[x], to_y(series[name][x])))
                continue
            for part in clip_top(run, plot_top) if above else [run]:
                if len(part) >= 2:
                    canvas.polyline(part, stroke=color, stroke_width=width, stroke_dasharray=dash)
            run = []
        for x, why in sorted((x, w) for x, w in gaps.get(name, {}).items() if x in x_pos):
            gy = plot_bottom - 6.0 - 11.0 * ([n for n in names if gaps.get(n)].index(name) % 4)
            last = len(xs) > 1 and x == xs[-1]
            canvas.text(x_pos[x] - (4.0 if last else 0.0), gy, f"\u00d7 {label} {why}", fill=color,
                        font_size=9, font_family=FONT_MONO, text_anchor="end" if last else "middle")
        primary = name in ("yip", "yip-sharded") or (name not in TUNNEL_STYLE and name == "af_xdp")
        if above:
            said = ", ".join(f"{_fmt(series[name][x])}{y_unit} at {x_fmt(x)}" for x in above)
            canvas.text(x_pos[above[-1]] - 8.0, plot_top + 14.0, f"\u2191 {label}: {said}",
                        fill=color, font_size=10, font_weight="600", text_anchor="end")
        for px, py in pts:
            if py < plot_top - 0.01:
                continue
            canvas.circle(px, py, 4.5 if primary else 3.0, fill=color,
                          stroke=COLOR_BG, stroke_width=1.5)
        if name == "yip":
            for x in xs:
                if x in series[name]:
                    # On a plate, so it stays readable where lines pass behind.
                    said = f"{_fmt(series[name][x])}{y_unit}"
                    w, ly = len(said) * 6.6 + 8.0, to_y(series[name][x]) - 11.0
                    lx = min(max(x_pos[x], PLOT_LEFT + w / 2.0), PLOT_RIGHT - w / 2.0)
                    canvas.rect(lx - w / 2.0, ly - 10.0, w, 13.0, rx=3.0, fill=COLOR_BG)
                    canvas.text(lx, ly, said, fill=COLOR_YIP_HOVER, font_size=10,
                                font_weight="bold", text_anchor="middle")

    draw_footer(canvas, plot_bottom + 62.0, footer)
    return canvas.render()


# ── per-run charts ──────────────────────────────────────────────────────────

WAN_HOW = "Run crates/yip-bench/wan (aws-up.sh, provision.sh, run-wan-bench.sh, collect.sh)"


def _wan_subtitle(run, what: str) -> str:
    rtt = wan_value(run, "baseline", "latency", "idle")
    # The hosts are in the footer: with them here the line ran past the edge.
    return f"{rtt:.1f} ms idle RTT \u00b7 {what}" if rtt is not None else what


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
    draw_footer(canvas, plot_bottom + 56.0, provenance(run, run["source"]))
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


def run_throughput_loss_chart(run) -> str:
    title = "WAN TCP Goodput vs Injected Packet Loss"
    series, both = wan_loss_pick(run, "loss_goodput")
    gaps = wan_loss_gaps(run, "loss_goodput", both)
    if not series:
        return placeholder_chart(title, "No loss-sweep goodput rows in the latest WAN run.", WAN_HOW)
    return line_chart(
        title, _wan_subtitle(run, _loss_where(both, "iperf3 1 stream")),
        series, TUNNEL_STYLE, TUNNEL_ORDER, _loss_levels(series, gaps),
        "Injected packet loss on the outer path", "TCP goodput (Mbit/s, log scale)",
        provenance(run, run["source"]), log=True, gaps=gaps)


def run_fec_recovery_chart(run) -> str:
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
        provenance(run, run["source"]), y_unit="%", gaps=gaps, y_cap=25.0)


def generate_throughput_loss_chart(data: dict | None = None) -> str:
    """
    Generates assets/bench-throughput-loss.svg: TCP goodput (log scale) per
    injected loss step, median and range over every committed WAN run.
    """
    if data is None:
        data = load_wan_summary(DEFAULT_WAN_SUMMARY)
    return _wan_chart(
        data, "goodput", "WAN TCP Goodput vs. Packet Loss",
        "TCP Goodput (Mbit/s, log scale)", log_scale=True,
        footer="One iperf3 TCP stream. Runs span several commits. Source: wan/results/summary.csv.")


def generate_fec_recovery_chart(data: dict | None = None) -> str:
    """
    Generates assets/bench-fec-recovery.svg: effective (ping) loss per
    injected loss step, median and range over every committed WAN run.
    """
    if data is None:
        data = load_wan_summary(DEFAULT_WAN_SUMMARY)
    return _wan_chart(
        data, "effective", "FEC Recovery: Effective Loss vs. Injected Loss",
        "Effective Ping Packet Loss %", log_scale=False,
        footer="Ping loss through each tunnel. Runs span several commits. Source: wan/results/summary.csv.")


SCALE_STYLE = {
    "yip": ("yip, threaded (default with one peer)", COLOR_YIP, "", 3.0),
    "recvmmsg": ("yip, sharded", COLOR_SUCCESS, "", 2.0),
    "af_xdp": ("yip, AF_XDP", COLOR_NEBULA, "", 2.0),
    "wireguard": ("kernel WireGuard", COLOR_WIREGUARD, "6,4", 2.0),
}


def generate_scale_chart(path: Path) -> str:
    """Throughput by worker threads, the mean over the sessions that measured a
    step. WireGuard has no such setting: its value is drawn at every step."""
    with path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    cells = {}
    for r in rows:
        name = "yip" if r["io"] == "pipeline" else r["io"]
        cells.setdefault(name, {}).setdefault(int(r["shards"]), []).append(float(r["value"]))
    means = {n: {x: sum(v) / len(v) for x, v in c.items()} for n, c in cells.items()}
    xs = sorted({x for n, c in means.items() if n != "wireguard" for x in c})
    series = {n: means[n] for n in ("yip", "recvmmsg", "af_xdp") if n in means}
    series["wireguard"] = {x: means["wireguard"][0] for x in xs}
    return line_chart(
        "Throughput by Worker Threads",
        f"two EC2 {rows[0]['instance_type']} in one placement group \u00b7 iperf3 {rows[0]['streams']} streams",
        series, SCALE_STYLE, ["wireguard", "af_xdp", "recvmmsg", "yip"], xs,
        "Worker threads (pipeline workers or shards)", "TCP throughput (Gbit/s)",
        f"yip {rows[0]['commit']}. Better of two runs per session. Source: results/scale/scale.csv.",
        x_fmt=str)


def receiver_side(run) -> bool:
    """True for a run made with the receiver-side loss sweep (#530); the same
    rule reduce_runs.py uses to keep it apart in summary.csv."""
    return run is not None and _rows_receiver_side(run["rows"])


def build_targets(repo_root: Path):
    """{svg path: content}. The loss charts come from the latest run when it is
    a receiver-side run, else from summary.csv (median of every run)."""
    bench = repo_root / "crates" / "yip-bench"
    assets_dir = repo_root / "assets"
    run = load_wan_run(latest_run_csv(bench / "wan" / "results"))
    targets = {assets_dir / "bench-clean-matrix.svg": generate_clean_matrix_chart(run)}
    scale = bench / "results" / "scale" / "scale.csv"
    if scale.exists():
        targets[assets_dir / "bench-scaling.svg"] = generate_scale_chart(scale)
    if receiver_side(run):
        targets[assets_dir / "bench-throughput-loss.svg"] = run_throughput_loss_chart(run)
        targets[assets_dir / "bench-fec-recovery.svg"] = run_fec_recovery_chart(run)
        return targets
    wan_summary_path = bench / "wan" / "results" / "summary.csv"
    if not wan_summary_path.exists():
        print(f"Error: WAN summary CSV missing: {wan_summary_path}", file=sys.stderr)
        sys.exit(1)
    wan_data = load_wan_summary(wan_summary_path)
    targets[assets_dir / "bench-throughput-loss.svg"] = generate_throughput_loss_chart(wan_data)
    targets[assets_dir / "bench-fec-recovery.svg"] = generate_fec_recovery_chart(wan_data)
    return targets


def main():
    parser = argparse.ArgumentParser(description="Deterministic SVG benchmark graph generator.")
    parser.add_argument("--check", action="store_true",
                        help="Check if SVG assets are up-to-date and valid XML without writing to disk.")
    parser.add_argument("--repo-root", type=Path, default=None,
                        help="Path to repository root (defaults to auto-detection).")
    args = parser.parse_args()

    if args.repo_root:
        repo_root = args.repo_root.resolve()
    else:
        repo_root = Path(__file__).resolve().parent.parent.parent

    assets_dir = repo_root / "assets"
    targets = build_targets(repo_root)

    # Validate generated XML syntax
    for path, content in targets.items():
        try:
            ET.fromstring(content)
        except ET.ParseError as e:
            print(f"Error: Generated SVG for {path.name} is not valid XML: {e}", file=sys.stderr)
            sys.exit(1)

    if args.check:
        drift_detected = False
        for path, expected_content in targets.items():
            if not path.exists():
                print(f"Check failed: {path} does not exist on disk", file=sys.stderr)
                drift_detected = True
                continue

            try:
                disk_content = path.read_text(encoding="utf-8")
                ET.fromstring(disk_content)
            except Exception as e:
                print(f"Check failed: {path} is not valid XML on disk: {e}", file=sys.stderr)
                drift_detected = True
                continue

            if disk_content != expected_content:
                print(f"Check failed: {path} differs from generated output (drift detected)", file=sys.stderr)
                drift_detected = True

        if drift_detected:
            sys.exit(1)
        else:
            print("OK: All benchmark SVG assets are up-to-date and valid XML.")
            sys.exit(0)

    # Generation mode
    assets_dir.mkdir(parents=True, exist_ok=True)
    for path, content in targets.items():
        path.write_text(content, encoding="utf-8")
        print(f"Generated {path}")

        # Rasterize PNG, for the charts that ship one (bench-clean-matrix
        # has none).
        png_path = path.with_suffix(".png")
        if not png_path.exists():
            continue
        for cmd in ["magick", "convert"]:
            try:
                subprocess.run([cmd, "-density", "192", str(path), str(png_path)],
                               check=True, capture_output=True)
                if png_path.exists() and png_path.stat().st_size > 0:
                    print(f"Rasterized: {png_path} ({png_path.stat().st_size / 1024:.1f} KB)")
                    break
            except (subprocess.CalledProcessError, FileNotFoundError):
                continue


if __name__ == "__main__":
    main()
