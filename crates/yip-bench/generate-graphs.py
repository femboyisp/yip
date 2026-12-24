#!/usr/bin/env python3
"""
generate-graphs.py

Deterministic vector SVG benchmark charts for yip, drawn only from measured data:
  1. assets/bench-throughput-loss.svg  TCP goodput vs injected loss (WAN runs)
  2. assets/bench-fec-recovery.svg     effective loss vs injected loss (WAN runs)

Both read crates/yip-bench/wan/results/summary.csv (wan/reduce_runs.py over every
committed results/<run>/wan.csv) and plot the median of every run with its
min-max range. Only tunnels that were measured are drawn; nothing is filled in.

Styled to match the yipmesh.tech (yip-www) production OLED dark theme.
Standard library only. Strict determinism (fixed-precision floats, sorted keys, no timestamps).
"""

import argparse
import csv
import math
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

    wan_summary_path = repo_root / "crates" / "yip-bench" / "wan" / "results" / "summary.csv"
    assets_dir = repo_root / "assets"

    if not wan_summary_path.exists():
        print(f"Error: WAN summary CSV missing: {wan_summary_path}", file=sys.stderr)
        sys.exit(1)

    wan_data = load_wan_summary(wan_summary_path)

    targets = {
        assets_dir / "bench-throughput-loss.svg": generate_throughput_loss_chart(wan_data),
        assets_dir / "bench-fec-recovery.svg": generate_fec_recovery_chart(wan_data),
    }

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

        # Rasterize PNG
        png_path = path.with_suffix(".png")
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
