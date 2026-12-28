#!/usr/bin/env python3
"""Make the README's tour from the recordings: assets/yip-tour.mp4 and .gif.

One chapter per feature: a title, a sentence that explains it, and the clip that
scripts/record-demos.sh recorded, a little faster than it ran. Nothing in the clips is changed; a wide
table may run off the right edge.

    scripts/make-tour.py             # needs Pillow and ffmpeg
    scripts/make-tour.py --still 5 out.png   # one frame of chapter 5, to check
"""
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1280, 720, 15
BG, PANEL, TEXT, DIM, ACCENT = "#120d1d", "#1c1429", "#f5e9f7", "#b9a9c9", "#ff8a3c"
VERSION = "0.3.0"
# How much faster than real time the clips run, and how long each stands still
# at its start (to read the title) and at its end (to read the result).
SPEED, LEAD, HOLD = 1.3, 1.5, 3.5

# clip, title, explanation
CHAPTERS = [
    ("demo-wan", "Fast where the network is bad",
     "Two real servers, Virginia and Tokyo. The link drops 2% of all packets: plain TCP crawls, "
     "yip repairs the loss before TCP notices it."),
    ("demo-loss", "Compared on one bad link",
     "5% loss each way, 100 ms round trip: plain TCP, WireGuard and yip, one after the other."),
    ("demo-keys", "Repairs itself, with post-quantum keys",
     "Lost packets are rebuilt from spare data (FEC) or sent again. Every session uses ML-KEM keys, "
     "and replaces them about every two minutes."),
    ("demo-join", "Join with one ticket",
     "Your own server hands out a ticket. A new device gets an address and knows the others: "
     "nothing else to set up."),
    ("demo-nat", "Gets through home routers",
     "Both sides are behind a router and no port is open. A relay introduces them; "
     "the traffic then goes straight across."),
    ("demo-roam", "Change networks without a break",
     "A phone leaves the Wi-Fi in the middle of a ping and carries on over mobile data, in the same session."),
    ("demo-exit", "Send everything through home",
     "An exit node: all traffic leaves through another machine, so websites see that address."),
    ("demo-hide", "Hard to spot as a VPN",
     "The same ping four ways, named by Wireshark: WireGuard is recognised at once, yip reads as UDP, "
     "QUIC or TLS. CI checks this with five inspection engines."),
    ("demo-pad", "Hides packet sizes too",
     "Sizes give away what you do, even when encrypted. Padding and decoys leave only a few sizes to see."),
    ("demo-ca", "No single key to steal",
     "The mesh's certificate authority is split over three machines. Any two can sign, "
     "so one can fail or be stolen."),
    ("demo-bert", "Tests the line itself",
     "A bit error rate test, like a line engineer's: it tells a link that damages bits from one that drops packets."),
    ("demo-xdp", "A fast path into the network card",
     "Experimental AF_XDP: more than a gigabit per second from Tokyo to Virginia over the public internet."),
    ("yipctl-top", "See what is going on",
     "A live view of every peer: round trip, traffic, and how many packets were repaired."),
    ("demo-tools", "Names, routes, invitations",
     "Devices have names, the map and routes are one command away, and a phone joins with a QR code."),
]


def font(size, weight="Regular"):
    for name in (f"JetBrainsMonoNerdFont-{weight}.ttf", f"JetBrainsMono-{weight}.ttf", "DejaVuSansMono.ttf"):
        for path in (name, f"/usr/share/fonts/NerdFonts/ttf/{name}", f"/usr/share/fonts/TTF/{name}"):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                pass
    raise SystemExit("no monospace font found")


def wrap(draw, text, f, width):
    lines, line = [], ""
    for word in text.split():
        if draw.textlength(f"{line} {word}".strip(), font=f) > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    return [*lines, line]


def clip_frames(name):
    """The clip's frames as (seconds shown, image), cropped to what is ever drawn on."""
    im = Image.open(f"assets/{name}.gif")
    frames, box = [], None
    for i in range(im.n_frames):
        im.seek(i)
        f = im.convert("RGB")
        lit = f.convert("L").point(lambda v: 255 if v > 60 else 0).getbbox()
        if lit:
            box = lit if box is None else (0, 0, max(box[2], lit[2]), max(box[3], lit[3]))
        frames.append((im.info.get("duration", 100) / 1000, f))
    right, bottom = min(im.width, box[2] + 12), min(im.height, box[3] + 12)
    return [(t, f.crop((0, 0, right, bottom))) for t, f in frames]


def chapter(n, name, title, text):
    """Yield the chapter's frames at FPS."""
    base = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(base)
    d.rectangle((0, 0, W, 132), fill=PANEL)
    d.text((32, 16), title, font=font(30, "Bold"), fill=ACCENT)
    d.text((W - 32, 24), f"{n}/{len(CHAPTERS)}", font=font(18), fill=DIM, anchor="ra")
    for i, line in enumerate(wrap(d, text, font(18), W - 64)):
        d.text((32, 62 + i * 27), line, font=font(18), fill=TEXT)
    d.rectangle((0, H - 5, W * n // len(CHAPTERS), H), fill=ACCENT)
    frames = clip_frames(name)
    # As large as the width allows; a clip that is then too tall scrolls with its text.
    view = (W - 40, H - 132 - 26)
    scale = min(max(view[0] / frames[0][1].width, 1.12), 1.3)
    size = (int(frames[0][1].width * scale), int(frames[0][1].height * scale))
    at, times = 0.0, []
    for t, _ in frames:
        times.append(at)
        at += t
    # The recording ends with a long still frame of its own: HOLD replaces it.
    seconds = LEAD + times[-1] / SPEED + HOLD
    last, shown = None, None
    for k in range(int(seconds * FPS)):
        now = max(0.0, k / FPS - LEAD) * SPEED
        i = max(j for j, t in enumerate(times) if t <= now)
        if i != last:
            shown = base.copy()
            f = frames[i][1]
            lit = f.convert("L").point(lambda v: 255 if v > 60 else 0).getbbox()
            bottom = int((lit[3] if lit else 0) * scale) + 14
            top = max(0, min(bottom, size[1]) - view[1])
            shown.paste(f.resize(size, Image.LANCZOS).crop((0, top, min(size[0], view[0]), min(size[1], top + view[1]))), (20, 144))
            last = i
        yield shown


def card(lines, seconds, logo=False):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    y = 120
    if logo:
        mark = Image.open("assets/yip.png").convert("RGBA")
        mark.thumbnail((420, 300))
        im.paste(mark, ((W - mark.width) // 2, 70), mark)
        y = 90 + mark.height
    for text, size, color, weight in lines:
        d.text((W // 2, y), text, font=font(size, weight), fill=color, anchor="ma")
        y += int(size * 1.75)
    for _ in range(int(seconds * FPS)):
        yield im


def film():
    yield from card([
        ("A mesh VPN that keeps going when the network does not", 28, TEXT, "Bold"),
        (f"Everything here is a recording of a real run of {VERSION}, a little sped up.", 19, DIM, "Regular"),
    ], 5, logo=True)
    for n, c in enumerate(CHAPTERS, 1):
        yield from chapter(n, *c)
    yield from card([
        (f"yip {VERSION}", 40, ACCENT, "Bold"),
        ("github.com/femboyisp/yip", 26, TEXT, "Regular"),
        ("Free software, AGPL-3.0. Linux today; more systems are on the way.", 19, DIM, "Regular"),
    ], 6, logo=True)


def main():
    if sys.argv[1:2] == ["--still"]:
        *_, last = chapter(int(sys.argv[2]), *CHAPTERS[int(sys.argv[2]) - 1])
        last.save(sys.argv[3])
        return
    mp4, gif = "assets/yip-tour.mp4", "assets/yip-tour.gif"
    p = subprocess.Popen(
        ["ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
         "-i", "-", "-c:v", "libx264", "-preset", "slow", "-crf", "24", "-pix_fmt", "yuv420p",
         "-movflags", "+faststart", mp4], stdin=subprocess.PIPE)
    for f in film():
        p.stdin.write(f.tobytes())
    p.stdin.close()
    if p.wait():
        raise SystemExit("ffmpeg failed")
    subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-y", "-i", mp4, "-filter_complex",
         "fps=5,scale=1000:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=48:stats_mode=diff[p];"
         "[b][p]paletteuse=dither=none:diff_mode=rectangle", gif], check=True)


main()
