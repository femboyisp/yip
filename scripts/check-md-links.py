#!/usr/bin/env python3
"""Check relative links and #anchors in the repo's Markdown docs.

Usage: check-md-links.py [FILE.md ...]   (default: README.md, docs/*.md,
crates/*/README.md, examples/**/README.md)

For every `[text](target)` that is not an absolute URL, the target file must
exist, and a `#fragment` must match a heading of that file, slugged the way
GitHub does it. Exits 1 and lists every broken link.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"(?<!!)\[(?:[^\]\[]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE = re.compile(r"^\s*(```|~~~)")


def slug(text):
    """GitHub's heading anchor: lowercase, drop punctuation, spaces to '-'."""
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def strip_code(lines, inline=True):
    """Lines outside fenced code blocks (blank inside), inline code removed
    unless `inline` is false."""
    out, fenced = [], False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
            out.append("")
            continue
        if fenced:
            out.append("")
        else:
            out.append(re.sub(r"`[^`]*`", "", line) if inline else line)
    return out


_anchors = {}


def anchors(path):
    if path not in _anchors:
        seen, found = {}, set()
        for line in strip_code(path.read_text(encoding="utf-8").splitlines(), inline=False):
            m = HEADING.match(line)
            if not m:
                continue
            base = slug(m.group(2))
            n = seen.get(base, 0)
            seen[base] = n + 1
            found.add(base if n == 0 else f"{base}-{n}")
        found.update(re.findall(r'<a\s+(?:name|id)="([^"]+)"', path.read_text(encoding="utf-8")))
        _anchors[path] = found
    return _anchors[path]


def check(path):
    errors = []
    lines = strip_code(path.read_text(encoding="utf-8").splitlines())
    for lineno, line in enumerate(lines, 1):
        for m in list(LINK.finditer(line)) + list(IMAGE.finditer(line)):
            target = m.group(1)
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue  # http:, https:, mailto: ...
            file_part, _, frag = target.partition("#")
            dest = path if not file_part else (path.parent / file_part).resolve()
            shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
            where = f"{shown}:{lineno}: {target}"
            if not dest.exists():
                errors.append(f"{where}: no such file")
            elif frag and dest.suffix == ".md" and frag not in anchors(dest):
                errors.append(f"{where}: no heading #{frag}")
    return errors


def main(argv):
    if argv:
        files = [Path(a).resolve() for a in argv]
    else:
        files = [ROOT / "README.md"]
        files += sorted((ROOT / "docs").glob("*.md"))
        files += sorted(ROOT.glob("crates/*/README.md"))
        files += sorted(ROOT.glob("examples/**/README.md"))
    errors = [e for f in files for e in check(f)]
    for e in errors:
        print(e)
    if errors:
        print(f"check-md-links: {len(errors)} broken link(s)")
        return 1
    print(f"check-md-links: {len(files)} files, all links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
