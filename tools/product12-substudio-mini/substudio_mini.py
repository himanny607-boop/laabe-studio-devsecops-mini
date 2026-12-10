#!/usr/bin/env python3
"""
SubStudio Mini v1.0.0 — Free Zero-Dependency SRT/VTT Cleaner & YouTube Chapters CLI
Brand: Laabe Studio (QuanTong Master Inc) | https://laabe-studio.pages.dev/
Gumroad: https://quantong4.gumroad.com/ | Support: quantong100001@gmail.com

Need ASS conversion, FPS stretch (23.976 <-> 25 <-> 29.97 <-> 30), Netflix/YouTube CPS QA Linter,
smart CJK/EN reflow, multilingual glossary enforcement, Show Notes, and the Offline Timeline Reviewer?
Upgrade to SubStudio Pro (LS-11, $89) or the 10-Toolkit Master Vault (LS-12, $149) at:
  https://laabe-studio.pages.dev/
"""

from __future__ import annotations

__version__ = "1.0.0"

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

LONG_TS_RE = re.compile(r"^(\d{1,3}):(\d{2}):(\d{2})[,.](\d{1,3})$")
SHORT_VTT_RE = re.compile(r"^(\d{2}):(\d{2})\.(\d{1,3})$")
TIMING_RE = re.compile(r"^\s*([0-9:.,]+)\s*-->\s*([0-9:.,]+)(?:\s+.*)?$")
CHAPTER_RE = re.compile(r"^\s*(?:\[(?:CHAPTER|CH|TOPIC)\s*:\s*(.+?)\]|##\s*(.+?))\s*$", re.IGNORECASE)


@dataclass
class MiniCue:
    index: int
    start_ms: int
    end_ms: int
    text: str


def parse_ts_ms(raw: str) -> int:
    s = raw.strip()
    m = LONG_TS_RE.match(s)
    if m:
        h, mn, sec, ms = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
        return ((h * 3600) + (mn * 60) + sec) * 1000 + int(ms.ljust(3, "0")[:3])
    m = SHORT_VTT_RE.match(s)
    if m:
        mn, sec, ms = int(m.group(1)), int(m.group(2)), m.group(3)
        return ((mn * 60) + sec) * 1000 + int(ms.ljust(3, "0")[:3])
    raise ValueError(f"Invalid timestamp: {raw!r}")


def fmt_ts(ms: int, sep: str = ",") -> str:
    clamped = max(0, int(round(ms)))
    h, rem = divmod(clamped, 3_600_000)
    m, rem = divmod(rem, 60_000)
    s, r = divmod(rem, 1000)
    return f"{h:02d}:{m:02d}:{s:02d}{sep}{r:03d}"


def fmt_yt_ts(ms: int, force_hours: bool = False) -> str:
    sec = max(0, int(ms // 1000))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h > 0 or force_hours:
        return f"{h:02d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def parse_srt_or_vtt(content: str) -> List[MiniCue]:
    """Parse and normalize SRT or WebVTT content (strips BOM, normalizes blank lines)."""
    clean = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not clean:
        return []
    blocks = re.split(r"\n{2,}", clean)
    cues: List[MiniCue] = []
    for i, block in enumerate(blocks):
        lines = block.split("\n")
        first = lines[0].strip()
        if i == 0 and first.startswith("WEBVTT"):
            continue
        if first.startswith(("NOTE", "STYLE", "REGION")):
            continue
        ti = -1
        match = None
        for idx, ln in enumerate(lines):
            m = TIMING_RE.match(ln)
            if m:
                ti = idx
                match = m
                break
        if match is None:
            continue
        body_lines = [ln.strip() for ln in lines[ti + 1 :] if ln.strip()]
        cues.append(
            MiniCue(
                index=len(cues) + 1,
                start_ms=parse_ts_ms(match.group(1)),
                end_ms=parse_ts_ms(match.group(2)),
                text="\n".join(body_lines),
            )
        )
    return cues


def to_srt(cues: List[MiniCue]) -> str:
    parts = [
        f"{i}\n{fmt_ts(c.start_ms, ',')} --> {fmt_ts(c.end_ms, ',')}\n{c.text}"
        for i, c in enumerate(cues, start=1)
    ]
    return "\n\n".join(parts) + ("\n" if parts else "")


def to_vtt(cues: List[MiniCue]) -> str:
    parts = ["WEBVTT"] + [
        f"{fmt_ts(c.start_ms, '.')} --> {fmt_ts(c.end_ms, '.')}\n{c.text}"
        for c in cues
    ]
    return "\n\n".join(parts) + "\n"


def shift_cues(cues: List[MiniCue], offset_ms: int) -> List[MiniCue]:
    """Shift all cues by offset_ms milliseconds with zero-floor clamping."""
    out: List[MiniCue] = []
    for c in cues:
        dur = max(0, c.end_ms - c.start_ms)
        new_start = c.start_ms + offset_ms
        new_end = c.end_ms + offset_ms
        if new_start < 0:
            new_start = 0
            new_end = dur
        out.append(MiniCue(c.index, new_start, max(0, new_end), c.text))
    return out


def extract_youtube_chapters(cues: List[MiniCue], interval_sec: int = 120) -> str:
    """Extract [CHAPTER: Title] / ## Title markers or auto-split by interval for YouTube."""
    if not cues:
        return ""
    total_ms = max(c.end_ms for c in cues)
    force_hours = total_ms >= 3_600_000
    items: List[tuple[int, str]] = []

    for c in cues:
        first = c.text.splitlines()[0].strip() if c.text.splitlines() else ""
        m = CHAPTER_RE.match(first)
        if m:
            items.append((c.start_ms, (m.group(1) or m.group(2) or "").strip()))

    if items:
        if items[0][0] > 0:
            items.insert(0, (0, "Intro"))
        else:
            items[0] = (0, items[0][1])
    else:
        step = max(15_000, interval_sec * 1000)
        last = -step
        for idx, c in enumerate(cues):
            if idx == 0:
                items.append((0, "Intro"))
                last = 0
            elif c.start_ms - last >= step:
                snippet = " ".join(c.text.splitlines()).strip()[:40] or f"Part {len(items) + 1}"
                items.append((c.start_ms, snippet))
                last = c.start_ms

    return "\n".join(f"{fmt_yt_ts(ts, force_hours)} {title}" for ts, title in items) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="substudio_mini",
        description="SubStudio Mini (Free) — Zero-Dependency SRT/VTT Cleaner, Millisecond Shifter & YouTube Chapters CLI",
    )
    parser.add_argument("--version", action="version", version=f"SubStudio Mini {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_c = sub.add_parser("convert", help="Clean and convert SRT <-> WebVTT losslessly.")
    p_c.add_argument("input", help="Input .srt or .vtt file.")
    p_c.add_argument("--to", choices=["srt", "vtt"], required=True)
    p_c.add_argument("-o", "--output", help="Output file path.")

    p_s = sub.add_parser("shift", help="Shift timestamps by exact milliseconds.")
    p_s.add_argument("input", help="Input .srt or .vtt file.")
    p_s.add_argument("--ms", type=int, required=True, help="Offset in ms (e.g. 500 or -300).")
    p_s.add_argument("--to", choices=["srt", "vtt"], default="srt")
    p_s.add_argument("-o", "--output", help="Output file path.")

    p_ch = sub.add_parser("chapters", help="Extract YouTube chapters from [CHAPTER: ...] tags or intervals.")
    p_ch.add_argument("input", help="Input .srt or .vtt file.")
    p_ch.add_argument("--interval-sec", type=int, default=120)
    p_ch.add_argument("-o", "--output", help="Output file path.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    raw = Path(args.input).read_text(encoding="utf-8-sig")
    cues = parse_srt_or_vtt(raw)

    if args.command == "convert":
        out = to_vtt(cues) if args.to == "vtt" else to_srt(cues)
    elif args.command == "shift":
        shifted = shift_cues(cues, args.ms)
        out = to_vtt(shifted) if args.to == "vtt" else to_srt(shifted)
    elif args.command == "chapters":
        out = extract_youtube_chapters(cues, interval_sec=args.interval_sec)
    else:
        return 1

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
