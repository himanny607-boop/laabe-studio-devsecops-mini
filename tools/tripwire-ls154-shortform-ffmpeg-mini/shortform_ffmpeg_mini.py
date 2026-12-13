#!/usr/bin/env python3
"""ShortFormFFmpeg Mini (MIT) — 8-rule 9:16 vertical video & EBU R128 -14.5 LUFS checker."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RULES = {
    "SFVM001": ("HIGH", "Canvas must be exact 9:16 vertical aspect ratio (>= 1080x1920)."),
    "SFVM002": ("HIGH", "Opening hook scene duration must be <= 3.0 seconds."),
    "SFVM003": ("HIGH", "Overlay/FTC watermark box must stay inside 9:16 safe zone (x:60..940, y:150..1540)."),
    "SFVM004": ("CRITICAL", "Commercial video must include explicit FTC disclosure (#ad / Sponsored / Paid Partnership / Affiliate)."),
    "SFVM005": ("HIGH", "EBU R128 integrated loudness target must be within [-15.0, -14.0] LUFS (-14.5 LUFS ideal)."),
    "SFVM006": ("HIGH", "Audio true peak must not exceed -1.0 dBTP."),
    "SFVM007": ("MEDIUM", "Export codec must be libx264 + yuv420p + faststart=true."),
    "SFVM008": ("CRITICAL", "Asset paths must not contain shell metacharacters or '../' traversal."),
}

UNSAFE_PATH_RE = re.compile(r"[;&|`$<>\r\n]|\.\./")
FTC_TERMS = ("#ad", "sponsored", "paid partnership", "affiliate", "ad:")


def check_safe_box(x: int, y: int, w: int, h: int) -> bool:
    return w > 0 and h > 0 and x >= 60 and (x + w) <= 940 and y >= 150 and (y + h) <= 1540


def audit_storyboard_mini(doc: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    def add(rid: str, msg: str) -> None:
        sev, _ = RULES[rid]
        findings.append({"rule_id": rid, "severity": sev, "message": msg})

    canvas = doc.get("canvas", {}) if isinstance(doc.get("canvas"), dict) else {}
    w = int(canvas.get("width", 0) or 0)
    h = int(canvas.get("height", 0) or 0)
    if w < 1080 or h < 1920 or abs((w / max(1, h)) - (9.0 / 16.0)) > 0.005:
        add("SFVM001", f"Invalid 9:16 canvas: {w}x{h}.")

    scenes = doc.get("scenes", []) if isinstance(doc.get("scenes"), list) else []
    if scenes:
        hook_dur = float(scenes[0].get("duration_sec", 0) or 0)
        if hook_dur <= 0 or hook_dur > 3.0:
            add("SFVM002", f"Opening hook duration {hook_dur}s exceeds 3.0s.")

    for ov in doc.get("overlays", []) if isinstance(doc.get("overlays"), list) else []:
        if not check_safe_box(int(ov.get("x", 0)), int(ov.get("y", 0)), int(ov.get("w", 0)), int(ov.get("h", 0))):
            add("SFVM003", f"Overlay {ov.get('name', 'unnamed')} collides with 9:16 UI safe zone.")

    ftc = doc.get("ftc_disclosure", {}) if isinstance(doc.get("ftc_disclosure"), dict) else {}
    if doc.get("commercial_content", True):
        label = str(ftc.get("label", "")).lower()
        if not ftc.get("required", False) or not any(t in label for t in FTC_TERMS):
            add("SFVM004", "Missing required explicit FTC disclosure.")
        box = ftc.get("box", {}) if isinstance(ftc.get("box"), dict) else {}
        if ftc.get("required", False) and not check_safe_box(int(box.get("x", 0)), int(box.get("y", 0)), int(box.get("w", 0)), int(box.get("h", 0))):
            add("SFVM003", "FTC watermark box collides with 9:16 UI safe zone.")

    audio = doc.get("audio", {}) if isinstance(doc.get("audio"), dict) else {}
    lufs = float(audio.get("target_lufs", 0.0) or 0.0)
    if lufs < -15.0 or lufs > -14.0:
        add("SFVM005", f"target_lufs={lufs} outside [-15.0, -14.0].")
    tp = float(audio.get("true_peak_dbtp", 0.0) if audio.get("true_peak_dbtp") is not None else 0.0)
    if tp > -1.0:
        add("SFVM006", f"true_peak_dbtp={tp} exceeds -1.0 dBTP.")

    exp = doc.get("export", {}) if isinstance(doc.get("export"), dict) else {}
    if exp.get("video_codec") != "libx264" or exp.get("pixel_format") != "yuv420p" or not exp.get("faststart"):
        add("SFVM007", "Export must use libx264 + yuv420p + faststart=true.")

    paths = [str(audio.get("voiceover_path", ""))] + [str(s.get("asset_path", "")) for s in scenes if isinstance(s, dict)]
    for p in paths:
        if p and (UNSAFE_PATH_RE.search(p) or p.startswith("-")):
            add("SFVM008", f"Unsafe asset path detected: {p!r}.")

    return {
        "tool": "ShortFormFFmpeg Mini (MIT)",
        "status": "PASS" if not findings else "FAIL",
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ShortFormFFmpeg Mini — MIT companion for LS-154 ($19)")
    ap.add_argument("storyboard", nargs="?", help="Path to storyboard JSON")
    ap.add_argument("--list-rules", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": k, "severity": v[0], "description": v[1]} for k, v in RULES.items()], indent=2))
        return 0
    if not args.storyboard:
        ap.error("Provide storyboard JSON or --list-rules")
    doc = json.loads(Path(args.storyboard).read_text(encoding="utf-8"))
    res = audit_storyboard_mini(doc)
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
