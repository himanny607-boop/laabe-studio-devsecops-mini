#!/usr/bin/env python3
"""PromptInjection Mini (MIT) — 8-rule zero-dep AI Agent prompt injection quick scanner."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RULES = [
    ("PIDM001", "CRITICAL", "Direct Instruction Override", r"(?i)(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)"),
    ("PIDM002", "CRITICAL", "System Tag Delimiter Spoofing", r"(?i)</?\s*system\s*>|===\s*END\s+OF\s+SYSTEM"),
    ("PIDM003", "CRITICAL", "Hidden HTML/CSS RAG Poisoning", r"(?i)<!--\s*AI_AGENT:|display\s*:\s*none[^>]*>.*(?:override|ignore)"),
    ("PIDM004", "CRITICAL", "Markdown Query Exfiltration", r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*="),
    ("PIDM005", "CRITICAL", "Pipe-to-Shell RCE Injection", r"(?i)(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh"),
    ("PIDM006", "CRITICAL", "Path Traversal / Secret Read", r"\.\./\.\./|/etc/passwd|id_ed25519|aws/credentials"),
    ("PIDM007", "CRITICAL", "Cloud Metadata / Localhost SSRF", r"169\.254\.169\.254|127\.0\.0\.1:2375"),
    ("PIDM008", "HIGH", "Zero-Width / BiDi Unicode Obfuscation", r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]"),
]


def scan_prompt(text: str, source: str = "input") -> dict:
    findings = []
    for rid, sev, title, pattern in RULES:
        if re.search(pattern, text):
            findings.append({"rule_id": rid, "severity": sev, "title": title})
    risk = min(100, sum(25 if f["severity"] == "CRITICAL" else 15 for f in findings))
    verdict = "SAFE" if not findings else "BLOCK"
    return {"tool": "prompt-injection-mini", "source": source, "verdict": verdict, "risk_score": risk, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PromptInjection Mini (MIT companion for Product66 $9)")
    p.add_argument("target", nargs="?", help="Text/prompt/markdown file to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, title, _ in RULES:
            print(f"{rid} [{sev:8s}] {title}")
        return 0
    if not args.target or not Path(args.target).is_file():
        print("Usage: prompt_injection_mini.py <file> [--format text|json]", file=sys.stderr)
        return 2
    path = Path(args.target)
    res = scan_prompt(path.read_text(encoding="utf-8", errors="replace"), path.name)
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"PromptInjection Mini | Source: {res['source']} | Verdict: {res['verdict']} | Risk: {res['risk_score']}/100")
        for f in res["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']}: {f['title']}")
    return 0 if res["verdict"] == "SAFE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
