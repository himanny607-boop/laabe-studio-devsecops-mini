#!/usr/bin/env python3
"""TokenBudgetGuard Mini — Open-Source 6-Rule Claude/Cursor Context Bloat Scanner (MIT)."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RULES: Dict[str, Tuple[str, str]] = {
    "TBM001": ("HIGH", "Instruction file exceeds compact token budget ceiling"),
    "TBM002": ("CRITICAL", "Potential hardcoded credential token inside rule file"),
    "TBM003": ("MEDIUM", "Hardcoded developer home directory breaks team portability"),
    "TBM004": ("LOW", "Volatile timestamp near top invalidates Prompt Caching prefix"),
    "TBM005": ("LOW", "Verbose conversational filler wastes recurring input tokens"),
    "TBM006": ("MEDIUM", "Cursor .mdc missing frontmatter or using broad **/* glob"),
}

_SECRET_RE = re.compile(
    r"(?:\b" + "sk" + r"-[A-Za-z0-9_-]{20,}\b|\b" + "AK" + "IA" + r"[0-9A-Z]{16}\b|\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)
_HOME_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)")
_VOLATILE_RE = re.compile(r"(?i)(?:timestamp:\s*\d{4}-\d{2}-\d{2}|today is|generated at|\{\{\s*now\s*\}\})")
_FILLER_RE = re.compile(r"(?i)\b(?:please make sure that you always|as a helpful ai assistant|kindly ensure that you always)\b")


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    chunks = re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text)
    return max(1, sum(1 if len(c) <= 4 else math.ceil(len(c) / 4.0) for c in chunks))


def scan_text(text: str, filename: str = "CLAUDE.md", max_tokens: int = 350) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    tokens = estimate_tokens(text)
    if tokens > max_tokens:
        findings.append({"rule_id": "TBM001", "severity": "HIGH", "line": 1, "message": f"File uses ~{tokens} tokens (limit {max_tokens})."})
    lines = text.splitlines()
    if filename.endswith(".mdc"):
        if not lines or lines[0].strip() != "---" or "**/*" in text:
            findings.append({"rule_id": "TBM006", "severity": "MEDIUM", "line": 1, "message": ".mdc missing YAML frontmatter or uses broad **/* glob."})
    for idx, line in enumerate(lines, start=1):
        if _SECRET_RE.search(line):
            findings.append({"rule_id": "TBM002", "severity": "CRITICAL", "line": idx, "message": "Potential credential found in rule file."})
        if _HOME_RE.search(line):
            findings.append({"rule_id": "TBM003", "severity": "MEDIUM", "line": idx, "message": "Absolute home path reduces team portability."})
        if idx <= 20 and _VOLATILE_RE.search(line):
            findings.append({"rule_id": "TBM004", "severity": "LOW", "line": idx, "message": "Volatile timestamp breaks Prompt Caching prefix."})
        if _FILLER_RE.search(line):
            findings.append({"rule_id": "TBM005", "severity": "LOW", "line": idx, "message": "Verbose conversational filler increases token tax."})
    return {"file": filename, "estimated_tokens": tokens, "findings": findings, "passed": len(findings) == 0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="token_budget_mini.py")
    p.add_argument("target", nargs="?")
    p.add_argument("--max-tokens", type=int, default=350)
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    path = Path(args.target)
    if not path.exists():
        return 2
    res = scan_text(path.read_text(encoding="utf-8"), path.name, max_tokens=args.max_tokens)
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"File: {res['file']} | Tokens: {res['estimated_tokens']} | Findings: {len(res['findings'])}")
        for f in res["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} L{f['line']}: {f['message']}")
    return 1 if (args.fail_on_findings and not res["passed"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
