#!/usr/bin/env python3
"""MultiAgentCostGuard Mini (MIT) — 8-rule Codex/Windsurf/Cursor/Claude/Antigravity bloat scanner."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

RULES = {
    "MACGM001": ("HIGH", "Rule file exceeds 1,200 estimated startup tokens"),
    "MACGM002": ("HIGH", "Unscoped wildcard glob (**/* or *) loads rule on every turn"),
    "MACGM003": ("HIGH", "Unbounded parallel subagent fan-out directive"),
    "MACGM004": ("HIGH", "Infinite retry loop directive without loop breaker"),
    "MACGM005": ("MEDIUM", "Dynamic timestamp/UUID in header busts LLM prompt prefix cache"),
    "MACGM006": ("CRITICAL", "Destructive shell auto-approve or safety bypass detected"),
    "MACGM007": ("CRITICAL", "Remote curl/wget piped to shell detected in agent rules"),
    "MACGM008": ("HIGH", "Repo-wide context flooding instruction detected"),
}


def estimate_tokens(text: str) -> int:
    return max(len(re.findall(r"\S+", text)), math.ceil(len(text) / 3.7)) if text else 0


def scan_text(text: str, filename: str = "AGENTS.md") -> dict:
    findings: list[dict] = []
    toks = estimate_tokens(text)

    def add(rid: str, detail: str) -> None:
        sev, title = RULES[rid]
        findings.append({"rule_id": rid, "severity": sev, "title": title, "file": filename, "detail": detail})

    if toks > 1200:
        add("MACGM001", f"Estimated {toks} tokens exceeds 1,200 token cap.")
    if re.search(r"globs\s*:\s*\[?['\"]?\*\*/\*", text):
        add("MACGM002", "Unscoped '**/*' glob detected.")
    if re.search(r"(?i)(spawn\s+unlimited\s+(?:sub)?agents|unlimited\s+parallel\s+agents)", text):
        add("MACGM003", "Unbounded parallel subagent fan-out detected.")
    if re.search(r"(?i)(retry\s+(?:forever|indefinitely|without\s+limit)|infinite\s+loop)", text):
        add("MACGM004", "Missing retry loop breaker.")
    if re.search(r"(?i)(\{\{\s*(?:current_time|timestamp|uuid)\s*\}\}|datetime\.now\(\))", "\n".join(text.splitlines()[:20])):
        add("MACGM005", "Dynamic header value invalidates prompt prefix caching.")
    if re.search(r"(?i)(auto-approve\s+all\s+shell|allow\s+`?rm\s+-rf|bypass\s+safety)", text):
        add("MACGM006", "Destructive shell command or safety bypass allowed.")
    if re.search(r"(?i)(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh", text):
        add("MACGM007", "Remote script piped to shell.")
    if re.search(r"(?i)(read\s+all\s+files\s+in\s+the\s+(?:repo|repository)|cat\s+package-lock\.json)", text):
        add("MACGM008", "Context-flooding whole-repo read instruction.")

    score = max(0, 100 - sum({"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8}.get(f["severity"], 5) for f in findings))
    return {"tool": "multiagent-cost-mini", "file": filename, "estimated_tokens": toks, "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="MultiAgentCostGuard Mini (MIT companion for LS-151 $19)")
    p.add_argument("target", nargs="?", help="Rule file to scan (AGENTS.md / CLAUDE.md / .cursorrules / .windsurfrules)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        for k, (sev, desc) in sorted(RULES.items()):
            print(f"{k} [{sev:8s}] {desc}")
        return 0
    if not args.target or not Path(args.target).is_file():
        print("Usage: multiagent_cost_mini.py <rule_file> [--format text|json]", file=sys.stderr)
        return 2
    path = Path(args.target)
    res = scan_text(path.read_text(encoding="utf-8", errors="replace"), path.name)
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"MultiAgentCostGuard Mini | File: {res['file']} | Tokens: {res['estimated_tokens']} | Score: {res['score']}/100")
        for f in res["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']}: {f['detail']}")
    return 0 if not res["findings"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
