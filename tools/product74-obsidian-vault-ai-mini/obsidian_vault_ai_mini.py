#!/usr/bin/env python3
"""ObsidianVaultAI Mini (MIT Open-Source Companion for Product74 $9 — 100th Tool Milestone!).

Zero-dependency Python 3.11+ offline validator checking 8 core Obsidian Local-First Vault,
Frontmatter & AI Workflow hygiene rules (OBSM001-OBSM008) plus frontmatter readiness scorer.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("OBSM001", "CRITICAL", "Hardcoded API key or secret token in Markdown note", r"(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})"),
    MiniRule("OBSM002", "CRITICAL", "Prompt-injection override phrase embedded in clipped note", r"(?:ignore\s+(?:all\s+)?previous\s+instructions|<\s*IMPORTANT\s*>)"),
    MiniRule("OBSM003", "HIGH", "Local absolute machine path leaked (/Users/, /home/, /Volumes/)", r"(?:/Users/[A-Za-z0-9_.-]+|/home/[A-Za-z0-9_.-]+|/Volumes/[A-Za-z0-9_.-]+)"),
    MiniRule("OBSM004", "HIGH", "Tab character inside YAML frontmatter indentation", r"^\t+[a-zA-Z0-9_-]+\s*:"),
    MiniRule("OBSM005", "MEDIUM", "Insecure plaintext http:// remote image embed", r"!\[[^\]]*\]\(http://(?!127\.0\.0\.1|localhost)"),
    MiniRule("OBSM006", "MEDIUM", "Non-kebab uppercase/spaced YAML tag", r"tags:\s*\[[^\]]*[A-Z][^\]]*\]"),
    MiniRule("OBSM007", "MEDIUM", "Unresolved empty [[ ]] wikilink placeholder", r"\[\[\s*\]\]"),
    MiniRule("OBSM008", "LOW", "Invalid note status outside controlled enum", r"^status:\s*(?:wip|todo_random|broken)\b"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for r in RULES:
        flags = re.MULTILINE if r.rule_id in {"OBSM004", "OBSM006", "OBSM008"} else (re.IGNORECASE | re.MULTILINE)
        rx = re.compile(r.pattern, flags)
        for lineno, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                hits.append({"rule_id": r.rule_id, "severity": r.severity, "line": lineno, "title": r.title})
    return hits


def score_frontmatter_mini(note_text: str) -> dict[str, Any]:
    has_fm = note_text.startswith("---\n") and "\n---\n" in note_text[4:]
    checks = {
        "has_frontmatter": has_fm,
        "has_title": bool(re.search(r"^title:\s*\S+", note_text, re.MULTILINE)),
        "has_created_iso": bool(re.search(r"^created:\s*\d{4}-\d{2}-\d{2}\b", note_text, re.MULTILINE)),
        "has_tags": bool(re.search(r"^tags:\s*\[.+\]", note_text, re.MULTILINE)),
        "has_privacy": bool(re.search(r"^privacy:\s*(?:public|internal|restricted)\b", note_text, re.MULTILINE)),
    }
    score = sum(20 for ok in checks.values() if ok)
    return {"score": score, "ready_for_local_ai": score == 100 and not scan_text(note_text), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ObsidianVaultAI Mini (MIT Companion for Product74)")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--scan", type=str)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.json else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.scan:
        hits = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="replace"))
        print(json.dumps({"count": len(hits), "findings": hits}, indent=2))
        return 1 if hits else 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
