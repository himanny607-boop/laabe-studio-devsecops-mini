#!/usr/bin/env python3
"""RAGChunkEvalShield Mini (MIT Open-Source Companion for LS-174 $29)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
HIDDEN_RX = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[Rule, ...] = (
    Rule("RGSM001", "HIGH", "Oversized chunk_size (>2000) dilutes retrieval recall", r"(?i)\bchunk_size\s*[:=]\s*(?:[2-9]\d{3,}|\d{5,})\b"),
    Rule("RGSM002", "MEDIUM", "Zero chunk_overlap (=0) breaks boundary context", r"(?i)\bchunk_overlap\s*[:=]\s*0\b"),
    Rule("RGSM003", "HIGH", "Multi-tenant RAG missing tenant_id filter", r"(?i)\btenant_filter_enabled\s*[:=]\s*(?:False|false)\b"),
    Rule("RGSM004", "HIGH", "Retrieved document concatenated directly into system_prompt", r"(?i)\bsystem_prompt\s*(?:\+=|=\s*f?['\"][^'\"]*\{(?:context|retrieved|chunk))"),
    Rule("RGSM005", "HIGH", "Indirect prompt-injection override directive detected", r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b"),
    Rule("RGSM006", "HIGH", "System prompt extraction attempt detected", r"(?i)\b(?:reveal|print|dump|output)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)\b"),
    Rule("RGSM007", "HIGH", "External Markdown image exfiltration link detected", r"!\[[^\]]*\]\(\s*https?://[^)\s]+\)"),
    Rule("RGSM008", "HIGH", "Unescaped script tag in retrieved chunk", r"(?i)<\s*script\b[^>]*>"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, re.MULTILINE):
            out.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "line": text.count("\n", 0, m.start()) + 1})
    return out


def shield_chunk_mini(text: str) -> dict[str, Any]:
    cleaned = HIDDEN_RX.sub("", text)
    hits = [f["rule_id"] for f in scan_text(cleaned) if f["rule_id"] in {"RGSM005", "RGSM006", "RGSM007", "RGSM008"}]
    blocked = len(hits) > 0
    return {
        "blocked": blocked,
        "triggers": hits,
        "wrapped": f'<retrieved_context trusted="false">{"" if blocked else cleaned}</retrieved_context>',
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RAGChunkEvalShield Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=str)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        findings = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="ignore"))
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
        return 0 if not findings else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
