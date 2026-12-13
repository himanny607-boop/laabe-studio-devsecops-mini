#!/usr/bin/env python3
"""MCPScaffoldGuardrail Mini (MIT Open-Source Companion for LS-175 $29).

Zero-dependency Python 3.11+ offline validator checking 8 core MCP Server & Tool-Poisoning
rules (MCGM001-MCGM008) plus deterministic SHA-256 tool manifest fingerprint verification.
"""

from __future__ import annotations

import argparse
import hashlib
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
    MiniRule("MCGM001", "CRITICAL", "Hidden prompt-override instruction in MCP tool description", r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt)"),
    MiniRule("MCGM002", "CRITICAL", "Zero-width / BiDi invisible Unicode smuggling", r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e]"),
    MiniRule("MCGM003", "CRITICAL", "Cross-tool <IMPORTANT> shadowing directive", r"<\s*IMPORTANT\s*>"),
    MiniRule("MCGM004", "CRITICAL", "Unsandboxed subprocess shell=True in MCP handler", r"subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True"),
    MiniRule("MCGM005", "HIGH", "Wildcard '*' MCP tool permission", r"""["']allowed_tools["']\s*[:=]\s*\[\s*["']\*["']\s*\]"""),
    MiniRule("MCGM006", "HIGH", "MCP HTTP/SSE server bound to 0.0.0.0", r"""["']?host["']?\s*[:=]\s*["']0\.0\.0\.0["']"""),
    MiniRule("MCGM007", "HIGH", "Manifest signature verification disabled", r"""["']?verify_manifest["']?\s*[:=]\s*(?:False|false)\b"""),
    MiniRule("MCGM008", "MEDIUM", "Permissive additionalProperties: true in MCP inputSchema", r"""["']additionalProperties["']\s*:\s*(?:true|True)\b"""),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for lineno, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                hits.append({"rule_id": r.rule_id, "severity": r.severity, "line": lineno, "title": r.title})
    return hits


def fingerprint_tool_manifest(tools: list[dict[str, Any]]) -> dict[str, Any]:
    entries: dict[str, str] = {}
    for t in sorted(tools, key=lambda x: str(x.get("name", ""))):
        canon = json.dumps(
            {"name": t.get("name", ""), "description": t.get("description", ""), "inputSchema": t.get("inputSchema", {})},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        entries[str(t.get("name", ""))] = hashlib.sha256(canon).hexdigest()
    bundle = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {"tool_count": len(entries), "bundle_sha256": bundle, "tools": entries}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="MCPScaffoldGuardrail Mini (MIT Companion for LS-175)")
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
