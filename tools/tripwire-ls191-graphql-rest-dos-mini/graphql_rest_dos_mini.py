#!/usr/bin/env python3
"""GraphQLRESTDoS Mini — 8-Rule GraphQL Depth-Limit DoS & REST Breaking-Change Validator."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "2.20.0"
SKU = "LS-191-MINI"
TOOL_NAME = "graphql-rest-dos-mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, pattern, remediation)
RULES: list[tuple[str, str, str, str, str]] = [
  [
    "GQLM001",
    "CRITICAL",
    "GraphQL query depth limit disabled",
    "\"?max_query_depth\"?\\s*[:=]\\s*(0|null|false)",
    "Enforce max_query_depth <= 6."
  ],
  [
    "GQLM002",
    "CRITICAL",
    "GraphQL complexity budget disabled",
    "\"?max_query_complexity\"?\\s*[:=]\\s*(0|null|false)",
    "Cap static query complexity <= 500."
  ],
  [
    "GQLM003",
    "HIGH",
    "GraphQL introspection enabled in production",
    "\"?introspection_enabled\"?\\s*[:=]\\s*true",
    "Disable introspection in production."
  ],
  [
    "GQLM004",
    "HIGH",
    "Alias batching limit missing",
    "\"?max_aliases\"?\\s*[:=]\\s*(0|null|false)",
    "Set max_aliases <= 10."
  ],
  [
    "GQLM005",
    "CRITICAL",
    "REST/GraphQL breaking-change CI gate disabled",
    "\"?block_breaking_changes\"?\\s*[:=]\\s*false",
    "Enable breaking-change CI schema diff gate."
  ],
  [
    "GQLM006",
    "HIGH",
    "Wildcard CORS origin (*)",
    "\"?cors_allow_origin\"?\\s*[:=]\\s*\"\\*\"",
    "Use explicit allowed origins."
  ],
  [
    "GQLM007",
    "CRITICAL",
    "Unauthenticated mutations allowed",
    "\"?allow_unauthenticated_mutations\"?\\s*[:=]\\s*true",
    "Require verified auth on all mutations."
  ],
  [
    "GQLM008",
    "HIGH",
    "API rate limiting disabled",
    "\"?rate_limit_enabled\"?\\s*[:=]\\s*false",
    "Enable per-tenant token-bucket rate limits."
  ]
]

COMPILED = [(rid, sev, title, re.compile(pat, re.IGNORECASE), rem) for rid, sev, title, pat, rem in RULES]


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str


def scan_text(text: str, filename: str = "<stdin>") -> list[Finding]:
    hits: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("//") or s.startswith("--"):
            continue
        for rid, sev, title, rx, rem in COMPILED:
            if rx.search(raw):
                key = (rid, lineno)
                if key not in seen:
                    seen.add(key)
                    hits.append(Finding(rid, sev, title, filename, lineno, s[:120], rem))
    return hits


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
    grade = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
    return score, grade


def calc_query_depth(query: str, max_depth: int = 6) -> dict[str, Any]:
    d = peak = 0
    for ch in query:
        if ch == "{":
            d += 1
            peak = max(peak, d)
        elif ch == "}":
            d = max(0, d - 1)
    return {"depth": peak, "max_depth": max_depth, "allowed": peak <= max_depth and "__schema" not in query}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog=TOOL_NAME, description="GraphQLRESTDoS Mini — 8-Rule GraphQL Depth-Limit DoS & REST Breaking-Change Validator.")
    p.add_argument("target", nargs="?", help="File to validate")
    p.add_argument("--list-rules", action="store_true", help="List all 8 MIT mini rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    p.add_argument("--calc-depth", help="Inline GraphQL query string to score for nesting depth DoS")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid, sev, title, _, rem in RULES:
            print(f"{rid} [{sev}] {title} -> {rem}")
        return 0

    if args.calc_depth:
        rep = calc_query_depth(args.calc_depth)
        print(json.dumps(rep, indent=2))
        return 0 if rep["allowed"] else 2

    if not args.target:
        p.print_help()
        return 1

    fp = Path(args.target)
    if not fp.exists():
        print(f"ERROR: Not found: {args.target}", file=sys.stderr)
        return 1

    hits = scan_text(fp.read_text(encoding="utf-8", errors="replace"), fp.name)
    score, grade = compute_score(hits)

    if args.format == "json":
        print(json.dumps({"tool": TOOL_NAME, "sku": SKU, "version": VERSION, "score": score, "grade": grade, "findings": [asdict(h) for h in hits]}, indent=2))
    else:
        print(f"{TOOL_NAME} v{VERSION} | Score: {score}/100 (Grade {grade}) | Findings: {len(hits)}")
        for h in hits:
            print(f"  [{h.severity}] {h.rule_id} L{h.line}: {h.title} -> {h.remediation}")

    if args.fail_on != "NONE":
        thr = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(h.severity, 0) >= thr for h in hits):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
