#!/usr/bin/env python3
"""GraphQL Depth, BatchAttack & Field AuthZ Mini (MIT · 8 Core Rules · LS-205 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "GQLM001", "severity": "CRITICAL", "title": "max_query_depth exceeds 8 levels"},
    {"rule_id": "GQLM002", "severity": "CRITICAL", "title": "max_complexity exceeds 1000 points"},
    {"rule_id": "GQLM003", "severity": "CRITICAL", "title": "max_batch_size exceeds 10 operations"},
    {"rule_id": "GQLM004", "severity": "CRITICAL", "title": "max_aliases exceeds 15 aliases"},
    {"rule_id": "GQLM005", "severity": "CRITICAL", "title": "Field-level AuthZ enforcement disabled"},
    {"rule_id": "GQLM006", "severity": "CRITICAL", "title": "Production introspection enabled"},
    {"rule_id": "GQLM007", "severity": "HIGH", "title": "Persisted queries / safelist disabled"},
    {"rule_id": "GQLM008", "severity": "HIGH", "title": "Cost-weighted rate limiting disabled"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if int(cfg.get("max_query_depth", 99)) > 8:
        out.append(RULES[0])
    if int(cfg.get("max_complexity", 99999)) > 1000:
        out.append(RULES[1])
    if int(cfg.get("max_batch_size", 999)) > 10:
        out.append(RULES[2])
    if int(cfg.get("max_aliases", 999)) > 15:
        out.append(RULES[3])
    if not bool(cfg.get("field_level_authz_enforced", False)):
        out.append(RULES[4])
    if bool(cfg.get("introspection_enabled", True)):
        out.append(RULES[5])
    if not bool(cfg.get("persisted_queries_required", False)):
        out.append(RULES[6])
    if not bool(cfg.get("cost_weighted_ratelimit", False)):
        out.append(RULES[7])
    return out


def measure_depth(query: str) -> int:
    cur = 0
    best = 0
    for ch in query:
        if ch == "{":
            cur += 1
            best = max(best, cur)
        elif ch == "}":
            cur = max(0, cur - 1)
    return best


def allow_batch(batch_size: int, max_batch: int = 10) -> bool:
    return 1 <= batch_size <= max_batch


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="GraphQL Depth & Batch Guard Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--measure-depth", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.measure_depth is not None:
        d = measure_depth(args.measure_depth)
        print(json.dumps({"depth": d, "within_default_cap": d <= 8}))
        return 0 if d <= 8 else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
