#!/usr/bin/env python3
"""CFEdgeSaaS Mini (MIT) — 8-rule Cloudflare Workers + D1 + R2 security & quota checker."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RULES = {
    "CFEM001": ("CRITICAL", "Hardcoded secret inside wrangler.toml [vars]."),
    "CFEM002": ("HIGH", "workers_dev = true exposes public preview URL in production."),
    "CFEM003": ("CRITICAL", "D1 SQL injection via template-literal interpolation in .prepare()."),
    "CFEM004": ("HIGH", "Unbounded SELECT * without LIMIT risks D1 5M/day free-tier exhaustion."),
    "CFEM005": ("CRITICAL", "Wildcard CORS Access-Control-Allow-Origin: '*'."),
    "CFEM006": ("CRITICAL", "Webhook route missing crypto.subtle.verify constant-time HMAC check."),
    "CFEM007": ("CRITICAL", "Dynamic eval() or new Function() forbidden in Edge Workers."),
    "CFEM008": ("HIGH", "Sensitive Authorization/secret/token logged via console.log()."),
}

SECRET_VAR_RE = re.compile(r"""(?im)^\s*[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|SIGNING_KEY)[A-Z0-9_]*\s*=\s*["'][^"']{4,}["']""")


def audit_edge_text(text: str, is_toml: bool = False) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    def add(rid: str, msg: str) -> None:
        findings.append({"rule_id": rid, "severity": RULES[rid][0], "message": msg})

    if is_toml:
        if SECRET_VAR_RE.search(text):
            add("CFEM001", "Secret-like key hardcoded in wrangler.toml [vars].")
        if re.search(r"(?m)^\s*workers_dev\s*=\s*true\b", text):
            add("CFEM002", "workers_dev = true enabled in production.")
    else:
        if re.search(r"\.prepare\s*\(\s*`[^`]*\$\{", text):
            add("CFEM003", "Template literal interpolation inside D1 .prepare().")
        if re.search(r"(?i)SELECT\s+\*\s+FROM\s+[a-zA-Z0-9_]+(?!.*LIMIT)", text):
            add("CFEM004", "Unbounded SELECT * without LIMIT.")
        if re.search(r'Access-Control-Allow-Origin["\']?\s*:\s*["\']\*["\']', text):
            add("CFEM005", "Wildcard CORS header detected.")
        if re.search(r"(?i)(/webhook|webhooks/)", text) and "crypto.subtle.verify" not in text:
            add("CFEM006", "Webhook handler missing crypto.subtle.verify.")
        if re.search(r"\b(eval\s*\(|new\s+Function\s*\()", text):
            add("CFEM007", "Dynamic eval/new Function detected.")
        if re.search(r"(?i)console\.log\s*\([^)]*(authorization|secret|token|password)", text):
            add("CFEM008", "Sensitive value printed via console.log.")

    return {
        "tool": "CFEdgeSaaS Mini (MIT)",
        "status": "PASS" if not findings else "FAIL",
        "finding_count": len(findings),
        "findings": findings,
    }


def check_free_tier(daily_requests: int, d1_reads_per_req: int, r2_gb: float) -> Dict[str, Any]:
    d1_reads = daily_requests * d1_reads_per_req
    fits = daily_requests <= 100_000 and d1_reads <= 5_000_000 and r2_gb <= 10.0
    return {"fits_free_tier": fits, "daily_d1_reads": d1_reads, "r2_gb": r2_gb}


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CFEdgeSaaS Mini — MIT companion for LS-155 ($29)")
    ap.add_argument("target", nargs="?", help="Path to wrangler.toml or worker .ts/.js")
    ap.add_argument("--list-rules", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": k, "severity": v[0], "description": v[1]} for k, v in RULES.items()], indent=2))
        return 0
    if not args.target:
        ap.error("Provide target file or --list-rules")
    p = Path(args.target)
    res = audit_edge_text(p.read_text(encoding="utf-8"), is_toml=(p.suffix == ".toml"))
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
