#!/usr/bin/env python3
"""SoloDevOps100Audit Mini (MIT Open-Source Companion for Product70 70th Edition $9).

Zero-dependency Python 3.11+ offline validator:
- 8 core micro-SaaS launch security red-flag rules (SDVM001-SDVM008)
- Weighted 10-domain launch readiness scorer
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
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("SDVM001", "CRITICAL", "Debug mode enabled in prod config", r"(?:DEBUG|FLASK_DEBUG)\s*[:=]\s*(?:True|true|1)\b", "Set DEBUG=False in production."),
    MiniRule("SDVM002", "CRITICAL", "Wildcard CORS origin '*' configured", r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", "Pin explicit HTTPS origins."),
    MiniRule("SDVM003", "CRITICAL", "Webhook signature verification bypassed", r"verify_signature\s*[:=]\s*False", "Always verify HMAC signatures on billing webhooks."),
    MiniRule("SDVM004", "CRITICAL", "Database sslmode=disable", r"sslmode\s*=\s*disable", "Require sslmode=verify-full on managed DBs."),
    MiniRule("SDVM005", "HIGH", "Session cookie missing Secure flag", r"SESSION_COOKIE_SECURE\s*[:=]\s*False", "Set Secure, HttpOnly, and SameSite=Lax on cookies."),
    MiniRule("SDVM006", "HIGH", "PostgreSQL RLS disabled", r"DISABLE\s+ROW\s+LEVEL\s+SECURITY", "Enable and FORCE RLS on multi-tenant tables."),
    MiniRule("SDVM007", "HIGH", "Container runs as root user", r"^\s*USER\s+root\s*$", "Switch Dockerfile to a non-root user."),
    MiniRule("SDVM008", "CRITICAL", "Automated backups disabled", r"backup_retention_period\s*[:=]\s*0\b", "Enable encrypted daily backups and test restores."),
)

DOMAINS = (
    "Auth & Identity", "Billing & Webhooks", "Database & Multi-Tenant",
    "API & Edge Rate-Limiting", "Secrets & Supply Chain", "Cloud, S3 & Egress Guard",
    "DNS, TLS & Email Auth", "Logging, PII & Compliance", "AI Agent & LLM Safety",
    "Backups, DR & Launch Ops",
)


def score_readiness(completed_controls: int, blockers_remaining: int = 0) -> dict[str, Any]:
    if not (0 <= completed_controls <= 100):
        raise ValueError("completed_controls must be in [0, 100]")
    if blockers_remaining < 0:
        raise ValueError("blockers_remaining must be >= 0")
    if completed_controls >= 90 and blockers_remaining == 0:
        grade = "LAUNCH_READY"
    elif completed_controls >= 75 and blockers_remaining <= 3:
        grade = "NEAR_READY"
    elif completed_controls >= 50:
        grade = "AT_RISK"
    else:
        grade = "BLOCKED"
    return {
        "completed_controls": completed_controls,
        "total_controls": 100,
        "domains_covered": len(DOMAINS),
        "blockers_remaining": blockers_remaining,
        "grade": grade,
    }


def scan_text(text: str, filename: str = "<input>") -> dict[str, Any]:
    findings = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, flags=re.IGNORECASE | re.MULTILINE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "file": filename, "line": line_no, "remediation": r.remediation})
    score = max(0, 100 - sum(15 if f["severity"] == "CRITICAL" else 10 for f in findings))
    return {"tool": "SoloDevOps100Audit Mini", "rules_total": len(RULES), "findings_count": len(findings), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="solo-devops-security-mini", description="SoloDevOps100Audit Mini (MIT)")
    p.add_argument("target", nargs="?", help="Config file to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--score", nargs=2, type=int, metavar=("COMPLETED", "BLOCKERS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.score:
        print(json.dumps(score_readiness(args.score[0], args.score[1]), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    path = Path(args.target)
    rep = scan_text(path.read_text(encoding="utf-8", errors="ignore"), path.name)
    print(json.dumps(rep, indent=2))
    return 1 if rep["findings_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
