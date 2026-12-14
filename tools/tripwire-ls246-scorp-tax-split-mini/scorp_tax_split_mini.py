#!/usr/bin/env python3
"""LS-246 MIT Mini — 2027 US S-Corp Reasonable Salary, Gusto Payroll & Distribution Tax Split Optimizer."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "SAAS_SOLO_FOUNDER": [
        "SaaS-Founder",
        0.38
    ],
    "AI_CONSULTING_LLC": [
        "AI-Consulting",
        0.42
    ],
    "DEVSECOPS_AGENCY": [
        "DevSecOps-Agency",
        0.4
    ],
    "FRACTIONAL_CFO_PRACTICE": [
        "Fractional-CFO",
        0.45
    ],
    "E_COMMERCE_BRAND": [
        "ECom-Brand",
        0.32
    ],
    "DENTAL_MEDICAL_PLLC": [
        "Medical-PLLC",
        0.5
    ],
    "REAL_ESTATE_BROKER_PC": [
        "RealEstate-PC",
        0.36
    ],
    "CONTENT_CREATOR_MEDIA": [
        "Creator-Media",
        0.34
    ],
    "DESIGN_STUDIO_CORP": [
        "Design-Studio",
        0.38
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('SCRPM001', 'CRITICAL', 'Form 2553 S-Corp election filed within 75-day statutory deadline', lambda c: bool(c.get('form_2553_filed_timely'))),
    Rule('SCRPM002', 'CRITICAL', 'Reasonable W-2 salary >= 30% of net business profit', lambda c: float(c.get('w2_salary_profit_ratio_pct', -1)) >= 30.0),
    Rule('SCRPM003', 'CRITICAL', 'W-2 salary stays <= 75% to preserve K-1 distribution efficiency', lambda c: 0 <= float(c.get('w2_salary_cap_ratio_pct', 999999)) <= 75.0),
    Rule('SCRPM004', 'CRITICAL', 'Gusto or W-2 payroll active with bi-weekly/monthly schedule', lambda c: bool(c.get('gusto_payroll_active'))),
    Rule('SCRPM005', 'CRITICAL', 'Quarterly Form 941 payroll tax filings submitted on time', lambda c: bool(c.get('form_941_quarterly_filed'))),
    Rule('SCRPM006', 'CRITICAL', 'Distributions strictly pro-rata to stock ownership percentage', lambda c: bool(c.get('distributions_pro_rata'))),
    Rule('SCRPM007', 'CRITICAL', 'Form 7203 shareholder stock & debt basis tracked annually', lambda c: bool(c.get('form_7203_basis_tracked'))),
    Rule('SCRPM008', 'CRITICAL', 'Dedicated S-Corp business checking & credit card isolated', lambda c: bool(c.get('business_bank_isolated'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.upper()
    stack, f1 = PROFILES.get(key, PROFILES['SAAS_SOLO_FOUNDER'])
    a, b, c = max(1.0, float(v1)), max(0.1, float(v2)), max(0.1, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 0.12) + (c * 30.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode()).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-246 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-split", nargs=4, metavar=('PROFILE', 'NET_PROFIT_USD', 'REASONABLE_W2_USD', 'STATE_RATE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_split')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
