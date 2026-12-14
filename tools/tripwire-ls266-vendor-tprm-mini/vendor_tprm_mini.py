#!/usr/bin/env python3
"""VendorTprm Mini — Open-Source MIT Companion to LS-266 ($29).

Zero-dependency Python 3.11+ offline CLI:
  - 8 core audit rules (TPRMM001-TPRMM008)
  - 6 baseline analyzer profiles + SHA-256 seal
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "SOC2_CC9_VENDOR_GATE": [
        "Tier1-SOC2-TypeII-Annual-Lock",
        0.54,
        156000,
        54.0
    ],
    "ISO27001_A5_SUPPLIER": [
        "AnnexA519-Supplier-Security-SLA",
        0.53,
        148000,
        53.0
    ],
    "GDPR_SUBPROCESSOR_30D": [
        "Article28-DPA-30Day-Notice-Log",
        0.52,
        142000,
        52.0
    ],
    "DORA_ICT_CONCENTRATION": [
        "Critical-ICT-Exit-Strategy-Map",
        0.55,
        162000,
        55.0
    ],
    "AI_VENDOR_ZERO_RETENTION": [
        "Zero-Data-Train-LLM-BAA-DPA",
        0.56,
        170000,
        56.0
    ],
    "SSO_SCIM_OFFBOARD_LOCK": [
        "Vendor-SAML-SCIM-Instant-Revoke",
        0.5,
        130000,
        50.0
    ]
}
RULES = [
    ('TPRMM001', 'CRITICAL', 'SOC2 Type II Currency', 'Require current SOC2 Type II or ISO 27001 cert (< 365d) for all Tier-1 vendors', lambda c: 0 < int(c.get('tier1_soc2_report_age_days_max', 999999)) <= 365),
    ('TPRMM002', 'CRITICAL', 'Executed DPA / SCC', 'Maintain signed GDPR DPA & SCC/DPF addendum prior to PII data sharing', lambda c: bool(c.get('signed_dpa_scc_on_file'))),
    ('TPRMM003', 'CRITICAL', 'Subprocessor Notice', 'Enforce >= 30-day advance written notice before adding new subprocessors', lambda c: float(c.get('subprocessor_change_notice_days_min', 0)) >= 30),
    ('TPRMM004', 'CRITICAL', 'Zero AI Training', 'Mandate contractual zero-retention & no-model-training on customer prompts/data', lambda c: bool(c.get('ai_vendor_zero_training_clause'))),
    ('TPRMM005', 'CRITICAL', '24h Breach Notify', 'Require <= 24h security incident notification SLA in vendor MSA/DPA', lambda c: 0 < int(c.get('vendor_breach_notify_hours_max', 999999)) <= 24),
    ('TPRMM006', 'CRITICAL', 'SSO + SCIM Offboard', 'Mandate SAML/OIDC SSO + SCIM automated deprovisioning on Tier-1 SaaS', lambda c: bool(c.get('tier1_sso_scim_enforced'))),
    ('TPRMM007', 'CRITICAL', 'Shadow OAuth Block', 'Block unapproved third-party OAuth app grants in Google Workspace / Entra ID', lambda c: bool(c.get('unapproved_oauth_consent_blocked'))),
    ('TPRMM008', 'CRITICAL', 'Exit & Portability', 'Maintain documented exit & data-export strategy for critical ICT vendors', lambda c: bool(c.get('critical_vendor_exit_plan_tested')))
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="VendorTprm Mini (LS-266 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-tprm', nargs=4, metavar=('PROFILE', 'ACTIVE_VENDORS', 'CRITICAL_SUBPROCESSORS', 'OVERDUE_REVIEWS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_tprm')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
