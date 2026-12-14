#!/usr/bin/env python3
"""LS-260 MIT Mini — 2027 260th Edition: Enterprise ISO 27001, SOC2 & DORA Operational Resilience Audit Engine Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "ISO27001_2022_ANNEX_A": [
        "ISO-27001-93-Controls",
        0.5,
        128000,
        50.0
    ],
    "SOC2_TYPE2_CONTINUOUS_CC": [
        "AICPA-TSC-CC6-CC8-A1",
        0.52,
        138000,
        52.0
    ],
    "EU_DORA_ICT_RESILIENCE": [
        "DORA-Art5-30-ICT-Suite",
        0.55,
        162000,
        55.0
    ],
    "FINTECH_BANKING_DORA_TLPT": [
        "TLPT-RedTeam-Resilience",
        0.58,
        178000,
        58.0
    ],
    "SAAS_ENTERPRISE_TRUST_PORTAL": [
        "Continuous-Trust-Evidence",
        0.48,
        118000,
        48.0
    ],
    "AUDIT_EVIDENCE_WAR_ROOM": [
        "260th-Audit-Readiness-OS",
        0.57,
        174000,
        57.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('ISDRM001', 'CRITICAL', 'Maintain board-approved ICT risk governance under ISO 27001 & DORA Art. 5', lambda c: bool(c.get('ict_risk_framework_approved'))),
    Rule('ISDRM002', 'CRITICAL', 'Classify & notify major ICT incidents within <= 4 hours (DORA Art. 19)', lambda c: 0 < float(c.get('major_incident_notify_hours_max', 999)) <= 4.0),
    Rule('ISDRM003', 'CRITICAL', 'Verify critical business service recovery time objective <= 4 hours', lambda c: 0 < float(c.get('critical_service_rto_hours_max', 999)) <= 4.0),
    Rule('ISDRM004', 'CRITICAL', 'Verify immutable backup recovery point objective <= 15 minutes', lambda c: 0 < float(c.get('immutable_backup_rpo_min_max', 999)) <= 15.0),
    Rule('ISDRM005', 'CRITICAL', 'Enforce FIDO2/WebAuthn MFA on 100% of prod, cloud & IdP admin roles', lambda c: bool(c.get('fido2_admin_mfa_enforced'))),
    Rule('ISDRM006', 'CRITICAL', 'Retain tamper-evident WORM audit logs >= 365 days across all tiers', lambda c: int(c.get('immutable_siem_retention_days_min', 0)) >= 365),
    Rule('ISDRM007', 'CRITICAL', 'Remediate KEV / CVSS>=9.0 critical vulnerabilities within <= 48 hours', lambda c: 0 < float(c.get('critical_cve_patch_hours_max', 999)) <= 48.0),
    Rule('ISDRM008', 'CRITICAL', 'Document & test exit strategy for every critical ICT third-party vendor', lambda c: bool(c.get('critical_vendor_exit_plan_tested')))
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.strip().upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[key]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 18.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-260 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-resilience", nargs=4, metavar=('PROFILE', 'CONTROL_COUNT', 'CRITICAL_VENDORS', 'EVIDENCE_DRIFT_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_resilience")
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
