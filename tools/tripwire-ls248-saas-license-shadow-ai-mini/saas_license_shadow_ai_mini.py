#!/usr/bin/env python3
"""LS-248 MIT Mini — 2027 Enterprise SaaS Seat Utilization, Shadow AI & Unused License Recovery Auditor."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "SALESFORCE_ENTERPRISE": [
        "Salesforce-CRM",
        0.3
    ],
    "FIGMA_ORG_DESIGN": [
        "Figma-Org",
        0.34
    ],
    "GITHUB_COPILOT_ENT": [
        "GitHub-Copilot",
        0.24
    ],
    "DATADOG_APM_PRO": [
        "Datadog-Pro",
        0.28
    ],
    "SLACK_BUSINESS_PLUS": [
        "Slack-Plus",
        0.22
    ],
    "OKTA_WORKFORCE_ID": [
        "Okta-Identity",
        0.18
    ],
    "NOTION_ENTERPRISE_AI": [
        "Notion-Ent-AI",
        0.36
    ],
    "HUBSPOT_SALES_PRO": [
        "HubSpot-Pro",
        0.32
    ],
    "CURSOR_BUSINESS_TEAM": [
        "Cursor-Business",
        0.25
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('SAASM001', 'CRITICAL', 'SCIM auto-deprovisioning revokes terminated user seats <= 24h', lambda c: 0 <= float(c.get('scim_deprovision_hours_max', 999999)) <= 24.0),
    Rule('SAASM002', 'CRITICAL', 'SAML 2.0 / OIDC SSO enforced (no orphan local passwords)', lambda c: bool(c.get('sso_enforced'))),
    Rule('SAASM003', 'CRITICAL', 'Unsanctioned AI tools blocked via corporate card & DNS audit', lambda c: bool(c.get('shadow_ai_discovery_active'))),
    Rule('SAASM004', 'CRITICAL', 'Zero-Data-Retention / no-training DPA signed for all AI seats', lambda c: bool(c.get('ai_zero_training_dpa'))),
    Rule('SAASM005', 'CRITICAL', 'High-risk third-party Google/M365 OAuth app scopes revoked', lambda c: bool(c.get('oauth_risk_tokens_revoked'))),
    Rule('SAASM006', 'CRITICAL', 'Inactive seats >= 30 days automatically flagged for reclamation', lambda c: 0 <= float(c.get('dormant_reclaim_days_max', 999999)) <= 30.0),
    Rule('SAASM007', 'CRITICAL', 'Personal credit cards banned for recurring SaaS (> $0 threshold)', lambda c: bool(c.get('virtual_card_spend_only'))),
    Rule('SAASM008', 'CRITICAL', 'Auto-renewal cancellation alert triggered >= 60 days ahead', lambda c: float(c.get('renewal_notice_days_min', -1)) >= 60.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.upper()
    stack, f1 = PROFILES.get(key, PROFILES['SALESFORCE_ENTERPRISE'])
    a, b, c = max(1.0, float(v1)), max(0.1, float(v2)), max(0.1, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 0.12) + (c * 30.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode()).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-248 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-spend", nargs=4, metavar=('PROFILE', 'PAID_SEATS', 'SEAT_PRICE_USD_MO', 'DORMANT_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_spend')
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
