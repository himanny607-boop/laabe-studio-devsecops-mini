#!/usr/bin/env python3
"""SsoScimReclaim Mini (LS-291 Companion) — Open-Source MIT Companion to LS-291 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "OKTA_HRIS_SCIM_15M_REVOKE": [
        "Okta-Workday-SCIM-15m-Deprov",
        0.64,
        262000,
        64.0
    ],
    "ENTRA_ID_LIFECYCLE_WORKFLOW": [
        "Entra-ID-AutoLeaver-SCIM",
        0.63,
        254000,
        63.0
    ],
    "DORMANT_30D_SEAT_HARVESTER": [
        "30d-ZeroLogin-Downgrade-Bot",
        0.62,
        246000,
        62.0
    ],
    "SHADOW_AI_OAUTH_APP_BLOCKER": [
        "Unverified-OAuth-Scope-Deny",
        0.63,
        250000,
        63.0
    ],
    "SALESFORCE_FIGMA_TIER_RIGHTSIZE": [
        "Full-To-Viewer-Seat-Reclaim",
        0.61,
        238000,
        61.0
    ],
    "CONTRACTOR_VENDOR_EXPIRY_TTL": [
        "90d-External-Guest-AutoPurge",
        0.6,
        228000,
        60.0
    ]
}
RULES = [
    ('SSORM001', 'CRITICAL', 'HRIS Termination SCIM <= 15m', 'Auto-revoke Okta/Entra ID sessions and trigger SCIM 2.0 deprovisioning within <= 15 minutes of HRIS termination', lambda c: 0 < float(c.get('max_scim_deprov_minutes', 999999)) <= 15.0),
    ('SSORM002', 'CRITICAL', 'Block Local Password SSO Bypass', 'Enforce SAML 2.0 / OIDC SSO-only authentication and disable local email+password fallback on Tier-1 SaaS', lambda c: bool(c.get('local_password_bypass_blocked'))),
    ('SSORM003', 'CRITICAL', 'Dormant Seat Auto-Reclaim <= 30d', 'Reclaim or downgrade paid SaaS seats with zero IdP/app activity for > 30 consecutive days', lambda c: 0 < float(c.get('max_dormant_seat_days', 999999)) <= 30.0),
    ('SSORM004', 'CRITICAL', 'Shadow AI & OAuth Consent Gate', 'Require admin approval for high-risk third-party OAuth scopes and unvetted AI browser/SaaS apps', lambda c: bool(c.get('shadow_oauth_consent_blocked'))),
    ('SSORM005', 'CRITICAL', 'Phishing-Resistant FIDO2 MFA', 'Mandate WebAuthn/FIDO2 passkeys or hardware security keys for IdP admins and finance/prod SaaS', lambda c: bool(c.get('fido2_phishing_resistant_mfa'))),
    ('SSORM006', 'CRITICAL', 'Orphan Account Reconciliation', 'Cross-check SaaS vendor user rosters against active HRIS directory daily to catch non-SCIM orphans', lambda c: bool(c.get('daily_hris_orphan_reconcile'))),
    ('SSORM007', 'CRITICAL', 'Contractor & Guest Account TTL', 'Enforce mandatory sponsor owner + <= 90-day auto-expiration on external contractor/vendor accounts', lambda c: 0 < float(c.get('max_contractor_ttl_days', 999999)) <= 90.0),
    ('SSORM008', 'CRITICAL', 'SCIM Sync Failure Dead-Letter Alert', 'Alert SecOps/IT within <= 5 minutes when any SCIM DELETE/PATCH webhook returns HTTP 4xx/5xx', lambda c: bool(c.get('scim_dlq_alert_enabled'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='SsoScimReclaim Mini (LS-291 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-scim-reclaim', nargs=4, metavar=('PROFILE', 'ACTIVE_EMPLOYEES', 'ORPHAN_SEAT_PCT', 'AVG_SEAT_COST_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_scim_reclaim')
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
