#!/usr/bin/env python3
"""Soc2Iso27001Evidence Mini (LS-282 Companion) — Open-Source MIT Companion to LS-282 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_ORG_SOC2_TSC_CONTINUOUS": [
        "AWS-Config-CloudTrail-WORM",
        0.62,
        240000,
        62.0
    ],
    "GCP_ENTERPRISE_ISO27001_2022": [
        "GCP-SCC-AssetInv-AnnexA",
        0.61,
        232000,
        61.0
    ],
    "AZURE_POLICY_SOC2_SECURITY": [
        "Azure-Defender-Purview-Lock",
        0.59,
        218000,
        59.0
    ],
    "GITHUB_BRANCH_PR_CHANGE_MGT": [
        "CC8-1-Signed-PR-2Reviewer",
        0.6,
        224000,
        60.0
    ],
    "OKTA_SCIM_90D_ACCESS_REVIEW": [
        "CC6-2-Quarterly-Access-Attest",
        0.61,
        228000,
        61.0
    ],
    "KUBERNETES_RBAC_PSS_EVIDENCE": [
        "Cluster-Admission-SHA256-Seal",
        0.59,
        216000,
        59.0
    ]
}
RULES = [
    ('SOCEM001', 'CRITICAL', 'Immutable WORM Evidence Vault', 'Store collected SOC2/ISO-27001 audit artifacts in S3 Object Lock / WORM storage with SHA-256 digests', lambda c: bool(c.get('worm_evidence_vault_enabled'))),
    ('SOCEM002', 'CRITICAL', '90-Day Evidence Freshness Gate', 'Keep automated control evidence age <= 90 days across the entire Type II observation window', lambda c: 0 < float(c.get('max_evidence_age_days', 999999)) <= 90.0),
    ('SOCEM003', 'CRITICAL', 'Phishing-Resistant MFA Enforced', 'Mandate FIDO2/WebAuthn hardware MFA across IdP, cloud root, GitHub, and production VPN', lambda c: bool(c.get('fido2_mfa_enforced'))),
    ('SOCEM004', 'CRITICAL', 'Change-Mgmt 2-Person PR Gate', 'Require protected main branches, CI status checks, and non-author PR approval on all prod repos', lambda c: bool(c.get('two_person_pr_gate_on'))),
    ('SOCEM005', 'CRITICAL', 'Quarterly Access Review <= 90d', 'Complete and sign off user & privileged IAM access recertification every <= 90 days', lambda c: bool(c.get('access_review_90d_signed'))),
    ('SOCEM006', 'CRITICAL', 'SCIM Offboarding <= 24h SLA', 'Revoke IdP, GitHub, AWS SSO, and SaaS tokens within <= 24 hours of employee termination', lambda c: 0 < float(c.get('max_offboard_hours', 999999)) <= 24.0),
    ('SOCEM007', 'CRITICAL', 'CloudTrail & Audit Log Integrity', 'Enable multi-region CloudTrail/GCP Audit Logs with log file validation and zero gaps', lambda c: bool(c.get('cloud_audit_log_intact'))),
    ('SOCEM008', 'CRITICAL', 'Encryption At-Rest & TLS 1.2+', 'Verify KMS CMK encryption on all prod DBs/buckets and ban TLS < 1.2 on public endpoints', lambda c: bool(c.get('encryption_rest_transit_on'))),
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
    p = argparse.ArgumentParser(description='Soc2Iso27001Evidence Mini (LS-282 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-evidence', nargs=4, metavar=('PROFILE', 'MONITORED_CONTROLS_COUNT', 'EVIDENCE_ARTIFACTS_K', 'AUTOMATION_COVERAGE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_evidence')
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
