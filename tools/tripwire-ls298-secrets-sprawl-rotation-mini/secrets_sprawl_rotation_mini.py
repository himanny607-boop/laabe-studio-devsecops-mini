#!/usr/bin/env python3
"""SecretsSprawlRotation Mini (LS-298 Companion) — Open-Source MIT Companion to LS-298 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "GITHUB_PUSH_PROTECTION_ORG": [
        "GitHub-PushProtect-SecretScan-Org",
        0.64,
        276000,
        64.0
    ],
    "CI_OIDC_KEYLESS_AWS_GCP_AZURE": [
        "Replace-Static-IAM-Keys-With-OIDC",
        0.66,
        294000,
        66.0
    ],
    "HASHICORP_VAULT_DYNAMIC_DB": [
        "Vault-Dynamic-Postgres-MySQL-Lease",
        0.65,
        286000,
        65.0
    ],
    "AWS_SECRETS_MGR_30D_ROTATE": [
        "Lambda-DualUser-30d-AutoRotate",
        0.62,
        258000,
        62.0
    ],
    "PRECOMMIT_GITLEAKS_ENTROPY_GATE": [
        "PreCommit-Hook-HighEntropy-Block",
        0.61,
        246000,
        61.0
    ],
    "FORK_PR_SECRET_ISOLATION_CI": [
        "Zero-Secret-Exposure-On-Fork-PR",
        0.63,
        264000,
        63.0
    ]
}
RULES = [
    ('SECRM001', 'CRITICAL', 'GitHub Push Protection Org-Wide', 'Enable GitHub Secret Scanning & Push Protection across 100% private and public org repositories', lambda c: bool(c.get('github_push_protection_on'))),
    ('SECRM002', 'CRITICAL', 'Keyless OIDC CI/CD Auth', 'Use short-lived OIDC federation for GitHub Actions/GitLab CI to AWS/GCP/Azure; forbid static IAM keys', lambda c: bool(c.get('oidc_keyless_ci_enforced'))),
    ('SECRM003', 'CRITICAL', 'Zero Active Leaked Secrets', 'Verify deep git-history & branch scan finds zero active unrevoked credentials across all repos', lambda c: bool(c.get('zero_active_leaked_tokens'))),
    ('SECRM004', 'CRITICAL', 'Max Static Secret Age <= 30d', 'Rotate any remaining static API keys, DB passwords, or TLS client secrets within <= 30 days', lambda c: 0 < float(c.get('max_static_key_age_days', 999999)) <= 30.0),
    ('SECRM005', 'CRITICAL', 'Dynamic Vault DB Leases <= 24h', 'Issue ephemeral dynamic database/cloud credentials via HashiCorp Vault or IAM auth with TTL <= 24h', lambda c: 0 < float(c.get('max_dynamic_lease_hours', 999999)) <= 24.0),
    ('SECRM006', 'CRITICAL', 'Fork PR Workflow Secret Isolation', 'Ensure `pull_request` workflows from forks never access secrets and `pull_request_target` is locked', lambda c: bool(c.get('fork_pr_secrets_isolated'))),
    ('SECRM007', 'CRITICAL', 'Automated Key-Rotation Playbook', 'Run automated dual-key zero-downtime rotation pipelines instead of manual copy-paste renewals', lambda c: bool(c.get('auto_key_rotation_enabled'))),
    ('SECRM008', 'CRITICAL', 'CI Log Secret Auto-Masking', 'Mask dynamic secrets, JWTs, and base64 headers in CI stdout/artifacts and disable debug echo', lambda c: bool(c.get('ci_log_secret_masking_on'))),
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
    p = argparse.ArgumentParser(description='SecretsSprawlRotation Mini (LS-298 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-secrets-risk', nargs=4, metavar=('PROFILE', 'ACTIVE_REPOS', 'STATIC_LONG_LIVED_KEYS', 'INCIDENT_REMEDIATION_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_secrets_risk')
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
