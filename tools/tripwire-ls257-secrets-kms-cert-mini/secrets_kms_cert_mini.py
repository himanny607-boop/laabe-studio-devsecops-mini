#!/usr/bin/env python3
"""LS-257 MIT Mini — Enterprise Secrets Rotation, KMS Key Expiry & Certificate Outage Guard Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "KUBERNETES_CERT_MANAGER": [
        "K8s-ACME-CSI-Secrets",
        0.45,
        96000,
        45.0
    ],
    "AWS_KMS_SECRETS_MANAGER": [
        "AWS-CMK-Lambda-Rotator",
        0.48,
        118000,
        48.0
    ],
    "HASHICORP_VAULT_ENTERPRISE": [
        "Vault-Dynamic-PKI",
        0.51,
        136000,
        51.0
    ],
    "GITHUB_OIDC_ZERO_STATIC": [
        "OIDC-Workload-Identity",
        0.44,
        92000,
        44.0
    ],
    "FINTECH_PCI_HSM_KMS": [
        "FIPS-140-3-HSM-KMS",
        0.55,
        162000,
        55.0
    ],
    "CERT_OUTAGE_WAR_ROOM": [
        "Zero-Outage-PKI-Guard",
        0.53,
        148000,
        53.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('SECKM001', 'CRITICAL', 'Block hardcoded API keys, JWT secrets & .env credentials in git', lambda c: bool(c.get('zero_hardcoded_git_secrets'))),
    Rule('SECKM002', 'CRITICAL', 'Rotate DB, API & service credentials at least every <= 90 days', lambda c: 0 <= float(c.get('secret_rotation_days_max', 999999)) <= 90.0),
    Rule('SECKM003', 'CRITICAL', 'Replace static cloud IAM keys with short-lived OIDC/STS identity', lambda c: bool(c.get('static_iam_keys_eliminated'))),
    Rule('SECKM004', 'CRITICAL', 'Alert at least >= 30 days prior to TLS/mTLS certificate expiry', lambda c: float(c.get('tls_cert_expiry_alert_days_min', -1)) >= 30.0),
    Rule('SECKM005', 'CRITICAL', 'Verify automated ACME / cert-manager renewal & dry-run health', lambda c: bool(c.get('acme_auto_renewal_verified'))),
    Rule('SECKM006', 'CRITICAL', 'Enable automatic annual rotation on all customer-managed KMS keys', lambda c: bool(c.get('kms_cmk_auto_rotation_enabled'))),
    Rule('SECKM007', 'CRITICAL', 'Keep >= 24h dual-key overlap window during JWT signing rotation', lambda c: float(c.get('jwks_overlap_hours_min', -1)) >= 24.0),
    Rule('SECKM008', 'CRITICAL', 'Seal secrets rotation, KMS & cert outage guard with SHA-256', lambda c: bool(c.get('secrets_kms_sha256_sealed'))),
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
    p = argparse.ArgumentParser(description="LS-257 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-secrets", nargs=4, metavar=('PROFILE', 'SECRET_COUNT_TOTAL', 'CERT_COUNT_TOTAL', 'UNROTATED_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_secrets")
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
