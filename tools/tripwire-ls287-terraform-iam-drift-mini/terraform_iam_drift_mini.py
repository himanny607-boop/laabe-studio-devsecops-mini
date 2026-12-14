#!/usr/bin/env python3
"""TerraformIamDrift Mini (LS-287 Companion) — Open-Source MIT Companion to LS-287 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_ORG_SCP_PERMISSION_BOUND": [
        "AWS-SCP-Boundary-LeastPriv",
        0.63,
        256000,
        63.0
    ],
    "GCP_ORG_POLICY_WIF_ZERO_KEY": [
        "GCP-NoSAKeys-WorkloadIdFed",
        0.62,
        244000,
        62.0
    ],
    "TERRAFORM_OIDC_EPHEMERAL_PLAN": [
        "TF-Cloud-OIDC-NoStaticKeys",
        0.63,
        252000,
        63.0
    ],
    "CROSS_ACCOUNT_EXTERNAL_ID_LOCK": [
        "STS-ExternalId-SourceAcct-Pin",
        0.61,
        236000,
        61.0
    ],
    "EKS_IRSA_POD_IDENTITY_SCOPED": [
        "EKS-PodIdentity-Namespace-Pin",
        0.6,
        228000,
        60.0
    ],
    "PASSROLE_PRIV_ESC_BLOCKER": [
        "Ban-iamPassRole-Wildcard-Esc",
        0.64,
        264000,
        64.0
    ]
}
RULES = [
    ('IACDM001', 'CRITICAL', 'Ban Wildcard *:* Admin Policies', "Block IAM policies granting `Action: '*'` on `Resource: '*'` outside break-glass roles", lambda c: bool(c.get('wildcard_admin_banned'))),
    ('IACDM002', 'CRITICAL', 'Cross-Account ExternalId + Source', 'Mandate `sts:ExternalId` or `aws:SourceAccount` on all third-party & cross-account trust policies', lambda c: bool(c.get('cross_acct_external_id_req'))),
    ('IACDM003', 'CRITICAL', 'Zero Static IAM / GCP SA Keys', 'Ban long-lived AWS IAM access keys and GCP service-account JSON keys in Terraform/CI', lambda c: bool(c.get('zero_static_cloud_keys'))),
    ('IACDM004', 'CRITICAL', "Block Principal: '*' Resource Policy", "Deny unconditioned `Principal: '*'` or `allUsers`/`allAuthenticatedUsers` on S3/KMS/GCS/BQ", lambda c: bool(c.get('public_resource_principal_banned'))),
    ('IACDM005', 'CRITICAL', 'iam:PassRole Escalation Guard', 'Require explicit target-role ARN prefix + `iam:PassedToService` condition on all `iam:PassRole`', lambda c: bool(c.get('passrole_scoped_condition'))),
    ('IACDM006', 'CRITICAL', 'GitHub OIDC Exact `sub` Claim', 'Require exact `repo:org/name:ref:refs/heads/main` or environment claim in OIDC trust', lambda c: bool(c.get('oidc_exact_sub_claim_req'))),
    ('IACDM007', 'CRITICAL', 'IAM Permission Boundary Locked', 'Enforce `permissions_boundary` on all developer/team-provisioned IAM roles via SCP/OPA', lambda c: bool(c.get('permission_boundary_locked'))),
    ('IACDM008', 'CRITICAL', 'Terraform State Encrypted + Locked', 'Enforce KMS CMK encryption, versioning, and DynamoDB/GCS locking on all `.tfstate` backends', lambda c: bool(c.get('tfstate_kms_locked'))),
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
    p = argparse.ArgumentParser(description='TerraformIamDrift Mini (LS-287 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-iam-drift', nargs=4, metavar=('PROFILE', 'MANAGED_RESOURCES_COUNT', 'CROSS_ACCOUNT_ROLES', 'BLAST_REDUCTION_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_iam_drift')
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
