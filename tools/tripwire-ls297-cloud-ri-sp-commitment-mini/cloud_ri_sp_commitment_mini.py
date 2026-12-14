#!/usr/bin/env python3
"""CloudRiSpCommitment Mini (LS-297 Companion) — Open-Source MIT Companion to LS-297 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_COMPUTE_SP_1YR_LADDER": [
        "AWS-Compute-SP-1Yr-NoUpfront-Ladder",
        0.56,
        268000,
        56.0
    ],
    "AWS_EC2_INSTANCE_SP_CORE": [
        "AWS-EC2-Instance-SP-Steady-Fleet",
        0.59,
        282000,
        59.0
    ],
    "AWS_RDS_ELASTICACHE_RI_BLEND": [
        "AWS-RDS-Aurora-Redis-OpenSearch-RI",
        0.54,
        248000,
        54.0
    ],
    "AWS_GRAVITON_FIRST_THEN_SP": [
        "Rightsize-Arm64-Before-SP-Commit",
        0.62,
        294000,
        62.0
    ],
    "GCP_FLEXIBLE_SPEND_CUD_1YR": [
        "GCP-Compute-Flex-CUD-CrossRegion",
        0.55,
        256000,
        55.0
    ],
    "GCP_CLOUD_RUN_GKE_AUTOPILOT_CUD": [
        "GCP-Serverless-GKE-Spend-CUD-Mix",
        0.52,
        236000,
        52.0
    ]
}
RULES = [
    ('RISPM001', 'CRITICAL', 'Steady-State Coverage >= 72%', 'Maintain >= 72% commitment coverage on predictable 24/7 steady-state compute workloads', lambda c: float(c.get('min_commitment_coverage_pct', 0)) >= 72.0),
    ('RISPM002', 'CRITICAL', 'Commitment Utilization >= 94%', 'Keep active AWS/GCP/Azure RI & Savings Plan hourly utilization >= 94% across billing accounts', lambda c: float(c.get('min_commitment_utilization_pct', 0)) >= 94.0),
    ('RISPM003', 'CRITICAL', 'Rightsize & Graviton Before Lock', 'Complete CPU/memory rightsizing and Graviton/Arm64 migrations before purchasing 1-yr/3-yr commitments', lambda c: bool(c.get('rightsize_before_commit_verified'))),
    ('RISPM004', 'CRITICAL', 'Max Commitment Cap <= 82% Floor', 'Cap total fixed commitments at <= 82% of rolling 90-day p10 trough usage to preserve churn/downsize safety', lambda c: 0 < float(c.get('max_trough_commit_ratio_pct', 999999)) <= 82.0),
    ('RISPM005', 'CRITICAL', 'Compute SP Flexibility >= 60%', 'Keep >= 60% of AWS commitments in flexible Compute Savings Plans rather than rigid EC2 Instance SPs', lambda c: float(c.get('min_flexible_sp_share_pct', 0)) >= 60.0),
    ('RISPM006', 'CRITICAL', 'Zero Unapproved 3-Yr All-Upfront', 'Require CFO + VP Infra sign-off for any 3-Year or All-Upfront RI/SP purchase', lambda c: bool(c.get('three_year_cfo_approval_gate'))),
    ('RISPM007', 'CRITICAL', 'Quarterly Staggered Expiry Ladder', 'Ladder commitments across >= 4 quarterly tranches instead of one giant annual cliff renewal', lambda c: bool(c.get('quarterly_laddering_enabled'))),
    ('RISPM008', 'CRITICAL', 'Data & Cache RI Coverage >= 70%', 'Cover steady-state RDS, Aurora, ElastiCache, OpenSearch, and Azure SQL clusters with 1-Yr RIs', lambda c: bool(c.get('managed_db_ri_covered'))),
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
    p = argparse.ArgumentParser(description='CloudRiSpCommitment Mini (LS-297 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-commitment-roi', nargs=4, metavar=('PROFILE', 'MONTHLY_COMPUTE_ONDEMAND_USD', 'CURRENT_COVERAGE_PCT', 'EFFECTIVE_DISCOUNT_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_commitment_roi')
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
