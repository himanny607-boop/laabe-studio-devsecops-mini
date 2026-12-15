#!/usr/bin/env python3
"""PlatformConsolidation Mini (LS-309 Companion) — Open-Source MIT Companion to LS-309 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "FOCUS_1_0_UNIFIED_BILLING_HUB": [
        "FinOps-FOCUS-AWS-GCP-Azure-AI-Norm",
        0.74,
        420000,
        74.0
    ],
    "OBSERVABILITY_OTEL_SINGLE_STACK": [
        "Retire-Duplicate-APM-RUM-Log-Vendors",
        0.72,
        368000,
        72.0
    ],
    "LLM_GATEWAY_CACHE_MODEL_ROUTER": [
        "Unified-PromptCache-Batch-Router-Cut",
        0.75,
        445000,
        75.0
    ],
    "CICD_UNIFIED_EPHEMERAL_RUNNERS": [
        "Consolidate-Jenkins-Circle-To-OIDC",
        0.69,
        312000,
        69.0
    ],
    "SSO_SCIM_IDLE_SEAT_RECLAMATION": [
        "AutoDeprovision-30d-Inactive-SaaS",
        0.71,
        342000,
        71.0
    ],
    "K8S_KARPENTER_VPA_CLUSTER_MERGE": [
        "Binpack-Fragmented-Clusters-Graviton",
        0.73,
        386000,
        73.0
    ]
}
RULES = [
    ('PCMFM001', 'CRITICAL', 'FOCUS 1.0 Multi-Cloud & AI Billing', 'Normalize AWS, GCP, Azure, Snowflake, and LLM API invoices into a single FinOps FOCUS 1.0 schema', lambda c: bool(c.get('focus_unified_billing_on'))),
    ('PCMFM002', 'CRITICAL', 'Zero Duplicate APM / Log / SIEM Stack', 'Consolidate overlapping observability/SIEM agents onto OpenTelemetry + single telemetry lake', lambda c: bool(c.get('duplicate_observability_retired'))),
    ('PCMFM003', 'CRITICAL', 'Central AI Gateway & Token Router', 'Route all enterprise LLM traffic through one gateway enforcing prompt caching, batch APIs & model tiering', lambda c: bool(c.get('central_ai_gateway_on'))),
    ('PCMFM004', 'CRITICAL', '30-Day Idle SaaS Seat Reclamation', 'Auto-reclaim unused SaaS/AI Copilot/CI licenses inactive >= 30 days via SCIM/Okta/Entra workflows', lambda c: bool(c.get('idle_seat_reclaim_30d_on'))),
    ('PCMFM005', 'CRITICAL', 'Unified CI/CD & Artifact Registry', 'Consolidate fragmented CI/CD runners and package registries onto OIDC ephemeral autoscaling pools', lambda c: bool(c.get('unified_cicd_oidc_on'))),
    ('PCMFM006', 'CRITICAL', 'SP / RI / CUD Coverage >= 75%', 'Maintain >= 75% commitment coverage across steady-state compute, database, and GPU baseline spend', lambda c: float(c.get('min_commit_coverage_pct', 0)) >= 75.0),
    ('PCMFM007', 'CRITICAL', 'Shadow AI & Dept SaaS Spend Blocked', 'Block unapproved corporate-card SaaS/AI duplicates via SSO enforcement & procurement gate', lambda c: bool(c.get('shadow_saas_blocked'))),
    ('PCMFM008', 'CRITICAL', 'K8s Cluster & Node Consolidation', 'Merge underutilized clusters and enable Karpenter/VPA rightsizing + ARM64 Graviton4 pools', lambda c: bool(c.get('k8s_cluster_consolidated'))),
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
    p = argparse.ArgumentParser(description='PlatformConsolidation Mini (LS-309 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-consolidation-roi', nargs=4, metavar=('PROFILE', 'ANNUAL_CLOUD_AI_SPEND_K', 'TOOL_SPRAWL_OVERLAP_PCT', 'SAAS_SEAT_WASTE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_consolidation_roi')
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
