#!/usr/bin/env python3
"""FinopsGpuChargeback Mini (LS-279 Companion) — Open-Source MIT Companion to LS-279 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_BEDROCK_CLAUDE_CHARGEBACK": [
        "Bedrock-CrossRegion-TenantTag",
        0.62,
        236000,
        62.0
    ],
    "OPENAI_AZURE_PTU_ALLOCATION": [
        "Azure-PTU-Spillover-Split",
        0.6,
        224000,
        60.0
    ],
    "PINECONE_QDRANT_VECTOR_COST": [
        "Pod-Namespace-Vector-Showback",
        0.58,
        206000,
        58.0
    ],
    "H100_CLUSTER_TENANT_SLICE": [
        "MIG-7Slice-NVLink-Chargeback",
        0.63,
        258000,
        63.0
    ],
    "SNOWFLAKE_CORTEX_FINOPS": [
        "Cortex-Credit-Warehouse-Tag",
        0.59,
        214000,
        59.0
    ],
    "VERTEX_AI_GEMINI_QUOTA": [
        "GCP-Project-ContextCache-Cap",
        0.61,
        228000,
        61.0
    ]
}
RULES = [
    ('FGCAM001', 'CRITICAL', 'FOCUS 1.1 Tenant Tagging', 'Require cost_center, tenant_id, and env tags on 100% of LLM, Vector DB, and GPU calls', lambda c: bool(c.get('focus_tenant_tags_enforced'))),
    ('FGCAM002', 'CRITICAL', 'Zero Unattributed GPU Idle', 'Auto-reclaim or downscale GPU nodes with < 15% SM utilization for > 20 minutes', lambda c: bool(c.get('gpu_idle_reclaim_enabled'))),
    ('FGCAM003', 'CRITICAL', 'Hard Per-Tenant Token Cap', 'Enforce hard daily and monthly USD/token budget caps with 80%/95% webhook alerts', lambda c: bool(c.get('hard_tenant_token_cap_on'))),
    ('FGCAM004', 'CRITICAL', 'Prompt Cache Attribution', 'Track cached vs uncached input tokens separately and pass cache savings to tenant ledger', lambda c: bool(c.get('prompt_cache_ledger_split'))),
    ('FGCAM005', 'CRITICAL', 'Vector DB Namespace Metering', 'Attribute vector storage GB, RUs/WUs, and pod RAM by tenant namespace ID', lambda c: bool(c.get('vector_namespace_metered'))),
    ('FGCAM006', 'CRITICAL', 'DCGM GPU Fractional Split', 'Meter MIG/time-sliced GPU VRAM & SM seconds per Kubernetes pod rather than whole-node', lambda c: bool(c.get('dcgm_mig_pod_metering_on'))),
    ('FGCAM007', 'CRITICAL', 'PTU vs On-Demand Spillover', 'Route baseline traffic to reserved PTUs first and charge spillover on-demand premium accurately', lambda c: bool(c.get('ptu_spillover_split_on'))),
    ('FGCAM008', 'CRITICAL', 'Immutable Chargeback Ledger', 'Persist append-only hourly usage & unit-rate snapshots with SHA-256 reconciliation seal', lambda c: bool(c.get('chargeback_ledger_immutable'))),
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
    p = argparse.ArgumentParser(description='FinopsGpuChargeback Mini (LS-279 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-chargeback', nargs=4, metavar=('PROFILE', 'MONTHLY_TOKENS_M', 'GPU_NODES_COUNT', 'VECTOR_GB'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_chargeback')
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
