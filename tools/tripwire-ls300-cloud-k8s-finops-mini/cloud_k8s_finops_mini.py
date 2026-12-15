#!/usr/bin/env python3
"""CloudK8sFinops Mini (LS-300 Companion) — Open-Source MIT Companion to LS-300 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "EKS_KARPENTER_SPOT_CONSOLIDATE": [
        "EKS-Karpenter-Graviton-Spot-Pack",
        0.68,
        340000,
        68.0
    ],
    "GKE_AUTOPILOT_BINPACK_SHIELD": [
        "GKE-Autopilot-CPU-Mem-Rightsize",
        0.65,
        310000,
        65.0
    ],
    "AKS_NODE_AUTOPROVISION_GUARD": [
        "AKS-Spot-ScaleZero-IdlePool-Reap",
        0.64,
        295000,
        64.0
    ],
    "MULTI_CLOUD_FOCUS_BILLING_HUB": [
        "FOCUS-1.0-Unified-AWS-GCP-Azure",
        0.66,
        325000,
        66.0
    ],
    "K8S_NAMESPACE_CHARGEBACK_LEDGER": [
        "OpenCost-Team-Pod-UnitCost-Map",
        0.63,
        285000,
        63.0
    ],
    "GPU_H100_INFERENCE_IDLE_REAPER": [
        "MIG-TimeSlice-IdleGPU-15m-Reap",
        0.7,
        390000,
        70.0
    ]
}
RULES = [
    ('CFINM001', 'CRITICAL', 'FOCUS 1.0 Multi-Cloud Billing Parity', 'Normalize AWS CUR, GCP BigQuery Billing, and Azure Exports into FinOps FOCUS 1.0 schema daily', lambda c: bool(c.get('focus_schema_normalized'))),
    ('CFINM002', 'CRITICAL', '100% Tag & K8s Label Attribution', 'Enforce `cost_center`, `team`, `service`, and `env` labels on 100% cloud resources & K8s namespaces', lambda c: bool(c.get('cost_allocation_tag_100pct'))),
    ('CFINM003', 'CRITICAL', 'K8s Karpenter / Autoscaler Bin-Pack', 'Consolidate underutilized K8s nodes via Karpenter/Cluster-Autoscaler keeping cluster CPU alloc >= 68%', lambda c: float(c.get('min_k8s_cpu_utilization_pct', 0)) >= 68.0),
    ('CFINM004', 'CRITICAL', 'Pod Request-vs-Usage Overcommit <= 1.4x', 'Cap Kubernetes CPU/Memory request-to-actual-p95 ratio <= 1.4x via VPA recommendations', lambda c: 0 <= float(c.get('max_pod_request_waste_ratio', 999999)) <= 1.4),
    ('CFINM005', 'CRITICAL', 'Commitment Coverage >= 72% Steady-State', 'Cover >= 72% of steady-state compute/DB spend with 1-yr/3-yr Savings Plans, CUDs, or RIs', lambda c: float(c.get('min_commitment_coverage_pct', 0)) >= 72.0),
    ('CFINM006', 'CRITICAL', 'Orphan Volume & Zombie Snapshot Purge', 'Auto-delete unattached EBS/PD disks > 7d and orphaned snapshots > 30d with lifecycle rules', lambda c: bool(c.get('orphan_storage_reaped'))),
    ('CFINM007', 'CRITICAL', 'GPU Idle Reaper <= 15 Minutes', 'Scale idle A100/H100 inference & notebook GPU nodes to zero within <= 15 minutes of zero queue', lambda c: 0 <= float(c.get('max_gpu_idle_minutes', 999999)) <= 15.0),
    ('CFINM008', 'CRITICAL', 'Non-Prod Off-Hours Auto-Scale-Zero', 'Hibernate dev/QA/staging clusters and RDS instances nights & weekends saving >= 65% non-prod hours', lambda c: bool(c.get('nonprod_offhours_shutdown_on'))),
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
    p = argparse.ArgumentParser(description='CloudK8sFinops Mini (LS-300 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-finops-master', nargs=4, metavar=('PROFILE', 'MONTHLY_CLOUD_USD', 'K8S_NODE_COUNT', 'IDLE_WASTE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_finops_master')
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
