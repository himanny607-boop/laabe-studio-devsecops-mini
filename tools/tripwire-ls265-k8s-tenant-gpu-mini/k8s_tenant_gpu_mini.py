#!/usr/bin/env python3
"""K8sTenantGpu Mini — Open-Source MIT Companion to LS-265 ($29).

Zero-dependency Python 3.11+ offline CLI:
  - 8 core audit rules (K8SGPUM001-K8SGPUM008)
  - 6 baseline analyzer profiles + SHA-256 seal
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "MULTI_TENANT_GPU_KUEUE": [
        "Kueue-DRF-FairShare-Preemption",
        0.56,
        174000,
        56.0
    ],
    "MIG_HARD_PARTITION_A100": [
        "NVIDIA-MIG-7Slice-Isolation",
        0.54,
        162000,
        54.0
    ],
    "NOISY_NEIGHBOR_IO_CAP": [
        "Blkio-Ephemeral-Storage-Limits",
        0.49,
        122000,
        49.0
    ],
    "NAMESPACE_RESOURCE_QUOTA": [
        "Hard-CPU-Mem-PVC-Quota-Gate",
        0.52,
        145000,
        52.0
    ],
    "LIMIT_RANGE_DEFAULTS": [
        "Zero-Unbounded-Pod-Defaults",
        0.48,
        118000,
        48.0
    ],
    "PRIORITY_CLASS_TIERING": [
        "Prod-SLA-Preempts-Batch",
        0.51,
        136000,
        51.0
    ]
}
RULES = [
    ('K8SGPUM001', 'CRITICAL', 'ResourceQuota', 'Enforce ResourceQuota on CPU, memory, ephemeral-storage & nvidia.com/gpu per namespace', lambda c: bool(c.get('namespace_resource_quota_enforced'))),
    ('K8SGPUM002', 'CRITICAL', 'LimitRange Defaults', 'Attach LimitRange defaults so unannotated pods never starve cluster nodes', lambda c: bool(c.get('namespace_limit_range_set'))),
    ('K8SGPUM003', 'CRITICAL', 'GPU Fair-Share', 'Use Kueue / Volcano DRF fair-share queueing for multi-tenant GPU workloads', lambda c: bool(c.get('gpu_fair_share_scheduler_enabled'))),
    ('K8SGPUM004', 'CRITICAL', 'MIG Isolation', 'Isolate production inference on MIG slices or dedicated GPUs (no noisy sharing)', lambda c: bool(c.get('mig_or_exclusive_gpu_prod_isolated'))),
    ('K8SGPUM005', 'CRITICAL', 'NetworkPolicy', 'Enforce default-deny cross-namespace NetworkPolicy on every tenant', lambda c: bool(c.get('default_deny_cross_namespace_netpol'))),
    ('K8SGPUM006', 'CRITICAL', 'Guaranteed QoS', 'Run latency-critical services with requests == limits (Guaranteed QoS)', lambda c: bool(c.get('critical_prod_guaranteed_qos'))),
    ('K8SGPUM007', 'CRITICAL', 'Idle GPU Reaper', 'Auto-evict or checkpoint GPU notebooks/jobs with < 5% SM util for > 90 min', lambda c: 0 < int(c.get('idle_gpu_reclaim_minutes_max', 999999)) <= 90),
    ('K8SGPUM008', 'CRITICAL', 'PDB Protection', 'Require PodDisruptionBudget on stateful & inference deployments', lambda c: bool(c.get('prod_pdb_configured')))
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="K8sTenantGpu Mini (LS-265 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-cluster', nargs=4, metavar=('PROFILE', 'TENANT_NAMESPACES', 'GPU_NODES', 'CONTENTION_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_cluster')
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
