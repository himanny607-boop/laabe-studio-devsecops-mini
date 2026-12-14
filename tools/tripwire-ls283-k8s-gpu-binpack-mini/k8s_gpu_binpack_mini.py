#!/usr/bin/env python3
"""K8sGpuBinpack Mini (LS-283 Companion) — Open-Source MIT Companion to LS-283 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "EKS_KARPENTER_H100_MIG": [
        "Karpenter-H100-7x1g10gb-Pack",
        0.63,
        252000,
        63.0
    ],
    "GKE_AUTOPILOT_L4_TIMESLICE": [
        "GKE-L4-4x-TimeSlice-Scale0",
        0.6,
        224000,
        60.0
    ],
    "AKS_A100_SPOT_PREEMPT_DRAIN": [
        "AKS-NodeTermHandler-120s-Ckpt",
        0.61,
        232000,
        61.0
    ],
    "VLLM_CONTINUOUS_BATCH_PACK": [
        "vLLM-PagedAttn-KV-BinPack",
        0.62,
        240000,
        62.0
    ],
    "KUEUE_FAIRSHARE_PREEMPT_POOL": [
        "Kueue-Cohort-Borrow-Preempt",
        0.61,
        230000,
        61.0
    ],
    "JUPYTER_IDLE_VRAM_REAPER": [
        "30m-ZeroTensor-Pod-Evict",
        0.59,
        218000,
        59.0
    ]
}
RULES = [
    ('KGPBM001', 'CRITICAL', 'Idle GPU VRAM Reaper <= 30m', 'Auto-evict or scale-to-zero interactive/notebook pods with < 5% SM & VRAM churn for >= 30m', lambda c: 0 < float(c.get('max_idle_gpu_minutes', 999999)) <= 30.0),
    ('KGPBM002', 'CRITICAL', 'NVIDIA MIG / Time-Slicing Pack', 'Enable MIG partitioning (e.g. 1g.10gb/3g.40gb) or MPS for sub-full-GPU inference workloads', lambda c: bool(c.get('mig_or_mps_packing_on'))),
    ('KGPBM003', 'CRITICAL', 'Spot 120s Preemption Handler', 'Deploy AWS/GCP/Azure Node Termination Handler + SIGTERM checkpoint save within <= 120s', lambda c: bool(c.get('spot_preemption_drain_on'))),
    ('KGPBM004', 'CRITICAL', 'Multi-Family Spot Diversification', 'Configure >= 4 GPU instance families/zones (g5/g6/p4d/p5 or L4/A100) with capacity-optimized pool', lambda c: bool(c.get('spot_multi_family_pool_on'))),
    ('KGPBM005', 'CRITICAL', 'Scale-to-Zero Idle Nodepool', 'Allow Karpenter/ClusterAutoscaler to consolidate & terminate empty GPU nodes within <= 10m', lambda c: bool(c.get('scale_to_zero_nodepool_on'))),
    ('KGPBM006', 'CRITICAL', 'Kueue Fair-Share & Cohort Quota', 'Enforce Kueue ResourceFlavor + ClusterQueue borrowing and priority preemption', lambda c: bool(c.get('kueue_fairshare_enforced'))),
    ('KGPBM007', 'CRITICAL', 'Same-AZ Topology Spread Lock', 'Pin distributed training & KV-cache shards to single AZ/NVLink domain to prevent cross-AZ egress', lambda c: bool(c.get('same_az_gpu_locality_on'))),
    ('KGPBM008', 'CRITICAL', 'DCGM Xid & ECC Auto-Cordon', 'Monitor DCGM Xid errors and double-bit ECC faults; auto-cordon & drain unhealthy GPU nodes', lambda c: bool(c.get('dcgm_xid_auto_cordon_on'))),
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
    p = argparse.ArgumentParser(description='K8sGpuBinpack Mini (LS-283 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-gpu-cluster', nargs=4, metavar=('PROFILE', 'MONTHLY_GPU_HOURS', 'GPU_NODE_COUNT', 'UTILIZATION_SAVINGS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_gpu_cluster')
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
