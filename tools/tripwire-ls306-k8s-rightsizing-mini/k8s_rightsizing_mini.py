#!/usr/bin/env python3
"""K8sRightsizing Mini (LS-306 Companion) — Open-Source MIT Companion to LS-306 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "KARPENTER_CONSOLIDATE_UNDERUTILIZED": [
        "WhenEmptyOrUnderutilized-Binpack-30s",
        0.72,
        345000,
        72.0
    ],
    "VPA_RECOMMENDER_P95_AUTOTUNE": [
        "Goldilocks-VPA-Off-PR-Sync-95Pct",
        0.68,
        298000,
        68.0
    ],
    "REMOVE_ARTIFICIAL_CPU_LIMITS": [
        "Uncap-CPU-CFS-Throttling-Keep-Req",
        0.66,
        276000,
        66.0
    ],
    "MEMORY_REQ_EQUAL_LIMIT_SAFE": [
        "Guarantee-RAM-Prevent-OOMKill-Burst",
        0.64,
        258000,
        64.0
    ],
    "GRAVITON4_ARM64_MIXED_NODEPOOL": [
        "MultiArch-c8g-m8g-Spot-40Pct-Cut",
        0.74,
        378000,
        74.0
    ],
    "SPOT_DIVERSIFIED_STATELESS_POOL": [
        "PriceCapacityOptimized-PDB-Shield",
        0.71,
        336000,
        71.0
    ]
}
RULES = [
    ('K8SRM001', 'CRITICAL', 'CPU Request-to-P95 Usage Ratio <= 1.35x', 'Rightsize pod CPU requests within <= 1.35x trailing 14-day P95 actual utilization', lambda c: 0 <= float(c.get('max_cpu_request_to_p95_ratio', 999999)) <= 1.35),
    ('K8SRM002', 'CRITICAL', 'Memory Request-to-P99 Ratio <= 1.25x', 'Align pod memory requests within <= 1.25x trailing 14-day P99 working-set bytes', lambda c: 0 <= float(c.get('max_mem_request_to_p99_ratio', 999999)) <= 1.25),
    ('K8SRM003', 'CRITICAL', 'Karpenter Consolidation Policy Active', 'Enable Karpenter `consolidationPolicy: WhenEmptyOrUnderutilized` with `consolidateAfter <= 60s`', lambda c: bool(c.get('karpenter_consolidation_on'))),
    ('K8SRM004', 'CRITICAL', 'VPA Recommender Coverage >= 90%', 'Run VerticalPodAutoscaler (VPA `Off` or `Auto`) + Goldilocks across >= 90% production workloads', lambda c: float(c.get('min_vpa_coverage_pct', 0)) >= 90.0),
    ('K8SRM005', 'CRITICAL', 'Remove Artificial CPU CFS Limits', 'Drop rigid pod `limits.cpu` on latency-sensitive services while preserving `requests.cpu`', lambda c: bool(c.get('cpu_cfs_limits_removed'))),
    ('K8SRM006', 'CRITICAL', 'Memory Request == Limit OOM Guard', 'Set `requests.memory == limits.memory` on stateful/JVM/Go services for deterministic QoS', lambda c: bool(c.get('mem_req_eq_limit_enforced'))),
    ('K8SRM007', 'CRITICAL', 'PodDisruptionBudget Safe Eviction', 'Attach `PodDisruptionBudget` (`minAvailable` / `maxUnavailable`) before Karpenter node drains', lambda c: bool(c.get('pdb_safe_eviction_on'))),
    ('K8SRM008', 'CRITICAL', 'Admission ResourceQuota & LimitRange', 'Enforce Kyverno/OPA + LimitRange defaults blocking pods without explicit CPU/Memory requests', lambda c: bool(c.get('admission_resource_quota_on'))),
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
    p = argparse.ArgumentParser(description='K8sRightsizing Mini (LS-306 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-k8s-waste', nargs=4, metavar=('PROFILE', 'MONTHLY_K8S_COMPUTE_USD', 'CPU_SLACK_PCT', 'MEM_SLACK_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_k8s_waste')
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
