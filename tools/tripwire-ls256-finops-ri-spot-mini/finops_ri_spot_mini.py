#!/usr/bin/env python3
"""LS-256 MIT Mini — Multi-Cloud FinOps Reserved Instance, Savings Plan & Spot Arbitrage Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "AWS_EKS_MICROSERVICES": [
        "AWS-Compute-SP-Karpenter",
        0.47,
        115000,
        47.0
    ],
    "MULTI_CLOUD_K8S_SAAS": [
        "AWS-GCP-Azure-Hybrid",
        0.49,
        128000,
        49.0
    ],
    "AI_GPU_INFERENCE_CLUSTER": [
        "GPU-Spot-Preemptible",
        0.54,
        165000,
        54.0
    ],
    "GCP_GKE_CUD_AUTOPILOT": [
        "GCP-3Yr-CUD-Spot",
        0.45,
        98000,
        45.0
    ],
    "AZURE_AKS_RESERVED_NODES": [
        "Azure-RI-Spot-Mix",
        0.44,
        94000,
        44.0
    ],
    "FINOPS_UNIT_ECONOMICS": [
        "FOCUS-1.0-Full-Opt",
        0.48,
        124000,
        48.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('FNRIM001', 'CRITICAL', 'Maintain >= 70% baseline coverage via Compute Savings Plans / CUD', lambda c: float(c.get('aws_compute_sp_coverage_pct_min', -1)) >= 70.0),
    Rule('FNRIM002', 'CRITICAL', 'Track AWS SP, Azure Reservations & GCP CUD commitments uniformly', lambda c: bool(c.get('azure_gcp_cud_coverage_tracked'))),
    Rule('FNRIM003', 'CRITICAL', 'Block 3-year all-upfront RI lock-in on volatile/evolving workloads', lambda c: bool(c.get('volatile_workload_3yr_lock_blocked'))),
    Rule('FNRIM004', 'CRITICAL', 'Diversify Spot pools across >= 4 instance families & AZs', lambda c: float(c.get('spot_diversification_types_min', -1)) >= 4.0),
    Rule('FNRIM005', 'CRITICAL', 'Handle 2-minute Spot interruption notices with graceful pod drain', lambda c: bool(c.get('spot_eviction_drain_handler_live'))),
    Rule('FNRIM006', 'CRITICAL', 'Maintain >= 92% utilization across active RIs and Savings Plans', lambda c: float(c.get('ri_sp_utilization_pct_min', -1)) >= 92.0),
    Rule('FNRIM007', 'CRITICAL', 'Auto-hibernate dev/staging clusters outside business hours', lambda c: bool(c.get('nonprod_offhours_schedule_active'))),
    Rule('FNRIM008', 'CRITICAL', 'Seal multi-cloud RI, Savings Plan & Spot audit with SHA-256', lambda c: bool(c.get('finops_arbitrage_sha256_sealed'))),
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
    p = argparse.ArgumentParser(description="LS-256 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-finops", nargs=4, metavar=('PROFILE', 'ANNUAL_COMPUTE_USD', 'ONDEMAND_PCT', 'SPOT_ELIGIBLE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_finops")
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
