#!/usr/bin/env python3
"""LS-223 MIT Mini: Multi-Cloud Kubernetes & FinOps Waste Hunter (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable

CLOUD_RATES: dict[str, dict[str, float]] = {
    "aws": {"vcpu": 31.20, "gib": 3.90, "disk": 0.08, "lb": 18.25},
    "gcp": {"vcpu": 29.80, "gib": 3.70, "disk": 0.10, "lb": 18.00},
    "azure": {"vcpu": 32.10, "gib": 4.05, "disk": 0.095, "lb": 18.50},
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("KFINM001", "CRITICAL", "Zero idle/zombie pods (<10% CPU for >=7d)", lambda c: int(c.get("idle_pod_count", 99)) == 0),
    Rule("KFINM002", "CRITICAL", "Zero orphan/unbound PVCs and unattached volumes", lambda c: int(c.get("orphan_pvc_count", 99)) == 0 and int(c.get("unattached_volume_count", 99)) == 0),
    Rule("KFINM003", "HIGH", "CPU over-provisioning ratio <= 2.5x", lambda c: float(c.get("cpu_overprovision_ratio", 9.9)) <= 2.5),
    Rule("KFINM004", "HIGH", "Node consolidation (Karpenter / Cluster Autoscaler) enabled", lambda c: bool(c.get("node_consolidation_enabled"))),
    Rule("KFINM005", "CRITICAL", "Zero idle GPU nodes (<15% SM utilization)", lambda c: int(c.get("idle_gpu_node_count", 99)) == 0),
    Rule("KFINM006", "HIGH", "Non-production sleep schedule enabled", lambda c: bool(c.get("nonprod_sleep_schedule_enabled"))),
    Rule("KFINM007", "HIGH", "Zero idle LoadBalancers & VPC Gateway Endpoints enabled", lambda c: int(c.get("idle_loadbalancer_count", 99)) == 0 and bool(c.get("vpc_gateway_endpoints_enabled"))),
    Rule("KFINM008", "HIGH", "FinOps label coverage (cost-center/owner/env) >= 95%", lambda c: float(c.get("finops_label_coverage_pct", 0.0)) >= 95.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_waste(cloud: str, idle_vcpu: float, idle_gib: float, orphan_disk_gib: float, idle_lbs: int = 0) -> dict[str, Any]:
    r = CLOUD_RATES.get(cloud.lower(), CLOUD_RATES["aws"])
    monthly = round(idle_vcpu * r["vcpu"] + idle_gib * r["gib"] + orphan_disk_gib * r["disk"] + idle_lbs * r["lb"], 2)
    annual = round(monthly * 12.0, 2)
    return {"cloud": cloud.lower(), "monthly_waste_usd": monthly, "annual_savings_usd": annual, "roi_vs_29usd": round(annual / 29.0, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-223 MIT Mini: Multi-Cloud Kubernetes & FinOps Waste Hunter")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--estimate-waste", nargs=5, metavar=("CLOUD", "VCPU", "GIB", "DISK_GIB", "IDLE_LBS"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_waste:
        cl, c, m, d, lb = args.estimate_waste
        print(json.dumps(estimate_waste(cl, float(c), float(m), float(d), int(lb)), indent=2))
        return 0
    if args.audit:
        cfg = json.loads(Path(args.audit).read_text(encoding="utf-8"))
        f = audit_config(cfg)
        print(json.dumps({"findings": f, "score": max(0, 100 - len(f) * 12)}, indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
