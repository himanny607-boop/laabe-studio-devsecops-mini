#!/usr/bin/env python3
"""LS-259 MIT Mini — 2027 Terraform, AWS & GCP Cross-Region Network Egress & NAT Gateway Bill Slasher Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "AWS_NAT_S3_GATEWAY_EP": [
        "S3-Dynamo-Free-Gateway-EP",
        0.48,
        112000,
        48.0
    ],
    "EKS_CROSS_AZ_LOCALITY": [
        "Topology-Aware-Hints-AZ",
        0.52,
        138000,
        52.0
    ],
    "GCP_GKE_PRIVATE_ACCESS": [
        "GCP-Private-Service-Connect",
        0.46,
        102000,
        46.0
    ],
    "TERRAFORM_VPC_ENDPOINT_GUARD": [
        "TF-Zero-Hairpin-Policy",
        0.49,
        122000,
        49.0
    ],
    "ECR_DOCKER_REGISTRY_MIRROR": [
        "Pull-Through-Cache-AZ",
        0.45,
        96000,
        45.0
    ],
    "FINOPS_EGRESS_WAR_ROOM": [
        "Zero-Surprise-Network-Bill",
        0.56,
        172000,
        56.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('ENATM001', 'CRITICAL', 'Provision zero-cost VPC Gateway Endpoints for S3 & DynamoDB', lambda c: bool(c.get('s3_dynamodb_gateway_endpoints_active'))),
    Rule('ENATM002', 'CRITICAL', 'Enable Kubernetes Topology Aware Hints / same-AZ service routing', lambda c: bool(c.get('k8s_topology_aware_routing_enabled'))),
    Rule('ENATM003', 'CRITICAL', 'Eliminate NAT image-pull charges with ECR/Artifact Registry VPC endpoints', lambda c: bool(c.get('container_registry_private_endpoint'))),
    Rule('ENATM004', 'CRITICAL', 'Serve public media/assets via CDN or R2 zero-egress instead of raw bucket', lambda c: bool(c.get('cdn_zero_egress_origin_shield'))),
    Rule('ENATM005', 'CRITICAL', 'Prohibit service-to-service calls routing over public IPs / NAT hairpins', lambda c: bool(c.get('internal_public_ip_hairpin_blocked'))),
    Rule('ENATM006', 'CRITICAL', 'Keep cross-AZ east-west traffic share <= 15% of internal cluster bytes', lambda c: 0 <= float(c.get('cross_az_traffic_pct_max', 999)) <= 15.0),
    Rule('ENATM007', 'CRITICAL', 'Delete idle or redundant per-subnet NAT Gateways (<5 GB/day)', lambda c: bool(c.get('idle_nat_gateways_decommissioned'))),
    Rule('ENATM008', 'CRITICAL', 'Enforce hard monthly network egress spend anomaly alert <= +20%', lambda c: 0 <= float(c.get('egress_anomaly_alert_pct_max', 999)) <= 20.0)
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
    p = argparse.ArgumentParser(description="LS-259 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-egress", nargs=4, metavar=('PROFILE', 'MONTHLY_GB_EGRESS', 'NAT_GATEWAY_COUNT', 'CROSS_AZ_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_egress")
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
