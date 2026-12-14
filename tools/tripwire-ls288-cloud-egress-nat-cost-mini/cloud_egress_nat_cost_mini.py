#!/usr/bin/env python3
"""CloudEgressNatCost Mini (LS-288 Companion) — Open-Source MIT Companion to LS-288 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "S3_GCS_GATEWAY_ENDPOINT": [
        "AWS-S3-GCS-Gateway-ZeroNAT",
        0.64,
        248000,
        64.0
    ],
    "NAT_TO_VPC_ENDPOINT_MIGRATION": [
        "PrivateLink-Interface-Offload",
        0.63,
        238000,
        63.0
    ],
    "CROSS_AZ_TOPOLOGY_AWARE_K8S": [
        "K8s-TopologyAwareHints-Zone",
        0.65,
        262000,
        65.0
    ],
    "CLOUDFRONT_ORIGIN_SHIELD_CACHE": [
        "CloudFront-OriginShield-85Hit",
        0.62,
        232000,
        62.0
    ],
    "PRIVATELINK_PSC_ZERO_EGRESS": [
        "AWS-PrivateLink-GCP-PSC-Mesh",
        0.61,
        224000,
        61.0
    ],
    "ECR_ARTIFACT_PULL_THROUGH_CACHE": [
        "ECR-GAR-VPC-PullThrough-Cache",
        0.6,
        214000,
        60.0
    ]
}
RULES = [
    ('EGRSM001', 'CRITICAL', 'S3/GCS Gateway Endpoint Active', 'Route S3 and DynamoDB/GCS traffic via zero-fee Gateway VPC Endpoints instead of NAT Gateways', lambda c: bool(c.get('s3_gcs_gateway_endpoint_on'))),
    ('EGRSM002', 'CRITICAL', 'NAT-to-PrivateLink Offload', 'Move high-volume AWS/GCP API traffic off NAT Gateways onto PrivateLink / Private Service Connect', lambda c: bool(c.get('nat_privatelink_offload_on'))),
    ('EGRSM003', 'CRITICAL', 'K8s Topology-Aware Routing On', 'Enable Kubernetes TopologyAwareHints / TrafficDistribution=PreferClose to keep pod traffic in-AZ', lambda c: bool(c.get('k8s_topology_aware_routing'))),
    ('EGRSM004', 'CRITICAL', 'CloudFront / Cloud CDN Origin Shield', 'Front public static/media/API origin egress with CloudFront/Cloud CDN Origin Shield caching', lambda c: bool(c.get('cdn_origin_shield_enabled'))),
    ('EGRSM005', 'CRITICAL', 'ECR / Artifact Registry VPC Endpoint', 'Deploy private VPC endpoints and pull-through cache for container image pulls in EKS/GKE', lambda c: bool(c.get('ecr_registry_vpc_endpoint_on'))),
    ('EGRSM006', 'CRITICAL', 'Cross-Region Replication Budget Cap', 'Audit and cap cross-region bucket/DB replication to compliance-required datasets only', lambda c: bool(c.get('cross_region_repl_capped'))),
    ('EGRSM007', 'CRITICAL', 'Zero Public IP Load Balancer Bypass', 'Prevent internal microservices from calling public ALB/NLB DNS over internet/NAT gateways', lambda c: bool(c.get('internal_lb_dns_enforced'))),
    ('EGRSM008', 'CRITICAL', 'Kafka / MSK Follower Fetching', 'Enable Kafka KIP-392 rack-aware consumer follower fetching + zstd wire compression', lambda c: bool(c.get('kafka_rack_aware_fetch_on'))),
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
    p = argparse.ArgumentParser(description='CloudEgressNatCost Mini (LS-288 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-egress-cost', nargs=4, metavar=('PROFILE', 'MONTHLY_EGRESS_TB', 'CROSS_AZ_TB', 'TARGET_SAVINGS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_egress_cost')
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
