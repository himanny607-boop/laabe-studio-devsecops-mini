#!/usr/bin/env python3
"""MultiRegionDr Mini (LS-277 Companion) — Open-Source MIT Companion to LS-277 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_AURORA_GLOBAL_ACTIVE_PASSIVE": [
        "Aurora-Global-Route53-ARC",
        0.6,
        224000,
        60.0
    ],
    "GCP_SPANNER_MULTI_REGION_NAM_EUR": [
        "Cloud-Spanner-TrueTime-Quorum",
        0.61,
        238000,
        61.0
    ],
    "AZURE_COSMOS_PG_GEO_REPLICA": [
        "Azure-FrontDoor-GeoFailover",
        0.58,
        206000,
        58.0
    ],
    "K8S_MULTI_CLUSTER_CILIUM_MESH": [
        "EKS-GKE-ActiveActive-Ingress",
        0.59,
        214000,
        59.0
    ],
    "CRDT_ACTIVE_ACTIVE_EDGE_D1": [
        "Cloudflare-MultiRegion-Failover",
        0.57,
        198000,
        57.0
    ],
    "RDS_READ_REPLICA_PROMOTE_DR": [
        "CrossRegion-Snapshot-Promote",
        0.55,
        184000,
        55.0
    ]
}
RULES = [
    ('MRDRM001', 'CRITICAL', 'Tier-0 RTO SLA <= 15m', 'Enforce verified Recovery Time Objective (RTO) <= 15 minutes for Tier-0 APIs', lambda c: 0 < float(c.get('rto_minutes', 999999)) <= 15.0),
    ('MRDRM002', 'CRITICAL', 'Tier-0 RPO SLA <= 60s', 'Enforce Recovery Point Objective (RPO) <= 60 seconds via synchronous/async replication', lambda c: 0 < float(c.get('rpo_seconds', 999999)) <= 60.0),
    ('MRDRM003', 'CRITICAL', 'Split-Brain Fencing Guard', 'Require fencing tokens / Route53 ARC routing controls to prevent dual-primary writes', lambda c: bool(c.get('split_brain_fencing_on'))),
    ('MRDRM004', 'CRITICAL', 'Control-Plane Independence', 'Keep failover triggers independent of primary-region IAM/control-plane availability', lambda c: bool(c.get('independent_control_plane_dr'))),
    ('MRDRM005', 'CRITICAL', 'Multi-Region KMS Key Replica', 'Replicate CMK/KMS encryption keys into DR region so backups/DBs decrypt on failover', lambda c: bool(c.get('multi_region_kms_replicated'))),
    ('MRDRM006', 'CRITICAL', 'DNS Healthcheck TTL <= 60s', 'Set failover DNS record TTL <= 60s with active multi-region health probes', lambda c: 0 < float(c.get('dns_failover_ttl_sec', 999999)) <= 60.0),
    ('MRDRM007', 'CRITICAL', 'Automated GameDay Evidence', 'Execute automated region-failover GameDay drill at least every <= 90 days', lambda c: 0 <= float(c.get('last_gameday_days', 999999)) <= 90.0),
    ('MRDRM008', 'CRITICAL', 'Immutable Cross-Region Backup', 'Store cross-region snapshots in WORM/Object-Lock immutable vault isolated from prod IAM', lambda c: bool(c.get('immutable_cr_backup_vault'))),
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
    p = argparse.ArgumentParser(description='MultiRegionDr Mini (LS-277 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-dr-readiness', nargs=4, metavar=('PROFILE', 'HOURLY_DOWNTIME_COST_USD', 'CURRENT_RTO_MIN', 'DR_READINESS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_dr_readiness')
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
