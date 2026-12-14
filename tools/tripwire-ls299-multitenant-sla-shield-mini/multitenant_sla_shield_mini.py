#!/usr/bin/env python3
"""MultitenantSlaShield Mini (LS-299 Companion) — Open-Source MIT Companion to LS-299 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "WEIGHTED_FAIR_QUEUE_DRR_WORKERS": [
        "Deficit-Round-Robin-Tenant-Queue",
        0.63,
        274000,
        63.0
    ],
    "REDIS_TOKEN_BUCKET_PER_TENANT": [
        "Sliding-Window-Tenant-Rate-Guard",
        0.62,
        262000,
        62.0
    ],
    "INTERACTIVE_VS_BULK_LANE_SPLIT": [
        "Separate-Sync-API-From-Bulk-CSV",
        0.64,
        282000,
        64.0
    ],
    "POSTGRES_RLS_STATEMENT_TIMEOUT": [
        "Tenant-Query-5s-Cap-PgBouncer-Pool",
        0.61,
        254000,
        61.0
    ],
    "ENTERPRISE_DEDICATED_CELL_SHARD": [
        "Tier1-ARR-Silo-Cell-Isolation",
        0.65,
        296000,
        65.0
    ],
    "KAFKA_SHARD_SHUFFLE_TENANT_KEY": [
        "Virtual-Queue-Shuffle-Sharding",
        0.63,
        270000,
        63.0
    ]
}
RULES = [
    ('MTNNM001', 'CRITICAL', 'Weighted Fair Queueing Enabled', 'Replace shared FIFO background queues with per-tenant Weighted Fair Queueing (WFQ / DRR)', lambda c: bool(c.get('weighted_fair_queue_enabled'))),
    ('MTNNM002', 'CRITICAL', 'Per-Tenant API Token Bucket', 'Enforce deterministic per-tenant RPS & burst token-bucket limits at API gateway / edge', lambda c: bool(c.get('per_tenant_rate_limit_on'))),
    ('MTNNM003', 'CRITICAL', 'Max Single-Tenant Queue <= 20%', "Cap any single tenant's active shared worker-pool consumption at <= 20% under contention", lambda c: 0 < float(c.get('max_single_tenant_worker_pct', 999999)) <= 20.0),
    ('MTNNM004', 'CRITICAL', 'Interactive vs Bulk Lane Split', 'Isolate low-latency UI/API requests from heavy bulk exports, PDF renders, and batch syncs', lambda c: bool(c.get('interactive_bulk_lanes_split'))),
    ('MTNNM005', 'CRITICAL', 'Per-Tenant DB Statement Timeout', 'Enforce `statement_timeout <= 5000ms` and per-tenant query concurrency caps in PostgreSQL/MySQL', lambda c: 0 < float(c.get('max_db_statement_timeout_ms', 999999)) <= 5000.0),
    ('MTNNM006', 'CRITICAL', 'Per-Tenant DB Pool Cap <= 15%', 'Restrict any single tenant to <= 15% of active PgBouncer/DB connection pool slots', lambda c: 0 < float(c.get('max_tenant_db_pool_pct', 999999)) <= 15.0),
    ('MTNNM007', 'CRITICAL', 'Strict Tenant Cache Isolation', 'Namespace 100% cache keys (`tenant_id:key`) and enforce per-tenant memory/eviction fairness', lambda c: bool(c.get('tenant_cache_isolated'))),
    ('MTNNM008', 'CRITICAL', 'Adaptive Load Shed <= 250ms p99', 'Trigger graceful per-tenant load shedding before shared service p99 latency exceeds 250ms', lambda c: 0 < float(c.get('max_p99_latency_sla_ms', 999999)) <= 250.0),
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
    p = argparse.ArgumentParser(description='MultitenantSlaShield Mini (LS-299 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-tenant-sla', nargs=4, metavar=('PROFILE', 'ENTERPRISE_TENANTS', 'MONTHLY_SPIKE_EVENTS', 'SLA_CREDIT_EXPOSURE_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_tenant_sla')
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
