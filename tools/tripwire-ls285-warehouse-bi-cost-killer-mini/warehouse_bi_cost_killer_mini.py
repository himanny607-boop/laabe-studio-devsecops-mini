#!/usr/bin/env python3
"""WarehouseBiCostKiller Mini (LS-285 Companion) — Open-Source MIT Companion to LS-285 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "SNOWFLAKE_AUTO_SUSPEND_60S": [
        "SF-Wh-60s-AutoSuspend-Monitor",
        0.62,
        245000,
        62.0
    ],
    "BIGQUERY_SLOT_AUTOSCALE_PRUNE": [
        "BQ-Editions-Partition-Cap",
        0.63,
        258000,
        63.0
    ],
    "DATABRICKS_SERVERLESS_SQL_10M": [
        "DBX-Photon-Spot-10m-Terminate",
        0.61,
        238000,
        61.0
    ],
    "LOOKER_SIGMA_BI_CACHE_GUARD": [
        "BI-Extract-15m-Polling-Block",
        0.6,
        228000,
        60.0
    ],
    "DBT_INCREMENTAL_MERGE_OPT": [
        "dbt-Ban-FullRefresh-100M",
        0.62,
        244000,
        62.0
    ],
    "SNOWFLAKE_QAS_ROUTING_SHIELD": [
        "QueryAccel-Split-Large-Spill",
        0.59,
        218000,
        59.0
    ]
}
RULES = [
    ('DWCKM001', 'CRITICAL', 'Snowflake AUTO_SUSPEND <= 60s', 'Configure AUTO_SUSPEND <= 60 seconds and AUTO_RESUME = TRUE on all non-dedicated warehouses', lambda c: 0 < float(c.get('max_auto_suspend_seconds', 999999)) <= 60.0),
    ('DWCKM002', 'CRITICAL', 'Statement Timeout <= 900s', 'Enforce STATEMENT_TIMEOUT_IN_SECONDS <= 900s on ad-hoc and BI warehouses to kill runaway joins', lambda c: 0 < float(c.get('max_statement_timeout_sec', 999999)) <= 900.0),
    ('DWCKM003', 'CRITICAL', 'BigQuery Partition Filter Gate', 'Mandate require_partition_filter = TRUE on all BigQuery tables > 10 GB', lambda c: bool(c.get('bq_partition_filter_enforced'))),
    ('DWCKM004', 'CRITICAL', 'BigQuery Max Bytes Billed Cap', 'Set strict maximum_bytes_billed guardrail per ad-hoc query session and BI service account', lambda c: bool(c.get('bq_max_bytes_billed_capped'))),
    ('DWCKM005', 'CRITICAL', 'Databricks Auto-Terminate <= 10m', 'Set Databricks SQL Warehouse & interactive cluster auto-termination <= 10 minutes', lambda c: 0 < float(c.get('max_dbx_autoterm_minutes', 999999)) <= 10.0),
    ('DWCKM006', 'CRITICAL', 'Resource Monitor Hard Suspend', 'Attach Snowflake Resource Monitors & BigQuery/DBX budget caps with 80% alert + 100% SUSPEND', lambda c: bool(c.get('resource_monitor_hard_cap'))),
    ('DWCKM007', 'CRITICAL', 'BI High-Frequency Polling Ban', 'Disable <= 5-minute live BI dashboard auto-refresh on Looker/Tableau/PowerBI/Sigma', lambda c: bool(c.get('bi_polling_throttled'))),
    ('DWCKM008', 'CRITICAL', 'Query Tag & Cost Attribution', 'Inject mandatory JSON QUERY_TAG / labels (team, dbt_model, bi_dash, owner) on 100% queries', lambda c: bool(c.get('query_cost_tags_enforced'))),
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
    p = argparse.ArgumentParser(description='WarehouseBiCostKiller Mini (LS-285 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-warehouse', nargs=4, metavar=('PROFILE', 'MONTHLY_WAREHOUSE_CREDITS', 'IDLE_BI_WH_COUNT', 'WASTE_SAVINGS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_warehouse')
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
