#!/usr/bin/env python3
"""LS-227 MIT Mini: Cloud DB (PostgreSQL, AWS RDS & Snowflake) Query Cost & Index Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable

SF_CPH: dict[str, int] = {
    "X-SMALL": 1, "SMALL": 2, "MEDIUM": 4, "LARGE": 8,
    "X-LARGE": 16, "2X-LARGE": 32, "3X-LARGE": 64, "4X-LARGE": 128,
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("DBOPM001", "CRITICAL", "pg_stat_statements enabled & slow query log <= 500ms", lambda c: bool(c.get("pg_stat_statements_enabled")) and 0 < int(c.get("log_min_duration_ms", 99999)) <= 500),
    Rule("DBOPM002", "CRITICAL", "Zero unindexed large-table Seq Scans & CONCURRENTLY DDL enforced", lambda c: int(c.get("large_table_seq_scans_per_hr", 999)) == 0 and bool(c.get("concurrent_index_ddl_enforced"))),
    Rule("DBOPM003", "HIGH", "Zero unused or prefix-redundant PostgreSQL indexes", lambda c: int(c.get("unused_index_count", 99)) == 0 and int(c.get("redundant_index_count", 99)) == 0),
    Rule("DBOPM004", "CRITICAL", "Connection pooler (PgBouncer/RDS Proxy) & statement_timeout <= 30s", lambda c: bool(c.get("connection_pooler_enabled")) and 0 < int(c.get("statement_timeout_ms", 999999)) <= 30000),
    Rule("DBOPM005", "HIGH", "AWS RDS migrated to gp3/Aurora & Graviton ARM64 adopted", lambda c: str(c.get("rds_storage_type", "")).lower() in {"gp3", "aurora"} and bool(c.get("rds_graviton_adopted"))),
    Rule("DBOPM006", "CRITICAL", "Snowflake Warehouse AUTO_SUSPEND <= 60s enabled", lambda c: bool(c.get("snowflake_auto_suspend_enabled")) and 0 < int(c.get("snowflake_auto_suspend_sec", 9999)) <= 60),
    Rule("DBOPM007", "CRITICAL", "Snowflake Resource Monitor & STATEMENT_TIMEOUT <= 1800s active", lambda c: bool(c.get("snowflake_resource_monitor_active")) and 0 < int(c.get("snowflake_stmt_timeout_sec", 99999)) <= 1800),
    Rule("DBOPM008", "HIGH", "Snowflake micro-partition pruning >= 75% & zero SELECT * wide scans", lambda c: float(c.get("snowflake_partition_pruning_pct", 0.0)) >= 75.0 and int(c.get("snowflake_select_star_wide_queries", 99)) == 0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_snowflake_waste(size: str, auto_suspend_sec: int, daily_cycles: int, credit_usd: float = 3.0) -> dict[str, Any]:
    sz = size.strip().upper()
    cph = SF_CPH.get(sz, 4)
    excess = max(0, int(auto_suspend_sec) - 60)
    credits = round(((excess * int(daily_cycles)) / 3600.0) * 30.0 * cph, 2)
    usd = round(credits * float(credit_usd), 2)
    return {"size": sz, "credits_per_hr": cph, "wasted_credits_mo": credits, "wasted_usd_mo": usd, "annual_savings_usd": round(usd * 12, 2)}


def estimate_rds_index_savings(reclaimable_gb: float, storage_type: str = "gp3") -> dict[str, Any]:
    rate = 0.125 if storage_type.lower() in {"io1", "io2"} else (0.100 if storage_type.lower() == "aurora" else 0.115)
    mo = round(max(0.0, float(reclaimable_gb)) * rate, 2)
    return {"storage_type": storage_type.lower(), "reclaimable_gb": float(reclaimable_gb), "monthly_usd": mo, "annual_usd": round(mo * 12, 2)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-227 MIT Mini: PostgreSQL, AWS RDS & Snowflake Cost Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--snowflake-waste", nargs=3, metavar=("SIZE", "AUTO_SUSPEND_SEC", "DAILY_CYCLES"))
    ap.add_argument("--rds-index-waste", nargs=2, metavar=("RECLAIMABLE_GB", "STORAGE_TYPE"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.snowflake_waste:
        s, susp, cyc = args.snowflake_waste
        print(json.dumps(estimate_snowflake_waste(s, int(susp), int(cyc)), indent=2))
        return 0
    if args.rds_index_waste:
        gb, st = args.rds_index_waste
        print(json.dumps(estimate_rds_index_savings(float(gb), st), indent=2))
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
