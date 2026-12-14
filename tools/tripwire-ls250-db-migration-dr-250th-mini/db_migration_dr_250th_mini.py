#!/usr/bin/env python3
"""LS-250 MIT Mini — 2027 250th Edition: Zero-Downtime DB Migration, Schema Rollback & Multi-Region DR Guard."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "POSTGRES16_RDS_MULTI_AZ": [
        "Postgres16-RDS-MultiAZ",
        0.42
    ],
    "AURORA_PG_GLOBAL_DB": [
        "Aurora-Global-PG",
        0.48
    ],
    "MYSQL8_PLANETSCALE_VITESS": [
        "MySQL8-Vitess-Online",
        0.45
    ],
    "COCKROACHDB_MULTI_REGION": [
        "CockroachDB-Geo",
        0.5
    ],
    "SUPABASE_PG_PRODUCTION": [
        "Supabase-PG-Prod",
        0.36
    ],
    "NEON_SERVERLESS_BRANCH": [
        "Neon-Serverless-PG",
        0.38
    ],
    "CLOUD_SQL_HA_REPLICA": [
        "GCP-CloudSQL-HA",
        0.4
    ],
    "DYNAMODB_GLOBAL_TABLES": [
        "DynamoDB-Global",
        0.46
    ],
    "SPANNER_MULTI_REGION": [
        "GCP-Spanner-TrueTime",
        0.52
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('DBDRM001', 'CRITICAL', 'Schema changes follow Expand -> Backfill -> Cutover -> Contract', lambda c: bool(c.get('expand_contract_pattern'))),
    Rule('DBDRM002', 'CRITICAL', 'Migration session sets lock_timeout <= 2000 ms (fail fast)', lambda c: 0 <= float(c.get('lock_timeout_ms_max', 999999)) <= 2000.0),
    Rule('DBDRM003', 'CRITICAL', 'Indexes created via CONCURRENTLY / online algorithm (no write lock)', lambda c: bool(c.get('concurrent_index_only'))),
    Rule('DBDRM004', 'CRITICAL', 'Foreign keys added NOT VALID first, then VALIDATE CONSTRAINT', lambda c: bool(c.get('fk_not_valid_split'))),
    Rule('DBDRM005', 'CRITICAL', 'Reversible down-migration or dual-write rollback verified in CI', lambda c: bool(c.get('rollback_verified_in_ci'))),
    Rule('DBDRM006', 'CRITICAL', 'Multi-region continuous PITR / WAL shipping achieves RPO <= 1 min', lambda c: 0 <= float(c.get('rpo_minutes_max', 999999)) <= 1.0),
    Rule('DBDRM007', 'CRITICAL', 'Automated multi-region failover achieves RTO <= 5 min', lambda c: 0 <= float(c.get('rto_minutes_max', 999999)) <= 5.0),
    Rule('DBDRM008', 'CRITICAL', 'Zero unguarded DROP TABLE / DROP COLUMN / TRUNCATE in release', lambda c: bool(c.get('no_unguarded_destructive_ddl'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.upper()
    stack, f1 = PROFILES.get(key, PROFILES['POSTGRES16_RDS_MULTI_AZ'])
    a, b, c = max(1.0, float(v1)), max(0.1, float(v2)), max(0.1, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 0.12) + (c * 30.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode()).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-250 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-migration", nargs=4, metavar=('PROFILE', 'TABLE_ROWS_M', 'ARR_EXPOSURE_USD', 'RPO_MINUTES'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_migration')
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
