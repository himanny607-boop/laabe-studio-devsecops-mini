#!/usr/bin/env python3
"""SchemaMigration Mini (LS-310 Companion) — Open-Source MIT Companion to LS-310 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "PG_LOCK_TIMEOUT_2S_RETRY_LOOP": [
        "SET-lock_timeout=2s-ExponentialBackoff",
        0.75,
        410000,
        75.0
    ],
    "CREATE_INDEX_CONCURRENTLY_ONLY": [
        "Zero-ShareLock-WriteBlocking-Indexes",
        0.74,
        385000,
        74.0
    ],
    "NOT_VALID_THEN_VALIDATE_CONST": [
        "Split-CHECK-FK-From-AccessExclusive",
        0.73,
        368000,
        73.0
    ],
    "EXPAND_CONTRACT_DUAL_WRITE_DDL": [
        "Add-Backfill-Switch-N1Safe-Drop",
        0.76,
        435000,
        76.0
    ],
    "MYSQL_GHOST_PT_OSC_ONLINE_DDL": [
        "Chunked-ShadowTable-ReplicaLag-Pause",
        0.72,
        354000,
        72.0
    ],
    "PG_REPACK_ZERO_LOCK_BLOAT_CUT": [
        "Online-Table-Bloat-VacuumFull-Alt",
        0.7,
        326000,
        70.0
    ]
}
RULES = [
    ('ZDMGM001', 'CRITICAL', 'Explicit lock_timeout <= 2000ms', "Set `SET LOCAL lock_timeout = '2000ms'` before every DDL statement so blocked DDL never queues behind slow queries", lambda c: 0 <= float(c.get('max_lock_timeout_ms', 999999)) <= 2000.0),
    ('ZDMGM002', 'CRITICAL', 'Explicit statement_timeout Guard', 'Enforce bounded `statement_timeout` on migration sessions so runaway DDL/backfills auto-abort cleanly', lambda c: bool(c.get('statement_timeout_enforced'))),
    ('ZDMGM003', 'CRITICAL', 'CREATE / DROP INDEX CONCURRENTLY', 'Require `CONCURRENTLY` on all Postgres index builds/drops (and `ALGORITHM=INPLACE, LOCK=NONE` on MySQL)', lambda c: bool(c.get('concurrent_index_required'))),
    ('ZDMGM004', 'CRITICAL', 'Two-Phase NOT VALID Constraints', 'Add CHECK and FOREIGN KEY constraints `NOT VALID` first, then run `VALIDATE CONSTRAINT` separately', lambda c: bool(c.get('not_valid_constraint_split'))),
    ('ZDMGM005', 'CRITICAL', 'Expand-Contract Dual-Write Pattern', 'Never rename or drop live columns in one PR; use Expand -> Backfill -> Dual-Read/Write -> Contract', lambda c: bool(c.get('expand_contract_enforced'))),
    ('ZDMGM006', 'CRITICAL', 'Block Full-Table-Rewrite Type Casts', 'Reject `ALTER COLUMN ... TYPE` causing table rewrites under AccessExclusiveLock; use shadow-column swap', lambda c: bool(c.get('no_blocking_type_rewrite'))),
    ('ZDMGM007', 'CRITICAL', 'MySQL Online DDL / gh-ost Engine', 'Require `gh-ost`, `pt-online-schema-change`, or `ALGORITHM=INSTANT/INPLACE, LOCK=NONE` for large MySQL DDL', lambda c: bool(c.get('mysql_online_ddl_enforced'))),
    ('ZDMGM008', 'CRITICAL', 'Pre-Flight Long-Tx Queue Check', 'Query `pg_stat_activity` / `information_schema.innodb_trx` and abort DDL if open tx > 10s exists', lambda c: bool(c.get('preflight_long_tx_check'))),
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
    p = argparse.ArgumentParser(description='SchemaMigration Mini (LS-310 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-migration-risk', nargs=4, metavar=('PROFILE', 'TABLE_ROWS_MILLIONS', 'PEAK_QPS', 'AVG_TX_DURATION_MS'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_migration_risk')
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
