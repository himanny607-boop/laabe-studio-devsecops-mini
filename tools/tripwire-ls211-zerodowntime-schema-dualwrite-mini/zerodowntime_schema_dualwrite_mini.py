#!/usr/bin/env python3
"""Zero-Downtime DB Schema Migration & Dual-Write Mini (MIT · 8 Core Rules · LS-211 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "ZDMM001", "severity": "CRITICAL", "title": "DDL migration missing lock_timeout <= 5000ms guard"},
    {"rule_id": "ZDMM002", "severity": "CRITICAL", "title": "DDL migration missing statement_timeout <= 30000ms guard"},
    {"rule_id": "ZDMM003", "severity": "CRITICAL", "title": "Non-concurrent CREATE/DROP INDEX blocks live writes"},
    {"rule_id": "ZDMM004", "severity": "CRITICAL", "title": "Direct DROP/RENAME COLUMN or ALTER COLUMN TYPE table rewrite"},
    {"rule_id": "ZDMM005", "severity": "CRITICAL", "title": "Dual-write parity verification disabled or mismatch rate > 0.01%"},
    {"rule_id": "ZDMM006", "severity": "HIGH", "title": "NOT NULL / CHECK constraint added without NOT VALID + VALIDATE"},
    {"rule_id": "ZDMM007", "severity": "HIGH", "title": "Unbatched backfill (> 5000 rows/batch) or replica lag > 2000ms"},
    {"rule_id": "ZDMM008", "severity": "HIGH", "title": "Auto-rollback on lock_timeout exhaustion or down-script unverified"},
]

FORBIDDEN_DDL = {"DROP_COLUMN", "ALTER_COLUMN_TYPE", "CREATE_INDEX_BLOCKING", "TRUNCATE_TABLE"}


def audit_migration_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    lt = int(cfg.get("lock_timeout_ms", 0))
    st = int(cfg.get("statement_timeout_ms", 0))
    if lt <= 0 or lt > 5000:
        out.append(RULES[0])
    if st <= 0 or st > 30000:
        out.append(RULES[1])
    if not bool(cfg.get("concurrent_index_only", False)):
        out.append(RULES[2])
    if bool(cfg.get("destructive_or_rewrite_ddl", False)):
        out.append(RULES[3])
    if not bool(cfg.get("dual_write_parity_enabled", False)) or float(cfg.get("mismatch_rate", 1.0)) > 0.0001:
        out.append(RULES[4])
    if not bool(cfg.get("not_valid_then_validate", False)):
        out.append(RULES[5])
    if int(cfg.get("backfill_batch_size", 999999)) > 5000 or int(cfg.get("replica_lag_ms", 99999)) > 2000:
        out.append(RULES[6])
    if not bool(cfg.get("auto_rollback_verified", False)):
        out.append(RULES[7])
    return out


def is_ddl_safe(operation: str, lock_timeout_ms: int) -> bool:
    return operation.upper() not in FORBIDDEN_DDL and 1 <= lock_timeout_ms <= 5000


def is_dualwrite_ready(rows_sampled: int, mismatch_rows: int) -> bool:
    return rows_sampled >= 1000 and (mismatch_rows / rows_sampled) <= 0.0001


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Zero-Downtime DB Schema Migration & Dual-Write Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-ddl", nargs=2, metavar=("OPERATION", "LOCK_TIMEOUT_MS"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_ddl:
        op, ms = args.check_ddl
        safe = is_ddl_safe(op, int(ms))
        print(json.dumps({"operation": op, "lock_timeout_ms": int(ms), "safe": safe}))
        return 0 if safe else 2
    if args.audit:
        findings = audit_migration_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
