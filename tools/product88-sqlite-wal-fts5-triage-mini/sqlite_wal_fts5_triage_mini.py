#!/usr/bin/env python3
"""SQLite WAL, PRAGMA, FTS5 & Lock-Timeout Prod Triage Mini (MIT · Product88 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES: list[dict[str, str]] = [
    {"rule_id": "SQLM001", "severity": "CRITICAL", "title": "PRAGMA journal_mode must be WAL"},
    {"rule_id": "SQLM002", "severity": "CRITICAL", "title": "PRAGMA synchronous must be NORMAL or FULL"},
    {"rule_id": "SQLM003", "severity": "CRITICAL", "title": "PRAGMA busy_timeout must be >= 3000ms"},
    {"rule_id": "SQLM004", "severity": "HIGH", "title": "PRAGMA foreign_keys=ON and trusted_schema=OFF"},
    {"rule_id": "SQLM005", "severity": "CRITICAL", "title": "Write transactions use BEGIN IMMEDIATE"},
    {"rule_id": "SQLM006", "severity": "CRITICAL", "title": "Database stored on local NVMe/SSD/EBS (no NFS/SMB)"},
    {"rule_id": "SQLM007", "severity": "HIGH", "title": "WAL file size <= 256MB and online backup active"},
    {"rule_id": "SQLM008", "severity": "HIGH", "title": "FTS5 queries sanitized and PRAGMA optimize scheduled"},
]

INCIDENTS: dict[str, list[str]] = {
    "database-is-locked": ["PRAGMA busy_timeout=5000;", "BEGIN IMMEDIATE;", "lsof $DB ${DB}-wal"],
    "wal-bloat": ["PRAGMA wal_checkpoint(TRUNCATE);", "PRAGMA journal_size_limit=67108864;"],
    "fts5-slow-query": ["INSERT INTO docs_fts(docs_fts) VALUES('optimize');", "INSERT INTO docs_fts(docs_fts) VALUES('integrity-check');"],
    "db-corrupt": ["PRAGMA quick_check(20);", "sqlite3 $DB '.recover' | sqlite3 ${DB}.recovered"],
}


def triage_incident(name: str) -> dict[str, Any]:
    key = name.strip().lower()
    cmds = INCIDENTS.get(key)
    return {"found": cmds is not None, "incident": key, "commands": cmds or []}


def is_busy_timeout_safe(ms: int, begin_immediate: bool) -> bool:
    return ms >= 3000 and begin_immediate


def audit_sqlite_posture(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("journal_mode", "")).lower() != "wal":
        out.append(RULES[0])
    if str(cfg.get("synchronous", "")).lower() not in {"normal", "full"}:
        out.append(RULES[1])
    if int(cfg.get("busy_timeout_ms", 0)) < 3000:
        out.append(RULES[2])
    if not cfg.get("foreign_keys_on", False) or cfg.get("trusted_schema_on", True):
        out.append(RULES[3])
    if not cfg.get("begin_immediate", False):
        out.append(RULES[4])
    if str(cfg.get("storage_type", "")).lower() not in {"local_nvme", "local_ssd", "ebs"}:
        out.append(RULES[5])
    if float(cfg.get("wal_size_mb", 999)) > 256.0 or not cfg.get("online_backup", False):
        out.append(RULES[6])
    if not cfg.get("fts5_sanitized", False) or not cfg.get("pragma_optimize", False):
        out.append(RULES[7])
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SQLite WAL/PRAGMA/FTS5 Prod Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-incident", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_incident:
        res = triage_incident(args.triage_incident)
        print(json.dumps(res, indent=2))
        return 0 if res["found"] else 2
    if args.audit:
        findings = audit_sqlite_posture(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
