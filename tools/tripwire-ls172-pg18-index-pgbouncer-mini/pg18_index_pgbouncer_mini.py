#!/usr/bin/env python3
"""PG18IndexPgBouncer Mini (MIT Open-Source Companion for LS-172 $19)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[Rule, ...] = (
    Rule("PGIM001", "HIGH", "Blocking CREATE INDEX without CONCURRENTLY", r"(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)"),
    Rule("PGIM002", "HIGH", "Random UUIDv4 primary key instead of PG18 uuidv7()", r"(?i)\b(?:gen_random_uuid|uuid_generate_v4)\s*\(\s*\)"),
    Rule("PGIM003", "HIGH", "Leading wildcard LIKE '%term%' bypasses B-Tree", r"(?i)\bI?LIKE\s+['\"]%[^'\"]+['\"]"),
    Rule("PGIM004", "HIGH", "VACUUM FULL acquires AccessExclusiveLock", r"(?i)\bVACUUM\s+FULL\b"),
    Rule("PGIM005", "HIGH", "PgBouncer pool_mode = session wastes connections", r"(?im)^\s*pool_mode\s*=\s*session\b"),
    Rule("PGIM006", "HIGH", "PgBouncer legacy md5/trust auth_type enabled", r"(?im)^\s*auth_type\s*=\s*(?:md5|plain|trust)\b"),
    Rule("PGIM007", "MEDIUM", "PgBouncer query_wait_timeout = 0 allows infinite queuing", r"(?im)^\s*query_wait_timeout\s*=\s*0\b"),
    Rule("PGIM008", "HIGH", "PostgreSQL TLS sslmode=disable in connection string", r"(?i)\bsslmode\s*=\s*disable\b"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, re.MULTILINE):
            out.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "line": text.count("\n", 0, m.start()) + 1})
    return out


def tune_pool_mini(cpu_cores: int, ram_gb: float, peak_clients: int) -> dict[str, Any]:
    if cpu_cores < 1 or ram_gb <= 0 or peak_clients < 1:
        raise ValueError("Invalid inputs")
    pool = max(10, min(int(cpu_cores * 2.5), int(ram_gb * 4), 120))
    reserve = max(5, int(math.ceil(pool * 0.25)))
    return {
        "pool_mode": "transaction",
        "auth_type": "scram-sha-256",
        "default_pool_size": pool,
        "reserve_pool_size": reserve,
        "max_client_conn": max(200, int(math.ceil(peak_clients * 1.35))),
        "pg_max_connections": pool + reserve + 25,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PG18IndexPgBouncer Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=str)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        findings = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="ignore"))
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
        return 0 if not findings else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
