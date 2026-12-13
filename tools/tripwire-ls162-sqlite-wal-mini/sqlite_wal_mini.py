#!/usr/bin/env python3
"""SQLiteWALLitestream Mini — MIT Open-Source Companion for LS-162 ($24).

Zero-dependency offline validator checking 8 core SQLite WAL & Litestream backup
rules (SWLM001-SWLM008) + R2/S3 replica storage & RTO estimator.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


RULES: Tuple[MiniRule, ...] = (
    MiniRule("SWLM001", "high", "Legacy journal_mode instead of WAL",
             "Set PRAGMA journal_mode = WAL for concurrent reads and writes."),
    MiniRule("SWLM002", "high", "Missing or low busy_timeout (<3000ms)",
             "Set PRAGMA busy_timeout = 5000 on every connection."),
    MiniRule("SWLM003", "critical", "Unsafe PRAGMA synchronous=OFF",
             "Use PRAGMA synchronous = NORMAL in WAL mode."),
    MiniRule("SWLM004", "high", "Deferred write transaction upgrade deadlock risk",
             "Use BEGIN IMMEDIATE for all write transactions."),
    MiniRule("SWLM005", "critical", "SQLite hosted on NFS/EFS/SMB network filesystem",
             "Place SQLite on local SSD volume and replicate with Litestream."),
    MiniRule("SWLM006", "critical", "Litestream config missing off-host replicas",
             "Add an S3 or Cloudflare R2 replica via environment credentials."),
    MiniRule("SWLM007", "high", "Loose sync-interval (>=60s) hurting RPO",
             "Set sync-interval: 1s for near-zero RPO streaming."),
    MiniRule("SWLM008", "high", "Plaintext HTTP object-storage replica endpoint",
             "Use https:// TLS endpoint for remote Litestream replicas."),
)

RULE_MAP = {r.rule_id: r for r in RULES}

PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("SWLM001", re.compile(r"\"?journal_mode\"?\s*[:=]\s*['\"]?(?:DELETE|TRUNCATE|MEMORY|OFF)['\"]?", re.I)),
    ("SWLM002", re.compile(r"\"?busy_timeout\"?\s*[:=]\s*(?:0|[1-9]\d{0,2}|[12]\d{3})\b", re.I)),
    ("SWLM003", re.compile(r"\"?synchronous\"?\s*[:=]\s*['\"]?(?:OFF|0)['\"]?", re.I)),
    ("SWLM004", re.compile(r"\bBEGIN\s+DEFERRED\b", re.I)),
    ("SWLM005", re.compile(r"(?:/mnt/nfs/|/mnt/efs/|smb://)", re.I)),
    ("SWLM006", re.compile(r"replicas\s*:\s*\[\s*\]", re.I)),
    ("SWLM007", re.compile(r"sync-interval\s*:\s*(?:[6-9]\ds|\d{3,}s|[1-9]\d*m)\b", re.I)),
    ("SWLM008", re.compile(r"endpoint\s*:\s*['\"]?http://(?!localhost|127\.0\.0\.1)", re.I)),
)


def audit_text(text: str, filename: str = "<memory>") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for rid, pat in PATTERNS:
        m = pat.search(text)
        if m:
            r = RULE_MAP[rid]
            out.append({
                "rule_id": r.rule_id,
                "severity": r.severity,
                "title": r.title,
                "file": filename,
                "line": text.count("\n", 0, m.start()) + 1,
                "remediation": r.remediation,
            })
    return out


def estimate_r2_storage(db_gb: float, daily_write_gb: float, retention_days: int = 14) -> Dict[str, Any]:
    if db_gb <= 0 or daily_write_gb < 0 or retention_days <= 0:
        raise ValueError("Invalid capacity inputs")
    comp_snap = db_gb * 0.45
    total_gb = comp_snap * max(1, retention_days // 7 + 1) + daily_write_gb * retention_days * 0.45
    cost_usd = total_gb * 0.015
    rto_s = max(5, int((comp_snap * 1024.0) / 80.0 + daily_write_gb * 4.0))
    return {
        "estimated_replica_gb": round(total_gb, 2),
        "estimated_r2_monthly_usd": round(cost_usd, 3),
        "estimated_rto_seconds": rto_s,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sqlite_wal_mini")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--scan")
    parser.add_argument("--db-gb", type=float)
    parser.add_argument("--daily-write-gb", type=float, default=0.5)
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] {r.title}")
        return 0
    if args.db_gb is not None:
        print(json.dumps(estimate_r2_storage(args.db_gb, args.daily_write_gb), indent=2))
        return 0
    if args.scan:
        p = Path(args.scan)
        if not p.exists():
            return 2
        res = audit_text(p.read_text(encoding="utf-8", errors="ignore"), p.name)
        print(json.dumps({"findings_count": len(res), "findings": res}, indent=2))
        return 1 if res else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
