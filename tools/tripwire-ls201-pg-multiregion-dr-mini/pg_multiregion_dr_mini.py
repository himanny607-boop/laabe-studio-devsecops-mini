#!/usr/bin/env python3
"""PGMultiRegionDR Mini — Zero-Dep 8-Rule Multi-Region PostgreSQL RPO=0 & PITR Validator (MIT)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "PGDM001", "severity": "CRITICAL", "title": "synchronous_commit must be remote_apply or on"},
    {"rule_id": "PGDM002", "severity": "CRITICAL", "title": "synchronous_standby_names must declare ANY/FIRST quorum"},
    {"rule_id": "PGDM003", "severity": "CRITICAL", "title": "archive_mode must be on with pgbackrest/wal-g"},
    {"rule_id": "PGDM004", "severity": "CRITICAL", "title": "DCS quorum requires >= 3 odd nodes"},
    {"rule_id": "PGDM005", "severity": "HIGH", "title": "STONITH/watchdog fencing must be enabled"},
    {"rule_id": "PGDM006", "severity": "HIGH", "title": "Cross-region standby replica count must be >= 1"},
    {"rule_id": "PGDM007", "severity": "HIGH", "title": "Replication TLS sslmode must be verify-full"},
    {"rule_id": "PGDM008", "severity": "HIGH", "title": "Backup bucket must enforce WORM Object Lock immutability"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("synchronous_commit", "")).lower() not in {"remote_apply", "on"}:
        out.append(RULES[0])
    ssn = str(cfg.get("synchronous_standby_names", ""))
    if not any(k in ssn.upper() for k in ("ANY ", "FIRST ")):
        out.append(RULES[1])
    if str(cfg.get("archive_mode", "")).lower() != "on" or not any(t in str(cfg.get("archive_command", "")).lower() for t in ("pgbackrest", "wal-g")):
        out.append(RULES[2])
    dcs = int(cfg.get("dcs_quorum_nodes", 0))
    if dcs < 3 or dcs % 2 == 0:
        out.append(RULES[3])
    if not bool(cfg.get("fencing_enabled", False)):
        out.append(RULES[4])
    if int(cfg.get("cross_region_standby_count", 0)) < 1:
        out.append(RULES[5])
    if str(cfg.get("replication_sslmode", "")).lower() != "verify-full":
        out.append(RULES[6])
    if not bool(cfg.get("object_lock_immutable", False)):
        out.append(RULES[7])
    return out


def has_quorum(healthy: int, total: int) -> bool:
    return total >= 3 and total % 2 == 1 and healthy >= (total // 2) + 1


def detect_wal_gaps(seqs: list[int]) -> list[int]:
    gaps: list[int] = []
    for a, b in zip(seqs, seqs[1:]):
        if b > a + 1:
            gaps.extend(range(a + 1, b))
    return gaps


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PGMultiRegionDR Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-quorum", nargs=2, type=int, metavar=("HEALTHY", "TOTAL"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_quorum:
        ok = has_quorum(args.check_quorum[0], args.check_quorum[1])
        print(json.dumps({"healthy": args.check_quorum[0], "total": args.check_quorum[1], "quorum_ok": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
