#!/usr/bin/env python3
"""PGExplainVacuumLockTriage Mini — 8-Rule PostgreSQL EXPLAIN, Vacuum, Lock & XID Triage Validator (MIT)."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

RULES = [
    {"rule_id": "PGTM001", "severity": "CRITICAL", "title": "autovacuum disabled globally"},
    {"rule_id": "PGTM002", "severity": "CRITICAL", "title": "XID wraparound age >= 50% of 2B limit"},
    {"rule_id": "PGTM003", "severity": "CRITICAL", "title": "lock_timeout unbounded (0)"},
    {"rule_id": "PGTM004", "severity": "CRITICAL", "title": "statement_timeout or idle_in_transaction_session_timeout unbounded"},
    {"rule_id": "PGTM005", "severity": "HIGH", "title": "max_connections > 500 without PgBouncer transaction pooling"},
    {"rule_id": "PGTM006", "severity": "HIGH", "title": "Active blocked queries or dead_tuple_ratio_pct >= 20%"},
    {"rule_id": "PGTM007", "severity": "MEDIUM", "title": "log_lock_waits or track_io_timing disabled"},
    {"rule_id": "PGTM008", "severity": "MEDIUM", "title": "checkpoint_completion_target < 0.9"},
]


def _num(text: str, key: str) -> float | None:
    m = re.search(rf"(?im)^\s*{re.escape(key)}\s*=\s*'?([0-9]+(?:\.[0-9]+)?)", text)
    return float(m.group(1)) if m else None


def _val(text: str, key: str) -> str:
    m = re.search(rf"(?im)^\s*{re.escape(key)}\s*=\s*'?([^\s#'\"]+)", text)
    return m.group(1).lower() if m else ""


def triage_xid(xid_age: int, rate_per_sec: float = 500.0) -> dict:
    limit = 2_147_483_647
    pct = round((xid_age / limit) * 100.0, 2)
    status = "CRITICAL" if pct >= 70.0 else ("WARNING" if pct >= 50.0 else "HEALTHY")
    return {"xid_age": xid_age, "wraparound_pct": pct, "hours_left": round(max(0, limit - xid_age) / max(1.0, rate_per_sec) / 3600.0, 2), "status": status}


def audit_text(text: str) -> list[dict]:
    out = []
    if _val(text, "autovacuum") != "on":
        out.append({"rule_id": "PGTM001", "evidence": "autovacuum off"})
    xid = _num(text, "xid_age_pct")
    if xid is not None and xid >= 50.0:
        out.append({"rule_id": "PGTM002", "evidence": f"xid_age_pct={xid}"})
    if _val(text, "lock_timeout") in ("", "0", "0ms", "0s"):
        out.append({"rule_id": "PGTM003", "evidence": "lock_timeout unbounded"})
    if _val(text, "statement_timeout") in ("", "0", "0s") or _val(text, "idle_in_transaction_session_timeout") in ("", "0", "0s"):
        out.append({"rule_id": "PGTM004", "evidence": "statement/idle_in_tx timeout unbounded"})
    mc = _num(text, "max_connections")
    if mc is None or mc > 500 or _val(text, "pgbouncer_pool_mode") != "transaction":
        out.append({"rule_id": "PGTM005", "evidence": "connection storm risk"})
    bq = _num(text, "blocked_queries_count") or 0
    dead = _num(text, "dead_tuple_ratio_pct") or 0
    if bq > 0 or dead >= 20.0:
        out.append({"rule_id": "PGTM006", "evidence": f"blocked={bq}, dead_pct={dead}"})
    if _val(text, "log_lock_waits") != "on" or _val(text, "track_io_timing") != "on":
        out.append({"rule_id": "PGTM007", "evidence": "observability flags off"})
    cct = _num(text, "checkpoint_completion_target")
    if cct is None or cct < 0.9:
        out.append({"rule_id": "PGTM008", "evidence": f"checkpoint_completion_target={cct}"})
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PGExplainVacuumLockTriage Mini (8 Rules)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", help="PostgreSQL snapshot file")
    p.add_argument("--triage-xid", type=int, help="Calculate XID wraparound runway")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} {r['title']}" for r in RULES))
        return 0
    if args.triage_xid is not None:
        print(json.dumps(triage_xid(args.triage_xid), indent=2))
        return 0
    if args.audit:
        res = audit_text(Path(args.audit).read_text(encoding="utf-8"))
        print(json.dumps({"findings": res, "count": len(res)}, indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
