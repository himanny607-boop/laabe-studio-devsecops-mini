#!/usr/bin/env python3
"""PgBouncerReplicaScale Mini (LS-293 Companion) — Open-Source MIT Companion to LS-293 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "PGBOUNCER_TX_POOL_STRICT": [
        "PgBouncer-TxMode-Max50-Server",
        0.64,
        264000,
        64.0
    ],
    "AURORA_PG_READ_REPLICA_SPLIT": [
        "RDS-Proxy-ReaderEndpoint-Split",
        0.63,
        256000,
        63.0
    ],
    "MYSQL_PROXYSQL_RW_ROUTER": [
        "ProxySQL-Rule-SelectForUpdate",
        0.62,
        244000,
        62.0
    ],
    "SERVERLESS_LAMBDA_CONN_STORM": [
        "10k-Lambdas-To-40-PgConns",
        0.65,
        280000,
        65.0
    ],
    "SUPABASE_NEON_POOLER_GUARD": [
        "TxPool-PreparedStmt-6543-Cap",
        0.61,
        236000,
        61.0
    ],
    "REPLICA_LAG_CIRCUIT_500MS": [
        "Lag>500ms-Fallback-Or-Shed",
        0.63,
        250000,
        63.0
    ]
}
RULES = [
    ('DBPGM001', 'CRITICAL', 'Transaction Pool Mode Enforced', 'Run PgBouncer/ProxySQL in `transaction` pooling mode instead of raw direct or session pooling', lambda c: bool(c.get('tx_pool_mode_enforced'))),
    ('DBPGM002', 'CRITICAL', 'Idle-In-Transaction <= 15s', 'Set `idle_in_transaction_session_timeout <= 15000ms` so abandoned ORM transactions release locks', lambda c: 0 < float(c.get('max_idle_in_tx_sec', 999999)) <= 15.0),
    ('DBPGM003', 'CRITICAL', 'OLTP Statement Timeout <= 30s', 'Enforce `statement_timeout <= 30000ms` (PG) / `MAX_EXECUTION_TIME` (MySQL) on OLTP pools', lambda c: 0 < float(c.get('max_statement_timeout_sec', 999999)) <= 30.0),
    ('DBPGM004', 'CRITICAL', 'Read-Replica Lag <= 500ms', 'Monitor PG LSN / MySQL GTID lag and fence replicas exceeding <= 500ms lag from OLTP reads', lambda c: 0 < float(c.get('max_replica_lag_ms', 999999)) <= 500.0),
    ('DBPGM005', 'CRITICAL', 'Primary Pool Size <= 4x vCPU', 'Cap `default_pool_size` + `max_connections` headroom so active backend queries stay <= 4x vCPU', lambda c: bool(c.get('pool_to_vcpu_bounded'))),
    ('DBPGM006', 'CRITICAL', 'BI & Export Offload to Replica', 'Route read-only BI dashboards, CSV exports, and heavy analytics away from primary writer', lambda c: bool(c.get('bi_offloaded_to_replica'))),
    ('DBPGM007', 'CRITICAL', 'DDL Lock Timeout <= 5s Guard', 'Mandate `lock_timeout <= 5000ms` on every schema migration to avoid blocking OLTP queues', lambda c: 0 < float(c.get('max_ddl_lock_timeout_sec', 999999)) <= 5.0),
    ('DBPGM008', 'CRITICAL', 'TLS + SCRAM-SHA-256 Pool Auth', 'Require TLS 1.2+/1.3 and `scram-sha-256` (no plaintext/md5) between app, pooler, and DB', lambda c: bool(c.get('tls_scram_auth_enforced'))),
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
    p = argparse.ArgumentParser(description='PgBouncerReplicaScale Mini (LS-293 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-db-scale', nargs=4, metavar=('PROFILE', 'PEAK_CLIENT_CONNS', 'READ_REPLICA_PCT', 'PRIMARY_VCPU_COST_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_db_scale')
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
