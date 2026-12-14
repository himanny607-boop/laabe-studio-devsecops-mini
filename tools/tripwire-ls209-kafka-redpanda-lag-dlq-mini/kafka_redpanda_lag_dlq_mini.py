#!/usr/bin/env python3
"""Kafka & Redpanda Partition Lag, DLQ & Schema Evolution Mini (MIT · 8 Core Rules · LS-209 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "KFKM001", "severity": "CRITICAL", "title": "Producer acks not set to 'all' (-1)"},
    {"rule_id": "KFKM002", "severity": "CRITICAL", "title": "min.insync.replicas < 2 or replication.factor < 3"},
    {"rule_id": "KFKM003", "severity": "CRITICAL", "title": "unclean.leader.election.enable=true risks committed data loss"},
    {"rule_id": "KFKM004", "severity": "CRITICAL", "title": "Dead-Letter Queue (DLQ) topic unconfigured for poison-pill isolation"},
    {"rule_id": "KFKM005", "severity": "CRITICAL", "title": "Schema Registry compatibility set to NONE"},
    {"rule_id": "KFKM006", "severity": "CRITICAL", "title": "Broker listener uses plaintext instead of SASL_SSL / SSL"},
    {"rule_id": "KFKM007", "severity": "HIGH", "title": "enable.auto.commit=true or enable.idempotence=false"},
    {"rule_id": "KFKM008", "severity": "HIGH", "title": "Hot-partition skew > 3.0x or partition lag exceeds SLA"},
]


def audit_kafka_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("producer_acks", "")).lower() not in {"all", "-1"}:
        out.append(RULES[0])
    if int(cfg.get("min_insync_replicas", 1)) < 2 or int(cfg.get("replication_factor", 1)) < 3:
        out.append(RULES[1])
    if bool(cfg.get("unclean_leader_election", False)):
        out.append(RULES[2])
    if not str(cfg.get("dlq_topic", "")).strip():
        out.append(RULES[3])
    if str(cfg.get("schema_compatibility", "NONE")).upper() not in {"BACKWARD", "BACKWARD_TRANSITIVE", "FULL", "FULL_TRANSITIVE"}:
        out.append(RULES[4])
    if str(cfg.get("security_protocol", "PLAINTEXT")).upper() not in {"SASL_SSL", "SSL"}:
        out.append(RULES[5])
    if bool(cfg.get("enable_auto_commit", True)) or not bool(cfg.get("enable_idempotence", False)):
        out.append(RULES[6])
    if float(cfg.get("partition_skew_ratio", 1.0)) > 3.0 or int(cfg.get("max_partition_lag", 0)) > int(cfg.get("lag_sla_threshold", 5000)):
        out.append(RULES[7])
    return out


def is_lag_healthy(partition_lags: list[int], sla_threshold: int = 5000) -> bool:
    if not partition_lags:
        return True
    mx = max(partition_lags)
    s = sorted(partition_lags)
    med = max(1, s[len(s) // 2])
    return mx <= sla_threshold and (mx / med) <= 3.0


def should_route_dlq(attempt: int, max_retries: int, poison_pill: bool = False) -> bool:
    return poison_pill or attempt >= max_retries


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Kafka & Redpanda Lag, DLQ & Schema Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-lag", nargs=2, metavar=("LAGS_CSV", "SLA"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_lag:
        lags_csv, sla_s = args.check_lag
        lags = [int(x.strip()) for x in lags_csv.split(",") if x.strip()]
        ok = is_lag_healthy(lags, int(sla_s))
        print(json.dumps({"partition_lags": lags, "sla": int(sla_s), "healthy": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_kafka_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
