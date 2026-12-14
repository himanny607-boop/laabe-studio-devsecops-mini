#!/usr/bin/env python3
"""KafkaCdcPii Mini (LS-281 Companion) — Open-Source MIT Companion to LS-281 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "CONFLUENT_KAFKA_AVRO_STRICT": [
        "Confluent-SR-BACKWARD_TRANS",
        0.62,
        238000,
        62.0
    ],
    "DEBEZIUM_PG_WAL_CDC_MASK": [
        "Debezium-SMT-PII-Vault-Hash",
        0.61,
        230000,
        61.0
    ],
    "REDPANDA_PROTOBUF_PII_GUARD": [
        "Redpanda-Proto-FieldTag-Mask",
        0.6,
        222000,
        60.0
    ],
    "MSK_IAM_TLS_SCHEMA_REGISTRY": [
        "AWS-MSK-GlueSR-TLS-Strict",
        0.59,
        216000,
        59.0
    ],
    "FLINK_CDC_TOKENIZED_SINK": [
        "FlinkSQL-Watermark-PII-Guard",
        0.61,
        234000,
        61.0
    ],
    "SNOWPIPE_STREAMING_PII_REDACT": [
        "Snowpipe-Iceberg-Masking-Tag",
        0.59,
        214000,
        59.0
    ]
}
RULES = [
    ('KCDCM001', 'CRITICAL', 'BACKWARD_TRANSITIVE Schema Lock', 'Enforce BACKWARD_TRANSITIVE or FULL_TRANSITIVE compatibility in Schema Registry (never NONE)', lambda c: bool(c.get('schema_backward_transitive_on'))),
    ('KCDCM002', 'CRITICAL', 'Pre-Topic PII/PHI/PAN Masking', 'Mask or tokenize SSN, PAN, email, and PHI in Debezium SMT / producer before hitting Kafka', lambda c: bool(c.get('pre_topic_pii_masked'))),
    ('KCDCM003', 'CRITICAL', 'TLS + SASL_SCRAM / mTLS Auth', 'Ban PLAINTEXT listeners; mandate TLS 1.3 + IAM/mTLS/SCRAM-SHA-512 on all brokers', lambda c: bool(c.get('kafka_tls_auth_enforced'))),
    ('KCDCM004', 'CRITICAL', 'Dead-Letter Queue (DLQ) + Alert', 'Route poison-pill/deserialization failures to bounded DLQ with schema-error metadata', lambda c: bool(c.get('poison_pill_dlq_armed'))),
    ('KCDCM005', 'CRITICAL', 'Idempotent Producer & EOS', 'Enable enable.idempotence=true, acks=all, and min.insync.replicas >= 2', lambda c: bool(c.get('idempotent_acks_all_on'))),
    ('KCDCM006', 'CRITICAL', 'Transactional Outbox Pattern', 'Emit domain & billing CDC events via DB transactional outbox (zero dual-write race)', lambda c: bool(c.get('transactional_outbox_enabled'))),
    ('KCDCM007', 'CRITICAL', 'CI Schema Evolution Break Gate', 'Block PRs that drop required fields, narrow types, or rename keys without alias/default', lambda c: bool(c.get('ci_schema_break_gate_on'))),
    ('KCDCM008', 'CRITICAL', 'Topic-Level ACL Least Privilege', 'Enforce per-service Kafka ACLs (zero wildcard * topic READ/WRITE principals)', lambda c: bool(c.get('topic_acl_least_privilege'))),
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
    p = argparse.ArgumentParser(description='KafkaCdcPii Mini (LS-281 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-pipeline', nargs=4, metavar=('PROFILE', 'DAILY_CDC_EVENTS_K', 'TOPICS_COUNT', 'SCHEMA_COMPLIANCE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_pipeline')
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
