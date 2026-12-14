#!/usr/bin/env python3
"""LS-262 MIT Mini — 2027 Production Kafka, SQS & Event-Driven Dead-Letter Queue (DLQ) & Poison-Pill Recovery Guard Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "KAFKA_DLQ_POISON_PILL": [
        "Kafka-Retry-Topic-Plus-DLQ",
        0.52,
        138000,
        52.0
    ],
    "AWS_SQS_REDRIVE_POLICY": [
        "SQS-MaxReceiveCount-Redrive",
        0.48,
        112000,
        48.0
    ],
    "EVENTBRIDGE_RETRY_BUS": [
        "EventBridge-Backoff-DLQ-Bus",
        0.45,
        96000,
        45.0
    ],
    "RABBITMQ_QUORUM_DLX": [
        "RabbitMQ-Quorum-DeadLetterX",
        0.47,
        106000,
        47.0
    ],
    "STRIPE_WEBHOOK_DLQ": [
        "Billing-Webhook-ZeroLoss-DLQ",
        0.54,
        152000,
        54.0
    ],
    "ORDER_FULFILLMENT_SAGA": [
        "Transactional-Outbox-Saga-DLQ",
        0.55,
        164000,
        55.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('DLQGM001', 'CRITICAL', 'Route malformed/deserialization poison-pill records immediately to DLQ without blocking partition', lambda c: bool(c.get('poison_pill_immediate_dlq'))),
    Rule('DLQGM002', 'CRITICAL', 'Cap SQS/Kafka retry attempts between 3 and 8 before dead-letter routing', lambda c: 0 < int(c.get('max_retry_attempts_bound', 999999)) <= 8),
    Rule('DLQGM003', 'CRITICAL', 'Enforce deterministic event_id deduplication in transactional consumer inbox', lambda c: bool(c.get('idempotent_consumer_dedup_enabled'))),
    Rule('DLQGM004', 'CRITICAL', 'Enable reportBatchItemFailures on Lambda/SQS batch consumers to avoid poison re-runs', lambda c: bool(c.get('partial_batch_item_failures_enabled'))),
    Rule('DLQGM005', 'CRITICAL', 'Set SQS VisibilityTimeout >= 6x downstream processing P99 duration', lambda c: float(c.get('visibility_to_p99_ratio_min', 0)) >= 6.0),
    Rule('DLQGM006', 'CRITICAL', 'Retain dead-letter messages >= 14 days (336h) for safe engineering triage & replay', lambda c: int(c.get('dlq_retention_days_min', 0)) >= 14),
    Rule('DLQGM007', 'CRITICAL', 'Apply exponential backoff with full jitter on non-terminal transient retries', lambda c: bool(c.get('exponential_backoff_jitter_enabled'))),
    Rule('DLQGM008', 'CRITICAL', 'Page on-call SRE within <= 60s when DLQ depth exceeds > 0 on critical payment/order topics', lambda c: 0 < float(c.get('dlq_depth_alert_sec_max', 999999)) <= 60.0)
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.strip().upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[key]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 18.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-262 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-dlq", nargs=4, metavar=('PROFILE', 'DAILY_EVENTS', 'INCIDENT_COST_USD', 'POISON_LEAK_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_dlq")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
