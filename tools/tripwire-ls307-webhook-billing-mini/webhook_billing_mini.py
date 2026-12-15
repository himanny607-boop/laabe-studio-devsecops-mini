#!/usr/bin/env python3
"""WebhookBilling Mini (LS-307 Companion) — Open-Source MIT Companion to LS-307 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "STRIPE_RAW_BODY_HMAC_VERIFY": [
        "Strict-RawBuffer-StripeSig-300s-Window",
        0.71,
        330000,
        71.0
    ],
    "PAYPAL_CERT_CRC32_SIG_CHECK": [
        "PayPal-TransmissionSig-CertPinning",
        0.67,
        275000,
        67.0
    ],
    "POSTGRES_UNIQUE_EVENT_ID_LOCK": [
        "Atomic-INSERT-ON-CONFLICT-Idempotent",
        0.74,
        375000,
        74.0
    ],
    "FAST_202_ACK_QUEUE_DECOUPLE": [
        "Verify-Enqueue-Ack-Under-150ms",
        0.7,
        315000,
        70.0
    ],
    "OUT_OF_ORDER_STATE_MACHINE": [
        "Monotonic-SubPeriod-Seq-Guard",
        0.69,
        305000,
        69.0
    ],
    "DLQ_EXPONENTIAL_REPLAY_VAULT": [
        "SQS-Redis-DLQ-1Click-Safe-Replay",
        0.68,
        292000,
        68.0
    ]
}
RULES = [
    ('WHBGM001', 'CRITICAL', 'Raw-Body HMAC Signature Verified', 'Verify raw unparsed HTTP body bytes against `Stripe-Signature` HMAC-SHA256 or PayPal transmission signature', lambda c: bool(c.get('raw_body_hmac_verified'))),
    ('WHBGM002', 'CRITICAL', 'Timestamp Replay Window <= 300s', 'Reject webhook signatures with timestamps older than <= 300 seconds to prevent replay attacks', lambda c: 0 <= float(c.get('max_replay_window_seconds', 999999)) <= 300.0),
    ('WHBGM003', 'CRITICAL', 'Atomic DB Idempotency Key Lock', 'Persist `provider + event_id` in a unique-constrained DB table inside the same transaction as entitlement writes', lambda c: bool(c.get('atomic_idempotency_lock_on'))),
    ('WHBGM004', 'CRITICAL', 'Fast Async Ack <= 500ms SLA', 'Verify signature + persist raw event + enqueue worker within <= 500ms before returning HTTP 200/202', lambda c: 0 <= float(c.get('max_webhook_ack_ms', 999999)) <= 500.0),
    ('WHBGM005', 'CRITICAL', 'Out-of-Order Event State Machine', 'Fetch or compare monotonic `created` timestamp / object state before downgrading active subscriptions', lambda c: bool(c.get('out_of_order_guard_on'))),
    ('WHBGM006', 'CRITICAL', 'Dead-Letter Queue (DLQ) & Safe Replay', 'Route failed handlers after bounded retries into an inspectable DLQ with idempotent CLI/API replay', lambda c: bool(c.get('dlq_replay_enabled'))),
    ('WHBGM007', 'CRITICAL', 'Daily 3-Way Ledger Reconciliation', 'Reconcile Stripe/PayPal BalanceTransactions vs internal SaaS order ledger daily with <= $1.00 drift tolerance', lambda c: bool(c.get('daily_ledger_reconcile_on'))),
    ('WHBGM008', 'CRITICAL', 'Zero Float Money Math (Integer Cents)', 'Store and reconcile all amounts in integer minor units (and currency decimal rules for JPY/KRW/USD)', lambda c: bool(c.get('integer_minor_units_used'))),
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
    p = argparse.ArgumentParser(description='WebhookBilling Mini (LS-307 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-webhook-leakage', nargs=4, metavar=('PROFILE', 'MONTHLY_GMV_USD', 'RETRY_FAILURE_PCT', 'AVG_TICKET_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_webhook_leakage')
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
