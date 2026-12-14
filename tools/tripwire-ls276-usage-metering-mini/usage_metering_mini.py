#!/usr/bin/env python3
"""UsageMetering Mini (LS-276 Companion) — Open-Source MIT Companion to LS-276 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "STRIPE_METER_EVENTS_V2_AGG": [
        "Stripe-Billing-Meter-V2",
        0.59,
        210000,
        59.0
    ],
    "AI_TOKEN_CREDIT_LEDGER_PREPAID": [
        "Prepaid-Wallet-Atomic-Debit",
        0.6,
        226000,
        60.0
    ],
    "HYBRID_SEAT_PLUS_OVERAGE_TIER": [
        "Base-Seat-Plus-Overage-Bucket",
        0.57,
        196000,
        57.0
    ],
    "CLICKHOUSE_INGEST_DEDUP_PIPELINE": [
        "ReplacingMergeTree-Idempotent-Meter",
        0.58,
        204000,
        58.0
    ],
    "GPU_MINUTE_COMPUTE_METER_GATE": [
        "Modal-RunPod-Second-Granularity",
        0.56,
        188000,
        56.0
    ],
    "REALTIME_ENTITLEMENT_HARD_CAP": [
        "Redis-Lua-Credit-Cutoff",
        0.59,
        214000,
        59.0
    ]
}
RULES = [
    ('USGMM001', 'CRITICAL', 'Idempotency Key Mandatory', 'Require deterministic UUID/SHA-256 idempotency_key on every usage meter event', lambda c: bool(c.get('idempotency_key_enforced'))),
    ('USGMM002', 'CRITICAL', 'Atomic Credit Debit CAS', 'Use atomic compare-and-swap / BEGIN IMMEDIATE for prepaid AI-credit deductions', lambda c: bool(c.get('atomic_credit_cas_enabled'))),
    ('USGMM003', 'CRITICAL', 'Hard-Cap Enforcement Latency', 'Enforce hard usage cutoff within <= 1500ms of balance exhaustion', lambda c: 0 < float(c.get('hard_cap_cutoff_ms', 999999)) <= 1500.0),
    ('USGMM004', 'CRITICAL', 'Integer Micro-Cent Ledger', 'Store credit balances & unit rates in integer micro-cents (never binary float)', lambda c: bool(c.get('integer_microcent_ledger'))),
    ('USGMM005', 'CRITICAL', 'DLQ & Replay Parity', 'Route failed billing meter flushes to durable DLQ with replay audit trail', lambda c: bool(c.get('meter_dlq_replay_armed'))),
    ('USGMM006', 'CRITICAL', 'Raw-to-Invoice Recon Diff', 'Reconcile raw telemetry counts vs billed Stripe meter totals within <= 0.25% drift', lambda c: 0 <= float(c.get('recon_drift_pct', 999999)) <= 0.25),
    ('USGMM007', 'CRITICAL', 'Zero Unbounded Free-Tier', 'Bind free AI-credit grants to verified payment/email/rate-limit guardrails', lambda c: bool(c.get('free_tier_abuse_fence_on'))),
    ('USGMM008', 'CRITICAL', 'Timestamp Backfill Window', 'Accept late edge/offline usage events only within bounded <= 24h replay window', lambda c: 0 < float(c.get('late_event_window_hours', 999999)) <= 24.0),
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
    p = argparse.ArgumentParser(description='UsageMetering Mini (LS-276 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-usage-metering', nargs=4, metavar=('PROFILE', 'MONTHLY_METER_EVENTS', 'AVG_UNIT_PRICE_USD', 'LEAKAGE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_usage_metering')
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
