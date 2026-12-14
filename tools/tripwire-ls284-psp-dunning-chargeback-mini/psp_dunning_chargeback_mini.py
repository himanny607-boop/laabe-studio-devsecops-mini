#!/usr/bin/env python3
"""PspDunningChargeback Mini (LS-284 Companion) — Open-Source MIT Companion to LS-284 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "STRIPE_SMART_RETRY_AU_VAMP": [
        "Stripe-ML-Retry-CAU-VAMP",
        0.62,
        242000,
        62.0
    ],
    "ADYEN_REVENUEACCELERATE_EU": [
        "Adyen-NetworkToken-SCA-Retry",
        0.61,
        234000,
        61.0
    ],
    "BRAINTREE_PAYPAL_VAULT_RETRY": [
        "Braintree-ABU-PayPal-Backup",
        0.59,
        218000,
        59.0
    ],
    "VISA_CE3_0_FRIENDLY_FRAUD": [
        "CE3-PriorUndisputed-2Tx-Match",
        0.63,
        248000,
        63.0
    ],
    "ETHOCA_VERIFI_RDR_DEFLECT": [
        "Pre-Dispute-RDR-AutoRefund",
        0.61,
        232000,
        61.0
    ],
    "HARD_VS_SOFT_ISO_ROUTING": [
        "ISO8583-HardDecline-StopRetry",
        0.59,
        216000,
        59.0
    ]
}
RULES = [
    ('PSPDM001', 'CRITICAL', 'Smart ML Retry Timing', 'Schedule retries by issuing-bank payday & time-of-day windows instead of fixed 24h loops', lambda c: bool(c.get('smart_ml_retry_enabled'))),
    ('PSPDM002', 'CRITICAL', 'Hard-Decline Immediate Halt', 'Stop retrying lost/stolen/fraud/do-not-honor hard codes (54/59/63/lost_card) immediately', lambda c: bool(c.get('hard_decline_stop_armed'))),
    ('PSPDM003', 'CRITICAL', 'Card Account Updater + Tokens', 'Enable Network Tokens (VTS/MDES) + Account Updater across Stripe, Adyen, and Braintree', lambda c: bool(c.get('network_token_updater_on'))),
    ('PSPDM004', 'CRITICAL', '14-Day Pre-Dunning Card Alert', 'Send pre-renewal notice >= 14 days before card expiry or annual charge with 1-click update', lambda c: float(c.get('pre_dunning_notice_days', 0)) >= 14.0),
    ('PSPDM005', 'CRITICAL', 'VAMP Dispute Ratio <= 0.65%', 'Keep combined fraud + dispute ratio strictly <= 0.65% with automated pre-dispute alerts', lambda c: 0 < float(c.get('max_vamp_dispute_pct', 999999)) <= 0.65),
    ('PSPDM006', 'CRITICAL', 'Visa CE 3.0 Evidence Pack', 'Auto-assemble >= 2 prior undisputed transaction IP/device/login matches for CE 3.0 disputes', lambda c: bool(c.get('visa_ce3_evidence_armed'))),
    ('PSPDM007', 'CRITICAL', 'Raw-Body Webhook HMAC Verify', 'Verify Stripe-Signature, Adyen HMAC, and Braintree webhook signatures over raw request bytes', lambda c: bool(c.get('psp_webhook_hmac_verified'))),
    ('PSPDM008', 'CRITICAL', 'Idempotent Dunning State Machine', 'Deduplicate webhook event IDs in atomic ledger so failed-invoice emails never double-fire', lambda c: bool(c.get('dunning_ledger_idempotent'))),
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
    p = argparse.ArgumentParser(description='PspDunningChargeback Mini (LS-284 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-recovery', nargs=4, metavar=('PROFILE', 'FAILED_INVOICES_MONTHLY', 'ACTIVE_DUNNING_COHORTS', 'RECOVERY_WIN_RATE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_recovery')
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
