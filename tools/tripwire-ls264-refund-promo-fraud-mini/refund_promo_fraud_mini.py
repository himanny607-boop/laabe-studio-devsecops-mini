#!/usr/bin/env python3
"""RefundPromoFraud Mini — Open-Source MIT Companion to LS-264 ($29).

Zero-dependency Python 3.11+ offline CLI:
  - 8 core audit rules (RFABM001-RFABM008)
  - 6 baseline analyzer profiles + SHA-256 seal
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "SAAS_MULTI_COUPON_ABUSE": [
        "SingleUse-Coupon-Device-Lock",
        0.54,
        152000,
        54.0
    ],
    "SHOPIFY_SERIAL_REFUNDER": [
        "Returnless-Refund-Velocity-Cap",
        0.56,
        168000,
        56.0
    ],
    "FRIENDLY_FRAUD_DISPUTE": [
        "3DS2-Compelling-Evidence-30",
        0.52,
        144000,
        52.0
    ],
    "TRIAL_CARD_ENUMERATION": [
        "BIN-Velocity-PreAuth-Shield",
        0.55,
        160000,
        55.0
    ],
    "DISPOSABLE_EMAIL_FARM": [
        "MX-PlusAlias-Fingerprint-Block",
        0.49,
        124000,
        49.0
    ],
    "DIGITAL_LICENSE_CHARGEBACK": [
        "Activation-IP-Receipt-Telemetry",
        0.53,
        148000,
        53.0
    ]
}
RULES = [
    ('RFABM001', 'CRITICAL', 'Promo Stacking', 'Block multi-coupon stacking and enforce single active discount per checkout', lambda c: bool(c.get('coupon_stacking_blocked'))),
    ('RFABM002', 'CRITICAL', 'Plus-Alias Dedupe', 'Normalize Gmail plus-aliases and dot-tricks before issuing free trials', lambda c: bool(c.get('email_plus_alias_normalized'))),
    ('RFABM003', 'CRITICAL', 'Disposable Domain', 'Reject known disposable/burner email domains at signup & checkout', lambda c: bool(c.get('disposable_email_blocked'))),
    ('RFABM004', 'CRITICAL', 'Serial Refunder Cap', 'Flag and step-up verify accounts exceeding 2 refunds within 90 days', lambda c: 0 < int(c.get('max_refunds_per_90d', 999999)) <= 2),
    ('RFABM005', 'CRITICAL', 'Card Hash Dedupe', 'Bind Stripe card fingerprint / ApplePay token to prevent infinite trials', lambda c: bool(c.get('payment_fingerprint_trial_locked'))),
    ('RFABM006', 'CRITICAL', 'Compelling Evidence', 'Log Visa CE 3.0 / Mastercard historical IP, device & usage telemetry', lambda c: bool(c.get('ce30_evidence_logged'))),
    ('RFABM007', 'CRITICAL', '3DS2 Step-Up', 'Trigger 3DS2 / SCA challenge when risk score >= 65 or BIN geo mismatches', lambda c: bool(c.get('threeds2_high_risk_enforced'))),
    ('RFABM008', 'CRITICAL', 'Instant Refund Hold', 'Release high-value physical refunds only after verified carrier drop-off scan', lambda c: bool(c.get('carrier_scan_required_for_refund')))
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RefundPromoFraud Mini (LS-264 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-fraud', nargs=4, metavar=('PROFILE', 'DAILY_ORDERS', 'AVG_ORDER_USD', 'ABUSE_RATE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_fraud')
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
