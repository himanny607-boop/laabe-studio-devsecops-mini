#!/usr/bin/env python3
"""LS-228 MIT Mini — Stripe, Shopify & Amazon Chargeback Defense & Visa CE 3.0 Scorer."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

REASON_CODES = {
    "VISA_10_4": ("Visa", 38, True),
    "VISA_13_1": ("Visa", 52, False),
    "VISA_13_2": ("Visa", 46, False),
    "MC_4837": ("Mastercard", 36, False),
    "MC_4855": ("Mastercard", 50, False),
    "AMEX_F29": ("Amex", 34, False),
    "STRIPE_FRAUDULENT": ("Stripe", 40, True),
    "SHOPIFY_FRAUDULENT": ("Shopify", 43, True),
    "AMAZON_A_TO_Z_INR": ("Amazon", 58, False),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("CHGBM001", "CRITICAL", "3DS2 / SCA enabled on high-risk card payments", lambda c: bool(c.get("threeds2_sca_enabled"))),
    Rule("CHGBM002", "CRITICAL", "AVS & CVV strict matching enforced at checkout", lambda c: bool(c.get("avs_cvv_strict_check"))),
    Rule("CHGBM003", "CRITICAL", "Visa CE 3.0 history matcher active (>= 365 days retention)", lambda c: bool(c.get("visa_ce3_history_matcher_enabled")) and int(c.get("evidence_retention_days", 0)) >= 365),
    Rule("CHGBM004", "CRITICAL", "Checkout IP, GeoIP & device fingerprint captured", lambda c: bool(c.get("checkout_ip_geo_captured")) and bool(c.get("device_fingerprint_captured"))),
    Rule("CHGBM005", "CRITICAL", "Carrier delivery / SaaS usage logs archived", lambda c: bool(c.get("carrier_delivery_proof_archived")) and bool(c.get("digital_usage_logs_archived"))),
    Rule("CHGBM006", "HIGH", "Explicit clickwrap ToS & refund policy timestamp stored", lambda c: bool(c.get("clickwrap_tos_timestamp_stored"))),
    Rule("CHGBM007", "CRITICAL", "Monthly dispute ratio strictly below Visa VAMP 0.65% warning floor", lambda c: float(c.get("monthly_dispute_rate_pct", 9.9)) < 0.65),
    Rule("CHGBM008", "HIGH", "Dispute response SLA <= 5 days & SHA-256 evidence seal active", lambda c: int(c.get("dispute_response_sla_days", 99)) <= 5 and bool(c.get("evidence_sha256_seal_enabled"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def score_dispute_pack(reason_code: str, amount_cents: int, evidence_count: int, prior_ce3_txns: int = 0) -> dict[str, Any]:
    code = reason_code.upper()
    net, base, ce3_ok = REASON_CODES.get(code, ("Stripe", 40, False))
    score = base + min(4, max(0, int(evidence_count))) * 10
    ce3_qualified = bool(ce3_ok and int(prior_ce3_txns) >= 2)
    if ce3_qualified:
        score += 15
    score = max(0, min(98, score))
    expected_net = int(round((amount_cents * score / 100.0) - 1500))
    sha = hashlib.sha256(f"{code}:{amount_cents}:{score}:{ce3_qualified}".encode()).hexdigest()
    return {
        "reason_code": code,
        "network": net,
        "win_score": score,
        "ce3_qualified": ce3_qualified,
        "expected_net_cents": expected_net,
        "recommendation": "FIGHT" if score >= 65 and expected_net > 0 else "REVIEW_OR_REFUND",
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-228 MIT Mini — Chargeback Defense & Evidence Scorer")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--score-dispute", nargs=4, metavar=("REASON_CODE", "AMOUNT_CENTS", "EVIDENCE_ITEMS", "PRIOR_CE3_TXNS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.score_dispute:
        rc, amt, ev, ce3 = args.score_dispute
        print(json.dumps(score_dispute_pack(rc, int(amt), int(ev), int(ce3)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
