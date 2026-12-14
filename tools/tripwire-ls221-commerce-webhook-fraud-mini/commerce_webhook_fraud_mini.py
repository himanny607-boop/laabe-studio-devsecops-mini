#!/usr/bin/env python3
"""LS-221 MIT Mini: Stripe/Shopify/Etsy Webhook Reconcile, Fraud & Tax Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Callable

EU_VAT_RE = re.compile(r"^(AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)[A-Z0-9]{8,12}$")


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("ECMM001", "CRITICAL", "Stripe raw-body HMAC-SHA256 verified", lambda c: bool(c.get("stripe_raw_hmac_verified"))),
    Rule("ECMM002", "CRITICAL", "Shopify constant-time HMAC verified", lambda c: bool(c.get("shopify_hmac_constant_time"))),
    Rule("ECMM003", "HIGH", "Webhook replay tolerance <= 300s", lambda c: int(c.get("webhook_replay_window_sec", 9999)) <= 300),
    Rule("ECMM004", "CRITICAL", "Idempotency event ledger enabled", lambda c: bool(c.get("idempotency_event_ledger_enabled"))),
    Rule("ECMM005", "CRITICAL", "Payout reconciliation variance <= 1 cent", lambda c: int(c.get("reconcile_variance_cents_max", 999)) <= 1),
    Rule("ECMM006", "CRITICAL", "AVS + CVC + 3DS2 SCA enforced", lambda c: bool(c.get("avs_cvc_3ds2_enforced"))),
    Rule("ECMM007", "HIGH", "Marketplace facilitator tax separated", lambda c: bool(c.get("marketplace_facilitator_tax_split"))),
    Rule("ECMM008", "CRITICAL", "Zero PAN/CVV/secrets in logs", lambda c: bool(c.get("zero_pan_secrets_in_logs"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def check_reconcile(store_cents: int, gateway_cents: int, fees_cents: int) -> dict[str, Any]:
    variance = gateway_cents - store_cents
    return {
        "balanced": abs(variance) <= 1,
        "variance_cents": variance,
        "net_payout_cents": gateway_cents - fees_cents,
    }


def is_valid_eu_vat(vat_id: str) -> bool:
    return bool(EU_VAT_RE.match(vat_id.strip().upper().replace(" ", "")))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-221 MIT Mini: Multi-Channel Commerce Reconcile & Fraud Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--check-reconcile", nargs=3, metavar=("STORE_CENTS", "GW_CENTS", "FEES_CENTS"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.check_reconcile:
        s, g, f = args.check_reconcile
        print(json.dumps(check_reconcile(int(s), int(g), int(f)), indent=2))
        return 0
    if args.audit:
        cfg = json.loads(Path(args.audit).read_text(encoding="utf-8"))
        f = audit_config(cfg)
        print(json.dumps({"findings": f, "score": max(0, 100 - len(f) * 12)}, indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
