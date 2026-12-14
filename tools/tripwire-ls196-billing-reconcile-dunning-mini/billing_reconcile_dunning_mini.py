#!/usr/bin/env python3
"""BillingReconcileDunning Mini (MIT) — 8-rule Stripe/Paddle billing & dunning validator."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "1.0.0"
HARD_DECLINES = frozenset({"stolen_card", "lost_card", "fraudulent", "pickup_card", "restricted_card"})


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str


RULES: tuple[Rule, ...] = (
    Rule("BRDM001", "CRITICAL", "Missing Stripe/Paddle HMAC webhook signature verification"),
    Rule("BRDM002", "HIGH", "Webhook replay timestamp tolerance missing or > 300s"),
    Rule("BRDM003", "CRITICAL", "Missing idempotency_key / event.id deduplication"),
    Rule("BRDM004", "CRITICAL", "Floating-point currency math used instead of integer_cents"),
    Rule("BRDM005", "CRITICAL", "Hard decline codes (stolen_card/fraudulent) retried automatically"),
    Rule("BRDM006", "CRITICAL", "Refund double-spend guard disabled (refunded_cents > paid_cents)"),
    Rule("BRDM007", "CRITICAL", "Zombie subscription entitlement sync disabled"),
    Rule("BRDM008", "CRITICAL", "Plaintext PCI PAN or live PSP secret (sk_live_/whsec_) exposed"),
)


def audit_text(content: str) -> list[dict]:
    low = content.lower()
    m_tol = re.search(r"webhook_tolerance_seconds:\s*(\d+)", low)
    checks = [
        ("BRDM001", not bool(re.search(r"verify_webhook_signature:\s*true", low))),
        ("BRDM002", not m_tol or int(m_tol.group(1)) > 300 or int(m_tol.group(1)) <= 0),
        ("BRDM003", not bool(re.search(r"idempotency_key_enforced:\s*true", low))),
        ("BRDM004", bool(re.search(r"currency_math:\s*float", low)) or not bool(re.search(r"currency_math:\s*integer_cents", low))),
        ("BRDM005", bool(re.search(r"retry_hard_declines:\s*true", low)) or not bool(re.search(r"retry_hard_declines:\s*false", low))),
        ("BRDM006", not bool(re.search(r"refund_cap_guard:\s*true", low))),
        ("BRDM007", not bool(re.search(r"zombie_entitlement_sync:\s*true", low))),
        ("BRDM008", bool(re.search(r"sk_live_[a-zA-Z0-9]{10,}|whsec_[a-zA-Z0-9]{10,}|log_raw_card_pan:\s*true", content))),
    ]
    rmap = {r.rule_id: r for r in RULES}
    return [{"rule_id": rmap[rid].rule_id, "severity": rmap[rid].severity, "title": rmap[rid].title} for rid, hit in checks if hit]


def reconcile_pair(app_cents: int, psp_cents: int, refunded_cents: int = 0) -> dict:
    anomalies = []
    if app_cents != psp_cents:
        anomalies.append("AMOUNT_DRIFT")
    if refunded_cents > psp_cents:
        anomalies.append("OVER_REFUND")
    return {"drift_cents": psp_cents - app_cents, "anomalies": anomalies, "status": "RECONCILED" if not anomalies else "DRIFT"}


def dunning_hours(decline_code: str) -> list[int]:
    return [] if decline_code.strip().lower() in HARD_DECLINES else [24, 72, 120, 168]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BillingReconcileDunning Mini (MIT)")
    ap.add_argument("target", nargs="?")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--reconcile", nargs=3, type=int, metavar=("APP_CENTS", "PSP_CENTS", "REFUNDED_CENTS"))
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.format == "json" else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.reconcile:
        out = reconcile_pair(*args.reconcile)
        print(json.dumps(out, indent=2))
        return 2 if out["anomalies"] else 0
    if not args.target:
        ap.error("Provide target file, --list-rules, or --reconcile")
    findings = audit_text(Path(args.target).read_text(encoding="utf-8"))
    print(json.dumps({"findings_count": len(findings), "findings": findings}, indent=2) if args.format == "json" else f"Findings: {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
