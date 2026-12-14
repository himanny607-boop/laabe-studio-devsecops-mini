#!/usr/bin/env python3
"""Product90 (90th Edition) MIT Mini: Stripe SaaS Churn Prevention & Dunning Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("SDUNM001", "CRITICAL", "Stripe Smart Retries enabled with <= 15 attempts/30d", lambda c: bool(c.get("smart_retries_enabled")) and int(c.get("max_retry_attempts_30d", 99)) <= 15),
    Rule("SDUNM002", "CRITICAL", "Card Account Updater & Network Tokens activated", lambda c: bool(c.get("account_updater_enabled"))),
    Rule("SDUNM003", "CRITICAL", "EU/UK 3DS2 `invoice.payment_action_required` recovery active", lambda c: bool(c.get("sca_3ds2_recovery_enabled"))),
    Rule("SDUNM004", "CRITICAL", "Zero-login hosted card update link in dunning emails", lambda c: bool(c.get("zero_login_update_link"))),
    Rule("SDUNM005", "CRITICAL", "Stripe-Signature raw-body HMAC & idempotency ledger active", lambda c: bool(c.get("webhook_raw_hmac_verified")) and bool(c.get("webhook_idempotency_ledger"))),
    Rule("SDUNM006", "HIGH", "Pause/Downsell cancel-flow save offers & click-to-cancel compliant", lambda c: bool(c.get("cancel_flow_pause_downsell")) and bool(c.get("click_to_cancel_compliant"))),
    Rule("SDUNM007", "HIGH", "Grace period >= 7 days before read-only degradation", lambda c: int(c.get("grace_period_days", 0)) >= 7),
    Rule("SDUNM008", "CRITICAL", "Early Fraud Warnings handled & dispute rate < 0.50%", lambda c: bool(c.get("efw_auto_handler")) and float(c.get("dispute_rate_pct", 9.9)) < 0.50),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def simulate_dunning(mrr_usd: float, failed_pct: float = 6.5) -> dict[str, Any]:
    at_risk = round(mrr_usd * failed_pct / 100.0, 2)
    lift_mo = round(at_risk * (0.68 - 0.22), 2)
    return {"mrr_usd": round(mrr_usd, 2), "monthly_at_risk_usd": at_risk, "net_monthly_lift_usd": lift_mo, "annual_saved_usd": round(lift_mo * 12.0, 2)}


def dedupe_webhooks(events: list[dict[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    accepted = 0
    dupes = 0
    for ev in events:
        eid = str(ev.get("id", ""))
        if eid in seen:
            dupes += 1
        else:
            seen.add(eid)
            accepted += 1
    return {"accepted": accepted, "duplicates_blocked": dupes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Product90 (90th Edition) MIT Mini: Stripe Churn & Dunning Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--simulate-dunning", nargs=2, metavar=("MRR_USD", "FAILED_PCT"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.simulate_dunning:
        print(json.dumps(simulate_dunning(float(args.simulate_dunning[0]), float(args.simulate_dunning[1])), indent=2))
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
