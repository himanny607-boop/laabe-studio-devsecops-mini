#!/usr/bin/env python3
"""Product93 MIT Mini — US E-Commerce & SaaS Email Flows Deliverability & Lift CLI."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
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
    Rule("EMFLM001", "CRITICAL", "SPF & 2048-bit DKIM alignment verified", lambda c: bool(c.get("spf_aligned")) and bool(c.get("dkim_2048_enabled"))),
    Rule("EMFLM002", "CRITICAL", "DMARC enforced at p=quarantine or p=reject", lambda c: str(c.get("dmarc_policy", "none")).lower() in {"quarantine", "reject"}),
    Rule("EMFLM003", "CRITICAL", "RFC 8058 one-click List-Unsubscribe-Post active", lambda c: bool(c.get("rfc8058_one_click_unsub"))),
    Rule("EMFLM004", "CRITICAL", "Spam complaint rate strictly < 0.30%", lambda c: float(c.get("spam_complaint_rate_pct", 9.9)) < 0.30),
    Rule("EMFLM005", "CRITICAL", "3-touch Abandoned Cart flow active (1h/14h/48h)", lambda c: int(c.get("abandoned_cart_touches", 0)) >= 3),
    Rule("EMFLM006", "CRITICAL", "4-touch failed-payment Dunning sequence active", lambda c: bool(c.get("dunning_flow_active")) and int(c.get("dunning_touches", 0)) >= 4),
    Rule("EMFLM007", "HIGH", "90-day unengaged sunset suppression automated", lambda c: bool(c.get("sunset_suppression_automated"))),
    Rule("EMFLM008", "HIGH", "CAN-SPAM physical address & consent timestamp logged", lambda c: bool(c.get("canspam_physical_address_present")) and bool(c.get("consent_timestamp_logged"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_lift(monthly_rev: float, carts: int, aov: float, failed_mrr: float = 2000.0) -> dict[str, Any]:
    cart_mo = max(0, int(carts)) * max(0.0, float(aov)) * 0.11
    dunning_mo = max(0.0, float(failed_mrr)) * 0.38
    base_mo = max(0.0, float(monthly_rev)) * 0.045
    tot_mo = cart_mo + dunning_mo + base_mo
    sha = hashlib.sha256(f"{monthly_rev:.2f}:{carts}:{aov:.2f}:{tot_mo:.2f}".encode()).hexdigest()
    return {"monthly_lift_usd": round(tot_mo, 2), "annual_lift_usd": round(tot_mo * 12.0, 2), "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product93 MIT Mini — Email Flows & Revenue Lift CLI")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-lift", nargs=4, metavar=("MONTHLY_REV", "CARTS", "AOV", "FAILED_MRR"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_lift:
        mr, ct, av, fm = args.estimate_lift
        print(json.dumps(estimate_lift(float(mr), int(ct), float(av), float(fm)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
