#!/usr/bin/env python3
"""Product102 MIT Mini — US SaaS & E-Commerce Onboarding & NRR Retention Validator."""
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
    Rule("NRRM001", "CRITICAL", "Deliver user Time-to-First-Value in <= 10 minutes", lambda c: 0 < float(c.get("time_to_first_value_min_max", 999)) <= 10.0),
    Rule("NRRM002", "CRITICAL", "Achieve >= 45% Day-1 core activation milestone completion", lambda c: float(c.get("day1_activation_rate_pct_min", 0)) >= 45.0),
    Rule("NRRM003", "CRITICAL", "Maintain cohort Net Revenue Retention (NRR) >= 115%", lambda c: float(c.get("cohort_nrr_pct_min", 0)) >= 115.0),
    Rule("NRRM004", "CRITICAL", "Protect Gross Revenue Retention (GRR) >= 92%", lambda c: float(c.get("cohort_grr_pct_min", 0)) >= 92.0),
    Rule("NRRM005", "CRITICAL", "Trigger automated Day-3 behavioral rescue for stalled signups", lambda c: bool(c.get("day3_stalled_rescue_active"))),
    Rule("NRRM006", "CRITICAL", "Offer subscription pause/downgrade option inside cancel modal", lambda c: bool(c.get("cancel_pause_save_flow_active"))),
    Rule("NRRM007", "CRITICAL", "Trigger contextual upgrade prompt at 80% included quota usage", lambda c: bool(c.get("quota_80pct_upsell_nudge"))),
    Rule("NRRM008", "CRITICAL", "Seal NRR retention & expansion calculation with SHA-256", lambda c: bool(c.get("nrr_audit_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_nrr(starting_mrr_usd: float, monthly_churn_pct: float, monthly_expansion_pct: float, activation_lift_pct: float) -> dict[str, Any]:
    mrr = max(500.0, float(starting_mrr_usd))
    churn = min(40.0, max(0.0, float(monthly_churn_pct))) / 100.0
    exp = min(40.0, max(0.0, float(monthly_expansion_pct))) / 100.0
    lift = min(50.0, max(0.0, float(activation_lift_pct))) / 100.0
    factor = 1.0 - churn + exp * (1.0 + lift * 0.25)
    nrr = round((factor ** 12) * 100.0, 2)
    grr = round(((1.0 - churn) ** 12) * 100.0, 2)
    end_mrr = round(mrr * (factor ** 12), 2)
    sha = hashlib.sha256(f"{mrr:.2f}:{churn:.4f}:{exp:.4f}:{lift:.3f}:{nrr:.2f}".encode("utf-8")).hexdigest()
    return {"annual_nrr_pct": nrr, "annual_grr_pct": grr, "projected_year_end_mrr_usd": end_mrr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product102 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-nrr", nargs=4, metavar=("STARTING_MRR", "CHURN_PCT", "EXPANSION_PCT", "LIFT_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_nrr:
        a, b, c, d = args.estimate_nrr
        print(json.dumps(estimate_nrr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
