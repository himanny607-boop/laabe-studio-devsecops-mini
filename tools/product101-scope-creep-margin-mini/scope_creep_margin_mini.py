#!/usr/bin/env python3
"""Product101 MIT Mini — US Freelancer & Boutique Agency Scope-Creep & Margin Validator."""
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
    Rule("SCRPM001", "CRITICAL", "Upfront deposit >= 40% collected prior to kickoff", lambda c: float(c.get("upfront_deposit_pct", 0)) >= 40.0),
    Rule("SCRPM002", "CRITICAL", "Written Change Order required for out-of-scope requests", lambda c: bool(c.get("written_change_order_required"))),
    Rule("SCRPM003", "CRITICAL", "Included revision cycles capped at <= 2 rounds", lambda c: 0 < int(c.get("included_revision_rounds_max", 99)) <= 2),
    Rule("SCRPM004", "CRITICAL", "Out-of-scope hourly rate card >= 1.5x base rate", lambda c: float(c.get("oos_rate_multiplier_min", 0)) >= 1.5),
    Rule("SCRPM005", "CRITICAL", "Target project gross margin >= 50% after loaded labor", lambda c: float(c.get("target_gross_margin_pct_min", 0)) >= 50.0),
    Rule("SCRPM006", "CRITICAL", "Invoice terms Net-15 or shorter with automatic pause right", lambda c: 0 < int(c.get("invoice_net_days_max", 99)) <= 15),
    Rule("SCRPM007", "CRITICAL", "Deliverable IP transfers only upon 100% full payment", lambda c: bool(c.get("ip_transfer_on_full_payment"))),
    Rule("SCRPM008", "CRITICAL", "Seal scope-creep defense & margin calculation with SHA-256", lambda c: bool(c.get("scope_margin_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_margin(project_fee_usd: float, hours_est: float, cost_per_hr: float, creep_pct: float) -> dict[str, Any]:
    fee = max(500.0, float(project_fee_usd))
    hrs = max(5.0, float(hours_est))
    cph = max(15.0, float(cost_per_hr))
    crp = min(100.0, max(0.0, float(creep_pct))) / 100.0
    actual_hrs = hrs * (1.0 + crp)
    effective_rate = round(fee / actual_hrs, 2)
    unbilled_leakage = round((actual_hrs - hrs) * (fee / hrs), 2)
    gross_margin_pct = round(((fee - actual_hrs * cph) / fee) * 100.0, 2)
    sha = hashlib.sha256(f"{fee:.2f}:{hrs:.1f}:{cph:.2f}:{crp:.3f}:{effective_rate:.2f}".encode("utf-8")).hexdigest()
    return {
        "effective_hourly_rate_usd": effective_rate,
        "unbilled_leakage_usd": unbilled_leakage,
        "gross_margin_pct": gross_margin_pct,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product101 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-margin", nargs=4, metavar=("PROJECT_FEE_USD", "HOURS_EST", "COST_PER_HR", "CREEP_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_margin:
        f, h, c, cr = args.estimate_margin
        print(json.dumps(estimate_margin(float(f), float(h), float(c), float(cr)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
