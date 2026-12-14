#!/usr/bin/env python3
"""Product100 (100th Centennial Edition) MIT Mini — US Solo-Founder Revenue OS Validator."""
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
    Rule("SOLOM001", "CRITICAL", "3-tier pricing ladder ($15 -> $29 -> $129+) active", lambda c: bool(c.get("three_tier_pricing_ladder_live"))),
    Rule("SOLOM002", "CRITICAL", "Net digital product gross margin >= 85%", lambda c: float(c.get("net_gross_margin_pct_min", -1)) >= 85.0),
    Rule("SOLOM003", "CRITICAL", "Post-purchase receipt upsell wired on checkout", lambda c: bool(c.get("post_purchase_upsell_wired"))),
    Rule("SOLOM004", "CRITICAL", "Launch promo NEWYEAR2027 preserves >= 75% margin", lambda c: bool(c.get("promo_code_margin_verified"))),
    Rule("SOLOM005", "CRITICAL", "Quarterly US tax reserve >= 25% of net profit", lambda c: float(c.get("us_tax_reserve_pct_min", -1)) >= 25.0),
    Rule("SOLOM006", "CRITICAL", "Cleanroom-verified zero-dep offline ZIP deliverable", lambda c: bool(c.get("zero_dependency_offline_zip"))),
    Rule("SOLOM007", "CRITICAL", "SHA-256 DELIVERY_MANIFEST.json included for buyer QA", lambda c: bool(c.get("delivery_manifest_sha256_present"))),
    Rule("SOLOM008", "CRITICAL", "Refund/chargeback ratio <= 2.0% via QuickStart proof", lambda c: 0 <= float(c.get("refund_rate_pct_max", 999999)) <= 2.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_empire(monthly_traffic: float, conv_pct: float, aov_usd: float, upsell_pct: float, opex_pct: float) -> dict[str, Any]:
    tr = max(500.0, float(monthly_traffic))
    cv = min(25.0, max(0.2, float(conv_pct))) / 100.0
    aov = max(5.0, float(aov_usd))
    up = min(60.0, max(0.0, float(upsell_pct))) / 100.0
    opx = min(45.0, max(1.0, float(opex_pct))) / 100.0
    gross_monthly = round(tr * cv * aov * (1.0 + up * 0.85), 2)
    net_monthly = round(gross_monthly * (1.0 - opx), 2)
    annual_net = round(net_monthly * 12.0, 2)
    sha = hashlib.sha256(f"{tr:.1f}:{cv:.4f}:{aov:.2f}:{up:.2f}:{annual_net:.2f}".encode("utf-8")).hexdigest()
    return {"gross_monthly_usd": gross_monthly, "net_monthly_usd": net_monthly, "annual_net_profit_usd": annual_net, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product100 100th Edition MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-empire", nargs=5, metavar=("TRAFFIC", "CONV_PCT", "AOV", "UPSELL_PCT", "OPEX_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_empire:
        t, c, a, u, o = args.estimate_empire
        print(json.dumps(estimate_empire(float(t), float(c), float(a), float(u), float(o)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
