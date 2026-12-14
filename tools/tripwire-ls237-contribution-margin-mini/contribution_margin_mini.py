#!/usr/bin/env python3
"""LS-237 MIT Mini — True Contribution Margin & ROAS Attribution Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[float, float, float]] = {
    "SHOPIFY_DTC_APPAREL": (28.0, 9.0, 3.5),
    "SHOPIFY_DTC_BEAUTY_SKINCARE": (18.0, 7.0, 4.0),
    "SHOPIFY_SUPPLEMENTS_SUB": (20.0, 8.0, 3.2),
    "SHOPIFY_HIGH_AOV_HOME": (38.0, 12.0, 4.2),
    "STRIPE_B2B_PLG_GOOGLE_ADS": (12.0, 0.0, 4.5),
    "STRIPE_MICROSAAS_META_ADS": (14.0, 0.0, 3.6),
    "DIGITAL_COURSE_INFO_FUNNEL": (5.0, 0.0, 3.0),
    "SUBSCRIPTION_BOX_3PL": (30.0, 14.0, 3.6),
    "PET_CARE_REPEAT_DTC": (25.0, 10.0, 3.4),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("CMROM001", "CRITICAL", "Sales tax & VAT stripped from ROAS revenue denominator", lambda c: bool(c.get("sales_tax_stripped_from_roas"))),
    Rule("CMROM002", "CRITICAL", "Landed SKU COGS synced per order", lambda c: bool(c.get("landed_cogs_synced"))),
    Rule("CMROM003", "CRITICAL", "3PL fulfillment & shipping costs deducted in CM2", lambda c: bool(c.get("fulfillment_3pl_cost_deducted"))),
    Rule("CMROM004", "CRITICAL", "Stripe/Shopify PSP & FX fees netted", lambda c: bool(c.get("psp_and_fx_fees_netted"))),
    Rule("CMROM005", "CRITICAL", "Refunds & chargebacks deducted from cohort Net Sales", lambda c: bool(c.get("refunds_chargebacks_netted"))),
    Rule("CMROM006", "HIGH", "Meta CAPI & Google Enhanced Conversions deduped via event_id", lambda c: bool(c.get("capi_event_id_deduped"))),
    Rule("CMROM007", "HIGH", "Blended MER overrides platform-claimed ROAS", lambda c: bool(c.get("blended_mer_enforced"))),
    Rule("CMROM008", "HIGH", "SHA-256 tamper seal generated on CM3 ledger pack", lambda c: bool(c.get("margin_pack_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_margin(profile: str, gross_usd: float, ad_spend_usd: float, refund_pct: float = 4.0) -> dict[str, Any]:
    cogs_pct, ship_pct, target_mer = PROFILES.get(profile.upper(), (24.0, 8.0, 3.5))
    gr = max(1.0, float(gross_usd))
    net = max(1.0, gr * (1.0 - max(0.0, float(refund_pct)) / 100.0))
    cm2 = net * (1.0 - cogs_pct / 100.0 - ship_pct / 100.0) - gr * 0.029
    cm3 = cm2 - max(0.0, float(ad_spend_usd))
    mer = net / max(1.0, float(ad_spend_usd))
    sha = hashlib.sha256(f"{profile.upper()}:{gr:.2f}:{cm3:.2f}:{mer:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "net_sales_usd": round(net, 2),
        "cm3_profit_after_ads_usd": round(cm3, 2),
        "cm3_margin_pct": round((cm3 / net) * 100.0, 2),
        "true_mer_x": round(mer, 2),
        "target_mer_x": target_mer,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-237 MIT Mini — True Contribution Margin & ROAS Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-margin", nargs=4, metavar=("PROFILE", "GROSS", "ADS", "REFUND_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_margin:
        pr, g, a, rf = args.analyze_margin
        print(json.dumps(analyze_margin(pr, float(g), float(a), float(rf)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
