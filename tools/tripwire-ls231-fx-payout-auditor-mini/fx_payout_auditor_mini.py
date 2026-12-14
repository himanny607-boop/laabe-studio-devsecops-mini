#!/usr/bin/env python3
"""LS-231 MIT Mini — Multi-Currency Payout & FX Fee Leakage Auditor."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

CORRIDORS: dict[str, tuple[int, int, int]] = {
    "STRIPE_USD_LOCAL": (290, 0, 0),
    "STRIPE_EUR_CROSS_BORDER": (290, 100, 150),
    "STRIPE_EUR_LIKE_FOR_LIKE": (150, 0, 0),
    "STRIPE_GBP_CROSS_BORDER": (290, 100, 150),
    "STRIPE_GBP_LIKE_FOR_LIKE": (150, 0, 0),
    "SHOPIFY_PAYMENTS_FX": (260, 150, 100),
    "SHOPIFY_LOCAL_PAYOUT": (240, 0, 0),
    "PAYPAL_US_CROSS_BORDER_FX": (349, 350, 150),
    "ADYEN_IC_PLUS_EUR": (125, 0, 0),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("FXLGM001", "CRITICAL", "Like-for-like EUR/GBP/CAD/AUD settlement accounts enabled", lambda c: bool(c.get("like_for_like_settlement_enabled"))),
    Rule("FXLGM002", "CRITICAL", "Blended FX conversion spread <= 50 bps", lambda c: float(c.get("blended_fx_spread_bps", 999.0)) <= 50.0),
    Rule("FXLGM003", "CRITICAL", "PayPal forced auto-FX conversion disabled", lambda c: not bool(c.get("paypal_auto_fx_conversion_active"))),
    Rule("FXLGM004", "CRITICAL", "Local presentment pricing active for Tier-1 currencies", lambda c: bool(c.get("local_presentment_currencies_enabled"))),
    Rule("FXLGM005", "HIGH", "Zero-FX local APMs (SEPA/iDEAL/FPS) enabled", lambda c: bool(c.get("local_apm_routing_enabled"))),
    Rule("FXLGM006", "HIGH", "Zero intermediary SWIFT wire fees on payouts", lambda c: float(c.get("avg_payout_wire_fee_usd", 99.0)) == 0.0),
    Rule("FXLGM007", "HIGH", "Daily automated payout-to-ledger reconciliation active", lambda c: bool(c.get("automated_payout_reconciliation_enabled"))),
    Rule("FXLGM008", "HIGH", "SHA-256 tamper seal enabled on monthly payout audit pack", lambda c: bool(c.get("payout_sha256_seal_enabled"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_corridor(corridor: str, monthly_vol_usd: float, target: str = "STRIPE_EUR_LIKE_FOR_LIKE") -> dict[str, Any]:
    c_bps = sum(CORRIDORS.get(corridor.upper(), (290, 100, 150)))
    t_bps = sum(CORRIDORS.get(target.upper(), (150, 0, 0)))
    m_save = max(0.0, float(monthly_vol_usd) * (c_bps - t_bps) / 10000.0)
    sha = hashlib.sha256(f"{corridor}:{target}:{monthly_vol_usd:.2f}:{m_save:.2f}".encode()).hexdigest()
    return {
        "corridor": corridor.upper(),
        "target": target.upper(),
        "recoverable_monthly_usd": round(m_save, 2),
        "recoverable_annual_usd": round(m_save * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-231 MIT Mini — FX Payout Leakage Auditor")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-corridor", nargs=3, metavar=("CORRIDOR", "MONTHLY_VOL_USD", "TARGET"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_corridor:
        c, v, t = args.analyze_corridor
        print(json.dumps(analyze_corridor(c, float(v), t), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
