#!/usr/bin/env python3
"""Product99 MIT Mini — US SaaS Webinar/VSL Funnel & ROAS Validator."""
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
    Rule('VSLMM001', 'CRITICAL', 'VSL & Webinar hook states specific quantified outcome within 15s', lambda c: bool(c.get('hook_under_15s'))),
    Rule('VSLMM002', 'CRITICAL', 'Target front-end funnel ROAS >= 2.2x before scaling ad budget', lambda c: float(c.get('target_roas_min', -1)) >= 2.2),
    Rule('VSLMM003', 'CRITICAL', 'Automated SMS + calendar ICS lifts live webinar show rate >= 38%', lambda c: float(c.get('webinar_show_rate_pct_min', -1)) >= 38.0),
    Rule('VSLMM004', 'CRITICAL', 'Case studies cite verifiable metrics with FTC income disclaimer', lambda c: bool(c.get('ftc_proof_compliant'))),
    Rule('VSLMM005', 'CRITICAL', 'VSL/Webinar CTA links directly to pre-filled 1-step checkout', lambda c: bool(c.get('direct_checkout_cta'))),
    Rule('VSLMM006', 'CRITICAL', 'Complementary $29-$99 order bump attached to lift blended AOV', lambda c: bool(c.get('order_bump_configured'))),
    Rule('VSLMM007', 'CRITICAL', 'Server-side Purchase & Lead events deduplicated via Meta/Google CAPI', lambda c: bool(c.get('server_capi_deduped'))),
    Rule('VSLMM008', 'CRITICAL', 'Countdown timers & cohort caps enforced server-side (no fake reset)', lambda c: bool(c.get('honest_scarcity_enforced'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_roas(ad_spend: float, cpl: float, show_pct: float, conv_pct: float, aov: float) -> dict[str, Any]:
    sp = max(100.0, float(ad_spend))
    cp = max(1.0, float(cpl))
    sh = min(100.0, max(5.0, float(show_pct))) / 100.0
    cv = min(60.0, max(0.5, float(conv_pct))) / 100.0
    ao = max(10.0, float(aov))
    rev = round((sp / cp) * sh * cv * ao, 2)
    roas = round(rev / sp, 2)
    sha = hashlib.sha256(f"{sp:.1f}:{cp:.2f}:{sh:.2f}:{cv:.2f}:{rev:.2f}".encode()).hexdigest()
    return {"gross_revenue_usd": rev, "roas_multiple": roas, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product99 MIT Mini — Webinar/VSL Funnel & ROAS Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-roas", nargs=5, metavar=("AD_SPEND", "CPL", "SHOW_PCT", "CONV_PCT", "AOV"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_roas:
        sp, cp, sh, cv, ao = args.estimate_roas
        print(json.dumps(estimate_roas(float(sp), float(cp), float(sh), float(cv), float(ao)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
