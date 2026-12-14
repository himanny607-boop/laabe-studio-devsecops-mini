#!/usr/bin/env python3
"""LS-239 MIT Mini — GDPR, CCPA & CPRA Automated DSAR & Consent Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "EU_GDPR_SAAS_B2B": ("GDPR", 30),
    "EU_GDPR_CONSUMER_APP": ("GDPR", 30),
    "US_CA_CCPA_CPRA_ECOM": ("CCPA/CPRA", 45),
    "US_MULTI_STATE_PRIVACY": ("VCDPA/CPA", 45),
    "UK_GDPR_DUAL_REGIME": ("UK-GDPR", 30),
    "GLOBAL_PLG_FREEMIUM": ("GDPR+CPRA", 30),
    "FINTECH_PCI_PLUS_GDPR": ("GDPR+GLBA", 30),
    "ADTECH_TCF22_CONSENT": ("TCF2.2", 30),
    "SHOPIFY_DTC_CA_EU": ("GDPR+CPRA", 30),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("DSARM001", "CRITICAL", "DSAR SLA <= 30 days enforced across EU/US workflows", lambda c: int(c.get("dsar_sla_days_max", 99)) <= 30),
    Rule("DSARM002", "CRITICAL", "Sec-GPC: 1 header automatically disables ad sharing", lambda c: bool(c.get("gpc_signal_auto_honored"))),
    Rule("DSARM003", "CRITICAL", "Zero non-essential cookies fired before EU opt-in", lambda c: bool(c.get("prior_optin_blocking_enforced"))),
    Rule("DSARM004", "CRITICAL", "Symmetric Accept-All and Reject-All CMP buttons", lambda c: bool(c.get("symmetric_reject_all_button"))),
    Rule("DSARM005", "CRITICAL", "Google Consent Mode v2 denied defaults wired", lambda c: bool(c.get("consent_mode_v2_wired"))),
    Rule("DSARM006", "HIGH", "Cascading erasure across DB, CRM & analytics", lambda c: bool(c.get("cascading_subprocessor_erasure"))),
    Rule("DSARM007", "HIGH", "Immutable consent ledger stores policy version & timestamp", lambda c: bool(c.get("immutable_consent_ledger_active"))),
    Rule("DSARM008", "HIGH", "SHA-256 tamper seal generated on DSAR audit receipt", lambda c: bool(c.get("dsar_evidence_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_dsar(profile: str, monthly_dsars: float, hrs_per_dsar: float, rate_usd: float, auto_pct: float = 80.0) -> dict[str, Any]:
    regime, sla_days = PROFILES.get(profile.upper(), ("GDPR+CPRA", 30))
    cnt = max(1.0, float(monthly_dsars))
    manual = cnt * max(0.25, float(hrs_per_dsar)) * max(10.0, float(rate_usd))
    auto_r = min(0.95, max(0.0, float(auto_pct) / 100.0))
    sav = manual * auto_r
    sha = hashlib.sha256(f"{profile.upper()}:{cnt:.1f}:{sav:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "regime": regime,
        "sla_limit_days": sla_days,
        "manual_monthly_cost_usd": round(manual, 2),
        "monthly_savings_usd": round(sav, 2),
        "annual_savings_usd": round(sav * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-239 MIT Mini — GDPR/CCPA/CPRA DSAR Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-dsar", nargs=4, metavar=("PROFILE", "MONTHLY_DSARS", "HRS", "RATE_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_dsar:
        pr, c, h, rt = args.analyze_dsar
        print(json.dumps(analyze_dsar(pr, float(c), float(h), float(rt)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
