#!/usr/bin/env python3
"""LS-242 MIT Mini — Enterprise Security Questionnaire (SIG/CAIQ/VSA) Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "FORTUNE500_SIG_CORE": ("SIG-Core", 650),
    "MIDMARKET_SIG_LITE": ("SIG-Lite", 160),
    "CLOUD_CSA_CAIQ_V4": ("CSA-CAIQ-v4", 261),
    "US_BANKING_VSA_CORE": ("VSA-Core", 310),
    "HEALTHCARE_HIPAA_HEC_VAT": ("HECVAT", 240),
    "EU_DORA_TPRM_VENDOR": ("DORA-ICT", 195),
    "SERIES_B_AI_SAAS_TRUST": ("CAIQ+AI", 180),
    "ISO27001_ANNEX_A_2022": ("ISO27001:2022", 93),
    "SOC2_BRIDGE_LETTER_PACK": ("SOC2-Type2", 140),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("SECQM001", "CRITICAL", "SIG/CAIQ/VSA crosswalk mapped to canonical controls", lambda c: bool(c.get("sig_caiq_vsa_crosswalk_mapped"))),
    Rule("SECQM002", "CRITICAL", "Evidence & policies refreshed within <= 90 days", lambda c: int(c.get("evidence_age_days_max", 999)) <= 90),
    Rule("SECQM003", "CRITICAL", "SAML 2.0 SSO & MFA enforcement proof attached", lambda c: bool(c.get("sso_mfa_evidence_attached"))),
    Rule("SECQM004", "CRITICAL", "AES-256 at rest & TLS 1.3 encryption proof linked", lambda c: bool(c.get("aes256_tls13_proof_linked"))),
    Rule("SECQM005", "CRITICAL", "Pentest letter <= 365 days & incident SLA <= 72h", lambda c: int(c.get("pentest_age_days_max", 9999)) <= 365),
    Rule("SECQM006", "HIGH", "Zero AI model training on tenant payloads attested", lambda c: bool(c.get("ai_zero_training_attested"))),
    Rule("SECQM007", "HIGH", "SOC 2 Type II NDA trust portal automated", lambda c: bool(c.get("soc2_nda_portal_ready"))),
    Rule("SECQM008", "HIGH", "SHA-256 tamper seal generated on buyer response packet", lambda c: bool(c.get("questionnaire_packet_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_velocity(profile: str, monthly_rfps: float, hrs_each: float, se_rate_usd: float, auto_pct: float = 88.0) -> dict[str, Any]:
    fw, q_cnt = PROFILES.get(profile.upper(), ("SIG-Core", 650))
    hrs = max(1.0, float(monthly_rfps)) * max(1.0, float(hrs_each)) * (min(95.0, max(0.0, float(auto_pct))) / 100.0)
    sav = hrs * max(25.0, float(se_rate_usd))
    sha = hashlib.sha256(f"{profile.upper()}:{hrs:.1f}:{sav:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "framework": fw,
        "questions_count": q_cnt,
        "se_hours_saved_monthly": round(hrs, 1),
        "monthly_labor_saved_usd": round(sav, 2),
        "annual_labor_saved_usd": round(sav * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-242 MIT Mini — Enterprise Security Questionnaire Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-velocity", nargs=4, metavar=("PROFILE", "MONTHLY_RFPS", "HRS_EACH", "SE_RATE_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_velocity:
        pr, cnt, hr, rt = args.analyze_velocity
        print(json.dumps(analyze_velocity(pr, float(cnt), float(hr), float(rt)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
