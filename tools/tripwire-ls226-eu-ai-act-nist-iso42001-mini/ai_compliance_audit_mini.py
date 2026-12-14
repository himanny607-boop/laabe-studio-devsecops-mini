#!/usr/bin/env python3
"""LS-226 MIT Mini: EU AI Act, NIST AI RMF & ISO 42001 Compliance Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROHIBITED = {
    "subliminal_manipulation", "social_scoring", "untargeted_facial_scraping",
    "workplace_emotion_recognition", "biometric_categorization_sensitive",
    "predictive_policing_profiling", "real_time_remote_biometric_public",
    "vulnerability_exploitation",
}
HIGH_RISK_DOMAINS = {
    "biometrics_identification", "critical_infrastructure", "education_vocational_scoring",
    "employment_hr_screening", "essential_services_credit_insurance",
    "law_enforcement", "migration_asylum_border", "justice_democratic_processes",
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("AICMM001", "CRITICAL", "Zero EU AI Act Art. 5 prohibited practices deployed", lambda c: not bool(c.get("prohibited_practices_present"))),
    Rule("AICMM002", "CRITICAL", "AI system inventory classified by EU risk tier", lambda c: bool(c.get("ai_inventory_classified"))),
    Rule("AICMM003", "CRITICAL", "Training data PII scrubbed & bias audit completed", lambda c: bool(c.get("training_data_pii_scrubbed")) and bool(c.get("dataset_bias_audit_completed"))),
    Rule("AICMM004", "HIGH", "Annex IV technical documentation & Model Card complete", lambda c: bool(c.get("annex_iv_model_card_complete"))),
    Rule("AICMM005", "CRITICAL", "Immutable AI event logging >= 180 days retention", lambda c: bool(c.get("immutable_ai_logging_enabled")) and int(c.get("log_retention_days", 0)) >= 180),
    Rule("AICMM006", "CRITICAL", "Human oversight kill-switch & adversarial red-team verified", lambda c: bool(c.get("human_oversight_killswitch_verified")) and bool(c.get("adversarial_redteam_passed"))),
    Rule("AICMM007", "HIGH", "Art. 50 synthetic content watermark & TDM copyright opt-out active", lambda c: bool(c.get("synthetic_watermark_disclosure_enabled")) and bool(c.get("copyright_tdm_optout_enforced"))),
    Rule("AICMM008", "CRITICAL", "Serious AI incident reporting SLA <= 15 days & SHA-256 lineage pinned", lambda c: 0 < int(c.get("incident_reporting_sla_days", 999)) <= 15 and bool(c.get("sha256_lineage_pinned"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def classify_risk(domain: str, practice: str = "", flops: float = 0.0) -> dict[str, Any]:
    p = practice.strip().lower()
    d = domain.strip().lower()
    systemic = float(flops) >= 1e25
    if p in PROHIBITED:
        tier, fine = "PROHIBITED", "EUR 35M / 7%"
    elif d in HIGH_RISK_DOMAINS:
        tier, fine = "HIGH_RISK", "EUR 15M / 3%"
    elif d in {"chatbot", "synthetic_media"}:
        tier, fine = "LIMITED_RISK", "EUR 15M / 3%"
    else:
        tier, fine = "MINIMAL_RISK", "Voluntary"
    return {"domain": d, "risk_tier": tier, "gpai_systemic_risk": systemic, "max_fine": fine}


def verify_sha256_digest(digest: str) -> dict[str, Any]:
    s = digest.strip().lower()
    valid = len(s) == 64 and all(ch in "0123456789abcdef" for ch in s)
    return {"digest": s, "valid_sha256": valid, "seal": hashlib.sha256(s.encode()).hexdigest()[:16]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-226 MIT Mini: EU AI Act, NIST AI RMF & ISO 42001 Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--classify-risk", nargs=2, metavar=("DOMAIN", "FLOPS"))
    ap.add_argument("--check-lineage", type=str, metavar="SHA256_HEX")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.classify_risk:
        print(json.dumps(classify_risk(args.classify_risk[0], "", float(args.classify_risk[1])), indent=2))
        return 0
    if args.check_lineage:
        print(json.dumps(verify_sha256_digest(args.check_lineage), indent=2))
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
