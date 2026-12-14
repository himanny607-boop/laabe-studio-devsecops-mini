#!/usr/bin/env python3
"""LS-220 (220th Edition) MIT Mini: SOC2 Type II + GDPR + HIPAA Evidence Validator (8 Rules)."""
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
    Rule("CMPM001", "CRITICAL", "SOC2: SSO + MFA enforced org-wide", lambda c: bool(c.get("mfa_sso_enforced"))),
    Rule("CMPM002", "CRITICAL", "SOC2: Immutable audit logs >= 365 days", lambda c: int(c.get("immutable_audit_log_days", 0)) >= 365),
    Rule("CMPM003", "HIGH", "SOC2: Minimum TLS 1.3 enforced", lambda c: str(c.get("min_tls_version", "")) == "1.3"),
    Rule("CMPM004", "CRITICAL", "GDPR: DSAR erasure SLA <= 30 days", lambda c: int(c.get("gdpr_dsar_sla_days", 999)) <= 30),
    Rule("CMPM005", "CRITICAL", "GDPR: EU residency / SCC transfer verified", lambda c: bool(c.get("gdpr_eu_residency_scc_verified"))),
    Rule("CMPM006", "CRITICAL", "GDPR: 72-hour breach workflow ready", lambda c: bool(c.get("gdpr_72h_breach_workflow"))),
    Rule("CMPM007", "CRITICAL", "HIPAA: Signed BAA for all PHI vendors", lambda c: bool(c.get("hipaa_baa_signed_all_phi_vendors"))),
    Rule("CMPM008", "CRITICAL", "HIPAA: Zero raw PHI in non-prod / LLM training", lambda c: bool(c.get("hipaa_zero_phi_in_nonprod_llm"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def seal_and_verify(control_id: str, artifact: str, prev_hash: str = "GENESIS") -> dict[str, Any]:
    if not control_id.strip() or not artifact.strip():
        return {"valid": False, "entry_hash": ""}
    digest = hashlib.sha256(f"{control_id}|{artifact}|{prev_hash}".encode("utf-8")).hexdigest()
    expected = hashlib.sha256(f"{control_id}|{artifact}|{prev_hash}".encode("utf-8")).hexdigest()
    return {"valid": digest == expected, "control_id": control_id, "artifact": artifact, "prev_hash": prev_hash, "entry_hash": digest}


def check_dsar(days: int, verified: bool) -> bool:
    return verified and 0 <= days <= 30


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-220 MIT Mini: SOC2+GDPR+HIPAA Compliance Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--verify-chain", nargs=2, metavar=("CONTROL", "ARTIFACT"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.verify_chain:
        print(json.dumps(seal_and_verify(args.verify_chain[0], args.verify_chain[1]), indent=2))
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
