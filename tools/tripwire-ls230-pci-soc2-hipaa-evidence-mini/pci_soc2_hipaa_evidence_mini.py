#!/usr/bin/env python3
"""LS-230 (230th Milestone) MIT Mini — PCI-DSS 4.0, SOC 2 & HIPAA Continuous Evidence Collector."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

CROSSWALK = {
    "CTRL_MFA_PHISHING_RESISTANT": ("PCI 8.4.2", "SOC2 CC6.1", "HIPAA 164.312(d)", 30),
    "CTRL_PAYMENT_PAGE_SRI_CSP": ("PCI 6.4.3", "SOC2 CC7.1", "HIPAA 164.312(c)", 7),
    "CTRL_HEADER_TAMPER_MONITOR": ("PCI 11.6.1", "SOC2 CC7.2", "HIPAA 164.312(b)", 7),
    "CTRL_IMMUTABLE_AUDIT_LOGS": ("PCI 10.2.1", "SOC2 CC7.2", "HIPAA 164.312(b)", 1),
    "CTRL_AES256_KMS_AT_REST": ("PCI 3.5.1", "SOC2 CC6.1", "HIPAA 164.312(a)", 90),
    "CTRL_TLS_1_3_TRANSIT": ("PCI 4.2.1", "SOC2 CC6.6", "HIPAA 164.312(e)", 30),
    "CTRL_PR_DUAL_APPROVAL_CI": ("PCI 6.5.1", "SOC2 CC8.1", "HIPAA 164.308(a)", 30),
    "CTRL_VENDOR_BAA_DPA_REVIEW": ("PCI 12.8.2", "SOC2 CC9.2", "HIPAA 164.308(b)", 365),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("PSHCM001", "CRITICAL", "PCI-DSS 4.0 Req 6.4.3 payment-page script SRI/CSP integrity active", lambda c: bool(c.get("pci_643_script_integrity_enforced"))),
    Rule("PSHCM002", "CRITICAL", "PCI-DSS 4.0 Req 11.6.1 header/DOM tamper monitor (<= 7d)", lambda c: bool(c.get("pci_1161_tamper_monitor_enabled")) and int(c.get("tamper_check_interval_days", 99)) <= 7),
    Rule("PSHCM003", "CRITICAL", "PCI-DSS 4.0 Req 8.4.2 / SOC2 CC6.1 phishing-resistant MFA active", lambda c: bool(c.get("mfa_all_cde_and_admin_enforced"))),
    Rule("PSHCM004", "CRITICAL", "PAN tokenized/AES-256 encrypted & zero raw CVV stored", lambda c: bool(c.get("pan_tokenized_aes256")) and not bool(c.get("raw_cvv_or_sad_stored"))),
    Rule("PSHCM005", "CRITICAL", "SOC 2 CC8.1 dual PR approval & CI security gate enforced", lambda c: bool(c.get("dual_pr_approval_ci_gate_enforced"))),
    Rule("PSHCM006", "CRITICAL", "HIPAA BAA executed with 100% ePHI vendors", lambda c: bool(c.get("hipaa_baa_100pct_vendors_signed"))),
    Rule("PSHCM007", "CRITICAL", "HIPAA WORM audit logs retained >= 6 years", lambda c: bool(c.get("immutable_worm_audit_logs")) and int(c.get("audit_log_retention_years", 0)) >= 6),
    Rule("PSHCM008", "CRITICAL", "SHA-256 chain-of-custody & evidence freshness SLA active", lambda c: bool(c.get("evidence_sha256_chain_of_custody")) and bool(c.get("automated_evidence_freshness_sla"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def seal_evidence(control_id: str, age_days: int, summary: str = "verified") -> dict[str, Any]:
    cid = control_id.upper()
    pci, soc2, hipaa, sla = CROSSWALK.get(cid, ("PCI Custom", "SOC2 Custom", "HIPAA Custom", 30))
    fresh = int(age_days) <= sla
    digest = hashlib.sha256(f"{cid}:{age_days}:{summary}".encode("utf-8")).hexdigest()
    return {
        "control_id": cid,
        "pci_dss_4": pci,
        "soc2_tsc": soc2,
        "hipaa": hipaa,
        "sla_days": sla,
        "age_days": int(age_days),
        "fresh": fresh,
        "status": "VALID_FRESH" if fresh else "STALE_EXPIRED",
        "sha256": digest,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-230 (230th Milestone) MIT Mini — PCI-DSS 4.0, SOC 2 & HIPAA Evidence Collector")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--seal-evidence", nargs=2, metavar=("CONTROL_ID", "AGE_DAYS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.seal_evidence:
        cid, age = args.seal_evidence
        print(json.dumps(seal_evidence(cid, int(age)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
