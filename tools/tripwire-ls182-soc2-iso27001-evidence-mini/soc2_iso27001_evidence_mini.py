#!/usr/bin/env python3
"""SOC2ISO27001Evidence Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

# (rule_id, severity, title, remediation, regex)
RULES = [
    ('MSOC001', 'CRITICAL', 'MFA enforcement disabled for production IdP/cloud accounts (CC6.1/A.8.5)', 'Enforce phishing-resistant MFA on 100% of production accounts.', '"?mfa_enforced"?\\s*[:=]\\s*(?:false|False)'),
    ('MSOC002', 'CRITICAL', 'Offboarding access revocation SLA exceeds 24 hours (CC6.3/A.5.18)', 'Automate SCIM/IdP offboarding revocation within <= 24 hours.', '"?offboarding_sla_hours"?\\s*[:=]\\s*(?:2[5-9]|[3-9]\\d|[1-9]\\d{2,})'),
    ('MSOC003', 'CRITICAL', 'Encryption at rest disabled on production storage (CC6.7/A.8.24)', 'Enable AES-256/KMS encryption at rest with key rotation.', '"?encryption_at_rest"?\\s*[:=]\\s*(?:false|False)'),
    ('MSOC004', 'CRITICAL', 'Direct push to main branch allowed without PR review (CC8.1/A.8.32)', 'Enforce branch protection requiring >= 1 peer reviewer.', '"?require_pr_review"?\\s*[:=]\\s*(?:false|False)'),
    ('MSOC005', 'CRITICAL', 'Centralized immutable audit logging disabled (CC7.2/A.8.15)', 'Stream audit logs to an immutable WORM sink.', '"?immutable_audit_logs"?\\s*[:=]\\s*(?:false|False)'),
    ('MSOC006', 'HIGH', 'Audit log retention below 365 days fails Type II window (CC7.2/A.8.15)', 'Retain immutable audit logs for >= 365 days.', '"?log_retention_days"?\\s*[:=]\\s*(?:[0-9]{1,2}|[12]\\d{2}|3[0-5]\\d)\\b'),
    ('MSOC007', 'HIGH', 'Evidence artifact missing SHA-256 tamper-evident hash (CC2.1/A.5.36)', 'Seal every evidence file with SHA-256 digest and UTC timestamp.', '"?evidence_sha256"?\\s*[:=]\\s*(?:""|null|None)'),
    ('MSOC008', 'HIGH', 'Evidence age exceeds 90-day Type II sampling window (CC2.2/A.5.36)', 'Collect recurring evidence at least quarterly (<= 90 days).', '"?evidence_age_days"?\\s*[:=]\\s*(?:9[1-9]|[1-9]\\d{2,})')
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict]:
    findings: List[Dict] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line = None
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is None and rx.search(text):
            hit_line = 1
        if hit_line is not None:
            findings.append({
                "rule_id": rid,
                "severity": sev,
                "title": title,
                "file": filename,
                "line": hit_line,
                "remediation": rem,
            })
    return findings


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".sql", ".toml", ".yml", ".yaml")
    )
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "SOC2ISO27001Evidence Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


DISCLAIMER = "Educational readiness utility only — NOT a formal AICPA SOC 2 Type II CPA attestation."


def check_evidence_freshness_mini(age_days: int, sha256_hex: str, max_days: int = 90) -> bool:
    return 0 <= age_days <= max_days and len(sha256_hex) == 64 and all(c in "0123456789abcdefABCDEF" for c in sha256_hex)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SOC2ISO27001Evidence Mini")
    ap.add_argument("target", nargs="?", help="File or directory to validate")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]} for r in RULES], indent=2))
        return 0
    if not args.target:
        ap.error("Provide a target path or --list-rules.")
    rep = audit_target(Path(args.target))
    print(json.dumps(rep, indent=2))
    if args.fail_on != "NONE":
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        th = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= th for f in rep["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
