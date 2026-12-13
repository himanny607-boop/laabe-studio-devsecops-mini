#!/usr/bin/env python3
"""MultiCloudIAMDrift Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('MIAM001', 'CRITICAL', "AWS wildcard Action '*' grants unrestricted authority", "Replace Action: '*' with explicit least-privilege actions.", '"Action"\\s*:\\s*(?:\\[\\s*)?"\\*"'),
    ('MIAM002', 'CRITICAL', 'AWS AdministratorAccess managed policy attached', 'Replace AdministratorAccess with scoped job-function policies.', 'arn:aws:iam::aws:policy/AdministratorAccess'),
    ('MIAM003', 'CRITICAL', "AWS cross-account Principal '*' trust policy", 'Require aws:PrincipalOrgID or sts:ExternalId on trust policies.', '"Principal"\\s*:\\s*"\\*"'),
    ('MIAM004', 'CRITICAL', 'GCP primitive roles/owner or roles/editor bound', 'Use granular predefined or custom least-privilege GCP roles.', '"roles/(?:owner|editor)"'),
    ('MIAM005', 'CRITICAL', 'GCP public IAM binding to allUsers/allAuthenticatedUsers', 'Remove public allUsers bindings immediately.', '"(?:allUsers|allAuthenticatedUsers)"'),
    ('MIAM006', 'CRITICAL', 'Cloudflare Global API Key used instead of Scoped Token', 'Migrate from X-Auth-Key to least-privilege scoped API tokens.', '"?cloudflare_global_api_key"?\\s*[:=]\\s*(?:True|true)|X-Auth-Key'),
    ('MIAM007', 'HIGH', 'Cloudflare API token missing expires_on TTL', 'Configure explicit expires_on <= 90 days on all Cloudflare tokens.', '"expires_on"\\s*:\\s*(?:null|"")'),
    ('MIAM008', 'HIGH', 'Unapproved IAM policy drift allowed outside baseline', 'Block unapproved IAM drift in CI against signed baseline snapshots.', '"?allow_unapproved_drift"?\\s*[:=]\\s*(?:True|true)')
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
            findings.append(
                {
                    "rule_id": rid,
                    "severity": sev,
                    "title": title,
                    "file": filename,
                    "line": hit_line,
                    "remediation": rem,
                }
            )
    return findings


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".yml", ".yaml"))
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "MultiCloudIAMDrift Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def diff_grants_mini(baseline: List[str], current: List[str]) -> Dict:
    b, c = set(baseline), set(current)
    added = sorted(c - b)
    removed = sorted(b - c)
    return {"added": added, "removed": removed, "drifted": bool(added or removed)}



def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="MultiCloudIAMDrift Mini")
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
