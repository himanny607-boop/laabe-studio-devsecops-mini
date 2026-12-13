#!/usr/bin/env python3
"""CICDSupplyChainRef Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('CSCM001', 'CRITICAL', 'Unpinned GitHub Action mutable tag (@v1/@main/@latest)', 'Pin all GitHub Actions to 40-char immutable commit SHAs.', 'uses:\\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:v\\d[^\\s#]*|main|master|latest)\\b'),
    ('CSCM002', 'CRITICAL', 'Workflow grants permissions: write-all', 'Set top-level permissions: contents: read.', 'permissions:\\s*write-all\\b'),
    ('CSCM003', 'CRITICAL', 'pull_request_target workflow risk', 'Use standard pull_request trigger for untrusted fork builds.', 'pull_request_target'),
    ('CSCM004', 'CRITICAL', 'Untrusted event expression interpolated inside run:', 'Bind github.event.* to env: variables before shell use.', 'run:[^\\n]*\\$\\{\\{\\s*github\\.event\\.pull_request\\.title\\s*\\}\\}'),
    ('CSCM005', 'HIGH', 'actions/checkout persist-credentials enabled', 'Set persist-credentials: false on actions/checkout.', 'persist-credentials:\\s*true\\b'),
    ('CSCM006', 'HIGH', 'curl piped directly to shell in CI pipeline', 'Download pinned binary and verify SHA-256 before running.', 'curl[^\\n|]*\\|\\s*(?:ba)?sh\\b'),
    ('CSCM007', 'HIGH', 'Mutable npm install used instead of npm ci', 'Use npm ci --ignore-scripts for reproducible lockfile installs.', '\\bnpm\\s+install\\b'),
    ('CSCM008', 'HIGH', 'Mutable Docker :latest tag referenced in CI', 'Pin container images by immutable @sha256 digest.', 'image:\\s*[^\\s]+:latest\\b')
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
        "tool": "CICDSupplyChainRef Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def is_sha_pinned_action(uses_line: str) -> bool:
    return bool(re.search(r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\b", uses_line))



def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="CICDSupplyChainRef Mini")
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
