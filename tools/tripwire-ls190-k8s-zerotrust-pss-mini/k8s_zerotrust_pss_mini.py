#!/usr/bin/env python3
"""K8sZeroTrustPSS Mini — 8-Rule Zero-Trust K8s NetworkPolicy, mTLS & PSS Validator."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "2.20.0"
SKU = "LS-190-MINI"
TOOL_NAME = "k8s-zerotrust-pss-mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, pattern, remediation)
RULES: list[tuple[str, str, str, str, str]] = [
  [
    "ZKPM001",
    "CRITICAL",
    "Missing default-deny NetworkPolicy",
    "default_deny_ingress:\\s*false",
    "Deploy namespace default-deny-all NetworkPolicy."
  ],
  [
    "ZKPM002",
    "CRITICAL",
    "Unrestricted 0.0.0.0/0 NetworkPolicy egress",
    "cidr:\\s*0\\.0\\.0\\.0/0",
    "Replace with explicit CIDR allowlists excluding 169.254.169.254/32."
  ],
  [
    "ZKPM003",
    "CRITICAL",
    "Istio PeerAuthentication mTLS PERMISSIVE/DISABLE",
    "mode:\\s*(PERMISSIVE|DISABLE)",
    "Set PeerAuthentication mtls.mode: STRICT."
  ],
  [
    "ZKPM004",
    "CRITICAL",
    "Privileged container enabled",
    "privileged:\\s*true",
    "Set securityContext.privileged: false."
  ],
  [
    "ZKPM005",
    "CRITICAL",
    "Privilege escalation allowed",
    "allowPrivilegeEscalation:\\s*true",
    "Set allowPrivilegeEscalation: false."
  ],
  [
    "ZKPM006",
    "CRITICAL",
    "Container runs as root UID 0",
    "(runAsNonRoot:\\s*false|runAsUser:\\s*0\\b)",
    "Set runAsNonRoot: true and non-zero UID >= 10000."
  ],
  [
    "ZKPM007",
    "CRITICAL",
    "Pod shares hostNetwork or hostPID",
    "(hostNetwork|hostPID):\\s*true",
    "Disable hostNetwork and hostPID."
  ],
  [
    "ZKPM008",
    "HIGH",
    "Mutable :latest container image tag",
    "image:\\s*[^\\s@]+:latest\\b",
    "Pin container images by immutable @sha256 digest."
  ]
]

COMPILED = [(rid, sev, title, re.compile(pat, re.IGNORECASE), rem) for rid, sev, title, pat, rem in RULES]


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str


def scan_text(text: str, filename: str = "<stdin>") -> list[Finding]:
    hits: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("//") or s.startswith("--"):
            continue
        for rid, sev, title, rx, rem in COMPILED:
            if rx.search(raw):
                key = (rid, lineno)
                if key not in seen:
                    seen.add(key)
                    hits.append(Finding(rid, sev, title, filename, lineno, s[:120], rem))
    return hits


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
    grade = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
    return score, grade


def check_pss_posture(pss: str, mtls: str, default_deny: bool) -> dict[str, Any]:
    issues = []
    if pss.lower() != "restricted":
        issues.append("pss!=restricted")
    if mtls.upper() != "STRICT":
        issues.append("mtls!=STRICT")
    if not default_deny:
        issues.append("missing_default_deny")
    return {"pss": pss, "mtls": mtls, "default_deny": default_deny, "compliant": len(issues) == 0, "issues": issues}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog=TOOL_NAME, description="K8sZeroTrustPSS Mini — 8-Rule Zero-Trust K8s NetworkPolicy, mTLS & PSS Validator.")
    p.add_argument("target", nargs="?", help="File to validate")
    p.add_argument("--list-rules", action="store_true", help="List all 8 MIT mini rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    p.add_argument("--check-pss", nargs=3, metavar=("PSS", "MTLS", "DEFAULT_DENY"), help="Check namespace Zero-Trust posture e.g. restricted STRICT true")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid, sev, title, _, rem in RULES:
            print(f"{rid} [{sev}] {title} -> {rem}")
        return 0

    if args.check_pss:
        pss, mtls, dd = args.check_pss
        rep = check_pss_posture(pss, mtls, dd.lower() in {"true", "1", "yes"})
        print(json.dumps(rep, indent=2))
        return 0 if rep["compliant"] else 2

    if not args.target:
        p.print_help()
        return 1

    fp = Path(args.target)
    if not fp.exists():
        print(f"ERROR: Not found: {args.target}", file=sys.stderr)
        return 1

    hits = scan_text(fp.read_text(encoding="utf-8", errors="replace"), fp.name)
    score, grade = compute_score(hits)

    if args.format == "json":
        print(json.dumps({"tool": TOOL_NAME, "sku": SKU, "version": VERSION, "score": score, "grade": grade, "findings": [asdict(h) for h in hits]}, indent=2))
    else:
        print(f"{TOOL_NAME} v{VERSION} | Score: {score}/100 (Grade {grade}) | Findings: {len(hits)}")
        for h in hits:
            print(f"  [{h.severity}] {h.rule_id} L{h.line}: {h.title} -> {h.remediation}")

    if args.fail_on != "NONE":
        thr = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(h.severity, 0) >= thr for h in hits):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
