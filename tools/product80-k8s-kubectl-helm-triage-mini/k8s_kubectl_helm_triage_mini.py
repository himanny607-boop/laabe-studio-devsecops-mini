#!/usr/bin/env python3
"""80th Edition Kubernetes kubectl, Helm & Kustomize Triage Mini Validator — Zero-Dependency MIT Open-Source Mini Validator.

Laabe Studio (QuanTong Master Inc) | Python >= 3.11 | MIT License.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "2.21.0"
TOOL_NAME = "k8s_kubectl_helm_triage_mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

RULES: list[list[str]] = [
  [
    "K8TM001",
    "HIGH",
    "Resources",
    "Container resource limits disabled",
    "\\bresources_limits_set\\s*:\\s*false\\b",
    "Set CPU and memory limits."
  ],
  [
    "K8TM002",
    "HIGH",
    "Probes",
    "Readiness probe disabled",
    "\\breadiness_probe_enabled\\s*:\\s*false\\b",
    "Configure readinessProbe for safe routing."
  ],
  [
    "K8TM003",
    "HIGH",
    "Supply-Chain",
    "Mutable :latest container image tag",
    "\\bimage\\s*:\\s*\\S+:latest\\b",
    "Pin semver tag and @sha256 digest."
  ],
  [
    "K8TM004",
    "CRITICAL",
    "Security",
    "Privileged container enabled",
    "\\bprivileged\\s*:\\s*true\\b",
    "Set privileged: false."
  ],
  [
    "K8TM005",
    "HIGH",
    "Security",
    "Container allowed to run as root",
    "\\brunAsNonRoot\\s*:\\s*false\\b",
    "Enforce runAsNonRoot: true."
  ],
  [
    "K8TM006",
    "CRITICAL",
    "Helm-Ops",
    "Destructive helm upgrade --force detected",
    "\\bhelm\\s+upgrade\\b.*--force\\b",
    "Use helm upgrade --atomic --cleanup-on-fail."
  ],
  [
    "K8TM007",
    "CRITICAL",
    "Emergency-Ops",
    "Unsafe kubectl delete --grace-period=0 detected",
    "\\bkubectl\\s+delete\\b.*--grace-period=0\\b",
    "Confirm node termination before force deleting StatefulSet pods."
  ],
  [
    "K8TM008",
    "HIGH",
    "Rollout",
    "RollingUpdate maxUnavailable 100% causes outage",
    "\\bmaxUnavailable\\s*:\\s*[\\\"']?100%[\\\"']?(?:\\s|$)",
    "Use maxUnavailable: 25% or 0."
  ]
]

COMPILED_RULES = [
    (r[0], r[1], r[2], r[3], re.compile(r[4], re.IGNORECASE), r[5])
    for r in RULES
]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    category: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str


def is_comment_line(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith("#") or s.startswith("//") or s.startswith("--")


def scan_text(text: str, filename: str = "<stdin>") -> list[Finding]:
    findings: list[Finding] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        if is_comment_line(raw_line):
            continue
        for rule_id, severity, category, rtitle, pattern, remediation in COMPILED_RULES:
            if pattern.search(raw_line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        category=category,
                        title=rtitle,
                        file=filename,
                        line=idx,
                        snippet=raw_line.strip()[:140],
                        remediation=remediation,
                    )
                )
    return findings


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    return score, grade


def run_extra(val: str) -> dict[str, Any]:
    code = int(val)
    mapping = {0: "CleanExit", 1: "AppError", 126: "NotExecutable", 127: "CmdNotFound", 137: "SIGKILL_OOMKilled", 139: "SIGSEGV", 143: "SIGTERM_Graceful"}
    diag = mapping.get(code, "NonZeroTermination")
    return {"mode": "triage-exitcode", "exit_code": code, "diagnosis": diag, "passed": code == 0}



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=TOOL_NAME, description="80th Edition Kubernetes kubectl, Helm & Kustomize Triage Mini Validator")
    parser.add_argument("target", nargs="?", help="File to scan (or '-' for stdin)")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 rules as JSON")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--triage-exitcode", metavar="VAL", default=None, help="Diagnose container termination exit code (0=clean, 137=OOMKilled, 143=SIGTERM)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps({"tool": TOOL_NAME, "version": VERSION, "count": len(RULES), "rules": [
            {"id": r[0], "severity": r[1], "category": r[2], "title": r[3], "remediation": r[5]} for r in RULES
        ]}, indent=2))
        return 0

    extra_val = getattr(args, "--triage-exitcode".lstrip("-").replace("-", "_"), None)
    if extra_val is not None:
        res = run_extra(extra_val)
        print(json.dumps(res, indent=2))
        return 0 if res.get("passed", True) else 2

    if not args.target:
        parser.print_help()
        return 1

    if args.target == "-":
        text = sys.stdin.read()
        fname = "<stdin>"
    else:
        p = Path(args.target)
        if not p.is_file():
            print(f"Error: file not found: {p}", file=sys.stderr)
            return 1
        text = p.read_text(encoding="utf-8", errors="replace")
        fname = str(p)

    findings = scan_text(text, fname)
    score, grade = compute_score(findings)
    if args.format == "json":
        print(json.dumps({"tool": TOOL_NAME, "version": VERSION, "score": score, "grade": grade, "finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"[{TOOL_NAME}] Score: {score}/100 ({grade}) | Findings: {len(findings)}")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} {f.file}:{f.line} — {f.title}")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
