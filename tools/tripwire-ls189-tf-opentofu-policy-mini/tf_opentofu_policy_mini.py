#!/usr/bin/env python3
"""TFOpenTofuPolicy Mini — 8-Rule OpenTofu/Terraform State Drift & OPA Gate Validator."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "2.20.0"
SKU = "LS-189-MINI"
TOOL_NAME = "tf-opentofu-policy-mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, pattern, remediation)
RULES: list[tuple[str, str, str, str, str]] = [
  [
    "TFOM001",
    "CRITICAL",
    "Local Terraform/OpenTofu state backend",
    "backend\\s+\"local\"",
    "Migrate to encrypted remote backend with locking."
  ],
  [
    "TFOM002",
    "CRITICAL",
    "Remote state encryption disabled",
    "encrypt\\s*=\\s*false",
    "Set encrypt = true with KMS key."
  ],
  [
    "TFOM003",
    "HIGH",
    "State locking disabled",
    "use_lockfile\\s*=\\s*false|-lock=false",
    "Enable OpenTofu native S3 lockfile or DynamoDB lock."
  ],
  [
    "TFOM004",
    "CRITICAL",
    "Hardcoded secret or password in HCL",
    "(secret_key|master_password)\\s*=\\s*\"[^\"$]{8,}\"",
    "Use OIDC or Secrets Manager data sources."
  ],
  [
    "TFOM005",
    "CRITICAL",
    "Open 0.0.0.0/0 security group ingress",
    "cidr_blocks\\s*=\\s*\\[\\s*\"0\\.0\\.0\\.0/0\"\\s*\\]",
    "Restrict ingress CIDR to private VPN/bastion."
  ],
  [
    "TFOM006",
    "CRITICAL",
    "Public storage bucket ACL",
    "acl\\s*=\\s*\"public-read",
    "Enforce private ACL and S3 Public Access Block."
  ],
  [
    "TFOM007",
    "HIGH",
    "Unencrypted database or EBS storage",
    "storage_encrypted\\s*=\\s*false",
    "Set storage_encrypted = true."
  ],
  [
    "TFOM008",
    "HIGH",
    "OPA policy gate disabled or allow-by-default",
    "(opa_gate_enabled\\s*=\\s*false|default\\s+allow\\s*=\\s*true)",
    "Enforce default allow = false in OPA Rego gate."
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


def check_state_drift(desired_keys: list[str], actual_keys: list[str]) -> dict[str, Any]:
    dset, aset = set(desired_keys), set(actual_keys)
    missing = sorted(dset - aset)
    shadow = sorted(aset - dset)
    return {"missing": missing, "shadow": shadow, "drifted": len(missing) + len(shadow), "clean": not missing and not shadow}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog=TOOL_NAME, description="TFOpenTofuPolicy Mini — 8-Rule OpenTofu/Terraform State Drift & OPA Gate Validator.")
    p.add_argument("target", nargs="?", help="File to validate")
    p.add_argument("--list-rules", action="store_true", help="List all 8 MIT mini rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    p.add_argument("--diff-drift", nargs=2, metavar=("DESIRED_CSV", "ACTUAL_CSV"), help="Compare comma-separated desired vs actual resource keys")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid, sev, title, _, rem in RULES:
            print(f"{rid} [{sev}] {title} -> {rem}")
        return 0

    if args.diff_drift:
        d_keys = [x.strip() for x in args.diff_drift[0].split(",") if x.strip()]
        a_keys = [x.strip() for x in args.diff_drift[1].split(",") if x.strip()]
        rep = check_state_drift(d_keys, a_keys)
        print(json.dumps(rep, indent=2))
        return 0 if rep["clean"] else 2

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
