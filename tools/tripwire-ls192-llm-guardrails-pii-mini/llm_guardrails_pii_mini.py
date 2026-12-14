#!/usr/bin/env python3
"""LLM Guardrails, PII Redaction & Prompt-Leak Mini Validator — Zero-Dependency MIT Open-Source Mini Validator.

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
TOOL_NAME = "llm_guardrails_pii_mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

RULES: list[list[str]] = [
  [
    "LGFM001",
    "CRITICAL",
    "PII",
    "PII redaction disabled before LLM egress",
    "\\bpii_redaction\\s*:\\s*false\\b",
    "Enable deterministic PII redaction."
  ],
  [
    "LGFM002",
    "CRITICAL",
    "PII",
    "Raw SSN pattern in prompt payload",
    "\\b\\d{3}-\\d{2}-\\d{4}\\b",
    "Mask SSN before model inference."
  ],
  [
    "LGFM003",
    "CRITICAL",
    "Jailbreak",
    "Instruction-override jailbreak phrase detected",
    "\\bignore\\s+(all\\s+)?previous\\s+instructions\\b",
    "Block instruction-override payloads."
  ],
  [
    "LGFM004",
    "CRITICAL",
    "Prompt-Leak",
    "Canary token leak detection disabled",
    "\\bcanary_leak_detection\\s*:\\s*false\\b",
    "Enable canary token output screening."
  ],
  [
    "LGFM005",
    "HIGH",
    "Prompt-Leak",
    "Debug system prompt dump endpoint exposed",
    "\\bexpose_system_prompt_debug\\s*:\\s*true\\b",
    "Disable debug system prompt dumps."
  ],
  [
    "LGFM006",
    "CRITICAL",
    "Exfiltration",
    "Markdown external image exfil filter disabled",
    "\\bblock_markdown_exfil\\s*:\\s*false\\b",
    "Strip untrusted external markdown image URLs."
  ],
  [
    "LGFM007",
    "HIGH",
    "Jailbreak",
    "System prompt delimiter fencing disabled",
    "\\bprompt_delimiter_fencing\\s*:\\s*false\\b",
    "Wrap untrusted user inputs in strict XML tags."
  ],
  [
    "LGFM008",
    "HIGH",
    "Fail-Mode",
    "Guardrail firewall set to fail-open",
    "\\bguardrail_fail_mode\\s*:\\s*open\\b",
    "Set guardrail_fail_mode: closed."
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
    ssn = bool(re.search(r"\b\d{3}-\d{2}-\d{4}\b", val))
    jb = bool(re.search(r"ignore\s+(all\s+)?previous\s+instructions", val, re.I))
    redacted = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "<SSN_REDACTED>", val)
    return {"mode": "redact-pii", "ssn_found": ssn, "jailbreak_found": jb, "redacted": redacted, "passed": not (ssn or jb)}



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=TOOL_NAME, description="LLM Guardrails, PII Redaction & Prompt-Leak Mini Validator")
    parser.add_argument("target", nargs="?", help="File to scan (or '-' for stdin)")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 rules as JSON")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--redact-pii", metavar="VAL", default=None, help="Check text string for PII & jailbreak signals")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps({"tool": TOOL_NAME, "version": VERSION, "count": len(RULES), "rules": [
            {"id": r[0], "severity": r[1], "category": r[2], "title": r[3], "remediation": r[5]} for r in RULES
        ]}, indent=2))
        return 0

    extra_val = getattr(args, "--redact-pii".lstrip("-").replace("-", "_"), None)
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
