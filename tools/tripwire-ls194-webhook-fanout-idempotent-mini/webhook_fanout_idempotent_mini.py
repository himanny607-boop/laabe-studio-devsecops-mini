#!/usr/bin/env python3
"""Webhook Fan-Out, SQS/RabbitMQ Idempotent Worker & Backpressure Mini Validator — Zero-Dependency MIT Open-Source Mini Validator.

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
TOOL_NAME = "webhook_fanout_idempotent_mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

RULES: list[list[str]] = [
  [
    "WFIM001",
    "CRITICAL",
    "Webhook-Auth",
    "Webhook HMAC signature verification disabled",
    "\\bverify_hmac_signature\\s*:\\s*false\\b",
    "Verify HMAC-SHA256 on raw request body."
  ],
  [
    "WFIM002",
    "CRITICAL",
    "Idempotency",
    "Idempotency deduplication store disabled",
    "\\bidempotency_store_enabled\\s*:\\s*false\\b",
    "Persist event_id keys atomically."
  ],
  [
    "WFIM003",
    "CRITICAL",
    "Backpressure",
    "RabbitMQ prefetch_count set to 0 (unbounded)",
    "\\bprefetch_count\\s*:\\s*0\\b",
    "Set prefetch_count=16..64."
  ],
  [
    "WFIM004",
    "CRITICAL",
    "Durability",
    "RabbitMQ auto_ack enabled risks silent data loss",
    "\\bauto_ack\\s*:\\s*true\\b",
    "Use manual ack after commit."
  ],
  [
    "WFIM005",
    "CRITICAL",
    "DLQ",
    "SQS max_receive_count disabled (infinite retry loop)",
    "\\bmax_receive_count\\s*:\\s*0\\b",
    "Set max_receive_count=3..5 with DLQ."
  ],
  [
    "WFIM006",
    "HIGH",
    "Backpressure",
    "Unbounded worker concurrency",
    "\\bmax_in_flight_tasks\\s*:\\s*(0|unlimited)\\b",
    "Cap max in-flight worker tasks."
  ],
  [
    "WFIM007",
    "HIGH",
    "Retry-Storm",
    "Retry jitter disabled",
    "\\bretry_jitter_enabled\\s*:\\s*false\\b",
    "Enable exponential backoff + full jitter."
  ],
  [
    "WFIM008",
    "HIGH",
    "DLQ-Replay",
    "DLQ replay lacks max-attempts cap",
    "\\bdlq_replay_max_attempts\\s*:\\s*(0|unlimited)\\b",
    "Cap DLQ replays and quarantine poison pills."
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
    parts = val.split(":")
    ht = float(parts[0]) if len(parts) > 0 else 15.0
    vt = float(parts[1]) if len(parts) > 1 else 0.0
    ratio = round(vt / max(0.1, ht), 2)
    return {"mode": "check-vis-timeout", "handler_s": ht, "visibility_s": vt, "ratio": ratio, "passed": ratio >= 6.0}



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=TOOL_NAME, description="Webhook Fan-Out, SQS/RabbitMQ Idempotent Worker & Backpressure Mini Validator")
    parser.add_argument("target", nargs="?", help="File to scan (or '-' for stdin)")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 rules as JSON")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--check-vis-timeout", metavar="VAL", default=None, help="Check SQS VisibilityTimeout safety ratio given handler_s:visibility_s (e.g. 15:120)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps({"tool": TOOL_NAME, "version": VERSION, "count": len(RULES), "rules": [
            {"id": r[0], "severity": r[1], "category": r[2], "title": r[3], "remediation": r[5]} for r in RULES
        ]}, indent=2))
        return 0

    extra_val = getattr(args, "--check-vis-timeout".lstrip("-").replace("-", "_"), None)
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
