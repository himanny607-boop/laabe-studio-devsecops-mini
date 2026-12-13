#!/usr/bin/env python3
"""GHACICDGuard Mini — MIT Open-Source 8-Rule GitHub Actions Security Validator (LS-157 Companion)."""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

VERSION = "1.0.0"

RULES = [
    ("GHAM001", "high", "Unpinned third-party Action (missing 40-hex commit SHA)"),
    ("GHAM002", "high", "Missing top-level `permissions:` or overly broad `permissions: write-all`"),
    ("GHAM003", "critical", "Dangerous `pull_request_target` with PR head checkout"),
    ("GHAM004", "critical", "Shell script injection via untrusted `${{ github.event.* }}` in `run:`"),
    ("GHAM005", "medium", "`actions/checkout` missing `persist-credentials: false`"),
    ("GHAM006", "critical", "Unverified remote pipe to shell (`curl|bash` or `wget|sh`)"),
    ("GHAM007", "critical", "Secret echoed directly to workflow logs (`echo ${{ secrets.* }}`)"),
    ("GHAM008", "high", "Wildcard `secrets: inherit` passed to reusable workflow"),
]

UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}"
)


def audit_workflow(text: str, filename: str = "workflow.yml") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = text.splitlines()

    def add(rid: str, sev: str, line: int, detail: str) -> None:
        findings.append({"rule_id": rid, "severity": sev, "file": filename, "line": line, "detail": detail})

    for idx, line in enumerate(lines, start=1):
        m = re.match(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)['\"]?", line)
        if m:
            ref = m.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://"):
                if "@" not in ref or not re.fullmatch(r"[0-9a-fA-F]{40}", ref.rsplit("@", 1)[1]):
                    add("GHAM001", "high", idx, f"Unpinned action `{ref}`")
        if re.search(r"uses:\s*['\"]?actions/checkout@", line):
            window = "\n".join(lines[idx : min(len(lines), idx + 6)])
            if not re.search(r"persist-credentials:\s*false", window):
                add("GHAM005", "medium", idx, "`actions/checkout` missing `persist-credentials: false`")
        if re.search(r"\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba)?sh\b", line):
            add("GHAM006", "critical", idx, "Piped remote script execution (`curl|sh` or `wget|bash`)")
        if re.search(r"\b(echo|printf|cat)\b.*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}", line):
            add("GHAM007", "critical", idx, "Secret echoed to stdout logs")
        if re.search(r"^\s*secrets:\s*inherit\b", line):
            add("GHAM008", "high", idx, "Wildcard `secrets: inherit` detected")
        if UNTRUSTED_EXPR.search(line) and not re.match(r"^\s*[A-Z0-9_]+:\s*\$\{\{", line):
            add("GHAM004", "critical", idx, "Untrusted GitHub event expression interpolated directly")

    top_perm = re.search(r"^permissions:\s*(.*)$", text, flags=re.MULTILINE)
    if not top_perm or "write-all" in top_perm.group(1).lower():
        add("GHAM002", "high", 1, "Missing or write-all top-level `permissions:`")
    if re.search(r"\bpull_request_target\b", text) and re.search(r"github\.event\.pull_request\.head\.(sha|ref)", text):
        add("GHAM003", "critical", 1, "`pull_request_target` checks out untrusted PR head")

    return findings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gha_cicd_guard_mini.py")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("target", nargs="?")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, desc in RULES:
            print(f"{rid} [{sev.upper():8}] {desc}")
        return 0
    if not args.target:
        p.print_help()
        return 0
    tp = pathlib.Path(args.target)
    if not tp.is_file():
        print(f"File not found: {args.target}", file=sys.stderr)
        return 2
    fs = audit_workflow(tp.read_text(encoding="utf-8", errors="ignore"), tp.name)
    if args.json:
        print(json.dumps({"tool": "gha_cicd_guard_mini", "version": VERSION, "findings": fs}, indent=2))
    else:
        print(f"Findings: {len(fs)}")
        for f in fs:
            print(f"[{f['severity'].upper()}] {f['rule_id']} line {f['line']}: {f['detail']}")
    return 1 if fs else 0


if __name__ == "__main__":
    raise SystemExit(main())
