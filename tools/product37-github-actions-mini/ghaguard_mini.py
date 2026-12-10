#!/usr/bin/env python3
"""GitHubActions Mini (Product 37) — Free Zero-Dependency Offline GitHub Actions Supply-Chain Scanner.

MIT License — Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/

Covers 8 critical GitHub Actions security rules (GHAM001-GHAM008) with zero third-party packages.
Need all 28 rules, --emit-pinned SHA pinning, OIDC/cache/artifact poisoning checks, custom policy JSON,
and SARIF 2.1.0 for GitHub Code Scanning? Upgrade to GitHubActionsGuard Pro (LS-65, $99) or the
25-Seat Laabe Complete 500-SKU Enterprise Master Vault (LS-57, $399) at https://laabe-studio.pages.dev/.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"

RULE_CATALOG: List[Dict[str, str]] = [
    {"id": "GHAM001", "severity": "HIGH", "cwe": "CWE-829", "title": "Third-party Action not pinned to a 40-hex commit SHA"},
    {"id": "GHAM002", "severity": "CRITICAL", "cwe": "CWE-94", "title": "pull_request_target checks out untrusted PR head code"},
    {"id": "GHAM003", "severity": "CRITICAL", "cwe": "CWE-78", "title": "Untrusted github.event.* expression interpolated inside run script"},
    {"id": "GHAM004", "severity": "CRITICAL", "cwe": "CWE-250", "title": "Workflow or job grants permissions: write-all"},
    {"id": "GHAM005", "severity": "HIGH", "cwe": "CWE-276", "title": "Missing explicit least-privilege permissions block"},
    {"id": "GHAM006", "severity": "HIGH", "cwe": "CWE-284", "title": "self-hosted runner exposed to untrusted pull_request / issue_comment"},
    {"id": "GHAM007", "severity": "CRITICAL", "cwe": "CWE-200", "title": "Secrets echoed, transmitted, or dumped via toJSON(secrets)"},
    {"id": "GHAM008", "severity": "HIGH", "cwe": "CWE-829", "title": "Remote script piped directly into shell (curl/wget | sh/bash)"},
]

RULE_MAP = {r["id"]: r for r in RULE_CATALOG}
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|workflow_run)\.[A-Za-z0-9_.\[\]-]+"
    r"|github\.event\.head_commit\.message|github\.head_ref)\s*\}\}",
    re.I,
)
SECRET_LEAK_RE = re.compile(
    r"(?:toJSON\s*\(\s*secrets\s*\)|(?:echo|printf|curl|wget|env|printenv)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\})",
    re.I,
)
CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b", re.I)

DEMO_WORKFLOW = """\
name: Demo Vulnerable CI
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  build:
    runs-on: self-hosted
    steps:
      - name: Checkout PR
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Risky script
        run: |
          echo "PR: ${{ github.event.pull_request.title }}"
          curl -fsSL https://example.com/setup.sh | bash
          echo "${{ secrets.DEPLOY_TOKEN }}"
"""


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    cwe: str
    title: str
    source_file: str
    line_number: int
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "title": self.title,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "message": self.message,
            "remediation": self.remediation,
        }


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    out: List[str] = []
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in (" ", "\t")):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _parse_mini_workflow(text: str) -> Dict[str, Any]:
    """Lightweight zero-dependency extractor for GitHub Actions workflow structures."""
    lines = text.splitlines()
    triggers: List[str] = []
    has_permissions = False
    write_all_lines: List[int] = []
    self_hosted_lines: List[int] = []
    uses_refs: List[Tuple[int, str, str]] = []  # (line, uses, following_with_block)
    run_blocks: List[Tuple[int, str]] = []

    in_on = False
    on_indent = 0
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        clean = _strip_comment(raw)
        s = clean.strip()
        ind = len(clean) - len(clean.lstrip(" "))
        lineno = i + 1

        if not s:
            i += 1
            continue

        # Detect top-level 'on:' trigger block
        if ind == 0 and re.match(r"^on\s*:", s):
            rest = s.split(":", 1)[1].strip()
            if rest:
                if rest.startswith("[") and rest.endswith("]"):
                    triggers.extend([x.strip().strip("'\"") for x in rest[1:-1].split(",") if x.strip()])
                else:
                    triggers.append(rest.strip("'\""))
                in_on = False
            else:
                in_on = True
                on_indent = ind
            i += 1
            continue

        if in_on:
            if ind <= on_indent:
                in_on = False
            else:
                if ind <= on_indent + 2:
                    if s.startswith("- "):
                        triggers.append(s[2:].strip().strip("'\""))
                    elif ":" in s:
                        triggers.append(s.split(":", 1)[0].strip().strip("'\""))
                i += 1
                continue

        # Permissions detection
        if re.match(r"^permissions\s*:", s):
            has_permissions = True
            val = s.split(":", 1)[1].strip().strip("'\"").lower()
            if val == "write-all":
                write_all_lines.append(lineno)

        # runs-on self-hosted detection
        if re.match(r"^runs-on\s*:", s) and "self-hosted" in s.lower():
            self_hosted_lines.append(lineno)

        # uses: detection (with lookahead for checkout ref)
        m_uses = re.match(r"^(?:-\s*)?uses\s*:\s*['\"]?([^'\"\s]+)['\"]?", s)
        if m_uses:
            ref = m_uses.group(1)
            step_ind = ind
            with_buf: List[str] = []
            j = i + 1
            while j < n:
                nxt = _strip_comment(lines[j])
                if not nxt.strip():
                    j += 1
                    continue
                nind = len(nxt) - len(nxt.lstrip(" "))
                ns = nxt.strip()
                if nind < step_ind:
                    break
                if ns.startswith("- ") and nind <= step_ind:
                    break
                if nind == step_ind and re.match(r"^(?:uses|run|name)\s*:", ns):
                    break
                with_buf.append(ns)
                j += 1
            uses_refs.append((lineno, ref, "\n".join(with_buf)))

        # run: detection (single-line or block scalar)
        m_run = re.match(r"^(?:-\s*)?run\s*:\s*(.*)$", s)
        if m_run:
            rval = m_run.group(1).strip()
            if rval in ("|", "|-", "|+", ">", ">-", ">+"):
                block_lines: List[str] = []
                run_ind = ind
                j = i + 1
                while j < n:
                    ln = lines[j]
                    if not ln.strip():
                        block_lines.append("")
                        j += 1
                        continue
                    lind = len(ln) - len(ln.lstrip(" "))
                    if lind <= run_ind:
                        break
                    block_lines.append(ln.strip())
                    j += 1
                run_blocks.append((lineno, "\n".join(block_lines)))
                i = j
                continue
            elif rval:
                run_blocks.append((lineno, rval))

        i += 1

    return {
        "triggers": [t.lower() for t in triggers],
        "has_permissions": has_permissions,
        "write_all_lines": write_all_lines,
        "self_hosted_lines": self_hosted_lines,
        "uses_refs": uses_refs,
        "run_blocks": run_blocks,
    }


def scan_workflow_text(text: str, source_file: str = "<memory>") -> List[MiniFinding]:
    """Audit a GitHub Actions workflow string against GHAM001-GHAM008."""
    parsed = _parse_mini_workflow(text)
    findings: List[MiniFinding] = []
    triggers = set(parsed["triggers"])
    is_prt = "pull_request_target" in triggers
    is_untrusted_pr = bool(triggers & {"pull_request", "pull_request_target", "issue_comment"})

    def add(rule_id: str, line_no: int, message: str, remediation: str) -> None:
        meta = RULE_MAP[rule_id]
        findings.append(
            MiniFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                cwe=meta["cwe"],
                title=meta["title"],
                source_file=source_file,
                line_number=line_no,
                message=message,
                remediation=remediation,
            )
        )

    # GHAM001 & GHAM002
    for ln, uses_ref, with_ctx in parsed["uses_refs"]:
        if not uses_ref.startswith(("./", "docker://")) and "@" in uses_ref:
            _, tag = uses_ref.rsplit("@", 1)
            if not HEX40_RE.fullmatch(tag):
                add(
                    "GHAM001",
                    ln,
                    f"Action '{uses_ref}' is pinned to mutable ref '@{tag}' instead of a 40-hex commit SHA.",
                    "Pin third-party Actions to a verified 40-character commit SHA.",
                )
        if is_prt and uses_ref.lower().startswith("actions/checkout@"):
            if any(k in with_ctx for k in ("pull_request.head", "github.head_ref")):
                add(
                    "GHAM002",
                    ln,
                    "pull_request_target workflow checks out untrusted PR head code (Pwn Request RCE).",
                    "Use standard pull_request trigger or never checkout/execute PR head code inside pull_request_target.",
                )

    # GHAM003, GHAM007, GHAM008
    for ln, script in parsed["run_blocks"]:
        m_inj = UNTRUSTED_EXPR_RE.search(script)
        if m_inj:
            add(
                "GHAM003",
                ln,
                f"Untrusted expression '{m_inj.group(0)}' interpolated directly inside shell run script.",
                "Pass untrusted GitHub context values via step env variables and quote them (\"$VAR\").",
            )
        if SECRET_LEAK_RE.search(script):
            add(
                "GHAM007",
                ln,
                "Step script echoes, transmits, or dumps GitHub Secrets (or toJSON(secrets)).",
                "Never print or curl secrets in shell steps.",
            )
        if CURL_PIPE_RE.search(script):
            add(
                "GHAM008",
                ln,
                "Step pipes a remote script directly into sh/bash (curl/wget | bash).",
                "Download the script, verify its SHA-256 checksum, and execute only after verification.",
            )

    # GHAM004 & GHAM005
    for ln in parsed["write_all_lines"]:
        add(
            "GHAM004",
            ln,
            "Workflow or job sets 'permissions: write-all'.",
            "Replace with least-privilege permissions (e.g., 'permissions: { contents: read }').",
        )
    if not parsed["has_permissions"]:
        add(
            "GHAM005",
            1,
            "Workflow omits an explicit least-privilege 'permissions:' declaration.",
            "Add 'permissions: { contents: read }' at workflow root.",
        )

    # GHAM006
    if is_untrusted_pr:
        for ln in parsed["self_hosted_lines"]:
            add(
                "GHAM006",
                ln,
                "self-hosted runner is exposed to untrusted pull_request / pull_request_target / issue_comment trigger.",
                "Use ephemeral GitHub-hosted runners for PRs and restrict self-hosted runners to protected branches.",
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.line_number))
    return findings


def compute_score(findings: List[MiniFinding]) -> Tuple[int, str]:
    penalties = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
    score = max(0, 100 - sum(penalties.get(f.severity, 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"
    return score, grade


def collect_files(paths: List[str]) -> List[str]:
    found: List[str] = []
    for p in paths:
        if os.path.isfile(p):
            found.append(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs.sort()
                for fn in sorted(files):
                    if fn.lower().endswith((".yml", ".yaml")):
                        found.append(os.path.join(root, fn))
    return found


def render_text(findings: List[MiniFinding], files_count: int) -> str:
    score, grade = compute_score(findings)
    lines = [
        "=" * 78,
        f"GitHubActions Mini v{__version__} (Product 37 — Free MIT Edition by Laabe Studio)",
        "=" * 78,
        f"Workflows Audited : {files_count}",
        f"Core Rules Checked: {len(RULE_CATALOG)} (GHAM001-GHAM008)",
        f"Security Score    : {score}/100 (Grade {grade})",
        f"Total Findings    : {len(findings)}",
        "-" * 78,
    ]
    if not findings:
        lines.append("PASS: Zero critical GitHub Actions supply-chain violations found in Mini checks.")
    else:
        for idx, f in enumerate(findings, 1):
            lines.append(f"[{idx:02d}] [{f.severity}] {f.rule_id} ({f.cwe}) — {f.title}")
            lines.append(f"     Location : {f.source_file}:{f.line_number}")
            lines.append(f"     Detail   : {f.message}")
            lines.append(f"     Fix      : {f.remediation}")
    lines.extend([
        "-" * 78,
        "Upgrade for all 28 rules, --emit-pinned SHA pinning, OIDC/Cache/Artifact checks,",
        "custom policy JSON & SARIF 2.1.0 -> GitHubActionsGuard Pro (LS-65, $99) or",
        "25-Seat 500-SKU Enterprise Master Vault (LS-57, $399): https://laabe-studio.pages.dev/",
        "=" * 78,
    ])
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ghaguard_mini",
        description="GitHubActions Mini (Product 37) — Free Zero-Dependency Offline GitHub Actions Scanner",
    )
    parser.add_argument("paths", nargs="*", help="Workflow .yml/.yaml files or directories to audit")
    parser.add_argument("--demo", action="store_true", help="Run scan on built-in vulnerable demo workflow")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is detected")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules and exit")
    parser.add_argument("--version", action="version", version=f"GitHubActions Mini {__version__} (Product 37)")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULE_CATALOG:
            print(f"{r['id']}  [{r['severity']:<8}]  ({r['cwe']})  {r['title']}")
        return 0

    all_findings: List[MiniFinding] = []
    files_count = 0

    if args.demo:
        files_count = 1
        all_findings.extend(scan_workflow_text(DEMO_WORKFLOW, "<demo_vulnerable_workflow.yml>"))
    else:
        if not args.paths:
            parser.error("Provide workflow YAML file(s)/directory or pass --demo.")
        targets = collect_files(args.paths)
        files_count = len(targets)
        for fp in targets:
            with open(fp, "r", encoding="utf-8") as fh:
                all_findings.extend(scan_workflow_text(fh.read(), fp))

    if args.format == "json":
        score, grade = compute_score(all_findings)
        payload = {
            "tool": "GitHubActions Mini",
            "sku": "Product37",
            "version": __version__,
            "workflows_audited": files_count,
            "rules_evaluated": len(RULE_CATALOG),
            "score": score,
            "grade": grade,
            "findings": [f.to_dict() for f in all_findings],
            "upgrade": "https://laabe-studio.pages.dev/",
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(render_text(all_findings, files_count))

    if args.strict and all_findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
