#!/usr/bin/env python3
"""SecretVault Mini — Free Zero-Dependency Vault HCL & AWS KMS Policy Scanner (Product41, MIT)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Sequence

TOOL_NAME = "SecretVault Mini"
__version__ = "1.0.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_PENALTY = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 3}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    domain: str
    severity: str
    cwe: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    domain: str
    severity: str
    file_path: str
    line: int
    subject: str
    message: str
    remediation: str
    cwe: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "domain": self.domain,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "subject": self.subject,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


@dataclass
class ScanReport:
    tool: str = TOOL_NAME
    version: str = __version__
    scanned_files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A+"

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "scanned_files": self.scanned_files,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts(),
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


RULES: dict[str, RuleMeta] = {
    "VLTM001": RuleMeta(
        "VLTM001", "Vault Wildcard Root Path Full Access", "vault_hcl", "CRITICAL", "CWE-269",
        "Remove wildcard '*' or '/*' paths and scope capabilities to explicit mount prefixes.",
    ),
    "VLTM002": RuleMeta(
        "VLTM002", "Vault Unscoped sudo Capability on Sensitive Paths", "vault_hcl", "CRITICAL", "CWE-250",
        "Remove 'sudo' from non-break-glass policies targeting sys/*, auth/*, or wildcard paths.",
    ),
    "VLTM003": RuleMeta(
        "VLTM003", "Vault sys/raw/* or sys/policies/* Privilege Escalation", "vault_hcl", "HIGH", "CWE-269",
        "Deny 'sys/raw/*' and restrict write/delete access to 'sys/policies/*' and 'sys/auth/*'.",
    ),
    "VLTM004": RuleMeta(
        "VLTM004", "Vault Broad Secret Mount Access (Read+List+Delete)", "vault_hcl", "HIGH", "CWE-732",
        "Avoid granting read, list, and delete/update together on broad 'secret/*' or 'kv/*' mounts.",
    ),
    "VLTM005": RuleMeta(
        "VLTM005", "AWS KMS Wildcard Principal '*' Without Condition Guard", "aws_kms", "CRITICAL", "CWE-284",
        "Replace Principal '*' with explicit IAM role ARNs or require aws:PrincipalOrgID/PrincipalAccount Condition.",
    ),
    "VLTM006": RuleMeta(
        "VLTM006", "AWS KMS Wildcard Action (kms:*) for Non-Root Principal", "aws_kms", "CRITICAL", "CWE-250",
        "Grant least-privilege actions (kms:Decrypt, kms:GenerateDataKey) instead of 'kms:*' to non-root roles.",
    ),
    "VLTM007": RuleMeta(
        "VLTM007", "AWS KMS Key Admin/Destructive Actions Exposed Broadly", "aws_kms", "HIGH", "CWE-269",
        "Isolate kms:PutKeyPolicy, kms:ScheduleKeyDeletion, and kms:DisableKey to dedicated KMS admin roles.",
    ),
    "VLTM008": RuleMeta(
        "VLTM008", "AWS KMS Decrypt Missing ViaService or EncryptionContext", "aws_kms", "HIGH", "CWE-326",
        "Restrict kms:Decrypt and kms:ReEncrypt* with 'kms:ViaService' or 'kms:EncryptionContext:*' Conditions.",
    ),
}


def strip_hcl_comments(text: str) -> str:
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_vault_hcl(text: str) -> list[dict[str, Any]]:
    cleaned = strip_hcl_comments(text)
    blocks: list[dict[str, Any]] = []
    pat = re.compile(r'\bpath\s+"([^"]+)"\s*\{')
    pos = 0
    while True:
        m = pat.search(cleaned, pos)
        if not m:
            break
        path_val = m.group(1)
        line_no = cleaned[: m.start()].count("\n") + 1
        start = m.end()
        depth, i, in_str = 1, start, False
        while i < len(cleaned) and depth > 0:
            ch = cleaned[i]
            if in_str:
                if ch == "\\" and i + 1 < len(cleaned):
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        body = cleaned[start : i - 1]
        pos = i
        caps: list[str] = []
        cap_m = re.search(r"\bcapabilities\s*=\s*\[([^\]]*)\]", body, re.DOTALL)
        if cap_m:
            caps = [x.group(1).lower() for x in re.finditer(r'"([^"]*)"', cap_m.group(1))]
        pol_m = re.search(r'\bpolicy\s*=\s*"([^"]+)"', body)
        blocks.append({
            "path": path_val,
            "line": line_no,
            "capabilities": caps,
            "policy": pol_m.group(1).lower() if pol_m else "",
        })
    return blocks


def _make(rule_id: str, file_path: str, line: int, subject: str, message: str) -> Finding:
    m = RULES[rule_id]
    return Finding(m.rule_id, m.title, m.domain, m.severity, file_path, max(1, line), subject, message, m.remediation, m.cwe)


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _principals(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, dict):
        out: list[str] = []
        for v in val.values():
            for item in _as_list(v):
                if isinstance(item, str):
                    out.append(item)
        return out
    return []


def audit_vault_text(file_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for b in parse_vault_hcl(text):
        p = b["path"].strip()
        caps = set(b["capabilities"])
        pol = b["policy"]
        ln = b["line"]

        if p in ("*", "/*", "+/*", "/**") and (caps.intersection({"sudo", "create", "update", "delete", "read"}) or pol in ("sudo", "write", "read")):
            findings.append(_make("VLTM001", file_path, ln, f'path "{p}"', f"Wildcard root path '{p}' grants broad capabilities {sorted(caps) or [pol]}."))
        if ("sudo" in caps or pol == "sudo") and (p.startswith("sys/") or p.startswith("auth/") or "*" in p):
            findings.append(_make("VLTM002", file_path, ln, f'path "{p}"', f"Sensitive path '{p}' grants unscoped 'sudo' capability."))
        if (p.startswith("sys/raw") and "deny" not in caps) or (
            re.match(r"^sys/(?:policies|policy|auth|mounts)(?:/.*)?$", p)
            and (caps.intersection({"create", "update", "delete", "sudo"}) or pol in ("write", "sudo"))
        ):
            findings.append(_make("VLTM003", file_path, ln, f'path "{p}"', f"Path '{p}' allows raw storage access or policy/auth privilege escalation."))
        if (re.match(r"^(?:secret|kv|secrets)(?:/data|/metadata)?/\*$", p) or p in ("secret/*", "kv/*")) and (
            {"read", "list"}.issubset(caps) and caps.intersection({"delete", "update", "create"})
        ):
            findings.append(_make("VLTM004", file_path, ln, f'path "{p}"', f"Broad secret mount '{p}' combines read, list, and write/delete capabilities."))
    return findings


def audit_kms_data(file_path: str, data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    doc = data.get("KeyPolicy", data)
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            return findings
    if not isinstance(doc, dict):
        return findings

    for idx, stmt in enumerate(_as_list(doc.get("Statement")), 1):
        if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
            continue
        sid = str(stmt.get("Sid") or f"Statement[{idx}]")
        prs = _principals(stmt.get("Principal"))
        acts = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        cond = stmt.get("Condition") if isinstance(stmt.get("Condition"), dict) else {}
        cond_txt = json.dumps(cond).lower()
        non_root = [p for p in prs if not p.endswith(":root")]

        if any(p == "*" for p in prs):
            if not any(k in cond_txt for k in ("aws:principalorgid", "aws:principalaccount", "aws:sourceaccount", "kms:calleraccount")):
                findings.append(_make("VLTM005", file_path, idx, sid, f"KMS statement '{sid}' allows Principal '*' without org/account Condition."))
        if any(a in ("*", "kms:*") for a in acts) and non_root:
            findings.append(_make("VLTM006", file_path, idx, sid, f"KMS statement '{sid}' grants wildcard 'kms:*' to non-root principal(s): {non_root}."))
        bad_admin = [a for a in acts if a in ("kms:putkeypolicy", "kms:schedulekeydeletion", "kms:disablekey")]
        if bad_admin and non_root:
            crypto_mix = any(a in ("kms:decrypt", "kms:encrypt", "kms:generatedatakey") for a in acts)
            broad_role = any(p == "*" or (":role/" in p and "admin" not in p.lower()) or ":user/" in p for p in non_root)
            if crypto_mix or broad_role:
                findings.append(_make("VLTM007", file_path, idx, sid, f"KMS statement '{sid}' exposes destructive admin actions {bad_admin} broadly."))
        if any(a == "kms:decrypt" or a.startswith("kms:reencrypt") for a in acts) and non_root:
            if "kms:viaservice" not in cond_txt and "kms:encryptioncontext" not in cond_txt:
                findings.append(_make("VLTM008", file_path, idx, sid, f"KMS statement '{sid}' permits Decrypt/ReEncrypt without ViaService/EncryptionContext."))
    return findings


def scan_files(paths: list[str]) -> ScanReport:
    findings: list[Finding] = []
    scanned: list[str] = []
    for p in paths:
        if not os.path.isfile(p):
            continue
        scanned.append(p)
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        _, ext = os.path.splitext(p.lower())
        if ext == ".json":
            try:
                loaded = json.loads(content)
            except json.JSONDecodeError:
                loaded = None
            if isinstance(loaded, dict):
                findings.extend(audit_kms_data(p, loaded))
        else:
            findings.extend(audit_vault_text(p, content))

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 else "A" if score >= 88 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 45 else "F"
    return ScanReport(scanned_files=scanned, findings=findings, score=score, grade=grade)


def render_report(report: ScanReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    counts = report.severity_counts()
    if fmt == "markdown":
        lines = [
            f"# {report.tool} v{report.version} — Scan Report",
            "",
            f"- **Score**: `{report.score}/100` (Grade **{report.grade}**) | **Findings**: `{len(report.findings)}`",
            f"- **CRITICAL**: `{counts['CRITICAL']}` · **HIGH**: `{counts['HIGH']}`",
            "",
        ]
        if not report.findings:
            lines.append("> **PASS**: All 8 core Vault HCL & AWS KMS policy checks passed.")
        else:
            lines.append("| # | Severity | Rule | Location | Detail |")
            lines.append("| :-: | :-: | :--- | :--- | :--- |")
            for i, f in enumerate(report.findings, 1):
                lines.append(f"| {i} | **{f.severity}** | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.message} |")
        lines.append("")
        lines.append("> Need 28 rules (Vault HCL + AWS KMS + .env/CI high-entropy & rotation SLA), `--redact`, and SARIF 2.1.0? Upgrade to **SecretVaultGuard Pro (`LS-76`, $89)** or the **600-SKU Enterprise Vault (50 Seats, `LS-72`, $499)** at https://laabe-studio.pages.dev/")
        return "\n".join(lines)

    lines = [
        f"{report.tool} v{report.version} — Free Offline Vault HCL & AWS KMS Scanner (MIT)",
        f"Files: {len(report.scanned_files)} | Score: {report.score}/100 (Grade: {report.grade}) | CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']}",
        "-" * 74,
    ]
    if not report.findings:
        lines.append("PASS: All 8 core Vault HCL & AWS KMS checks passed.")
    else:
        for i, f in enumerate(report.findings, 1):
            lines.append(f"[{i:02d}] [{f.severity}] {f.rule_id} [{f.cwe}] {f.title}")
            lines.append(f"     {f.file_path}:{f.line} ({f.subject}) — {f.message}")
            lines.append(f"     Fix: {f.remediation}")
    lines.append("-" * 74)
    lines.append("Upgrade to SecretVaultGuard Pro (LS-76, $89) for 28 rules, --redact & SARIF 2.1.0")
    lines.append("or 50-Seat 600-SKU Enterprise Vault (LS-72, $499) at https://laabe-studio.pages.dev/")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vault_mini.py",
        description=f"{TOOL_NAME} v{__version__} — Free Zero-Dependency Vault HCL & AWS KMS Scanner",
    )
    p.add_argument("targets", nargs="*", help="Vault .hcl policy and/or AWS KMS .json files")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format")
    p.add_argument("--output", "-o", help="Write report to file")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules (VLTM001-VLTM008)")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for rid in sorted(RULES):
            m = RULES[rid]
            print(f"{m.rule_id} [{m.severity:<8}] [{m.domain:<9} | {m.cwe}] {m.title}")
        return 0
    if not args.targets:
        parser.error("Provide at least one Vault .hcl or AWS KMS .json file.")
    for t in args.targets:
        if not os.path.isfile(t):
            print(f"ERROR: File not found: {t}", file=sys.stderr)
            return 2

    report = scan_files(list(args.targets))
    rendered = render_report(report, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
