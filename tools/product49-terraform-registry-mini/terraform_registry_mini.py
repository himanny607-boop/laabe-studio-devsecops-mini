#!/usr/bin/env python3
"""TerraformRegistry Mini (Product49) — Free Zero-Dependency Terraform Module & Provider Pinning Scanner.

MIT License — QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
8 Core Supply-Chain Rules (TMRM001–TMRM008).
Upgrade to TerraformModuleRegistryGuard Pro (LS-101, $89) for 30 rules, --policy & SARIF 2.1.0,
or Laabe 100th Centennial 800-SKU Enterprise 200-Seat Crown Suite (LS-100, $699 = $3.50/seat).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

__version__ = "1.0.0"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_PENALTY = {"CRITICAL": 22, "HIGH": 14, "MEDIUM": 8, "LOW": 3}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    title: str
    severity: str
    remediation: str


@dataclass
class MiniFinding:
    rule_id: str
    title: str
    severity: str
    message: str
    file_path: str
    line: int
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "remediation": self.remediation,
        }


RULES: List[MiniRule] = [
    MiniRule("TMRM001", "Registry Module Missing Explicit Version Pin", "HIGH",
             "Add an exact or patch-bounded version pin (e.g. version = \"= 5.13.0\" or \"~> 5.13.0\")."),
    MiniRule("TMRM002", "Unbounded Module Version Constraint (>= / * / Major-Only)", "HIGH",
             "Replace unbounded '>=' or '*' with '= X.Y.Z' or '~> X.Y.Z'."),
    MiniRule("TMRM003", "Git Module Source Not Pinned to 40-Character Commit SHA", "CRITICAL",
             "Pin git module source with ?ref=<40-char-commit-sha> instead of mutable branches/tags."),
    MiniRule("TMRM004", "Insecure Plaintext HTTP or git:// Module Source Transport", "CRITICAL",
             "Switch module source URL from http:// or git:// to HTTPS or SSH."),
    MiniRule("TMRM005", "Provider Entry Missing Explicit Version Constraint", "HIGH",
             "Declare both explicit source and pinned version inside terraform { required_providers }."),
    MiniRule("TMRM006", "Provider Lockfile (.terraform.lock.hcl) Missing SHA Hashes", "CRITICAL",
             "Run 'terraform providers lock' to populate both h1: platform and zh: registry hashes."),
    MiniRule("TMRM007", "S3 Remote State Backend Missing Encryption (encrypt = true)", "CRITICAL",
             "Set encrypt = true (and kms_key_id) inside backend \"s3\"."),
    MiniRule("TMRM008", "Hardcoded Cloud Credentials or API Tokens in Terraform Files", "CRITICAL",
             "Remove static secrets/tokens from .tf/.tfvars and inject via OIDC or environment variables."),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}

_SHA40_RE = re.compile(r"[?&]ref=([0-9a-fA-F]{40})\b")
_SECRET_RES = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r'(?i)(?:aws_secret_access_key|secret_key|api_token)\s*=\s*"[^"$]{8,}"'),
    re.compile(r'(?i)token\s*=\s*"[A-Za-z0-9._-]{16,}"'),
]


def _strip_comment(line: str) -> str:
    in_q = False
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            in_q = not in_q
        elif not in_q:
            if ch == "#":
                return line[:i]
            if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                return line[:i]
    return line


def _extract_blocks(text: str) -> List[Tuple[str, List[str], int, str, Dict[str, Tuple[str, int]]]]:
    lines = text.splitlines()
    hdr_re = re.compile(r'^\s*(module|backend|required_providers|provider)\b([^{]*)\{\s*$')
    lbl_re = re.compile(r'"([^"]+)"')
    attr_re = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$')
    out = []
    i = 0
    while i < len(lines):
        cleaned = _strip_comment(lines[i]).strip()
        m = hdr_re.match(cleaned)
        if not m:
            i += 1
            continue
        btype = m.group(1)
        labels = lbl_re.findall(m.group(2))
        start_line = i + 1
        depth = cleaned.count("{") - cleaned.count("}")
        body_lines: List[Tuple[int, str]] = []
        j = i + 1
        while j < len(lines) and depth > 0:
            rl = _strip_comment(lines[j])
            depth += rl.count("{") - rl.count("}")
            if depth > 0:
                body_lines.append((j + 1, rl))
            j += 1
        attrs: Dict[str, Tuple[str, int]] = {}
        nd = 0
        for ln, bl in body_lines:
            st = bl.strip()
            if not st:
                continue
            if nd == 0:
                am = attr_re.match(st)
                if am and not st.endswith("{"):
                    attrs[am.group(1)] = (am.group(2).strip().strip('"'), ln)
            nd += st.count("{") - st.count("}")
            if nd < 0:
                nd = 0
        out.append((btype, labels, start_line, "\n".join(x for _, x in body_lines), attrs))
        i += 1
    return out


def _is_registry_source(src: str) -> bool:
    if src.startswith(("./", "../", "/", "git::", "http://", "https://", "s3::", "gcs::", "github.com/", "gitlab.com/", "bitbucket.org/")):
        return False
    parts = src.split("//")[0].split("/")
    return len(parts) == 3 or (len(parts) == 4 and "." in parts[0])


def _is_loose_version(ver: str) -> bool:
    v = ver.strip()
    if not v or v == "*":
        return True
    if ">=" in v and "<" not in v:
        return True
    if ">" in v and "<" not in v and "~>" not in v and "=" not in v:
        return True
    if re.fullmatch(r"~>\s*\d+", v):
        return True
    return False


def _mk(rid: str, msg: str, fp: str, line: int) -> MiniFinding:
    r = RULE_MAP[rid]
    return MiniFinding(r.rule_id, r.title, r.severity, msg, fp, max(1, line), r.remediation)


def scan_text(filename: str, text: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    is_lock = filename.lower().endswith(".lock.hcl")
    blocks = _extract_blocks(text)

    if is_lock:
        for btype, labels, line, body, _attrs in blocks:
            if btype != "provider" or not labels:
                continue
            hashes = re.findall(r'"((?:h1|zh):[A-Za-z0-9+/=_-]+)"', body)
            if not hashes or not any(h.startswith("zh:") for h in hashes):
                findings.append(_mk("TMRM006", f"Lockfile provider '{labels[0]}' is missing required h1:/zh: SHA checksums.", filename, line))
        return findings

    for btype, labels, line, body, attrs in blocks:
        if btype == "module":
            mname = labels[0] if labels else "unnamed"
            src, sline = attrs.get("source", ("", line))
            ver, vline = attrs.get("version", ("", line))
            if src.startswith(("http://", "git::http://", "git://")):
                findings.append(_mk("TMRM004", f"Module '{mname}' uses insecure plaintext URL '{src}'.", filename, sline))
            is_git = src.startswith(("git::", "github.com/", "gitlab.com/", "bitbucket.org/")) or ".git" in src
            if is_git and not _SHA40_RE.search(src):
                findings.append(_mk("TMRM003", f"Git module '{mname}' ({src}) is not pinned to a 40-char commit SHA.", filename, sline))
            if _is_registry_source(src):
                if not ver:
                    findings.append(_mk("TMRM001", f"Registry module '{mname}' omits a pinned 'version' constraint.", filename, line))
                elif _is_loose_version(ver):
                    findings.append(_mk("TMRM002", f"Registry module '{mname}' uses loose version '{ver}'.", filename, vline))
        elif btype == "required_providers":
            blines = body.splitlines()
            idx = 0
            while idx < len(blines):
                s = blines[idx].strip()
                m = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*\{(.*)$", s)
                if not m:
                    idx += 1
                    continue
                pname = m.group(1)
                pline = line + idx + 1
                chunk = [m.group(2)]
                depth = 1 + m.group(2).count("{") - m.group(2).count("}")
                idx += 1
                while idx < len(blines) and depth > 0:
                    chunk.append(blines[idx])
                    depth += blines[idx].count("{") - blines[idx].count("}")
                    idx += 1
                joined = "\n".join(chunk)
                vm = re.search(r'version\s*=\s*"([^"]+)"', joined)
                if not vm or _is_loose_version(vm.group(1)):
                    findings.append(_mk("TMRM005", f"Provider '{pname}' lacks a tightly pinned version constraint.", filename, pline))
        elif btype == "backend":
            bkind = (labels[0] if labels else "").lower()
            if bkind == "s3":
                enc = attrs.get("encrypt", ("false", line))[0].lower()
                if enc != "true":
                    findings.append(_mk("TMRM007", "S3 remote state backend is missing 'encrypt = true'.", filename, line))

    for lineno, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if st.startswith(("#", "//")):
            continue
        for pat in _SECRET_RES:
            if pat.search(raw):
                findings.append(_mk("TMRM008", "Detected hardcoded cloud key or Terraform API token.", filename, lineno))
                break

    return findings


def scan_paths(targets: List[Path], fail_on: str = "HIGH") -> Dict[str, Any]:
    files: List[Path] = []
    seen: Set[Path] = set()
    for t in targets:
        candidates = [t] if t.is_file() else sorted(t.rglob("*")) if t.is_dir() else []
        for c in candidates:
            if not c.is_file():
                continue
            rp = c.resolve()
            if rp in seen:
                continue
            nl = c.name.lower()
            if c.suffix.lower() in {".tf", ".tfvars", ".hcl"} or nl.endswith(".lock.hcl"):
                seen.add(rp)
                files.append(c)

    all_findings: List[MiniFinding] = []
    for f in sorted(files):
        text = f.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(scan_text(f.name, text))

    all_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for item in all_findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(item.severity, 0)

    score = max(0.0, 100.0 - min(100.0, float(penalty)))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    status = "FAIL" if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in all_findings) else "PASS"

    return {
        "tool": "TerraformRegistry Mini (Product49)",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": round(score, 2),
        "grade": grade,
        "status": status,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade": {
            "pro_cli": "TerraformModuleRegistryGuard Pro (LS-101, $89) — 30 rules, --policy, Multi-Cloud Backends & SARIF 2.1.0",
            "enterprise_flagship": "Laabe 100th Centennial 800-SKU Enterprise 200-Seat Crown Suite (LS-100, $699 = $3.50/seat)",
            "website": "https://laabe-studio.pages.dev/",
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 72,
        "TerraformRegistry Mini (Product49 — Free MIT) | Supply-Chain Scanner",
        "=" * 72,
        f"Status: {report['status']} | Score: {report['score']}/100 (Grade {report['grade']}) | Files: {report['files_scanned']}",
        f"Findings: {len(report['findings'])} (CRITICAL={report['severity_counts']['CRITICAL']}, HIGH={report['severity_counts']['HIGH']})",
        "-" * 72,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core Terraform module/provider pinning violations found.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line']}) — {f['message']}")
            lines.append(f"     Fix: {f['remediation']}")
    lines.append("-" * 72)
    lines.append("Need 30 full rules, --policy, SARIF 2.1.0 & CI audits -> LS-101 ($89) or LS-100 200-Seat Crown Suite ($699): https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# TerraformRegistry Mini Audit Report",
        "",
        f"- **Status**: `{report['status']}` | **Score**: **{report['score']}/100** (`Grade {report['grade']}`)",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("All 8 core Terraform Registry & Provider Pinning checks passed.")
    else:
        lines.extend(["| # | Severity | Rule | Location | Message |", "| :---: | :---: | :--- | :--- | :--- |"])
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="terraform_registry_mini.py",
        description="TerraformRegistry Mini — Free Zero-Dependency Terraform Module & Provider Pinning Scanner",
    )
    parser.add_argument("targets", nargs="*", help="Terraform .tf / .tfvars / .terraform.lock.hcl files or directories.")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    parser.add_argument("--output", help="Write report to output file.")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (TMRM001..TMRM008).")
    parser.add_argument("--version", action="store_true", help="Print version.")
    args = parser.parse_args(argv)

    if args.version:
        sys.stdout.write(f"TerraformRegistry Mini v{__version__}\n")
        return 0
    if args.list_rules:
        if args.format == "json":
            sys.stdout.write(json.dumps([r.__dict__ for r in RULES], indent=2) + "\n")
        else:
            for r in RULES:
                sys.stdout.write(f"{r.rule_id} [{r.severity:<8}] {r.title}\n")
        return 0
    if not args.targets:
        parser.error("Provide at least one target file or directory.")

    report = scan_paths([Path(t) for t in args.targets], fail_on=args.fail_on)
    if args.format == "json":
        out_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out_txt = render_markdown(report)
    else:
        out_txt = render_text(report)

    if args.output:
        Path(args.output).write_text(out_txt, encoding="utf-8")
    else:
        sys.stdout.write(out_txt)
    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
