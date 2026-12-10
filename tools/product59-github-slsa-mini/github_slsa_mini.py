#!/usr/bin/env python3
"""GitHubSLSA Mini (Product59) — 免费零依赖 GitHub Actions OIDC & SLSA 供应链快速扫描捕手。

MIT License | QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
双轨精准导流:
  - LS-132 ($89): GitHub Actions OIDC & Artifact Attestation Guard Pro (30 Rules, SLSA Provenance, Policy, SARIF 2.1.0)
  - LS-130 ($999): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault (40 Rules, 8 Domains, 7 Frameworks)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKU = "Product59"
PRODUCT_NAME = "GitHubSLSA Mini: Free Zero-Dependency GitHub Actions OIDC & SLSA Scanner"
__version__ = "1.0.0"
WEBSITE = "https://laabe-studio.pages.dev/"

UPGRADE_PRO_TEXT = (
    "Upgrade to LS-132 ($89 One-Time): GitHub Actions OIDC & Artifact Attestation Guard Pro "
    "(30 Rules GHA001-GHA030, SLSA Provenance JSON verifier, --policy, HTML & SARIF 2.1.0)"
)
UPGRADE_EMPIRE_TEXT = (
    "Enterprise 500-Seat Throne — LS-130 ($999 One-Time = $1.998/seat): "
    "1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault "
    "(40 Rules, 8 Domains, 7 Frameworks & Offline HMAC-SHA256 500-Seat Ledger)"
)

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SUPPORTED_EXTS = {".yml", ".yaml"}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    title: str
    severity: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "remediation": self.remediation,
        }


@dataclass
class MiniFinding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


RULES: List[MiniRule] = [
    MiniRule(
        "GHAM001",
        "pull_request_target Checking Out Untrusted PR Head",
        "CRITICAL",
        "Avoid checking out PR head SHA/ref inside pull_request_target workflows; use pull_request instead.",
    ),
    MiniRule(
        "GHAM002",
        "Excessive permissions: write-all Granted to GITHUB_TOKEN",
        "CRITICAL",
        "Replace `permissions: write-all` with least-privilege `permissions: { contents: read }`.",
    ),
    MiniRule(
        "GHAM003",
        "Third-Party GitHub Action Not Pinned to 40-Char Commit SHA",
        "CRITICAL",
        "Pin every `uses: owner/action@<40-hex-sha>` instead of mutable `@vX` or `@main` tags.",
    ),
    MiniRule(
        "GHAM004",
        "Static Long-Lived Cloud Credentials Used Instead of OIDC",
        "CRITICAL",
        "Replace static AWS/GCP/Azure keys with short-lived GitHub OIDC (`id-token: write`).",
    ),
    MiniRule(
        "GHAM005",
        "Shell Injection via Untrusted ${{ github.event.* }} Expression",
        "CRITICAL",
        "Bind untrusted event expressions to step `env:` variables and quote `\"$VAR\"` in shell commands.",
    ),
    MiniRule(
        "GHAM006",
        "actions/checkout Missing persist-credentials: false",
        "HIGH",
        "Set `persist-credentials: false` under `actions/checkout` `with:` to protect GITHUB_TOKEN.",
    ),
    MiniRule(
        "GHAM007",
        "Release Workflow Missing SLSA Artifact Attestation Step",
        "HIGH",
        "Add SHA-pinned `actions/attest-build-provenance` with `attestations: write` on release jobs.",
    ),
    MiniRule(
        "GHAM008",
        "dependabot.yml Missing github-actions Ecosystem",
        "MEDIUM",
        "Add `package-ecosystem: \"github-actions\"` to `.github/dependabot.yml` to keep SHA pins fresh.",
    ),
]

RULE_MAP = {r.rule_id: r for r in RULES}

UNTRUSTED_EXPRS = (
    r"github\.event\.issue\.title|"
    r"github\.event\.issue\.body|"
    r"github\.event\.pull_request\.title|"
    r"github\.event\.pull_request\.body|"
    r"github\.event\.pull_request\.head\.ref|"
    r"github\.event\.comment\.body|"
    r"github\.event\.head_commit\.message|"
    r"github\.head_ref"
)


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(file_path: str, text: str) -> List[MiniFinding]:
    """对单个 Workflow YAML 或 dependabot.yml 执行 8 条核心 SLSA 规则扫描。"""
    hits: List[Tuple[str, int, str]] = []
    name_low = Path(file_path).name.lower()

    if "dependabot" in name_low:
        if not re.search(r'package-ecosystem\s*:\s*["\']?github-actions["\']?', text):
            hits.append(("GHAM008", 1, "dependabot.yml missing package-ecosystem: github-actions"))
    else:
        # GHAM001
        if re.search(r"(?m)\bpull_request_target\b", text):
            m = re.search(r"github\.event\.pull_request\.head\.(sha|ref)", text)
            if m:
                hits.append(("GHAM001", _line_no(text, m.start()), f"pull_request_target checkout: {m.group(0)}"))

        # GHAM002
        m = re.search(r"(?im)^\s*permissions\s*:\s*write-all\b", text)
        if m:
            hits.append(("GHAM002", _line_no(text, m.start()), m.group(0).strip()))

        # GHAM003
        for m in re.finditer(r"(?m)^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?)@([^\s#]+)", text):
            target, ref = m.group(1), m.group(2).strip()
            if target.startswith("./"):
                continue
            if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                hits.append(("GHAM003", _line_no(text, m.start()), f"Unpinned action: {target}@{ref}"))
                break

        # GHAM004
        m = re.search(r"\b(AWS_SECRET_ACCESS_KEY|aws-secret-access-key|GCP_SA_KEY|AZURE_CREDENTIALS)\b", text)
        if m:
            hits.append(("GHAM004", _line_no(text, m.start()), f"Static cloud secret detected: {m.group(1)}"))

        # GHAM005
        if re.search(r"(?im)^\s*(?:-\s*)?run\s*:", text):
            m = re.search(r"\$\{\{\s*(" + UNTRUSTED_EXPRS + r")\s*\}\}", text)
            if m:
                ls = text.rfind("\n", 0, m.start()) + 1
                le = text.find("\n", m.end())
                line_s = text[ls : (len(text) if le == -1 else le)]
                if not re.match(r"^\s*[A-Z_][A-Z0-9_]*\s*:\s*\$\{\{", line_s):
                    hits.append(("GHAM005", _line_no(text, m.start()), f"Untrusted expression in run: {m.group(0)}"))

        # GHAM006
        co = re.search(r"uses\s*:\s*actions/checkout@", text)
        if co and not re.search(r"persist-credentials\s*:\s*false", text):
            hits.append(("GHAM006", _line_no(text, co.start()), "actions/checkout missing persist-credentials: false"))

        # GHAM007
        is_release = bool(re.search(r"(?i)(release|deploy|publish|upload-release)", text))
        has_attest = bool(re.search(r"(actions/attest-build-provenance|slsa-github-generator)", text))
        if is_release and not has_attest:
            hits.append(("GHAM007", 1, "Release workflow missing actions/attest-build-provenance"))

    findings = [
        MiniFinding(
            rule_id=rid,
            title=RULE_MAP[rid].title,
            severity=RULE_MAP[rid].severity,
            file_path=file_path,
            line=ln,
            evidence=ev,
            remediation=RULE_MAP[rid].remediation,
        )
        for rid, ln, ev in hits
    ]
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.line))
    return findings


def scan_paths(targets: List[str], fail_on: str = "HIGH") -> Dict[str, Any]:
    """扫描文件或目录并汇总报告（含 LS-132 与 LS-130 双轨升级导流）。"""
    files: List[Path] = []
    seen = set()
    for t in targets:
        p = Path(t)
        if not p.exists():
            raise FileNotFoundError(f"Target not found: {t}")
        candidates = [p] if p.is_file() else sorted(f for f in p.rglob("*") if f.is_file())
        for fp in candidates:
            if fp.suffix.lower() not in SUPPORTED_EXTS:
                continue
            r = str(fp.resolve())
            if r not in seen:
                seen.add(r)
                files.append(fp)

    all_findings: List[MiniFinding] = []
    for fp in files:
        all_findings.extend(scan_text(str(fp), fp.read_text(encoding="utf-8", errors="replace")))
    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        counts[f.severity] += 1
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in all_findings)
    score = max(0, 100 - min(100, penalty))
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else "F")))

    thr = SEVERITY_ORDER.get(fail_on.upper(), 3)
    gate = "PASS"
    if thr > 0 and any(SEVERITY_ORDER[f.severity] >= thr for f in all_findings):
        gate = "FAIL"

    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "release_gate": gate,
        "fail_on": fail_on.upper(),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_paths": {
            "pro_single_seat_ls132": {
                "sku": "LS-132",
                "price_usd": 89,
                "summary": UPGRADE_PRO_TEXT,
                "url": WEBSITE,
            },
            "enterprise_500seat_throne_ls130": {
                "sku": "LS-130",
                "price_usd": 999,
                "summary": UPGRADE_EMPIRE_TEXT,
                "url": WEBSITE,
            },
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 76,
        f"  {report['product_name']} ({report['sku']} v{report['version']})",
        "=" * 76,
        f"Files Scanned : {report['files_scanned']} | Rules: {report['rules_evaluated']} (GHAM001-GHAM008)",
        f"SLSA Score    : {report['score']}/100 (Grade {report['grade']}) | Gate: {report['release_gate']} (fail-on={report['fail_on']})",
        "",
    ]
    if not report["findings"]:
        lines.append("PASS: Zero critical GitHub Actions SLSA findings detected in Mini scan.")
    else:
        for f in report["findings"]:
            lines.append(f"[{f['severity']:<8}] {f['rule_id']} — {f['title']}")
            lines.append(f"    Location   : {f['file_path']}:{f['line']}")
            lines.append(f"    Evidence   : {f['evidence']}")
            lines.append(f"    Remediation: {f['remediation']}")
    lines.extend([
        "",
        "-" * 76,
        f"[PRO UPGRADE]    {UPGRADE_PRO_TEXT}",
        f"[500-SEAT VAULT] {UPGRADE_EMPIRE_TEXT}",
        f"Explore both at: {WEBSITE}",
        "-" * 76,
    ])
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# {report['product_name']} ({report['sku']})",
        "",
        f"- **Score**: `{report['score']}/100` (**{report['grade']}**) | **Gate**: **{report['release_gate']}**",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("> ✅ Zero findings detected across GHAM001–GHAM008.")
    else:
        lines.extend(["| Severity | Rule | Location | Evidence | Remediation |", "| :---: | :---: | :--- | :--- | :--- |"])
        for f in report["findings"]:
            lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | {f['evidence']} | {f['remediation']} |")
    lines.extend([
        "",
        "---",
        f"- **Need all 30 SLSA Rules + Provenance JSON + SARIF 2.1.0?** {UPGRADE_PRO_TEXT} -> {WEBSITE}",
        f"- **Equipping a Global Org (500 Seats)?** {UPGRADE_EMPIRE_TEXT} -> {WEBSITE}",
    ])
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="github_slsa_mini.py", description=f"{PRODUCT_NAME} ({SKU})")
    p.add_argument("targets", nargs="*", help="GitHub Actions workflow YAML or dependabot.yml files/directories")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report to output path")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules (GHAM001-GHAM008)")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        if args.format == "json":
            out = json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False) + "\n"
        else:
            out = "\n".join(f"{r.rule_id} [{r.severity:<8}] {r.title}" for r in RULES) + "\n"
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)
        return 0
    if not args.targets:
        parser.error("Provide YAML file(s)/directory or --list-rules.")
    rep = scan_paths(args.targets, fail_on=args.fail_on)
    if args.format == "json":
        rendered = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(rep)
    else:
        rendered = render_text(rep)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if rep["release_gate"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
