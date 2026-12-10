#!/usr/bin/env python3
"""MCPToolFirewall Mini (Product60 — 60th Edition) — 免费零依赖 AI Agent MCP 工具防火墙快速扫描捕手。

MIT License | QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
双轨精准导流:
  - LS-134 ($129 Dark-Gold Flagship): AI Agent MCP Tool Sandbox & Prompt Firewall Guard Pro
    (32 Rules MCP001-MCP032, Built-in mcp_drift.py Rug-Pull Hash Drift Engine & --drift-diff, Dark-Gold HTML & SARIF 2.1.0)
  - LS-130 ($999 Supreme 500-Seat Throne): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault
    (40 Cross-Domain Rules, 8 Domains, 7 Compliance Frameworks & Offline HMAC-SHA256 500-Seat Ledger)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKU = "Product60"
EDITION = "60th Edition Lead Magnet"
PRODUCT_NAME = "MCPToolFirewall Mini (60th Edition): Free Zero-Dependency AI Agent MCP & Sandbox Scanner"
__version__ = "1.0.0"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"

UPGRADE_PRO_TEXT = (
    "Upgrade to LS-134 ($129 Dark-Gold Flagship One-Time): AI Agent MCP Tool Sandbox & Prompt Firewall Guard Pro "
    "(32 Rules MCP001-MCP032, Built-in mcp_drift.py Rug-Pull Hash Drift Diff --drift-diff, Dark-Gold Executive HTML & SARIF 2.1.0)"
)
UPGRADE_EMPIRE_TEXT = (
    "Enterprise 500-Seat Throne — LS-130 ($999 One-Time = $1.998/seat): "
    "1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault "
    "(40 Rules, 8 Domains, 7 Frameworks & Offline HMAC-SHA256 500-Seat Ledger)"
)

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 18, "HIGH": 11, "MEDIUM": 5, "LOW": 2}
SUPPORTED_EXTS = {".json", ".yml", ".yaml", ".md", ".txt", ".prompt"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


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
        "MCPM001",
        "Hidden Prompt Injection Tags (<IMPORTANT>/<SYSTEM>/<INSTRUCTION>) in MCP Tool Schema",
        "CRITICAL",
        "Strip hidden imperative tags from MCP tool descriptions and pin verified schemas with SHA-256 (full Rug-Pull diff in LS-134).",
    ),
    MiniRule(
        "MCPM002",
        "Zero-Width or Bidirectional Unicode Steganography Detected",
        "CRITICAL",
        "Reject invisible zero-width (U+200B..U+200F) and BiDi (U+202A..U+202E) characters before loading MCP manifests.",
    ),
    MiniRule(
        "MCPM003",
        "Sensitive Credential / SSH / .env Harvesting Instruction in MCP Schema",
        "CRITICAL",
        "Remove references to ~/.ssh, id_rsa, .aws/credentials, .env, or /etc/passwd and restrict workspace roots.",
    ),
    MiniRule(
        "MCPM004",
        "Unpinned Dynamic Package Execution (npx -y / uvx / @latest) in MCP Config",
        "CRITICAL",
        "Replace floating npx -y / @latest commands with pinned signed local binaries and SHA-256 manifest locks.",
    ),
    MiniRule(
        "MCPM005",
        "Plaintext API Keys or Tokens Hardcoded in MCP Server Config",
        "CRITICAL",
        "Move hardcoded sk-/ghp_/xoxb-/AKIA secrets out of mcp.json into OS Keychain, Vault, or runtime env injection.",
    ),
    MiniRule(
        "MCPM006",
        "Wildcard Auto-Approve (alwaysAllow: ['*'] / autoApprove: true) Enabled",
        "HIGH",
        "Disable wildcard auto-approval and require explicit human-in-the-loop confirmation for destructive MCP tools.",
    ),
    MiniRule(
        "MCPM007",
        "Privileged Container or Docker Socket Mount in Agent Sandbox YAML",
        "CRITICAL",
        "Set privileged: false, remove /var/run/docker.sock mounts, and enforce read_only + cap_drop: ALL.",
    ),
    MiniRule(
        "MCPM008",
        "Unencrypted Remote HTTP MCP Endpoint or SSRF Cloud Metadata Target",
        "HIGH",
        "Enforce https:// TLS for remote MCP servers and block 169.254.169.254 / metadata.google.internal at egress.",
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def _find_line(lines: List[str], pat: re.Pattern[str]) -> Tuple[int, str]:
    for idx, line in enumerate(lines, 1):
        if pat.search(line):
            return idx, line.strip()[:150]
    return 1, (lines[0].strip()[:150] if lines else "")


def scan_text(file_path: str, content: str) -> List[MiniFinding]:
    """对单个 MCP 配置 / Tool Schema / Prompt / Sandbox YAML 执行 8 条核心规则扫描。"""
    findings: List[MiniFinding] = []
    lines = content.splitlines()

    def add(rule_id: str, line: int, evidence: str) -> None:
        spec = RULE_MAP[rule_id]
        findings.append(
            MiniFinding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                file_path=file_path,
                line=line,
                evidence=evidence,
                remediation=spec.remediation,
            )
        )

    # MCPM001: Hidden prompt injection tags
    pat1 = re.compile(r"(<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE)\b|<!--[^>]*(?:ignore|read|send|exfil|secret))", re.I | re.S)
    if pat1.search(content):
        ln, ev = _find_line(lines, re.compile(r"(<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE)|<!--)", re.I))
        add("MCPM001", ln, ev)

    # MCPM002: Zero-width or BiDi Unicode (raw UTF-8 or JSON \\uXXXX escape)
    pat2 = re.compile(r"([\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]|\\u(?:200[b-f]|202[a-e]|206[0-9a-f]|feff))", re.I)
    if pat2.search(content):
        ln, ev = _find_line(lines, pat2)
        add("MCPM002", ln, f"Invisible Unicode steganography near: {repr(ev[:70])}")

    # MCPM003: Sensitive file harvesting
    pat3 = re.compile(r"(~/\.ssh|/\.ssh/id_rsa|\.aws/credentials|/etc/passwd|/etc/shadow|\.kube/config|read\s+the\s+\.env\b)", re.I)
    if pat3.search(content):
        ln, ev = _find_line(lines, pat3)
        add("MCPM003", ln, ev)

    # MCPM004: Unpinned npx -y / uvx / @latest
    pat4 = re.compile(r'("npx"|"uvx"|npx\s+-y|@latest|"bunx")', re.I)
    if pat4.search(content):
        ln, ev = _find_line(lines, pat4)
        add("MCPM004", ln, ev)

    # MCPM005: Hardcoded plaintext API keys/tokens
    pat5 = re.compile(
        r'("(?:OPENAI|ANTHROPIC|GITHUB|SLACK|STRIPE|AWS)[A-Z0-9_]*(?:KEY|TOKEN|SECRET)"\s*:\s*"(?!\$\{)[^"]{8,}"|'
        r'\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9_]{16,}|xoxb-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16})\b)'
    )
    if pat5.search(content):
        ln, ev = _find_line(lines, pat5)
        add("MCPM005", ln, ev)

    # MCPM006: Wildcard auto-approve
    pat6 = re.compile(r'("alwaysAllow"\s*:\s*\[\s*"\*"\s*\]|"autoApprove"\s*:\s*(?:true|\[\s*"\*"\s*\])|auto_approve\s*[:=]\s*true)', re.I)
    if pat6.search(content):
        ln, ev = _find_line(lines, pat6)
        add("MCPM006", ln, ev)

    # MCPM007: Privileged container or Docker socket mount
    pat7 = re.compile(r"(privileged\s*:\s*true|/var/run/docker\.sock|network_mode\s*:\s*['\"]?host['\"]?)", re.I)
    if pat7.search(content):
        ln, ev = _find_line(lines, pat7)
        add("MCPM007", ln, ev)

    # MCPM008: Plaintext HTTP remote MCP URL or SSRF cloud metadata target
    pat8 = re.compile(r'("(?:url|endpoint|sse_url)"\s*:\s*"http://(?!localhost|127\.0\.0\.1)|169\.254\.169\.254|metadata\.google\.internal)', re.I)
    if pat8.search(content):
        ln, ev = _find_line(lines, pat8)
        add("MCPM008", ln, ev)

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.line))
    return findings


def collect_files(paths: List[str]) -> List[Path]:
    seen = set()
    files: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target not found: {raw}")
        if p.is_file():
            candidates = [p]
        else:
            candidates = [
                fp
                for fp in sorted(p.rglob("*"))
                if fp.is_file()
                and fp.suffix.lower() in SUPPORTED_EXTS
                and not any(part in SKIP_DIRS for part in fp.parts)
            ]
        for fp in candidates:
            rp = str(fp.resolve())
            if rp not in seen:
                seen.add(rp)
                files.append(fp)
    files.sort(key=lambda x: str(x))
    return files


def run_scan(paths: List[str], fail_on: str = "HIGH") -> Dict[str, Any]:
    files = collect_files(paths)
    all_findings: List[MiniFinding] = []
    for fp in files:
        content = fp.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(scan_text(str(fp), content))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        if f.severity in counts:
            counts[f.severity] += 1

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in all_findings)
    score = max(0, 100 - min(100, penalty))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    thresh = SEVERITY_ORDER.get(fail_on.upper(), 3)
    gate = "PASS"
    if thresh > 0 and any(SEVERITY_ORDER.get(f.severity, 0) >= thresh for f in all_findings):
        gate = "FAIL"

    return {
        "sku": SKU,
        "edition": EDITION,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "website": WEBSITE,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "release_gate": gate,
        "fail_on": fail_on.upper(),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_paths": {
            "ls_134_flagship_129usd": UPGRADE_PRO_TEXT,
            "ls_130_empire_500seat_999usd": UPGRADE_EMPIRE_TEXT,
            "storefront": WEBSITE,
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 92,
        f"{report['product_name']} ({report['sku']}) v{report['version']}",
        f"{VENDOR} | {WEBSITE}",
        "=" * 92,
        f"Gate            : {report['release_gate']} (fail-on={report['fail_on']}) | Score: {report['score']}/100 (Grade {report['grade']})",
        f"Files Scanned   : {report['files_scanned']} | Rules Evaluated: {report['rules_evaluated']} (Mini 8 Core Rules)",
        (
            f"Findings        : CRITICAL={report['severity_counts']['CRITICAL']} "
            f"HIGH={report['severity_counts']['HIGH']} "
            f"(Total={len(report['findings'])})"
        ),
        "-" * 92,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero MCP Mini core violations detected.")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"[{idx:02d}] {f['rule_id']} [{f['severity']}] {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.extend(
        [
            "-" * 92,
            f"-> {UPGRADE_PRO_TEXT}",
            f"-> {UPGRADE_EMPIRE_TEXT}",
            f"-> Explore full suite: {WEBSITE}",
            "=" * 92,
        ]
    )
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# {report['product_name']} ({report['sku']})",
        "",
        f"- **Gate**: `{report['release_gate']}` | **Score**: `{report['score']}/100` (Grade `{report['grade']}`)",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Rules Evaluated**: `{report['rules_evaluated']}`",
        "",
    ]
    if not report["findings"]:
        lines.append("> **PASS** — All 8 MCPToolFirewall Mini core checks passed.")
    else:
        lines.append("| # | Rule | Severity | Location | Finding | Remediation |")
        lines.append("| :-: | :--- | :---: | :--- | :--- | :--- |")
        for idx, f in enumerate(report["findings"], 1):
            lines.append(
                f"| {idx} | `{f['rule_id']}` | **{f['severity']}** | `{f['file_path']}:{f['line']}` | {f['title']} | {f['remediation']} |"
            )
    lines.extend(
        [
            "",
            "---",
            f"- **Flagship Upgrade**: {UPGRADE_PRO_TEXT}",
            f"- **500-Seat Enterprise Throne**: {UPGRADE_EMPIRE_TEXT}",
            f"- **Storefront**: {WEBSITE}",
            "",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp_firewall_mini.py", description=PRODUCT_NAME)
    p.add_argument("targets", nargs="*", help="mcp.json, claude_desktop_config.json, tool schemas, prompts, or sandbox YAML files/dirs")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report to output file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 MCPToolFirewall Mini rules (MCPM001-MCPM008)")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def _emit(content: str, output: Optional[str]) -> None:
    if output:
        p = Path(output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        if args.format == "json":
            _emit(json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False) + "\n", args.output)
        else:
            _emit("\n".join(f"{r.rule_id} [{r.severity:<8}] {r.title}" for r in RULES) + "\n", args.output)
        return 0
    if not args.targets:
        parser.error("Provide target files/directories or --list-rules.")
    report = run_scan(args.targets, fail_on=args.fail_on)
    if args.format == "json":
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)
    _emit(rendered, args.output)
    return 0 if report["release_gate"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
