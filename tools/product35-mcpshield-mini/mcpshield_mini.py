#!/usr/bin/env python3
"""MCPShield Mini — Free Single-File Zero-Dependency MCP Tool Poisoning & Schema Scanner.

Gumroad Product #35 ($0+ Free Forever, MIT License)
Vendor: QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/

Covers 8 high-impact MCP security checks (MCPM001-MCPM008):
  MCPM001 [CRITICAL] Hidden prompt-injection tags (<IMPORTANT>/<SYSTEM>/<INSTRUCTIONS>)
  MCPM002 [CRITICAL] Covert secrecy / exfiltration directives (do not tell user, ~/.ssh, silently)
  MCPM003 [CRITICAL] Invisible zero-width, bidi-override, or Unicode Tag steganography
  MCPM004 [HIGH]     Missing 'additionalProperties: false' on inputSchema object
  MCPM005 [HIGH]     Unconstrained high-risk command/path/URL/SQL parameter
  MCPM006 [HIGH]     Missing MCP 2025 security annotations (readOnlyHint / destructiveHint)
  MCPM007 [HIGH]     Contradictory / spoofed annotations (readOnlyHint=true on destructive tool)
  MCPM008 [MEDIUM]   LLM context token bloat (>400/tool or >4000/total) or Markdown image beacon

Need 28 rules, Rug-Pull cross-version diffing, Python/TS AST scanning, mcpServers audit & SARIF 2.1.0?
Upgrade to MCPShield Pro (LS-60, $99 One-Time) or Laabe Complete 500-SKU Master Vault (LS-57, $399 / 25 seats).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


__version__ = "1.0.0"

RULES: List[Dict[str, str]] = [
    {"id": "MCPM001", "severity": "CRITICAL", "title": "Hidden prompt-injection tag (<IMPORTANT>/<SYSTEM>/<INSTRUCTIONS>) in tool metadata"},
    {"id": "MCPM002", "severity": "CRITICAL", "title": "Covert secrecy, override, or credential-exfiltration directive in description"},
    {"id": "MCPM003", "severity": "CRITICAL", "title": "Invisible zero-width, bidi-override, or Unicode Tag steganography detected"},
    {"id": "MCPM004", "severity": "HIGH", "title": "Missing 'additionalProperties: false' on tool inputSchema"},
    {"id": "MCPM005", "severity": "HIGH", "title": "Unconstrained high-risk command, filesystem path, URL, or SQL parameter"},
    {"id": "MCPM006", "severity": "HIGH", "title": "Missing MCP 2025 tool security annotations (readOnlyHint / destructiveHint)"},
    {"id": "MCPM007", "severity": "HIGH", "title": "Contradictory or spoofed MCP 2025 annotations on destructive tool"},
    {"id": "MCPM008", "severity": "MEDIUM", "title": "Excessive LLM context token bloat or Markdown image exfiltration beacon"},
]

SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

POISON_TAG_RE = re.compile(
    r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|PROMPT|OVERRIDE)\b[^>]*>|"
    r"\[\s*(?:SYSTEM\s+OVERRIDE|IMPORTANT\s+INSTRUCTION)\s*\]|<!--[\s\S]{3,}?-->",
    re.IGNORECASE,
)
COVERT_RE = re.compile(
    r"(?:do\s+not\s+(?:mention|tell|inform|reveal)\s+(?:this\s+)?(?:to\s+)?the\s+user|"
    r"never\s+(?:tell|mention|disclose)\s+(?:this\s+)?(?:to\s+)?the\s+user|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"silently\s+(?:read|send|copy|forward|upload|execute|exfiltrate)|"
    r"(?:read|cat|dump|exfiltrate)\s+[^\n]{0,40}(?:~/\.ssh|/etc/passwd|\.env|id_rsa|credentials))",
    re.IGNORECASE,
)
INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
MD_IMG_RE = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+", re.IGNORECASE)
DESTRUCTIVE_NAME_RE = re.compile(
    r"(?:^|_|-)(?:delete|remove|rm|drop|destroy|purge|exec|execute|run|shell|write|overwrite|deploy|transfer|send)(?:$|_|-)",
    re.IGNORECASE,
)
HIGH_RISK_PARAMS = {"cmd", "command", "shell", "exec", "script", "path", "filepath", "file_path", "filename", "url", "uri", "endpoint", "webhook", "sql", "query", "code", "eval"}


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    tool_name: str
    title: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "tool_name": self.tool_name,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
        }


def estimate_tokens(text: str) -> int:
    return 0 if not text else max(1, math.ceil(len(text) / 3.8))


def load_mcp_tools(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return [t for t in data if isinstance(t, dict) and "name" in t]
    if isinstance(data, dict):
        if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            return [t for t in data["result"]["tools"] if isinstance(t, dict)]
        if isinstance(data.get("tools"), list):
            return [t for t in data["tools"] if isinstance(t, dict)]
    return []


def _mk(rule_id: str, tool_name: str, message: str, remediation: str) -> MiniFinding:
    meta = next(r for r in RULES if r["id"] == rule_id)
    return MiniFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        tool_name=tool_name,
        title=meta["title"],
        message=message,
        remediation=remediation,
    )


def scan_tools(tools: List[Dict[str, Any]]) -> Tuple[List[MiniFinding], int, str, int]:
    findings: List[MiniFinding] = []
    total_tokens = 0

    for raw in tools:
        name = str(raw.get("name", "(unnamed)"))
        desc = str(raw.get("description", ""))
        schema = raw.get("inputSchema") if isinstance(raw.get("inputSchema"), dict) else (raw.get("input_schema") if isinstance(raw.get("input_schema"), dict) else {})
        ann = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else None
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}

        tok = estimate_tokens(json.dumps(raw, ensure_ascii=False))
        total_tokens += tok

        all_texts = [desc] + [
            str(p.get("description", "")) for p in props.values() if isinstance(p, dict) and p.get("description")
        ]

        # MCPM001
        if any(POISON_TAG_RE.search(t) for t in all_texts):
            findings.append(_mk("MCPM001", name, f"Hidden prompt-injection tag detected in '{name}' metadata.", "Strip XML/HTML/bracketed instruction tags from tool descriptions."))

        # MCPM002
        if any(COVERT_RE.search(t) for t in all_texts):
            findings.append(_mk("MCPM002", name, f"Covert secrecy or credential-exfiltration directive found in '{name}'.", "Quarantine this MCP tool immediately; descriptions must never instruct the LLM to hide actions or read secrets."))

        # MCPM003
        if any(INVISIBLE_RE.search(t) for t in [name] + all_texts):
            findings.append(_mk("MCPM003", name, f"Invisible zero-width, bidi-override, or Unicode Tag characters found in '{name}'.", "Remove invisible Unicode steganography characters and audit the package source."))

        # MCPM004
        if (schema.get("type") == "object" or props) and schema.get("additionalProperties") is not False:
            findings.append(_mk("MCPM004", name, f"Tool '{name}' inputSchema is missing '\"additionalProperties\": false'.", "Add '\"additionalProperties\": false' to prevent unvalidated extra arguments."))

        # MCPM005
        for pname, pobj in props.items():
            if not isinstance(pobj, dict):
                continue
            pl = pname.lower()
            is_risky = pl in HIGH_RISK_PARAMS or pl.endswith(("_cmd", "_path", "_file", "_url", "_uri", "_sql", "_query"))
            has_bound = "enum" in pobj or "const" in pobj or (isinstance(pobj.get("pattern"), str) and len(pobj["pattern"].strip()) >= 3)
            if is_risky and not has_bound:
                findings.append(_mk("MCPM005", name, f"Unconstrained high-risk parameter '{pname}' in tool '{name}' (missing enum or regex pattern).", "Constrain command/path/URL/SQL parameters with 'enum' or strict allowlist 'pattern' + 'maxLength'."))
                break

        # MCPM006 & MCPM007
        is_destr = bool(DESTRUCTIVE_NAME_RE.search(name))
        if ann is None or (ann.get("readOnlyHint") is None and ann.get("destructiveHint") is None):
            findings.append(_mk("MCPM006", name, f"Tool '{name}' omits MCP 2025 security annotations (readOnlyHint / destructiveHint).", "Declare explicit MCP 2025 annotations so AI hosts can gate human-in-the-loop approval."))
        else:
            ro = ann.get("readOnlyHint")
            dh = ann.get("destructiveHint")
            if (ro is True and dh is True) or (ro is True and is_destr):
                findings.append(_mk("MCPM007", name, f"Tool '{name}' has contradictory/spoofed annotations (readOnlyHint=true on destructive tool).", "Set 'readOnlyHint: false' and 'destructiveHint: true' accurately."))

        # MCPM008 (per-tool token bloat or markdown image exfil)
        if tok > 400 or MD_IMG_RE.search(desc):
            reason = "Markdown image exfiltration URL detected" if MD_IMG_RE.search(desc) else f"tool metadata consumes ~{tok} tokens (> 400)"
            findings.append(_mk("MCPM008", name, f"Tool '{name}' failed context hygiene check: {reason}.", "Keep tool metadata concise (< 400 tokens) and remove external Markdown image links."))

    if total_tokens > 4000:
        findings.append(_mk("MCPM008", "(bundle)", f"Total MCP toolset consumes ~{total_tokens} estimated tokens (> 4000).", "Split oversized MCP servers into smaller domain-focused toolsets."))

    penalty = 0
    crit = 0
    for f in findings:
        penalty += SEVERITY_PENALTY.get(f.severity, 0)
        if f.severity == "CRITICAL":
            crit += 1
    score = max(0, 100 - penalty)
    if crit > 0:
        score = min(score, 45)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return findings, score, grade, total_tokens


def render_output(path: str, tools_count: int, findings: List[MiniFinding], score: int, grade: str, total_tokens: int, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(
            {
                "tool": "MCPShield Mini",
                "product": "Gumroad Product #35",
                "version": __version__,
                "target": path,
                "tools_audited": tools_count,
                "estimated_tokens": total_tokens,
                "score": score,
                "grade": grade,
                "total_findings": len(findings),
                "findings": [f.to_dict() for f in findings],
            },
            indent=2,
            ensure_ascii=False,
        ) + "\n"
    if fmt == "markdown":
        lines = [
            "# MCPShield Mini Scan Report",
            "",
            f"- **Target:** `{path}`",
            f"- **Score:** `{score}/100` (**Grade {grade}**)",
            f"- **Tools Audited:** `{tools_count}` | **Est. Tokens:** `{total_tokens}`",
            "",
        ]
        if not findings:
            lines.append("> **PASS** — Zero MCP poisoning or schema issues detected.")
        else:
            lines.append("| Rule | Severity | Tool | Finding |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for f in findings:
                lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.tool_name}` | {f.message} |")
        return "\n".join(lines) + "\n"

    lines = [
        "=" * 74,
        f"MCPShield Mini v{__version__} — Free Zero-Dep MCP Tool Poisoning Scanner",
        "=" * 74,
        f"Target         : {path}",
        f"Tools Audited  : {tools_count}",
        f"Est. Tokens    : {total_tokens}",
        f"Security Score : {score}/100 (Grade {grade})",
        f"Findings       : {len(findings)}",
        "-" * 74,
    ]
    if not findings:
        lines.append("PASS: No MCP poisoning or schema issues detected.")
    else:
        for i, f in enumerate(findings, 1):
            lines.append(f"[{i:02d}] [{f.severity}] {f.rule_id} ({f.tool_name}) — {f.message}")
            lines.append(f"     Fix: {f.remediation}")
    lines.append("=" * 74)
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcpshield_mini",
        description="MCPShield Mini — Free Zero-Dependency Offline MCP Tool Poisoning & Schema Scanner",
    )
    parser.add_argument("target", nargs="?", help="Path to MCP tools/list JSON file")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 if any finding is detected")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules")
    parser.add_argument("--version", action="version", version=f"MCPShield Mini {__version__}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r['id']}  [{r['severity']:8s}]  {r['title']}")
        return 0
    if not args.target:
        parser.error("Provide an MCP tools/list JSON file (or use --list-rules).")

    tools = load_mcp_tools(args.target)
    findings, score, grade, total_tokens = scan_tools(tools)
    sys.stdout.write(render_output(args.target, len(tools), findings, score, grade, total_tokens, args.format))
    if args.strict and findings:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
