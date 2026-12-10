#!/usr/bin/env python3
"""AgentGuard Mini v1.0.0 — Free 15-Rule Local PII & Secret Scanner CLI.

Zero third-party dependencies. Pure Python 3.9+ Standard Library.
100% offline execution.

Upgrade to AgentGuard Pro (LS-10, $79) for:
  - 18 PII & Credential Rules (+ ISO 13616 Mod-97 IBAN, IPv4, Bearer Token & JSON Path scan)
  - Reversible & Irreversible PII Redactor ([REDACTED_EMAIL_01] + local map / SHA-256 hash)
  - 15-Rule Prompt-Injection Firewall (0-100 Risk Score, Base64 & Zero-Width Decoder)
  - Local Ollama Zero-Trust Security Proxy (--dry-run CI mode + Output Leak Scan)
  - Tamper-Evident HMAC/SHA-256 Hash-Chained JSONL Audit Logger
  => https://laabe-studio.pages.dev/

Copyright (c) 2026 QuanTong Master Inc (Laabe Studio).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

__version__ = "1.0.0"
__brand__ = "Laabe Studio (QuanTong Master Inc)"


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    category: str
    severity: str
    description: str
    pattern: re.Pattern[str]
    validator: Optional[Callable[[str], bool]] = None


@dataclass
class MiniFinding:
    rule_id: str
    category: str
    severity: str
    line: int
    column: int
    masked_value: str
    value_sha256: str
    location: str = "<text>"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def luhn_check(raw: str) -> bool:
    """Validate credit card numbers via ISO/IEC 7812 Luhn checksum."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 13 or len(digits) > 19 or len(set(digits)) == 1:
        return False
    valid_prefix = (
        digits.startswith("4")
        or digits[:2] in {"34", "37", "51", "52", "53", "54", "55", "62", "65", "35"}
        or digits.startswith("6011")
        or (len(digits) >= 4 and 2221 <= int(digits[:4]) <= 2720)
    )
    if not valid_prefix:
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def ein_check(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 9:
        return False
    invalid = {0, 7, 8, 9, 17, 18, 19, 28, 29, 49, 69, 70, 78, 79, 89, 96, 97}
    return int(digits[:2]) not in invalid


def phone_check(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 10 or len(digits) > 15:
        return False
    if luhn_check(raw) and len(digits) >= 13:
        return False
    return True


def mask_value(val: str) -> str:
    s = val.strip()
    if len(s) <= 6:
        return "*" * len(s)
    if len(s) <= 12:
        return f"{s[:2]}{'*' * (len(s) - 4)}{s[-2:]}"
    return f"{s[:4]}...******...{s[-4:]}"


MINI_RULES: List[MiniRule] = [
    MiniRule(
        "M01", "CREDIT_CARD", "CRITICAL", "Luhn-verified payment card number",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"), validator=luhn_check,
    ),
    MiniRule(
        "M02", "US_SSN", "CRITICAL", "US Social Security Number",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    MiniRule(
        "M03", "US_EIN", "HIGH", "US Employer Identification Number",
        re.compile(r"\b(?:EIN[\s:#-]*)?(\d{2}-\d{7})\b", re.IGNORECASE), validator=ein_check,
    ),
    MiniRule(
        "M04", "EMAIL", "MEDIUM", "Email address",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    MiniRule(
        "M05", "PHONE", "MEDIUM", "US or international phone number",
        re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{3})[\s.-]\d{3,4}[\s.-]\d{4}(?!\w)"),
        validator=phone_check,
    ),
    MiniRule(
        "M06", "AWS_ACCESS_KEY", "CRITICAL", "AWS IAM Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    MiniRule(
        "M07", "AWS_SECRET_KEY", "CRITICAL", "AWS Secret Access Key assignment",
        re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
    ),
    MiniRule(
        "M08", "STRIPE_KEY", "CRITICAL", "Stripe live/test/webhook secret key",
        re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[0-9A-Za-z]{16,}\b"),
    ),
    MiniRule(
        "M09", "LLM_API_KEY", "CRITICAL", "OpenAI or Anthropic API key",
        re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{24,})\b"),
    ),
    MiniRule(
        "M10", "GITHUB_TOKEN", "CRITICAL", "GitHub Personal/OAuth/Fine-Grained token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    MiniRule(
        "M11", "JWT_TOKEN", "HIGH", "JSON Web Token credential",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    MiniRule(
        "M12", "PRIVATE_KEY_PEM", "CRITICAL", "PEM-encoded Private Key header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    MiniRule(
        "M13", "GCP_API_KEY", "HIGH", "Google Cloud / Firebase API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    MiniRule(
        "M14", "SLACK_TOKEN", "HIGH", "Slack Bot/User/App token",
        re.compile(r"\bxox(?:b|a|p|r|s)-[0-9A-Za-z-]{10,}\b"),
    ),
    MiniRule(
        "M15", "DATABASE_URI", "CRITICAL", "Database connection string with embedded password",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@[^\s\"'<>]+"),
    ),
]

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
_TEXT_EXTS = {
    ".txt", ".md", ".json", ".jsonl", ".csv", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".env", ".py", ".js", ".ts", ".sh", ".sql", ".log",
}


def scan_text(text: str, location: str = "<text>") -> Dict[str, Any]:
    raw_matches: List[Tuple[int, int, MiniRule, str]] = []
    for rule in MINI_RULES:
        for m in rule.pattern.finditer(text):
            val = m.group(0)
            if rule.validator is not None and not rule.validator(val):
                continue
            raw_matches.append((m.start(), m.end(), rule, val))

    raw_matches.sort(key=lambda x: (-_SEV_RANK.get(x[2].severity, 0), -(x[1] - x[0]), x[0]))
    accepted: List[Tuple[int, int, MiniRule, str]] = []
    for start, end, rule, val in raw_matches:
        if not any(not (end <= a0 or start >= a1) for a0, a1, _, _ in accepted):
            accepted.append((start, end, rule, val))
    accepted.sort(key=lambda x: x[0])

    findings: List[MiniFinding] = []
    by_category: Dict[str, int] = {}
    for start, _, rule, val in accepted:
        line = text.count("\n", 0, start) + 1
        last_nl = text.rfind("\n", 0, start)
        col = start + 1 if last_nl == -1 else start - last_nl
        by_category[rule.category] = by_category.get(rule.category, 0) + 1
        findings.append(
            MiniFinding(
                rule_id=rule.rule_id,
                category=rule.category,
                severity=rule.severity,
                line=line,
                column=col,
                masked_value=mask_value(val),
                value_sha256=hashlib.sha256(val.encode("utf-8")).hexdigest()[:16],
                location=location,
            )
        )

    return {
        "engine": "AgentGuard Mini (Free 15-Rule Scanner)",
        "version": __version__,
        "rule_count": len(MINI_RULES),
        "source": location,
        "total_findings": len(findings),
        "summary_by_category": by_category,
        "findings": [f.to_dict() for f in findings],
        "pro_upgrade": "Need redaction, 15-rule Prompt-Injection Firewall, Ollama proxy & HMAC audit logs? https://laabe-studio.pages.dev/",
    }


def scan_directory(dir_path: str | Path) -> Dict[str, Any]:
    root = Path(dir_path)
    all_findings: List[Dict[str, Any]] = []
    by_category: Dict[str, int] = {}
    scanned = 0
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(files):
            fp = Path(current) / fname
            if fp.suffix.lower() not in _TEXT_EXTS and not fname.startswith(".env"):
                continue
            try:
                content = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            rel = str(fp.relative_to(root))
            rep = scan_text(content, location=rel)
            all_findings.extend(rep["findings"])
            for k, v in rep["summary_by_category"].items():
                by_category[k] = by_category.get(k, 0) + v

    return {
        "engine": "AgentGuard Mini (Free 15-Rule Scanner)",
        "version": __version__,
        "rule_count": len(MINI_RULES),
        "source": root.name or ".",
        "files_scanned": scanned,
        "total_findings": len(all_findings),
        "summary_by_category": by_category,
        "findings": all_findings,
        "pro_upgrade": "Need redaction, 15-rule Prompt-Injection Firewall, Ollama proxy & HMAC audit logs? https://laabe-studio.pages.dev/",
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentguard_mini",
        description="AgentGuard Mini v1.0 — Free 15-Rule Local PII & Secret Scanner CLI",
        epilog="Upgrade to AgentGuard Pro (LS-10, $79) at https://laabe-studio.pages.dev/",
    )
    parser.add_argument("--version", action="version", version=f"AgentGuard Mini {__version__}")
    parser.add_argument("--rules", action="store_true", help="List all 15 built-in PII & secret rules")
    parser.add_argument("--text", help="Inline text string to scan")
    parser.add_argument("--file", help="File path to scan")
    parser.add_argument("--dir", help="Directory path to recursively scan")
    parser.add_argument("--fail-on-findings", action="store_true", help="Exit 2 when findings > 0")
    args = parser.parse_args(argv)

    if args.rules:
        print(
            json.dumps(
                {
                    "engine": "AgentGuard Mini",
                    "rule_count": len(MINI_RULES),
                    "rules": [
                        {
                            "rule_id": r.rule_id,
                            "category": r.category,
                            "severity": r.severity,
                            "description": r.description,
                        }
                        for r in MINI_RULES
                    ],
                },
                indent=2,
            )
        )
        return 0

    if args.dir:
        report = scan_directory(args.dir)
    elif args.file:
        fp = Path(args.file)
        report = scan_text(fp.read_text(encoding="utf-8", errors="replace"), location=fp.name)
    elif args.text is not None:
        report = scan_text(args.text)
    elif not sys.stdin.isatty():
        report = scan_text(sys.stdin.read(), location="<stdin>")
    else:
        parser.print_help()
        return 1

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.fail_on_findings and report["total_findings"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
