#!/usr/bin/env python3
"""OTelLogPIIGuard Mini (MIT Open-Source Companion for LS-165 $24).

Zero-dependency Python 3.11+ offline validator:
- 8 core OpenTelemetry logging & PII leak rules (OTLM001-OTLM008)
- W3C traceparent validator + quick email/SSN/JWT/CRLF scrubber
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("OTLM001", "HIGH", "Unstructured print/console.log on error/user event", r"\b(?:print|console\.log)\s*\([^)]*(?:error|user|token|email)", "Emit structured OTel JSON logs."),
    MiniRule("OTLM002", "CRITICAL", "Password or secret logged directly", r"logger\.(?:info|debug|warn|warning|error)\s*\([^)]*(?:password|private_key|client_secret)", "Redact secret fields before emitting logs."),
    MiniRule("OTLM003", "CRITICAL", "Authorization header or bearer token logged", r"logger\.(?:info|debug|warn|warning|error)\s*\([^)]*(?:authorization|bearer|access_token)", "Mask Authorization headers in middleware."),
    MiniRule("OTLM004", "CRITICAL", "User email or SSN logged unredacted", r"logger\.(?:info|debug|warn|warning|error)\s*\([^)]*(?:user_email|ssn|social_security)", "Scrub or HMAC-pseudonymize PII before logging."),
    MiniRule("OTLM005", "CRITICAL", "OTel Collector OTLP exporter uses insecure TLS", r"insecure\s*:\s*true", "Set tls.insecure: false on all OTLP exporters."),
    MiniRule("OTLM006", "HIGH", "OTel Collector allows all keys unredacted", r"allow_all_keys\s*:\s*true", "Set allow_all_keys: false with explicit allowed_keys."),
    MiniRule("OTLM007", "HIGH", "OTel Collector pipeline missing memory_limiter", r"processors\s*:\s*\[\s*batch\s*\]", "Add memory_limiter before batch processor."),
    MiniRule("OTLM008", "HIGH", "PII redaction middleware explicitly disabled", r"enable_pii_redaction\s*[:=]\s*False", "Keep PII redaction mandatory across all environments."),
)

TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def parse_traceparent(header: str) -> dict[str, str] | None:
    m = TRACEPARENT_RE.match(header.strip().lower())
    if not m:
        return None
    ver, tid, sid, flg = m.groups()
    if ver == "ff" or tid == "0" * 32 or sid == "0" * 16:
        return None
    return {"version": ver, "trace_id": tid, "span_id": sid, "trace_flags": flg}


def scrub_log_line(text: str) -> str:
    out = text.replace("\r", "\\r").replace("\n", "\\n")
    out = JWT_RE.sub("[REDACTED_JWT]", out)
    out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = SSN_RE.sub("[REDACTED_SSN]", out)
    return out


def scan_text(text: str, filename: str = "<input>") -> dict[str, Any]:
    findings = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, flags=re.IGNORECASE | re.MULTILINE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "file": filename, "line": line_no, "remediation": r.remediation})
    score = max(0, 100 - sum(15 if f["severity"] == "CRITICAL" else 10 for f in findings))
    return {"tool": "OTelLogPIIGuard Mini", "rules_total": len(RULES), "findings_count": len(findings), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="otel-log-pii-mini", description="OTelLogPIIGuard Mini (MIT)")
    p.add_argument("target", nargs="?", help="File to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scrub", help="Scrub a sample log string")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.scrub is not None:
        print(json.dumps({"scrubbed": scrub_log_line(args.scrub)}, indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    path = Path(args.target)
    rep = scan_text(path.read_text(encoding="utf-8", errors="ignore"), path.name)
    print(json.dumps(rep, indent=2))
    return 1 if rep["findings_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
