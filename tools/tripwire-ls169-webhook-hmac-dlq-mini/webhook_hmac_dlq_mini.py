#!/usr/bin/env python3
"""WebhookHMACDLQ Mini — MIT Open-Source Companion for LS-169 ($19).

8 core Webhook security rules (WHKM001-WHKM008) + constant-time HMAC-SHA256 verifier.
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    fix: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("WHKM001", "CRITICAL", "Non-constant-time signature comparison (== / ===)",
             r"(?:signature|sig|computed_sig|expected_sig)\s*(?:===?|!==?)\s*(?:expected|computed|header|signature|sig)",
             "Use hmac.compare_digest() or crypto.timingSafeEqual()."),
    MiniRule("WHKM002", "CRITICAL", "Weak MD5/SHA1 hash used for webhook HMAC",
             r"(?:hashlib\.(?:md5|sha1)|createHmac\s*\(\s*['\"](?:md5|sha1)['\"])",
             "Use HMAC-SHA256 exclusively."),
    MiniRule("WHKM003", "CRITICAL", "Webhook signature verification bypassed",
             r"(?:verify_signature\s*=\s*False|skipWebhookVerify\s*:\s*true|DISABLE_WEBHOOK_VERIFY\s*=\s*true)",
             "Enforce signature verification and fail closed with HTTP 401."),
    MiniRule("WHKM004", "CRITICAL", "Re-serialized JSON signed instead of raw body bytes",
             r"(?:hmac\.new|createHmac)[^\n]{0,100}(?:json\.dumps\s*\(|JSON\.stringify\s*\()",
             "Compute HMAC directly over exact raw request bytes."),
    MiniRule("WHKM005", "CRITICAL", "Replay tolerance window disabled or > 600s",
             r"(?:tolerance_seconds|timestampTolerance)\s*[:=]\s*(?:0|None|null|[6-9]\d{2,}|[1-9]\d{3,})\b",
             "Enforce replay window <= 300 seconds."),
    MiniRule("WHKM006", "HIGH", "In-process set/dict used for webhook deduplication",
             r"(?:PROCESSED_EVENTS|handledWebhooks)\s*=\s*(?:set\(\)|new\s+Set\(\))",
             "Use a durable shared store (SQL UNIQUE table or Redis SET NX EX)."),
    MiniRule("WHKM007", "HIGH", "Unbounded retries or DLQ disabled",
             r"(?:max_retries\s*[:=]\s*(?:-1|Infinity|None|[3-9]\d)|dlq_enabled\s*[:=]\s*(?:False|false))",
             "Cap retries with exponential backoff + jitter and route failures to a DLQ."),
    MiniRule("WHKM008", "HIGH", "Webhook secret or signature printed to logs",
             r"(?:logger\.\w+|print|console\.log)\s*\([^\n]*(?:webhook_secret|expected_sig|X-Webhook-Signature)",
             "Redact secrets and signatures; log only event_id and status."),
)


def scan_text(text: str, filename: str = "input.py") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                findings.append({
                    "rule_id": r.rule_id, "severity": r.severity, "title": r.title,
                    "file": filename, "line": line_no, "fix": r.fix,
                })
    return findings


def verify_hmac_sha256(payload: bytes, secret: str, timestamp: int, sig_hex: str, *, now: int | None = None, tolerance: int = 300) -> dict[str, Any]:
    cur = int(time.time()) if now is None else int(now)
    skew = abs(cur - int(timestamp))
    if skew > tolerance:
        return {"valid": False, "reason": "replay_window_exceeded", "skew": skew}
    expected = hmac.new(secret.encode("utf-8"), f"{int(timestamp)}.".encode("utf-8") + payload, hashlib.sha256).hexdigest()
    clean = sig_hex.strip().lower().removeprefix("v1=").removeprefix("sha256=")
    ok = hmac.compare_digest(expected, clean)
    return {"valid": ok, "reason": "ok" if ok else "signature_mismatch", "skew": skew}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="WebhookHMACDLQ Mini (LS-169 MIT Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=Path, default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        if not args.scan.exists():
            return 2
        findings = scan_text(args.scan.read_text(encoding="utf-8", errors="ignore"), args.scan.name)
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
        return 1 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
