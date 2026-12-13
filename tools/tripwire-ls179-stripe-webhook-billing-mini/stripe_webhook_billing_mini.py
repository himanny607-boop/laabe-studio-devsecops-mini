#!/usr/bin/env python3
"""StripeWebhookBilling Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

# (rule_id, severity, title, remediation, regex)
RULES = [
    ('SBIM001', 'CRITICAL', 'Stripe webhook signature verification skipped', 'Always verify Stripe-Signature HMAC-SHA256 before parsing events.', 'skip_signature_verify\\s*[:=]\\s*(?:True|true)|verify_signature\\s*[:=]\\s*(?:False|false)'),
    ('SBIM002', 'CRITICAL', 'Non-constant-time webhook signature comparison (==)', 'Use hmac.compare_digest to prevent timing side-channels.', '(?:expected_sig|computed_sig)\\s*==\\s*(?:provided_sig|header_sig)'),
    ('SBIM003', 'HIGH', 'Webhook replay tolerance window disabled (0s)', 'Enforce replay tolerance <= 300 seconds on t= timestamp.', 'tolerance_seconds\\s*[:=]\\s*0\\b'),
    ('SBIM004', 'CRITICAL', 'Event idempotency ledger disabled', 'Deduplicate Stripe event.id atomically inside SQLite BEGIN IMMEDIATE.', 'idempotency_enabled\\s*[:=]\\s*(?:False|false)'),
    ('SBIM005', 'HIGH', 'Floating-point currency arithmetic used in metering', 'Compute billing totals strictly in integer smallest currency units (cents).', 'use_float_currency\\s*[:=]\\s*(?:True|true)'),
    ('SBIM006', 'HIGH', 'Stripe meter event missing idempotency key', 'Attach deterministic tenant:metric:window Idempotency-Key.', 'meter_idempotency_key\\s*[:=]\\s*(?:None|null|\'\'|\\"\\")'),
    ('SBIM007', 'HIGH', 'invoice.payment_failed dunning handler disabled', 'Handle invoice.payment_failed to trigger automated churn recovery.', 'handle_payment_failed\\s*[:=]\\s*(?:False|false)'),
    ('SBIM008', 'MEDIUM', 'Zero grace period causes instant lockout on first failed card', 'Configure grace_period_days (3-7 days) with soft read-only degradation.', 'grace_period_days\\s*[:=]\\s*0\\b')
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict]:
    findings: List[Dict] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line = None
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is None and rx.search(text):
            hit_line = 1
        if hit_line is not None:
            findings.append(
                {
                    "rule_id": rid,
                    "severity": sev,
                    "title": title,
                    "file": filename,
                    "line": hit_line,
                    "remediation": rem,
                }
            )
    return findings


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".yml", ".yaml"))
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "StripeWebhookBilling Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


import hashlib, hmac, time

def verify_stripe_sig_mini(raw_body: bytes, header: str, secret: str, now_ts: int, tolerance: int = 300) -> bool:
    if not raw_body or not header or not secret:
        return False
    ts_val, sigs = 0, []
    for part in header.split(","):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k == "t" and v.isdigit():
                ts_val = int(v)
            elif k == "v1":
                sigs.append(v)
    if ts_val <= 0 or not sigs or abs(now_ts - ts_val) > tolerance:
        return False
    exp = hmac.new(secret.encode("utf-8"), f"{ts_val}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(exp, s) for s in sigs)



def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="StripeWebhookBilling Mini")
    ap.add_argument("target", nargs="?", help="File or directory to validate")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]} for r in RULES], indent=2))
        return 0
    if not args.target:
        ap.error("Provide a target path or --list-rules.")
    rep = audit_target(Path(args.target))
    print(json.dumps(rep, indent=2))
    if args.fail_on != "NONE":
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        th = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= th for f in rep["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
