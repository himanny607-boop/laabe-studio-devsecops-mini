#!/usr/bin/env python3
"""StripeDunning Mini — MIT Open-Source Companion for LS-161 ($19).

Zero-dependency offline validator checking 8 core Stripe webhook & dunning rules
(SDNM001-SDNM008) + involuntary churn MRR rescue estimator.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


RULES: Tuple[MiniRule, ...] = (
    MiniRule("SDNM001", "critical", "Stripe webhook signature check skipped",
             "Verify raw body with Stripe-Signature HMAC-SHA256 before JSON parsing."),
    MiniRule("SDNM002", "high", "Timing-unsafe signature equality comparison",
             "Use hmac.compare_digest() instead of '==' for HMAC digests."),
    MiniRule("SDNM003", "high", "Missing replay timestamp tolerance window",
             "Enforce tolerance_seconds <= 300 on Stripe-Signature t= timestamp."),
    MiniRule("SDNM004", "high", "Missing event.id idempotency deduplication",
             "Persist event.id in a UNIQUE ledger table inside the transaction."),
    MiniRule("SDNM005", "high", "Immediate access lock without grace period",
             "Offer a 7-14 day soft grace period before revoking paid access."),
    MiniRule("SDNM006", "medium", "Hard decline codes blindly retried",
             "Stop automated retries on stolen/lost/fraudulent declines immediately."),
    MiniRule("SDNM007", "high", "Floating-point invoice amount arithmetic",
             "Keep all Stripe invoice amounts in integer cents."),
    MiniRule("SDNM008", "high", "Synchronous SMTP/HTTP email call inside webhook",
             "Enqueue recovery email asynchronously and return HTTP 200 fast."),
)

RULE_MAP = {r.rule_id: r for r in RULES}

PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("SDNM001", re.compile(r"(?:\"?skip_signature_verification\"?\s*[:=]\s*true|\"?verify_signature\"?\s*[:=]\s*false)", re.I)),
    ("SDNM002", re.compile(r"(?:expected_sig\s*==\s*|computed_sig\s*==\s*)", re.I)),
    ("SDNM003", re.compile(r"\"?tolerance_seconds\"?\s*[:=]\s*(?:0|null|[7-9]\d{2}|\d{4,})\b", re.I)),
    ("SDNM004", re.compile(r"\"?idempotency_enabled\"?\s*[:=]\s*false", re.I)),
    ("SDNM005", re.compile(r"\"?grace_period_days\"?\s*[:=]\s*0\b", re.I)),
    ("SDNM006", re.compile(r"\"?retry_hard_declines\"?\s*[:=]\s*true", re.I)),
    ("SDNM007", re.compile(r"float\s*\([^)]*(?:amount_due|amount_paid)", re.I)),
    ("SDNM008", re.compile(r"(?:smtplib\.SMTP\(|\"?sync_send_email_in_webhook\"?\s*[:=]\s*true)", re.I)),
)


def audit_text(text: str, filename: str = "<memory>") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for rid, pat in PATTERNS:
        m = pat.search(text)
        if m:
            r = RULE_MAP[rid]
            out.append({
                "rule_id": r.rule_id,
                "severity": r.severity,
                "title": r.title,
                "file": filename,
                "line": text.count("\n", 0, m.start()) + 1,
                "remediation": r.remediation,
            })
    return out


def estimate_rescued_mrr(
    mrr_usd: float,
    failed_pct: float = 4.5,
    baseline_recovery_pct: float = 25.0,
    smart_recovery_pct: float = 68.0,
) -> Dict[str, Any]:
    if mrr_usd <= 0 or not (0 < failed_pct <= 50):
        raise ValueError("mrr_usd > 0 and 0 < failed_pct <= 50 required")
    if not (0 <= baseline_recovery_pct <= smart_recovery_pct <= 98):
        raise ValueError("Invalid recovery percentages")
    at_risk = mrr_usd * (failed_pct / 100.0)
    delta = at_risk * ((smart_recovery_pct - baseline_recovery_pct) / 100.0)
    return {
        "mrr_usd": round(mrr_usd, 2),
        "at_risk_mrr_usd": round(at_risk, 2),
        "incremental_mrr_rescued_usd": round(delta, 2),
        "annual_arr_rescued_usd": round(delta * 12.0, 2),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="stripe_dunning_mini")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--scan")
    parser.add_argument("--plan-mrr", type=float)
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] {r.title}")
        return 0
    if args.plan_mrr is not None:
        print(json.dumps(estimate_rescued_mrr(args.plan_mrr), indent=2))
        return 0
    if args.scan:
        p = Path(args.scan)
        if not p.exists():
            return 2
        res = audit_text(p.read_text(encoding="utf-8", errors="ignore"), p.name)
        print(json.dumps({"findings_count": len(res), "findings": res}, indent=2))
        return 1 if res else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
