#!/usr/bin/env python3
"""DNSSEC, SPF/DKIM/DMARC/BIMI Email Deliverability Mini (MIT · 8 Core Rules · LS-212 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "EMDM001", "severity": "CRITICAL", "title": "DNSSEC unsigned or DS record missing at parent zone"},
    {"rule_id": "EMDM002", "severity": "CRITICAL", "title": "SPF record missing, duplicated, or permissive (+all/?all)"},
    {"rule_id": "EMDM003", "severity": "CRITICAL", "title": "SPF DNS lookup count exceeds RFC 7208 maximum of 10"},
    {"rule_id": "EMDM004", "severity": "CRITICAL", "title": "DKIM signing disabled or RSA key size < 2048 bits"},
    {"rule_id": "EMDM005", "severity": "CRITICAL", "title": "DMARC policy missing or stuck at monitoring-only p=none"},
    {"rule_id": "EMDM006", "severity": "HIGH", "title": "MTA-STS enforce mode or TLS-RPT reporting missing"},
    {"rule_id": "EMDM007", "severity": "HIGH", "title": "BIMI SVG Tiny PS logo or VMC/CMC certificate invalid"},
    {"rule_id": "EMDM008", "severity": "HIGH", "title": "Spam complaint rate >= 0.10% or active DNSBL blocklist hit"},
]


def count_spf_lookups(spf: str) -> int:
    count = 0
    for tok in spf.strip().split():
        t = tok.lstrip("+-~?").lower()
        if t.startswith(("include:", "exists:", "redirect=", "ptr")) or re.match(r"^(?:a|mx)(?::|/|$)", t):
            count += 1
    return count


def audit_email_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("dnssec_signed", False)):
        out.append(RULES[0])
    spf = str(cfg.get("spf_record", ""))
    if not spf.lower().startswith("v=spf1") or "+all" in spf.lower() or "?all" in spf.lower() or not re.search(r"[-~]all\b", spf.lower()):
        out.append(RULES[1])
    if int(cfg.get("spf_lookups", count_spf_lookups(spf))) > 10:
        out.append(RULES[2])
    if int(cfg.get("dkim_bits", 0)) < 2048:
        out.append(RULES[3])
    if str(cfg.get("dmarc_policy", "none")).lower() not in {"quarantine", "reject"}:
        out.append(RULES[4])
    if str(cfg.get("mta_sts_mode", "none")).lower() != "enforce" or not bool(cfg.get("tls_rpt_enabled", False)):
        out.append(RULES[5])
    if not bool(cfg.get("bimi_valid", False)):
        out.append(RULES[6])
    if float(cfg.get("spam_rate_pct", 1.0)) >= 0.10 or int(cfg.get("dnsbl_hits", 0)) > 0:
        out.append(RULES[7])
    return out


def is_spf_valid(spf: str) -> bool:
    low = spf.lower().strip()
    return low.startswith("v=spf1") and ("-all" in low or "~all" in low) and "+all" not in low and count_spf_lookups(spf) <= 10


def is_dmarc_enforcing(policy: str, pct: int = 100) -> bool:
    return policy.lower() in {"quarantine", "reject"} and pct == 100


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="DNSSEC, SPF/DKIM/DMARC/BIMI Email Deliverability Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-spf", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_spf is not None:
        ok = is_spf_valid(args.check_spf)
        print(json.dumps({"lookups": count_spf_lookups(args.check_spf), "valid": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_email_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
