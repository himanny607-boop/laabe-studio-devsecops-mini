#!/usr/bin/env python3
"""ScheduleCCSVCategorizer Mini (MIT Open-Source Companion for LS-177 $19).

Zero-dependency Python 3.11+ offline bank-CSV bookkeeping hygiene checker (SCAM001-SCAM008)
and IRS Schedule C line helper.

DISCLAIMER: Educational bookkeeping software utility only — NOT tax, legal, or CPA advice.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DISCLAIMER = (
    "Educational bookkeeping utility only — NOT tax, legal, or CPA advice. "
    "Consult a licensed CPA and IRS Publication 334/535."
)


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("SCAM001", "CRITICAL", "Personal/business commingling cue (Netflix/Spotify Family/Gym)", r"(?:netflix|spotify\s+family|gym\s+membership|casino)"),
    MiniRule("SCAM002", "HIGH", "Business meal expense requires 50% deductibility cap review (Line 24b)", r"(?:starbucks|chipotle|restaurant|cafe|doordash)"),
    MiniRule("SCAM003", "HIGH", "Contractor/freelancer payment requires 1099-NEC $600 threshold check", r"(?:upwork|fiverr|contractor|freelance|1099)"),
    MiniRule("SCAM004", "HIGH", "ATM / cash withdrawal without receipt attribution", r"(?:\batm\b|cash\s+withdrawal)"),
    MiniRule("SCAM005", "HIGH", "Non-deductible federal tax payment or government penalty", r"(?:irs\s+usataxpymt|parking\s+ticket|tax\s+penalty)"),
    MiniRule("SCAM006", "MEDIUM", "Internal account transfer or owner draw mixed into expense CSV", r"(?:owner\s+draw|autopay\s+thank\s+you|transfer\s+to\s+checking)"),
    MiniRule("SCAM007", "MEDIUM", "Residential utility bill requires home-office allocation review", r"(?:comcast|verizon|spectrum|electric\s+co)"),
    MiniRule("SCAM008", "LOW", "Sensitive account number or SSN-like digits inside CSV memo", r"(?:\b\d{3}-\d{2}-\d{4}\b|\bacct[#:\s]*\d{8,16}\b)"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for lineno, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                hits.append({"rule_id": r.rule_id, "severity": r.severity, "line": lineno, "title": r.title})
    return hits


def classify_line_mini(description: str, amount_usd: float) -> dict[str, Any]:
    amt = round(abs(amount_usd), 2) if amount_usd < 0 else 0.0
    mapping = [
        (r"aws|cloudflare|vercel|github|openai|anthropic", "Line 27a", "Software & Cloud", 1.0),
        (r"google\s+ads|meta\s+ads|mailchimp", "Line 8", "Advertising", 1.0),
        (r"upwork|fiverr|contractor|freelance", "Line 11", "Contract Labor", 1.0),
        (r"starbucks|chipotle|restaurant|cafe", "Line 24b", "Meals (50% Cap)", 0.5),
        (r"delta\s+air|marriott|hilton|uber", "Line 24a", "Travel", 1.0),
    ]
    for pat, line, cat, factor in mapping:
        if re.search(pat, description, re.IGNORECASE):
            return {"line": line, "category": cat, "estimated_deductible_usd": round(amt * factor, 2), "disclaimer": DISCLAIMER}
    return {"line": "UNCATEGORIZED", "category": "Manual Review", "estimated_deductible_usd": 0.0, "disclaimer": DISCLAIMER}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ScheduleCCSVCategorizer Mini (MIT Companion for LS-177)")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--scan", type=str)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.json else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.scan:
        hits = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="replace"))
        print(json.dumps({"disclaimer": DISCLAIMER, "count": len(hits), "findings": hits}, indent=2))
        return 1 if hits else 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
