#!/usr/bin/env python3
"""SreOncall Mini (LS-304 Companion) — Open-Source MIT Companion to LS-304 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "PAGERDUTY_SLO_BURN_RATE_ALERT": [
        "MultiWindow-2Pct-1h-5Pct-6h-Burn",
        0.7,
        295000,
        70.0
    ],
    "OPSGENIE_ALERT_DEDUP_GROUPING": [
        "Service-Topology-Fingerprint-Group",
        0.67,
        268000,
        67.0
    ],
    "K8S_FLAPPING_HYSTERESIS_5M": [
        "Wait-5m-Pending-Before-Paging",
        0.65,
        248000,
        65.0
    ],
    "NONACTIONABLE_PAGE_ZERO_TOLERANCE": [
        "Demote-CPU-DiskWarn-To-Slack-Ticket",
        0.71,
        308000,
        71.0
    ],
    "AUTO_REMEDIATION_RUNBOOK_LINK": [
        "100Pct-Pages-Have-Runbook-AutoHeal",
        0.66,
        262000,
        66.0
    ],
    "INCIDENT_COMMANDER_ESCALATION_15M": [
        "Auto-Page-Secondary-IC-At-15Min",
        0.64,
        242000,
        64.0
    ]
}
RULES = [
    ('SREAM001', 'CRITICAL', 'Actionable Pages >= 85% Floor', 'Ensure >= 85% of high-urgency pages require human intervention; demote non-actionable noise to tickets', lambda c: float(c.get('min_actionable_page_pct', 0)) >= 85.0),
    ('SREAM002', 'CRITICAL', 'Multi-Window SLO Burn-Rate Alerts', 'Page on Google SRE multi-window error-budget burn rate (e.g. 2% in 1h & 5% in 6h) instead of raw CPU%', lambda c: bool(c.get('slo_burn_rate_alerting_on'))),
    ('SREAM003', 'CRITICAL', '100% Pages Linked to Runbook', 'Require a live, tested Markdown runbook URL & owner team on every paging monitor in Terraform/CI', lambda c: bool(c.get('runbook_url_required_100pct'))),
    ('SREAM004', 'CRITICAL', 'Alert Deduplication & Grouping On', 'Deduplicate by `service + region + root_cause_key` within 5-minute windows before paging humans', lambda c: bool(c.get('alert_dedup_grouping_enabled'))),
    ('SREAM005', 'CRITICAL', 'Sleep-Hour Pages <= 2 / Week Cap', 'Cap night/off-hours wake-up pages per primary on-call engineer at <= 2 per week via fatigue budget', lambda c: 0 <= float(c.get('max_night_pages_per_week', 999999)) <= 2.0),
    ('SREAM006', 'CRITICAL', 'Escalation Ack SLA <= 15 Minutes', 'Auto-escalate unacknowledged SEV-1/SEV-2 pages to secondary & IC within <= 15 minutes', lambda c: 0 <= float(c.get('max_escalation_ack_minutes', 999999)) <= 15.0),
    ('SREAM007', 'CRITICAL', 'Downstream Cascade Suppression', 'Suppress downstream microservice pages automatically when an upstream Tier-0 DB/Gateway incident is active', lambda c: bool(c.get('cascade_suppression_active'))),
    ('SREAM008', 'CRITICAL', 'Flapping Hysteresis >= 5 Minutes', 'Require `for: 5m` pending evaluation and recovery hysteresis before paging on transient blips', lambda c: bool(c.get('flapping_hysteresis_5m_on'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='SreOncall Mini (LS-304 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-alert-fatigue', nargs=4, metavar=('PROFILE', 'WEEKLY_PAGES_COUNT', 'ACTIONABLE_PCT', 'ENGINEER_HOURLY_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_alert_fatigue')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
