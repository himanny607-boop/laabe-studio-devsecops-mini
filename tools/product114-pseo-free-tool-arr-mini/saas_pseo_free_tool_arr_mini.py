#!/usr/bin/env python3
"""SaasPseoFreeToolArr Mini (Product114 Companion) — Open-Source MIT Companion to Product114 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("PSEOM001", "CRITICAL", "Unique Value Data >= 55%", "Ensure each programmatic page contains >= 55% unique dataset/benchmarks", lambda c: float(c.get("unique_data_ratio_pct", 0)) >= 55.0),
    ("PSEOM002", "CRITICAL", "Self-Referencing Canonical Tags", "Emit clean self-referencing canonical tag stripping query parameters", lambda c: bool(c.get("self_referencing_canonical_on"))),
    ("PSEOM003", "CRITICAL", "Sharded XML Sitemaps <= 50k", "Split programmatic sitemaps by hub category (<= 50k URLs each)", lambda c: bool(c.get("xml_sitemap_sharded_50k"))),
    ("PSEOM004", "CRITICAL", "Core Web Vitals LCP <= 2.2s", "Keep programmatic & free-tool landing page LCP <= 2.2s", lambda c: 0 < float(c.get("lcp_seconds", 99)) <= 2.2),
    ("PSEOM005", "CRITICAL", "Interactive Tool Above Fold", "Render interactive calculator/grader above the fold with zero redirect friction", lambda c: bool(c.get("free_tool_above_fold_interactive"))),
    ("PSEOM006", "CRITICAL", "Zero-Signup Instant Preview", "Give instant calculation/audit score before asking for work email", lambda c: bool(c.get("zero_signup_instant_preview"))),
    ("PSEOM007", "CRITICAL", "Work-Email Export Lead Capture", "Capture corporate work-email for full PDF/SARIF/CSV export & CRM routing", lambda c: bool(c.get("work_email_full_export_gate"))),
    ("PSEOM008", "CRITICAL", "JSON-LD Software & FAQ Schema", "Embed SoftwareApplication and FAQPage JSON-LD schema on tool/comparison pages", lambda c: bool(c.get("jsonld_software_faq_schema_on"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_pseo_arr(monthly_visits: float, tool_to_lead_pct: float, sql_close_pct: float, acv_usd: float) -> dict[str, Any]:
    visits = max(500.0, float(monthly_visits))
    lead_rate = min(30.0, max(0.2, float(tool_to_lead_pct))) / 100.0
    close_rate = min(50.0, max(1.0, float(sql_close_pct))) / 100.0
    acv = max(500.0, float(acv_usd))
    monthly_leads = round(visits * lead_rate, 1)
    monthly_sqls = round(monthly_leads * 0.32, 1)
    annual_pipeline_usd = round(monthly_sqls * acv * 12.0, 2)
    projected_new_arr_usd = round(annual_pipeline_usd * close_rate, 2)
    sha = hashlib.sha256(f"{visits:.1f}:{lead_rate:.3f}:{close_rate:.3f}:{projected_new_arr_usd:.2f}".encode("utf-8")).hexdigest()
    return {"monthly_tool_leads": monthly_leads, "monthly_qualified_sqls": monthly_sqls, "projected_annual_pipeline_usd": annual_pipeline_usd, "projected_new_arr_usd": projected_new_arr_usd, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasPseoFreeToolArr Mini (Product114 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-pseo-arr", nargs=4, metavar=("MONTHLY_VISITS", "TOOL_TO_LEAD_PCT", "SQL_CLOSE_PCT", "ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_pseo_arr:
        a, b, c, d = args.estimate_pseo_arr
        print(json.dumps(estimate_pseo_arr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
