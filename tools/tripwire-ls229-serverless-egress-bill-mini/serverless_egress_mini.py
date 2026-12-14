#!/usr/bin/env python3
"""LS-229 MIT Mini — AWS, Cloudflare & Vercel Serverless Egress & Bill Shock Guard."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("EGRSM001", "CRITICAL", "AWS Lambda Recursive Loop Detection set to Terminate", lambda c: bool(c.get("lambda_recursive_loop_detection_terminate"))),
    Rule("EGRSM002", "CRITICAL", "Lambda Reserved Concurrency cap <= 200 configured", lambda c: bool(c.get("lambda_reserved_concurrency_set")) and 0 < int(c.get("max_reserved_concurrency", 9999)) <= 200),
    Rule("EGRSM003", "CRITICAL", "Vercel Spend Management hard pause kill-switch active", lambda c: bool(c.get("vercel_spend_management_hard_pause"))),
    Rule("EGRSM004", "CRITICAL", "S3/DynamoDB VPC Gateway Endpoints attached (zero NAT egress)", lambda c: bool(c.get("s3_dynamodb_vpc_gateway_endpoints_attached"))),
    Rule("EGRSM005", "CRITICAL", "Static media offloaded from raw S3 ($0.09/GB) to R2/CDN", lambda c: bool(c.get("static_assets_offloaded_from_raw_s3"))),
    Rule("EGRSM006", "CRITICAL", "Next.js Image Optimization remotePatterns allowlisted", lambda c: bool(c.get("nextjs_image_domains_allowlisted"))),
    Rule("EGRSM007", "CRITICAL", "Edge WAF rate limiting & X-Loop-Depth <= 3 guard enforced", lambda c: bool(c.get("edge_waf_rate_limit_enabled")) and int(c.get("max_loop_depth", 99)) <= 3),
    Rule("EGRSM008", "HIGH", "CloudWatch log retention <= 30d & prod debug logging off", lambda c: int(c.get("log_retention_days", 999)) <= 30 and not bool(c.get("prod_verbose_debug_logging"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_egress_savings(s3_gb: float, nat_gb: float, vercel_gb: float) -> dict[str, float]:
    cur = max(0.0, s3_gb - 100.0) * 0.09 + nat_gb * 0.045 + max(0.0, vercel_gb - 1000.0) * 0.15
    opt = (nat_gb * 0.25) * 0.045 + max(0.0, vercel_gb * 0.20 - 1000.0) * 0.15
    sav = max(0.0, cur - opt)
    return {
        "current_monthly_usd": round(cur, 2),
        "optimized_monthly_usd": round(opt, 2),
        "monthly_savings_usd": round(sav, 2),
        "annual_savings_usd": round(sav * 12.0, 2),
    }


def check_loop_guard(loop_depth: int, payload_mb: float, max_depth: int = 3, max_mb: float = 10.0) -> dict[str, Any]:
    if loop_depth >= max_depth:
        return {"allowed": False, "status_code": 508, "reason": "LOOP_BLOCKED"}
    if payload_mb > max_mb:
        return {"allowed": False, "status_code": 413, "reason": "PAYLOAD_TOO_LARGE"}
    return {"allowed": True, "status_code": 200, "reason": "OK"}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-229 MIT Mini — Serverless Egress & Bill Shock Guard")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-savings", nargs=3, metavar=("S3_GB", "NAT_GB", "VERCEL_GB"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_savings:
        s3, nat, vdt = [float(x) for x in args.estimate_savings]
        print(json.dumps(estimate_egress_savings(s3, nat, vdt), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
