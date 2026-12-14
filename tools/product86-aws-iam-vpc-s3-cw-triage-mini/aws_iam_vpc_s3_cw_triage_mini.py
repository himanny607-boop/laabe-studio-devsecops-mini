#!/usr/bin/env python3
"""AWS CLI, IAM, VPC, S3 & CloudWatch Prod Triage Mini (MIT · 8 Core Rules · Product86 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "AWSM001", "severity": "CRITICAL", "title": "AWS root MFA disabled or root access keys exist"},
    {"rule_id": "AWSM002", "severity": "CRITICAL", "title": "S3 Block Public Access or TLS-only bucket policy disabled"},
    {"rule_id": "AWSM003", "severity": "CRITICAL", "title": "Security Group exposes admin/DB ports to 0.0.0.0/0"},
    {"rule_id": "AWSM004", "severity": "CRITICAL", "title": "EC2 IMDSv2 not enforced (HttpTokens != required)"},
    {"rule_id": "AWSM005", "severity": "HIGH", "title": "Multi-region CloudTrail or VPC Flow Logs disabled"},
    {"rule_id": "AWSM006", "severity": "HIGH", "title": "KMS automatic rotation or S3 SSE-KMS Bucket Key disabled"},
    {"rule_id": "AWSM007", "severity": "HIGH", "title": "RDS publicly accessible or deletion protection disabled"},
    {"rule_id": "AWSM008", "severity": "HIGH", "title": "CloudWatch log retention unbounded or IAM keys > 90 days"},
]

INCIDENTS = {
    "iam-access-denied": "aws sts decode-authorization-message / aws iam simulate-principal-policy",
    "vpc-timeout": "aws ec2 create-network-insights-path / aws ec2 describe-route-tables",
    "s3-403": "aws s3api head-object / aws s3api get-bucket-policy (verify kms:Decrypt)",
    "alb-502-504": "aws elbv2 describe-target-health / aws cloudwatch get-metric-statistics p99",
    "lambda-throttle": "aws lambda get-account-settings / aws sqs get-queue-attributes",
    "rds-failover": "aws rds describe-events --duration 1440 / aws rds describe-db-proxy-targets",
    "ecs-oom": "aws ecs describe-tasks (check exitCode 137) / aws logs tail --since 15m",
    "cost-spike": "aws ce get-cost-and-usage --granularity DAILY / aws ce get-anomalies",
}


def audit_aws_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("root_mfa_enabled", False)) or bool(cfg.get("root_access_keys_exist", False)):
        out.append(RULES[0])
    if not bool(cfg.get("s3_block_public_access", False)) or not bool(cfg.get("s3_tls_only", False)):
        out.append(RULES[1])
    if bool(cfg.get("sg_admin_open_world", False)):
        out.append(RULES[2])
    if str(cfg.get("imdsv2_tokens", "")).lower() != "required":
        out.append(RULES[3])
    if not bool(cfg.get("cloudtrail_and_flowlogs", False)):
        out.append(RULES[4])
    if not bool(cfg.get("kms_rotation_and_bucket_key", False)):
        out.append(RULES[5])
    if bool(cfg.get("rds_public_access", False)) or not bool(cfg.get("rds_deletion_protection", False)):
        out.append(RULES[6])
    if int(cfg.get("cw_retention_days", 0)) <= 0 or int(cfg.get("max_iam_key_age_days", 999)) > 90:
        out.append(RULES[7])
    return out


def triage_incident(kind: str) -> dict[str, Any]:
    k = kind.strip().lower()
    if k in INCIDENTS:
        return {"known": True, "incident": k, "first_step": INCIDENTS[k]}
    return {"known": False, "incident": k, "supported": sorted(INCIDENTS)}


def is_cw_retention_valid(days: int) -> bool:
    return days in {7, 14, 30, 60, 90, 180, 365}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="AWS CLI/IAM/VPC/S3/CloudWatch Prod Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-incident", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_incident:
        res = triage_incident(args.triage_incident)
        print(json.dumps(res, indent=2))
        return 0 if res["known"] else 2
    if args.audit:
        findings = audit_aws_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
