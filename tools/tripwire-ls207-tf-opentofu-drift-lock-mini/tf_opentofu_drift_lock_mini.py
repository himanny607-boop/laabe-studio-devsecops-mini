#!/usr/bin/env python3
"""Terraform & OpenTofu Drift & StateLock Mini (MIT · 8 Core Rules · LS-207 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "TFDM001", "severity": "CRITICAL", "title": "Local backend used in production instead of remote state"},
    {"rule_id": "TFDM002", "severity": "CRITICAL", "title": "Remote state locking disabled (concurrent apply corruption risk)"},
    {"rule_id": "TFDM003", "severity": "CRITICAL", "title": "Remote state encryption at rest disabled or KMS missing"},
    {"rule_id": "TFDM004", "severity": "CRITICAL", "title": "Unapproved destroy/replace on stateful resource (RDS/S3/KMS)"},
    {"rule_id": "TFDM005", "severity": "CRITICAL", "title": "terraform apply -auto-approve executed without saved plan file"},
    {"rule_id": "TFDM006", "severity": "HIGH", "title": "CI passes -lock=false bypassing state lock"},
    {"rule_id": "TFDM007", "severity": "HIGH", "title": "Module source pinned to mutable branch (ref=main/master)"},
    {"rule_id": "TFDM008", "severity": "HIGH", "title": "Saved plan artifact age exceeds 30 minutes or blast radius > 25"},
]

STATEFUL = {"aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_kms_key", "aws_vpc"}


def audit_tf_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("backend_type", "local")).lower() not in {"s3", "gcs", "azurerm", "remote", "cos"}:
        out.append(RULES[0])
    if not bool(cfg.get("locking_enabled", False)):
        out.append(RULES[1])
    if not bool(cfg.get("state_encrypted", False)):
        out.append(RULES[2])
    if bool(cfg.get("unapproved_stateful_destroy", False)):
        out.append(RULES[3])
    if bool(cfg.get("auto_approve_without_plan", False)):
        out.append(RULES[4])
    if bool(cfg.get("uses_lock_false", False)):
        out.append(RULES[5])
    if any("ref=main" in str(m).lower() or "ref=master" in str(m).lower() for m in cfg.get("module_sources", [])):
        out.append(RULES[6])
    if int(cfg.get("plan_age_minutes", 0)) > 30 or int(cfg.get("total_mutations", 0)) > 25:
        out.append(RULES[7])
    return out


def is_plan_action_safe(resource_type: str, action: str, approved: bool = False) -> bool:
    if resource_type in STATEFUL and action.lower() in {"delete", "replace", "destroy"} and not approved:
        return False
    return True


def is_valid_lock_timeout(seconds: int) -> bool:
    return 60 <= seconds <= 1800


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Terraform & OpenTofu Drift & StateLock Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-plan", nargs=2, metavar=("RESOURCE_TYPE", "ACTION"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_plan:
        rt, act = args.check_plan
        safe = is_plan_action_safe(rt, act, False)
        print(json.dumps({"resource_type": rt, "action": act, "safe": safe}))
        return 0 if safe else 2
    if args.audit:
        findings = audit_tf_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
