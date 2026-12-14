#!/usr/bin/env python3
"""AWS IAM & STS Cross-Account Boundary Mini (MIT · 8 Core Rules · LS-204 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "IAMM001", "severity": "CRITICAL", "title": "Wildcard Action '*' or Service:* in IAM policy"},
    {"rule_id": "IAMM002", "severity": "CRITICAL", "title": "STS trust policy permits Principal '*'"},
    {"rule_id": "IAMM003", "severity": "CRITICAL", "title": "Cross-account STS trust missing ExternalId/SourceArn"},
    {"rule_id": "IAMM004", "severity": "CRITICAL", "title": "Unscoped iam:PassRole privilege escalation risk"},
    {"rule_id": "IAMM005", "severity": "CRITICAL", "title": "Root account has active keys or lacks hardware MFA"},
    {"rule_id": "IAMM006", "severity": "HIGH", "title": "Role lacks IAM Permissions Boundary"},
    {"rule_id": "IAMM007", "severity": "HIGH", "title": "MaxSessionDuration exceeds 3600 seconds"},
    {"rule_id": "IAMM008", "severity": "HIGH", "title": "Human-assumable role does not require MFA"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    actions = [str(a) for a in cfg.get("allowed_actions", [])]
    if any(a == "*" or a.endswith(":*") for a in actions):
        out.append(RULES[0])
    if str(cfg.get("trust_principal", "")).strip() == "*":
        out.append(RULES[1])
    if bool(cfg.get("cross_account", False)) and not bool(cfg.get("external_id_required", False)):
        out.append(RULES[2])
    if "iam:PassRole" in actions and not bool(cfg.get("passrole_scoped", False)):
        out.append(RULES[3])
    if bool(cfg.get("root_access_keys_active", False)) or not bool(cfg.get("root_hardware_mfa", False)):
        out.append(RULES[4])
    if not str(cfg.get("permissions_boundary_arn", "")).strip():
        out.append(RULES[5])
    if int(cfg.get("max_session_duration_sec", 43200)) > 3600:
        out.append(RULES[6])
    if bool(cfg.get("human_assumable", False)) and not bool(cfg.get("mfa_required", False)):
        out.append(RULES[7])
    return out


def is_action_within_boundary(action: str, boundary_actions: list[str]) -> bool:
    if not action or action == "*" or action.endswith(":*"):
        return False
    return action in set(boundary_actions)


def is_valid_account_id(account_id: str) -> bool:
    return len(account_id) == 12 and account_id.isdigit()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="AWS IAM & STS Boundary Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-boundary", nargs=2, metavar=("ACTION", "BOUNDARY_CSV"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_boundary:
        act, csv_b = args.check_boundary
        allowed = is_action_within_boundary(act, [x.strip() for x in csv_b.split(",") if x.strip()])
        print(json.dumps({"action": act, "allowed": allowed}))
        return 0 if allowed else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
