#!/usr/bin/env python3
"""LS-235 MIT Mini — Terraform, Kubernetes & AWS IAM Drift & Blast-Radius Auditor."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[int, float]] = {
    "AWS_ADMIN_WILDCARD_ROLE": (98, 1.45),
    "AWS_PASSROLE_LAMBDA_ESC": (92, 1.35),
    "AWS_CROSS_ACCT_NO_EXTID": (86, 1.25),
    "AWS_IRSA_SCOPED_ROLE": (18, 0.40),
    "K8S_CLUSTER_ADMIN_BIND": (96, 1.40),
    "K8S_HOSTPATH_PRIVILEGED": (94, 1.38),
    "K8S_PSS_RESTRICTED_POD": (14, 0.35),
    "TF_STATE_UNENCRYPTED_S3": (88, 1.30),
    "TF_LOCKED_OIDC_PLAN_APPLY": (15, 0.35),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("IAMDM001", "CRITICAL", "Zero Action:* or Resource:* wildcards in IAM policies", lambda c: not bool(c.get("wildcard_action_resource_present"))),
    Rule("IAMDM002", "CRITICAL", "iam:PassRole constrained with iam:PassedToService condition", lambda c: bool(c.get("passrole_service_condition_enforced"))),
    Rule("IAMDM003", "CRITICAL", "Cross-account AssumeRole requires ExternalId & MFA", lambda c: bool(c.get("cross_account_external_id_enforced"))),
    Rule("IAMDM004", "CRITICAL", "Zero static IAM user access keys (OIDC/STS enforced)", lambda c: int(c.get("static_iam_access_keys_count", 99)) == 0),
    Rule("IAMDM005", "CRITICAL", "Zero K8s cluster-admin bindings on workload SAs", lambda c: not bool(c.get("k8s_workload_cluster_admin_bound"))),
    Rule("IAMDM006", "HIGH", "Kubernetes Pod Security Standards (PSS) Restricted active", lambda c: bool(c.get("k8s_pss_restricted_enforced"))),
    Rule("IAMDM007", "CRITICAL", "Terraform remote state KMS-encrypted & drift == 0", lambda c: bool(c.get("tf_remote_state_encrypted_locked")) and int(c.get("tf_unreconciled_drift_resources", 99)) == 0),
    Rule("IAMDM008", "HIGH", "SHA-256 tamper seal generated on IAM drift audit pack", lambda c: bool(c.get("iam_audit_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_blast(profile: str, resources: int, drifts: int) -> dict[str, Any]:
    base, factor = PROFILES.get(profile.upper(), (90, 1.3))
    score = round(min(100.0, max(1.0, base * 0.65 + min(30.0, max(1, resources) * 0.45) * factor + max(0, drifts) * 4.0)), 2)
    sha = hashlib.sha256(f"{profile.upper()}:{resources}:{drifts}:{score:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "blast_radius_score": score,
        "ci_gate": "BLOCK" if score >= 70.0 else "ALLOW",
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-235 MIT Mini — TF/K8s/IAM Drift & Blast-Radius Auditor")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-blast", nargs=3, metavar=("PROFILE", "RESOURCES", "DRIFTS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_blast:
        pr, rs, dr = args.analyze_blast
        print(json.dumps(analyze_blast(pr, int(rs), int(dr)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
