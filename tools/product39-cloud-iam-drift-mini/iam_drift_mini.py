#!/usr/bin/env python3
"""CloudIAMDrift Mini — Free Zero-Dependency Offline Multi-Cloud (AWS/GCP/Azure) IAM Scanner.

MIT License | Product39 Lead Magnet by Laabe Studio (QuanTong Master Inc)
Need all 28 multi-cloud IAM rules, --baseline drift diffing, PermissionsBoundary checks,
and native SARIF 2.1.0? Upgrade to CloudIAMDriftGuard Pro (LS-71, $99) or the
600-SKU Enterprise Master Vault (LS-72, 50 Seats, $499) at https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_WEIGHTS = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

AWS_ESCALATION_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:*",
}
AWS_SECRET_ACTIONS = {
    "kms:decrypt",
    "kms:*",
    "secretsmanager:getsecretvalue",
    "secretsmanager:*",
}
ACCOUNT_RE = re.compile(r"arn:aws:iam::(\d{12}):")

RULES: dict[str, dict[str, str]] = {
    "IAMM001": {
        "title": "AWS Wildcard Administrator Policy (* on *)",
        "severity": "CRITICAL",
        "provider": "aws",
        "remediation": "Replace Action:'*' and Resource:'*' with least-privilege actions and explicit resource ARNs.",
    },
    "IAMM002": {
        "title": "AWS IAM Privilege Escalation Action",
        "severity": "CRITICAL",
        "provider": "aws",
        "remediation": "Restrict iam:PassRole and IAM policy-write actions to specific role ARNs and attach Permissions Boundaries.",
    },
    "IAMM003": {
        "title": "AWS Public Wildcard Principal (*)",
        "severity": "CRITICAL",
        "provider": "aws",
        "remediation": "Replace Principal:'*' with explicit AWS account or role ARNs.",
    },
    "IAMM004": {
        "title": "AWS Cross-Account Trust Missing sts:ExternalId",
        "severity": "HIGH",
        "provider": "aws",
        "remediation": "Require StringEquals sts:ExternalId and MFA conditions on cross-account sts:AssumeRole trusts.",
    },
    "IAMM005": {
        "title": "AWS Unrestricted KMS/SecretsManager Decrypt (*)",
        "severity": "HIGH",
        "provider": "aws",
        "remediation": "Scope kms:Decrypt and secretsmanager:GetSecretValue to explicit key or secret ARNs.",
    },
    "IAMM006": {
        "title": "GCP Public IAM Binding (allUsers / allAuthenticatedUsers)",
        "severity": "CRITICAL",
        "provider": "gcp",
        "remediation": "Remove allUsers and allAuthenticatedUsers from GCP IAM policy bindings.",
    },
    "IAMM007": {
        "title": "GCP Primitive Owner/Editor Role Granted",
        "severity": "HIGH",
        "provider": "gcp",
        "remediation": "Replace roles/owner and roles/editor with fine-grained predefined or custom roles.",
    },
    "IAMM008": {
        "title": "Azure Wildcard Custom Role or Broad Owner Assignment",
        "severity": "CRITICAL",
        "provider": "azure",
        "remediation": "Eliminate '*' in Azure Actions/DataActions and scope Owner assignments with PIM eligibility.",
    },
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    provider: str
    file_path: str
    subject: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "provider": self.provider,
            "file": self.file_path,
            "subject": self.subject,
            "message": self.message,
            "remediation": self.remediation,
        }


def _to_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x) for x in val]
    return [str(val)]


def _extract_principals(obj: Any) -> list[str]:
    if obj is None:
        return []
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for k, v in obj.items():
            for item in _to_list(v):
                out.append("*" if item == "*" else f"{k}:{item}")
        return out
    return [str(obj)]


def _has_condition_key(cond: Any, needle: str) -> bool:
    if not isinstance(cond, dict):
        return False
    nl = needle.lower()
    for _, inner in cond.items():
        if isinstance(inner, dict):
            for k in inner:
                if nl in str(k).lower():
                    return True
    return False


def _add(findings: list[Finding], rid: str, fpath: str, subject: str, msg: str) -> None:
    meta = RULES[rid]
    findings.append(
        Finding(
            rule_id=rid,
            title=meta["title"],
            severity=meta["severity"],
            provider=meta["provider"],
            file_path=fpath,
            subject=subject,
            message=msg,
            remediation=meta["remediation"],
        )
    )


def _scan_aws_statements(
    stmts: Any,
    fpath: str,
    name: str,
    account_id: str,
    findings: list[Finding],
    is_trust: bool = False,
) -> None:
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    for idx, st in enumerate(stmts):
        if not isinstance(st, dict):
            continue
        if str(st.get("Effect") or "Allow").lower() != "allow":
            continue
        sid = str(st.get("Sid") or f"Stmt{idx + 1}")
        subj = f"{name}/{sid}"
        actions = [a.lower() for a in _to_list(st.get("Action"))]
        resources = _to_list(st.get("Resource"))
        principals = _extract_principals(st.get("Principal"))
        cond = st.get("Condition") or {}
        star_res = any(r.strip() == "*" for r in resources)

        # IAMM003: Wildcard principal
        if any(p == "*" or p.endswith(":*") for p in principals):
            _add(findings, "IAMM003", fpath, subj, f"AWS statement `{sid}` allows wildcard Principal `{principals}`.")

        # IAMM004: Cross-account AssumeRole without sts:ExternalId
        if is_trust or (any(a.startswith("sts:assumerole") for a in actions) and principals):
            ext_accts = []
            for p in principals:
                m = ACCOUNT_RE.search(p)
                if m and m.group(1) != account_id:
                    ext_accts.append(m.group(1))
            if ext_accts and not _has_condition_key(cond, "sts:externalid"):
                _add(
                    findings,
                    "IAMM004",
                    fpath,
                    subj,
                    f"Cross-account trust to AWS account(s) {ext_accts} lacks `sts:ExternalId` condition.",
                )
            if is_trust:
                continue

        # IAMM001: Action * on Resource *
        if any(a in ("*", "*:*") for a in actions) and star_res:
            _add(findings, "IAMM001", fpath, subj, f"AWS statement `{sid}` grants full wildcard administrator access (`*` on `*`).")

        # IAMM002: Privilege escalation actions
        esc = [a for a in actions if a in AWS_ESCALATION_ACTIONS]
        if esc and (star_res or not cond):
            _add(findings, "IAMM002", fpath, subj, f"AWS statement `{sid}` grants IAM privilege escalation action(s): {', '.join(esc)}.")

        # IAMM005: Unrestricted secret/KMS decrypt
        sec = [a for a in actions if a in AWS_SECRET_ACTIONS]
        if sec and star_res:
            _add(findings, "IAMM005", fpath, subj, f"AWS statement `{sid}` grants unrestricted secret/KMS decrypt `{sec}` on `*`.")


def scan_object(data: Any, fpath: str = "<memory>") -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(data, list):
        for item in data:
            findings.extend(scan_object(item, fpath))
        return findings
    if not isinstance(data, dict):
        return findings

    if isinstance(data.get("artifacts"), list):
        for item in data["artifacts"]:
            findings.extend(scan_object(item, fpath))
        return findings

    # AWS Role or Policy
    if "RoleName" in data or "AssumeRolePolicyDocument" in data or "InlinePolicies" in data:
        rname = str(data.get("RoleName") or "AWSRole")
        acct = str(data.get("AccountId") or "")
        trust = data.get("AssumeRolePolicyDocument")
        if isinstance(trust, dict):
            _scan_aws_statements(trust.get("Statement"), fpath, f"{rname}/trust", acct, findings, is_trust=True)
        if "Statement" in data:
            _scan_aws_statements(data["Statement"], fpath, rname, acct, findings)
        for pol in data.get("InlinePolicies") or []:
            if isinstance(pol, dict):
                doc = pol.get("PolicyDocument") or pol
                _scan_aws_statements(doc.get("Statement"), fpath, rname, acct, findings)
        return findings

    if "Statement" in data:
        pname = str(data.get("PolicyName") or Path(fpath).stem or "AWSPolicy")
        acct = str(data.get("AccountId") or "")
        _scan_aws_statements(data["Statement"], fpath, pname, acct, findings)
        return findings

    # GCP IAM bindings
    if isinstance(data.get("bindings"), list):
        proj = str(data.get("project") or data.get("resource") or Path(fpath).stem)
        for b in data["bindings"]:
            if not isinstance(b, dict):
                continue
            role = str(b.get("role") or "")
            members = [str(m) for m in (b.get("members") or [])]
            pub = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
            if pub:
                _add(findings, "IAMM006", fpath, f"{proj}/{role}", f"GCP binding grants `{role}` to public principal(s) `{pub}`.")
            if role.lower() in ("roles/owner", "roles/editor"):
                _add(findings, "IAMM007", fpath, f"{proj}/{role}", f"GCP primitive role `{role}` granted to {len(members)} member(s).")
        return findings

    # Azure Role Definition or Role Assignments
    props = data.get("properties") if isinstance(data.get("properties"), dict) else data
    if "Actions" in props or "actions" in props or "DataActions" in props or "dataActions" in props:
        rname = str(props.get("roleName") or data.get("Name") or data.get("name") or "AzureRole")
        acts = [a.lower() for a in _to_list(props.get("Actions") or props.get("actions"))]
        dacts = [a.lower() for a in _to_list(props.get("DataActions") or props.get("dataActions"))]
        if "*" in acts or "*" in dacts:
            _add(findings, "IAMM008", fpath, rname, f"Azure custom role `{rname}` grants wildcard `*` Actions/DataActions.")
        return findings

    if isinstance(data.get("roleAssignments"), list) or "roleDefinitionName" in props:
        asns = data["roleAssignments"] if isinstance(data.get("roleAssignments"), list) else [props]
        sub = str(data.get("subscriptionId") or Path(fpath).stem)
        for asn in asns:
            if not isinstance(asn, dict):
                continue
            rname = str(asn.get("roleDefinitionName") or asn.get("roleName") or "")
            scope = str(asn.get("scope") or "/")
            principal = str(asn.get("principalName") or asn.get("principalId") or "unknown")
            is_broad = scope in ("/", "") or (scope.startswith("/subscriptions/") and "/resourceGroups/" not in scope)
            if rname.lower() == "owner" and is_broad and not asn.get("pimEligible"):
                _add(
                    findings,
                    "IAMM008",
                    fpath,
                    f"{sub}/{principal}",
                    f"Azure permanent `Owner` assigned to `{principal}` at broad scope `{scope}` without PIM.",
                )
    return findings


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - min(100, penalty))
    grade = "A+" if score >= 95 else "A" if score >= 88 else "B" if score >= 75 else "C" if score >= 60 else "F"
    return score, grade


def scan_paths(targets: list[str]) -> tuple[list[Finding], list[str]]:
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.json")))
    all_findings: list[Finding] = []
    scanned: list[str] = []
    for fp in files:
        scanned.append(str(fp))
        try:
            obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        all_findings.extend(scan_object(obj, str(fp)))
    return all_findings, scanned


def render_output(findings: list[Finding], scanned: list[str], fmt: str) -> str:
    score, grade = compute_score(findings)
    if fmt == "json":
        return json.dumps(
            {
                "tool": "CloudIAMDrift Mini",
                "version": __version__,
                "score": score,
                "grade": grade,
                "scanned_files": scanned,
                "findings_count": len(findings),
                "findings": [f.to_dict() for f in findings],
                "upgrade": {
                    "pro_cli": "LS-71 CloudIAMDriftGuard Pro ($99) — 28 rules, --baseline drift diffing, SARIF 2.1.0",
                    "enterprise_vault": "LS-72 Complete 600-SKU Enterprise Master Vault (50 Seats, $499)",
                    "url": "https://laabe-studio.pages.dev/",
                },
            },
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "markdown":
        lines = [
            f"# CloudIAMDrift Mini v{__version__} — Multi-Cloud IAM Audit",
            "",
            f"- **Score**: `{score}/100` (**Grade {grade}**) | **Findings**: `{len(findings)}`",
            "",
        ]
        if not findings:
            lines.append("> PASS: Zero core multi-cloud IAM issues detected.")
        else:
            lines.extend(["| Severity | Provider | Rule | Subject | Message |", "| :-: | :-: | :-: | :--- | :--- |"])
            for f in findings:
                lines.append(f"| **{f.severity}** | `{f.provider.upper()}` | `{f.rule_id}` | `{f.subject}` | {f.message} |")
        lines.append("")
        lines.append("> Need 28 rules + `--baseline` drift diffing + SARIF 2.1.0? See **LS-71 ($99)** or **LS-72 600-SKU 50-Seat Enterprise Vault ($499)** at https://laabe-studio.pages.dev/")
        return "\n".join(lines)

    lines = [
        f"CloudIAMDrift Mini v{__version__} — Multi-Cloud (AWS/GCP/Azure) IAM Scanner",
        f"Score: {score}/100 (Grade: {grade}) | Files: {len(scanned)} | Findings: {len(findings)}",
        "-" * 74,
    ]
    if not findings:
        lines.append("PASS: No critical multi-cloud IAM issues detected by the 8 core Mini rules.")
    else:
        for i, f in enumerate(findings, 1):
            lines.append(f"[{i:02d}] [{f.severity}] {f.rule_id} ({f.provider.upper()}) {f.title} @ {f.subject}")
            lines.append(f"     Detail: {f.message}")
            lines.append(f"     Fix: {f.remediation}")
    lines.append("-" * 74)
    lines.append("Upgrade: LS-71 CloudIAMDriftGuard Pro ($99, 28 rules + --baseline drift + SARIF) | LS-72 600-SKU 50-Seat Vault ($499) -> https://laabe-studio.pages.dev/")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="iam_drift_mini.py",
        description="CloudIAMDrift Mini — Free Zero-Dependency Offline AWS/GCP/Azure IAM Scanner (8 Core Rules)",
    )
    p.add_argument("targets", nargs="*", help="AWS/GCP/Azure IAM JSON files or directories")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--fail-on", choices=["none", "medium", "high", "critical"], default="none")
    p.add_argument("--list-rules", action="store_true", help="List the 8 built-in core rules (IAMM001-IAMM008)")
    p.add_argument("--version", action="version", version=f"CloudIAMDrift Mini {__version__}")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULES):
            r = RULES[rid]
            print(f"{rid} [{r['severity']:8s}] ({r['provider'].upper():5s}) {r['title']}")
        return 0

    if not args.targets:
        p.error("Provide at least one IAM JSON file or directory (or --list-rules).")

    findings, scanned = scan_paths(args.targets)
    print(render_output(findings, scanned, args.format))

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
