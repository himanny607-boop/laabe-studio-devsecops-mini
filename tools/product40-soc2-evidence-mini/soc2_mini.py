#!/usr/bin/env python3
"""SOC2Evidence Mini (Product40) — Free Zero-Dependency Offline SOC 2 Evidence & Repo Compliance Scanner.

MIT License — Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/
Upgrade to SOC2EvidenceGuard Pro (LS-75, $99) for 28 SOC 2 / ISO 27001 / NIST 800-53 rules,
multi-tool SARIF 2.1.0 deduplication, and SHA-256 sealed PBC auditor packages (JSON/MD/HTML).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Sequence

__version__ = "1.0.0"
TOOL_NAME = "SOC2Evidence Mini"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 11, "MEDIUM": 6, "LOW": 2, "INFO": 0}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    severity: str
    soc2: str
    title: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    soc2: str
    title: str
    message: str
    subject: str
    file_path: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "soc2": self.soc2,
            "title": self.title,
            "message": self.message,
            "subject": self.subject,
            "file_path": self.file_path,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


RULES: dict[str, RuleMeta] = {
    "SOCM001": RuleMeta(
        "SOCM001",
        "CRITICAL",
        "CC6.2",
        "Quarterly User Access Review Missing or Expired (>90 Days)",
        "Complete and sign off quarterly user access reviews within 90 days and record reviewer approval.",
    ),
    "SOCM002": RuleMeta(
        "SOCM002",
        "CRITICAL",
        "CC6.1",
        "MFA Coverage Below 100% on Production / Cloud / VCS",
        "Enforce MFA and SSO for 100% of production, cloud console, and repository accounts.",
    ),
    "SOCM003": RuleMeta(
        "SOCM003",
        "CRITICAL",
        "CC8.1",
        "Main Branch Protection Disabled or Self-Merged PRs Detected",
        "Enable branch protection requiring peer PR review, disable force-push, and block self-merged PRs.",
    ),
    "SOCM004": RuleMeta(
        "SOCM004",
        "CRITICAL",
        "CC6.6/CC6.7",
        "Encryption at Rest Disabled or Weak TLS (<1.2)",
        "Enable AES-256 encryption at rest with key rotation and enforce TLS 1.2 or TLS 1.3 in transit.",
    ),
    "SOCM005": RuleMeta(
        "SOCM005",
        "HIGH",
        "CC7.2",
        "Audit Log Retention < 365 Days or Mutable Log Storage",
        "Configure centralized tamper-evident (immutable) audit logging with >= 365 days retention.",
    ),
    "SOCM006": RuleMeta(
        "SOCM006",
        "HIGH",
        "A1.2",
        "Encrypted Backups Missing or DR Restore Drill Stale (>180 Days)",
        "Enable encrypted automated backups and run documented restore drills at least every 180 days.",
    ),
    "SOCM007": RuleMeta(
        "SOCM007",
        "HIGH",
        "CC7.4/CC9.2",
        "Missing SECURITY.md, Incident Response Plan, or Vendor Review",
        "Maintain SECURITY.md, an approved Incident Response Plan, and annual third-party vendor risk reviews.",
    ),
    "SOCM008": RuleMeta(
        "SOCM008",
        "CRITICAL",
        "CC7.1",
        "Open Error-Level Security Finding in SARIF 2.1.0 Report",
        "Remediate all open error/CRITICAL/HIGH findings in security SARIF reports before audit certification.",
    ),
}


def _parse_date(val: Any) -> datetime.date | None:
    if not val or not isinstance(val, str):
        return None
    try:
        return datetime.date.fromisoformat(val.strip()[:10])
    except ValueError:
        return None


def _days_since(val: Any, as_of: datetime.date) -> int | None:
    d = _parse_date(val)
    return None if d is None else (as_of - d).days


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - min(100, penalty))
    if score >= 95:
        grade = "A+"
    elif score >= 88:
        grade = "A"
    elif score >= 78:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def check_repo_security_md(repo_dir: str | None) -> bool:
    if not repo_dir or not os.path.isdir(repo_dir):
        return False
    for rel in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        if os.path.isfile(os.path.join(repo_dir, rel)):
            return True
    return False


def scan_sarif_errors(sarif_path: str) -> tuple[int, list[str]]:
    """Count error/CRITICAL/HIGH results in a single SARIF 2.1.0 report."""
    with open(sarif_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    hits: list[str] = []
    for run in doc.get("runs", []) if isinstance(doc, dict) else []:
        if not isinstance(run, dict):
            continue
        for res in run.get("results", []) if isinstance(run.get("results"), list) else []:
            if not isinstance(res, dict):
                continue
            lv = str(res.get("level", "")).lower()
            sev = str((res.get("properties") or {}).get("severity", "")).upper()
            if lv == "error" or sev in ("CRITICAL", "HIGH"):
                rid = str(res.get("ruleId", "UNKNOWN"))
                msg = str((res.get("message") or {}).get("text", ""))[:80]
                hits.append(f"{rid}: {msg}")
    return len(hits), hits


def audit_soc2_mini(
    evidence: dict[str, Any] | None = None,
    evidence_file: str = "soc2_evidence.json",
    sarif_path: str | None = None,
    repo_dir: str | None = None,
    as_of: datetime.date | None = None,
) -> dict[str, Any]:
    """Run all 8 core SOC 2 Mini rules (SOCM001-SOCM008)."""
    as_of = as_of or datetime.date(2026, 6, 1)
    ev = evidence or {}
    findings: list[Finding] = []

    def emit(rid: str, subject: str, message: str, file_path: str = "", evidence_str: str = "") -> None:
        m = RULES[rid]
        findings.append(
            Finding(
                rule_id=m.rule_id,
                severity=m.severity,
                soc2=m.soc2,
                title=m.title,
                message=message,
                subject=subject,
                file_path=file_path or evidence_file,
                remediation=m.remediation,
                evidence=evidence_str,
            )
        )

    if ev:
        ac = ev.get("access_control", {}) if isinstance(ev.get("access_control"), dict) else {}
        cm = ev.get("change_management", {}) if isinstance(ev.get("change_management"), dict) else {}
        dp = ev.get("data_protection", {}) if isinstance(ev.get("data_protection"), dict) else {}
        lg = ev.get("logging_monitoring", {}) if isinstance(ev.get("logging_monitoring"), dict) else {}
        av = ev.get("availability_governance", {}) if isinstance(ev.get("availability_governance"), dict) else {}

        # SOCM001: Quarterly access review
        ar_age = _days_since(ac.get("last_access_review_date"), as_of)
        if ar_age is None or ar_age > 90 or ac.get("access_review_approved") is not True:
            emit(
                "SOCM001",
                "access_control.access_review",
                f"Quarterly user access review is missing, unapproved, or expired (age={ar_age}d > 90d).",
                evidence_str=f"date={ac.get('last_access_review_date')}",
            )

        # SOCM002: 100% MFA coverage
        mfa = ac.get("mfa_coverage_percent", 0)
        if not isinstance(mfa, (int, float)) or mfa < 100 or ac.get("sso_enforced") is not True:
            emit(
                "SOCM002",
                "access_control.mfa",
                f"MFA coverage ({mfa}%) is below 100% or SSO is not enforced.",
                evidence_str=f"mfa={mfa}%, sso={ac.get('sso_enforced')}",
            )

        # SOCM003: Branch protection & peer review
        if (
            cm.get("branch_protection_enabled") is not True
            or cm.get("allow_force_push") is True
            or cm.get("peer_review_required") is not True
            or cm.get("self_merged_prs_count", 0) > 0
        ):
            emit(
                "SOCM003",
                "change_management.branch_protection",
                "Main branch protection is disabled, force-push is allowed, or self-merged PRs exist.",
                evidence_str=f"protected={cm.get('branch_protection_enabled')}, self_merged={cm.get('self_merged_prs_count')}",
            )

        # SOCM004: Encryption at rest & TLS >= 1.2
        tls_v = str(dp.get("min_tls_version", "")).strip()
        if dp.get("encryption_at_rest") is not True or tls_v not in ("1.2", "1.3", "TLSv1.2", "TLSv1.3"):
            emit(
                "SOCM004",
                "data_protection.encryption",
                f"Encryption at rest ({dp.get('encryption_at_rest')}) or minimum TLS version ('{tls_v or 'unset'}') fails SOC 2 baseline.",
                evidence_str=f"at_rest={dp.get('encryption_at_rest')}, tls={tls_v}",
            )

        # SOCM005: Audit log retention >= 365 days & immutable
        ret = lg.get("audit_log_retention_days", 0)
        if not isinstance(ret, int) or ret < 365 or lg.get("immutable_log_storage") is not True:
            emit(
                "SOCM005",
                "logging_monitoring.retention",
                f"Audit log retention ({ret}d < 365d) or immutable log storage ({lg.get('immutable_log_storage')}) is non-compliant.",
                evidence_str=f"retention={ret}d, immutable={lg.get('immutable_log_storage')}",
            )

        # SOCM006: Backups & DR restore drill <= 180d
        dr_age = _days_since(av.get("last_dr_restore_drill_date"), as_of)
        if av.get("automated_backups_encrypted") is not True or dr_age is None or dr_age > 180:
            emit(
                "SOCM006",
                "availability.backups_dr",
                f"Encrypted backups disabled or DR restore drill stale (age={dr_age}d > 180d).",
                evidence_str=f"backups={av.get('automated_backups_encrypted')}, dr_age={dr_age}d",
            )

        # SOCM007: SECURITY.md, IRP, and vendor risk review <= 365d
        has_secmd = lg.get("security_md_present") is True or check_repo_security_md(repo_dir)
        vr_age = _days_since(av.get("last_vendor_risk_review_date"), as_of)
        if not has_secmd or lg.get("irp_documented") is not True or vr_age is None or vr_age > 365:
            emit(
                "SOCM007",
                "governance.irp_vendor",
                f"Missing SECURITY.md ({has_secmd}), Incident Response Plan ({lg.get('irp_documented')}), or vendor review stale (age={vr_age}d).",
                evidence_str=f"security_md={has_secmd}, irp={lg.get('irp_documented')}, vr_age={vr_age}d",
            )

    # SOCM008: Open SARIF error findings
    if sarif_path:
        err_count, samples = scan_sarif_errors(sarif_path)
        if err_count > 0:
            emit(
                "SOCM008",
                "sarif.open_errors",
                f"{err_count} open error/CRITICAL/HIGH security findings found in SARIF report '{os.path.basename(sarif_path)}'.",
                file_path=os.path.basename(sarif_path),
                evidence_str=samples[0],
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    score, grade = compute_score(findings)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "organization": str(ev.get("organization", "Unnamed Organization")),
        "as_of_date": as_of.isoformat(),
        "score": score,
        "grade": grade,
        "severity_counts": sev_counts,
        "evidence_sha256": hashlib.sha256(json.dumps(ev, sort_keys=True).encode("utf-8")).hexdigest() if ev else "",
        "findings": [f.to_dict() for f in findings],
    }


def render_output(result: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, indent=2, ensure_ascii=False)
    if fmt == "markdown":
        c = result["severity_counts"]
        lines = [
            f"# {result['tool']} v{result['version']} — SOC 2 Readiness Report",
            "",
            f"- **Organization**: `{result['organization']}`",
            f"- **Score**: `{result['score']}/100` (**Grade {result['grade']}**)",
            f"- **Findings**: `{len(result['findings'])}` (CRITICAL: {c['CRITICAL']}, HIGH: {c['HIGH']})",
            "",
        ]
        if not result["findings"]:
            lines.append("> PASS: All 8 core SOC 2 Mini evidence checks passed.")
        else:
            lines.extend(["| Rule | Severity | SOC 2 | Subject | Detail |", "| :-: | :-: | :-: | :--- | :--- |"])
            for f in result["findings"]:
                lines.append(f"| `{f['rule_id']}` | **{f['severity']}** | `{f['soc2']}` | `{f['subject']}` | {f['message']} |")
        lines.append("\n_Need 28 SOC 2 + ISO 27001 + NIST 800-53 rules, multi-tool SARIF deduplication & PBC HTML packs? Upgrade to **SOC2EvidenceGuard Pro (LS-75, $99)** at https://laabe-studio.pages.dev/_")
        return "\n".join(lines)

    c = result["severity_counts"]
    lines = [
        f"{result['tool']} v{result['version']} — Free Offline SOC 2 Evidence Scanner",
        f"Org: {result['organization']} | Score: {result['score']}/100 (Grade: {result['grade']}) | Findings: {len(result['findings'])}",
        f"Severity Summary: CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} MEDIUM={c['MEDIUM']} LOW={c['LOW']}",
        "-" * 74,
    ]
    if not result["findings"]:
        lines.append("PASS: All 8 core SOC 2 evidence checks passed cleanly.")
    else:
        for idx, f in enumerate(result["findings"], 1):
            lines.append(f"[{idx:02d}] [{f['severity']}] {f['rule_id']} [SOC2:{f['soc2']}] {f['title']}")
            lines.append(f"     Detail: {f['message']}")
            lines.append(f"     Fix: {f['remediation']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="soc2_mini.py",
        description=f"{TOOL_NAME} v{__version__} — Free Zero-Dependency SOC 2 Evidence & Repo Scanner (MIT)",
    )
    p.add_argument("evidence", nargs="?", help="Path to SOC 2 evidence JSON file")
    p.add_argument("--sarif", help="Optional SARIF 2.1.0 scan report to check for open error findings")
    p.add_argument("--repo", help="Optional repository directory to verify SECURITY.md presence")
    p.add_argument("--as-of", default="2026-06-01", help="Reference audit date YYYY-MM-DD (default: 2026-06-01)")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format")
    p.add_argument("--output", "-o", help="Write report to file")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (SOCM001-SOCM008)")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULES):
            m = RULES[rid]
            print(f"{m.rule_id} [{m.severity:<8}] [SOC2:{m.soc2:<11}] {m.title}")
        return 0

    if not args.evidence and not args.sarif:
        parser.error("Provide an evidence JSON file and/or --sarif file.")

    try:
        as_of = datetime.date.fromisoformat(args.as_of)
    except ValueError:
        print(f"ERROR: Invalid --as-of date '{args.as_of}'.", file=sys.stderr)
        return 2

    ev_data: dict[str, Any] | None = None
    ev_name = "soc2_evidence.json"
    if args.evidence:
        if not os.path.isfile(args.evidence):
            print(f"ERROR: File not found: {args.evidence}", file=sys.stderr)
            return 2
        ev_name = os.path.basename(args.evidence)
        with open(args.evidence, "r", encoding="utf-8") as fh:
            ev_data = json.load(fh)

    if args.sarif and not os.path.isfile(args.sarif):
        print(f"ERROR: SARIF file not found: {args.sarif}", file=sys.stderr)
        return 2

    res = audit_soc2_mini(ev_data, ev_name, sarif_path=args.sarif, repo_dir=args.repo, as_of=as_of)
    rendered = render_output(res, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in res["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
