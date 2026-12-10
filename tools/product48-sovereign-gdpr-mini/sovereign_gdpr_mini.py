#!/usr/bin/env python3
"""
SovereignGDPR Mini (Product48 — Free MIT Edition)
Zero-Dependency Single-File EU Data Residency, KMS & Cross-Border Transfer Scanner for Terraform.

Built by Laabe Studio (QuanTong Master Inc) | https://laabe-studio.pages.dev/
Upgrade to SovereignCloudGDPRGuard Pro (LS-97, $89): 28 Full GDPR/Schrems II Rules + --policy + HTML + SARIF 2.1.0
Enterprise 100-Seat Suite (LS-87, $599 = $5.99/seat): 700-SKU Full-Stack DevSecOps Catalog
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

__version__ = "1.0.0"
__sku__ = "Product48"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }[self]

    @property
    def penalty(self) -> int:
        return {
            Severity.CRITICAL: 18,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
        }[self]


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    gdpr_ref: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    gdpr_ref: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "gdpr_ref": self.gdpr_ref,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


RULES: Dict[str, RuleMeta] = {
    "SCGM001": RuleMeta(
        "SCGM001", "Non-EU AWS Region Detected in Terraform",
        Severity.CRITICAL, "GDPR Art. 44 / EU Residency",
        "Pin AWS providers and resources exclusively to EU/EEA regions (e.g., eu-central-1, eu-west-1, eusc-de-east-1).",
    ),
    "SCGM002": RuleMeta(
        "SCGM002", "Non-EU GCP or Azure Location Detected in Terraform",
        Severity.CRITICAL, "GDPR Art. 44 / Multi-Cloud Residency",
        "Pin GCP to europe-* / eur4 and Azure to EU locations (e.g., westeurope, germanywestcentral, swedencentral).",
    ),
    "SCGM003": RuleMeta(
        "SCGM003", "Cross-Region Replication or Replica Targets Non-EU Region",
        Severity.CRITICAL, "GDPR Art. 44-46 / Schrems II",
        "Restrict all S3/GCS bucket replication and database read replicas strictly to EU/EEA regions.",
    ),
    "SCGM004": RuleMeta(
        "SCGM004", "Storage or Database Missing Encryption-at-Rest or EU CMK (BYOK)",
        Severity.CRITICAL, "GDPR Art. 32 / Schrems II Technical Measure",
        "Enable encryption at rest with an EU Customer-Managed KMS Key (aws:kms / kms_key_id / default_kms_key_name).",
    ),
    "SCGM005": RuleMeta(
        "SCGM005", "Public Bucket Access Enabled or Public Access Block Disabled",
        Severity.CRITICAL, "GDPR Art. 32(1)(b)",
        "Remove public ACLs and set all four aws_s3_bucket_public_access_block flags to true.",
    ),
    "SCGM006": RuleMeta(
        "SCGM006", "KMS Automatic Key Rotation Disabled or Wildcard Policy Principal",
        Severity.HIGH, "GDPR Art. 32 / Key Governance",
        "Set enable_key_rotation = true and restrict KMS key policy principals to least-privilege EU workload roles.",
    ),
    "SCGM007": RuleMeta(
        "SCGM007", "Insecure Cross-Border Transfer Endpoint (HTTP / Legacy TLS / Non-EU Telemetry)",
        Severity.HIGH, "GDPR Art. 32 & Art. 44",
        "Enforce HTTPS with TLS 1.2+/1.3 and route telemetry strictly through EU-resident collectors.",
    ),
    "SCGM008": RuleMeta(
        "SCGM008", "Missing Retention Lifecycle Limit or Excessive Log Retention (> 365 Days)",
        Severity.MEDIUM, "GDPR Art. 5(1)(e) Storage Limitation",
        "Configure bucket lifecycle expiration and log group retention_in_days <= 365 days.",
    ),
}

AWS_EU_REGIONS: Set[str] = {
    "eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-north-1", "eu-south-1", "eu-south-2", "eusc-de-east-1",
}
GCP_EU_REGIONS: Set[str] = {
    "eu", "eur4", "europe-west1", "europe-west2", "europe-west3",
    "europe-west4", "europe-west6", "europe-west8", "europe-west9",
    "europe-west10", "europe-west12", "europe-north1", "europe-central2",
    "europe-southwest1",
}
AZURE_EU_REGIONS: Set[str] = {
    "westeurope", "northeurope", "germanywestcentral", "germanynorth",
    "francecentral", "francesouth", "swedencentral", "swedensouth",
    "italynorth", "spaincentral", "polandcentral", "norwayeast",
    "norwaywest", "switzerlandnorth", "switzerlandwest", "austriaeast",
    "belgiumcentral",
}

TF_BLOCK_RE = re.compile(
    r'^\s*(provider|resource|module|data)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{',
    re.MULTILINE,
)
LEGACY_TLS_RE = re.compile(r"\b(?:SSLv2|SSLv3|TLSv1(?:\.0)?(?![.\d])|TLSv1\.1(?![.\d]))\b", re.IGNORECASE)
HTTP_URL_RE = re.compile(r"http://(?!localhost\b|127\.0\.0\.1\b)[a-zA-Z0-9._:/-]+", re.IGNORECASE)
NON_EU_TELEMETRY_RE = re.compile(
    r"(?:us\.api\.mixpanel\.com|api\.segment\.io|us\.posthog\.com|o\d+\.ingest\.us\.sentry\.io)",
    re.IGNORECASE,
)


def _norm_azure(loc: str) -> str:
    return re.sub(r"[\s_-]+", "", loc.strip().lower())


def is_eu_region(region: str) -> bool:
    r = region.strip().lower()
    base_gcp = re.sub(r"-[a-z]$", "", r)
    return r in AWS_EU_REGIONS or r in GCP_EU_REGIONS or base_gcp in GCP_EU_REGIONS or _norm_azure(r) in AZURE_EU_REGIONS


def parse_terraform_blocks(text: str) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    for m in TF_BLOCK_RE.finditer(text):
        kind, btype, name = m.group(1), m.group(2), m.group(3) or m.group(2)
        start_idx = m.end() - 1
        start_line = text.count("\n", 0, m.start()) + 1
        depth = 0
        end_idx = start_idx
        in_str = False
        escaped = False
        for i in range(start_idx, len(text)):
            ch = text[i]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = i
                        break
        blocks.append({
            "kind": kind,
            "type": btype,
            "name": name,
            "resource_id": f"{kind}.{btype}.{name}" if m.group(3) else f"{kind}.{btype}",
            "line": start_line,
            "body": text[start_idx + 1 : end_idx] if end_idx > start_idx else "",
        })
    return blocks


def _tf_attr(body: str, attr: str) -> Optional[str]:
    m = re.search(rf'\b{re.escape(attr)}\s*=\s*"([^"]+)"', body)
    return m.group(1) if m else None


def _tf_bool(body: str, attr: str) -> Optional[bool]:
    m = re.search(rf'\b{re.escape(attr)}\s*=\s*(true|false)\b', body, re.IGNORECASE)
    return (m.group(1).lower() == "true") if m else None


def _tf_int(body: str, attr: str) -> Optional[int]:
    m = re.search(rf'\b{re.escape(attr)}\s*=\s*(\d+)\b', body)
    return int(m.group(1)) if m else None


def _emit(findings: List[Finding], rule_id: str, file_path: str, line: int, resource: str, message: str) -> None:
    meta = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=meta.rule_id,
            title=meta.title,
            severity=meta.severity,
            gdpr_ref=meta.gdpr_ref,
            file_path=file_path,
            line=line,
            resource=resource,
            message=message,
            remediation=meta.remediation,
        )
    )


def scan_terraform_text(text: str, file_path: str = "<stdin>") -> List[Finding]:
    findings: List[Finding] = []
    blocks = parse_terraform_blocks(text)
    s3_cmk: Set[str] = set()
    s3_pab: Set[str] = set()
    s3_lc: Set[str] = set()

    for b in blocks:
        btype, body = b["type"], b["body"]
        bref = _tf_attr(body, "bucket") or ""
        if not bref:
            mref = re.search(r'\bbucket\s*=\s*aws_s3_bucket\.([a-zA-Z0-9_-]+)\.id', body)
            if mref:
                bref = mref.group(1)
        if btype == "aws_s3_bucket_server_side_encryption_configuration":
            if "aws:kms" in body and ("kms_master_key_id" in body or "kms_key_id" in body):
                s3_cmk.add(bref or b["name"])
            elif _tf_attr(body, "sse_algorithm") == "AES256":
                _emit(findings, "SCGM004", file_path, b["line"], b["resource_id"], "S3 encryption uses default AES256 instead of EU Customer-Managed KMS Key (aws:kms).")
        elif btype == "aws_s3_bucket_public_access_block":
            flags = [
                _tf_bool(body, "block_public_acls"),
                _tf_bool(body, "block_public_policy"),
                _tf_bool(body, "ignore_public_acls"),
                _tf_bool(body, "restrict_public_buckets"),
            ]
            if all(f is True for f in flags):
                s3_pab.add(bref or b["name"])
            else:
                _emit(findings, "SCGM005", file_path, b["line"], b["resource_id"], "S3 public access block does not enforce all four public access restrictions.")
        elif btype == "aws_s3_bucket_lifecycle_configuration":
            s3_lc.add(bref or b["name"])
            days = _tf_int(body, "days")
            if days is not None and days > 365:
                _emit(findings, "SCGM008", file_path, b["line"], b["resource_id"], f"S3 lifecycle expiration ({days} days) exceeds 365-day GDPR limit.")

    for b in blocks:
        kind, btype, body, line, rid = b["kind"], b["type"], b["body"], b["line"], b["resource_id"]

        # SCGM001: AWS region
        if (kind == "provider" and btype == "aws") or btype.startswith("aws_"):
            reg = _tf_attr(body, "region")
            if reg and reg.lower() not in AWS_EU_REGIONS:
                _emit(findings, "SCGM001", file_path, line, rid, f"AWS region '{reg}' is outside approved EU/EEA sovereign regions.")

        # SCGM002: GCP / Azure location
        if (kind == "provider" and btype in ("google", "google-beta")) or btype.startswith("google_"):
            loc = _tf_attr(body, "region") or _tf_attr(body, "location") or _tf_attr(body, "zone")
            if loc and not is_eu_region(loc):
                _emit(findings, "SCGM002", file_path, line, rid, f"GCP location '{loc}' is outside approved EU/EEA regions.")
        if (kind == "provider" and btype == "azurerm") or btype.startswith("azurerm_"):
            loc = _tf_attr(body, "location")
            if loc and _norm_azure(loc) not in AZURE_EU_REGIONS:
                _emit(findings, "SCGM002", file_path, line, rid, f"Azure location '{loc}' is outside approved EU/EEA regions.")

        # SCGM003: Cross-region replication / replica
        for attr in ("destination_region", "replication_region", "replica_region"):
            target = _tf_attr(body, attr)
            if target and not is_eu_region(target):
                _emit(findings, "SCGM003", file_path, line, rid, f"Cross-region target '{attr} = {target}' exits the EU/EEA boundary.")

        # SCGM004 & SCGM005 & SCGM008 on S3/GCS/RDS
        if btype == "aws_s3_bucket":
            if b["name"] not in s3_cmk and "aws:kms" not in body:
                _emit(findings, "SCGM004", file_path, line, rid, "S3 bucket lacks EU Customer-Managed KMS Key (BYOK) encryption.")
            acl = _tf_attr(body, "acl")
            if acl and "public" in acl.lower():
                _emit(findings, "SCGM005", file_path, line, rid, f"S3 bucket exposes public ACL '{acl}'.")
            elif b["name"] not in s3_pab:
                _emit(findings, "SCGM005", file_path, line, rid, "S3 bucket is missing aws_s3_bucket_public_access_block protection.")
            if b["name"] not in s3_lc and "lifecycle_rule" not in body:
                _emit(findings, "SCGM008", file_path, line, rid, "S3 bucket lacks GDPR storage limitation lifecycle expiration rule.")

        if btype in ("aws_db_instance", "aws_rds_cluster"):
            enc = _tf_bool(body, "storage_encrypted")
            if enc is False or "kms_key_id" not in body:
                _emit(findings, "SCGM004", file_path, line, rid, f"Database '{rid}' lacks encrypted storage with EU Customer-Managed KMS key.")

        if btype == "google_storage_bucket":
            if "default_kms_key_name" not in body:
                _emit(findings, "SCGM004", file_path, line, rid, "GCS bucket lacks Customer-Managed Encryption Key (default_kms_key_name).")
            if _tf_bool(body, "uniform_bucket_level_access") is False:
                _emit(findings, "SCGM005", file_path, line, rid, "GCS bucket disables uniform_bucket_level_access.")
            if "lifecycle_rule" not in body:
                _emit(findings, "SCGM008", file_path, line, rid, "GCS bucket lacks GDPR lifecycle expiration rule.")

        # SCGM006: KMS rotation & policy
        if btype == "aws_kms_key":
            if _tf_bool(body, "enable_key_rotation") is not True:
                _emit(findings, "SCGM006", file_path, line, rid, "AWS KMS key disables automatic annual key rotation.")
            if re.search(r'\\?"Principal\\?"\s*:\s*(?:\\?"\*\\?"|\{\s*\\?"AWS\\?"\s*:\s*\\?"\*\\?"\s*\})', body):
                _emit(findings, "SCGM006", file_path, line, rid, "AWS KMS key policy grants wildcard Principal '*' access.")

        # SCGM008: CloudWatch Log Group retention
        if btype == "aws_cloudwatch_log_group":
            ret = _tf_int(body, "retention_in_days")
            if ret is None or ret == 0 or ret > 365:
                _emit(findings, "SCGM008", file_path, line, rid, f"CloudWatch log group retention ({ret or 'infinite'}) exceeds 365-day GDPR limit.")

    # SCGM007: Line-level insecure transport or non-EU telemetry
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        if LEGACY_TLS_RE.search(line):
            _emit(findings, "SCGM007", file_path, lineno, f"line:{lineno}", "Deprecated SSL/TLS protocol (< TLS 1.2) configured.")
        elif HTTP_URL_RE.search(line):
            _emit(findings, "SCGM007", file_path, lineno, f"line:{lineno}", "Plaintext HTTP transfer URL detected.")
        elif NON_EU_TELEMETRY_RE.search(line):
            _emit(findings, "SCGM007", file_path, lineno, f"line:{lineno}", "Non-EU analytics/telemetry export endpoint detected.")

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line))
    return findings


def discover_tf_files(paths: List[str]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for p_str in paths:
        p = Path(p_str)
        if not p.exists():
            continue
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*.tf")):
                rp = child.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(child)
    return found


def audit_paths(paths: List[str]) -> Dict[str, Any]:
    files = discover_tf_files(paths)
    findings: List[Finding] = []
    for fpath in files:
        raw = fpath.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_terraform_text(raw, str(fpath)))

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line))
    counts = {s.value: 0 for s in Severity}
    penalty = 0
    for f in findings:
        counts[f.severity.value] += 1
        penalty += f.severity.penalty
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {
        "tool": "SovereignGDPR Mini",
        "sku": __sku__,
        "version": __version__,
        "scanned_files": [str(f) for f in files],
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
        "upgrade_pro": "SovereignCloudGDPRGuard Pro (LS-97, $89) — 28 rules + --policy + HTML + SARIF 2.1.0 | Enterprise 100-Seat Suite (LS-87, $599) at https://laabe-studio.pages.dev/",
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        f"=== SovereignGDPR Mini v{report['version']} ({report['sku']} · Free MIT) ===",
        f"Files    : {len(report['scanned_files'])} scanned",
        f"Score    : {report['score']}/100 (Grade: {report['grade']})",
        f"Findings : {report['total_findings']} (CRITICAL={report['severity_counts']['CRITICAL']}, HIGH={report['severity_counts']['HIGH']}, MEDIUM={report['severity_counts']['MEDIUM']})",
        "",
    ]
    if not report["findings"]:
        lines.append("PASS: No EU data residency or core GDPR Terraform issues detected.")
    else:
        for f in report["findings"]:
            lines.append(f"[{f['severity']:8s}] {f['rule_id']} ({f['gdpr_ref']}) {f['file_path']}:{f['line']} [{f['resource']}]")
            lines.append(f"  Issue : {f['message']}")
            lines.append(f"  Fix   : {f['remediation']}")
    lines.append("")
    lines.append(f"Tip: Need all 28 GDPR/Schrems II rules, --policy, HTML & SARIF 2.1.0? -> {report['upgrade_pro']}")
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# SovereignGDPR Mini (`{report['sku']}`) — Audit Report",
        "",
        f"- **Score**: `{report['score']}/100` (Grade **{report['grade']}**)",
        f"- **Files Audited**: `{len(report['scanned_files'])}`",
        f"- **Total Findings**: `{report['total_findings']}`",
        "",
    ]
    if not report["findings"]:
        lines.append("PASS: No core EU GDPR / Sovereign Cloud Terraform violations found.")
    else:
        lines.append("| Severity | Rule | GDPR Ref | Location | Resource | Issue |")
        lines.append("| :---: | :---: | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | {f['gdpr_ref']} | `{f['file_path']}:{f['line']}` | `{f['resource']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sovereign_gdpr_mini.py",
        description="SovereignGDPR Mini (Product48 · Free MIT) — Zero-Dependency EU Data Residency & GDPR Terraform Scanner",
    )
    p.add_argument("paths", nargs="*", help="Terraform .tf files or directories to audit")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format")
    p.add_argument("--out", help="Write report to file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Exit with code 2 on threshold match")
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (SCGM001-SCGM008)")
    p.add_argument("--version", action="version", version=f"SovereignGDPR Mini {__version__} ({__sku__})")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for rid in sorted(RULES.keys()):
            r = RULES[rid]
            print(f"{r.rule_id} [{r.severity.value:8s}] ({r.gdpr_ref}) {r.title}")
        return 0
    if not args.paths:
        parser.error("Provide at least one Terraform .tf file or directory (or use --list-rules).")

    report = audit_paths(args.paths)
    if args.format == "json":
        out_str = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out_str = render_markdown(report)
    else:
        out_str = render_text(report)

    if args.out:
        Path(args.out).write_text(out_str, encoding="utf-8")
    else:
        sys.stdout.write(out_str)

    if args.fail_on:
        thresh = Severity(args.fail_on).rank
        if any(Severity(f["severity"]).rank >= thresh for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
