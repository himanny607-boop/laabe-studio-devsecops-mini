#!/usr/bin/env python3
"""Product 55 — CloudFinOps Mini: Free Zero-Dependency Multi-Cloud & Kubernetes Cost Waste Scanner (MIT).

8 Core Rules (FINM001-FINM008) with built-in Monthly/Annual USD waste preview.
Upgrade Path:
  - LS-120 ($129): 120th Edition MultiCloud FinOps & Kubernetes CostGuard Pro (32 rules FIN001-FIN032, cost_estimator.py, --savings-report, Dark-Gold HTML, SARIF 2.1.0)
  - LS-115 ($799): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite ($2.66/seat, 300 perpetual seats)
Website: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
SKU = "Product55"
PRODUCT_NAME = "CloudFinOps Mini"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
UPSELL_LS120 = (
    "Upgrade to LS-120 ($129) — 120th Edition MultiCloud FinOps & Kubernetes CostGuard Pro "
    "(32 rules FIN001-FIN032, full cost_estimator.py --savings-report, Dark-Gold HTML, --policy, SARIF 2.1.0)"
)
UPSELL_LS115 = (
    "Or equip 300 engineers with LS-115 ($799 = $2.66/seat) — "
    "900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite"
)

SUPPORTED_EXTENSIONS = {".tf", ".tfvars", ".yml", ".yaml", ".json"}
EXCLUDED_DIRS = {".git", "__pycache__", ".terraform", "node_modules", ".venv", "venv"}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
SEVERITY_PENALTY = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 2}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    cloud: str
    title: str
    remediation: str
    est_monthly_usd: float


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    cloud: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    est_monthly_usd: float

    @property
    def est_annual_usd(self) -> float:
        return round(self.est_monthly_usd * 12.0, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cloud": self.cloud,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "est_monthly_usd": round(self.est_monthly_usd, 2),
            "est_annual_usd": self.est_annual_usd,
        }


RULES: List[MiniRule] = [
    MiniRule(
        "FINM001", "HIGH", "AWS",
        "Unattached EBS Volume or Legacy gp2 Storage Waste",
        "Delete orphaned EBS volumes and migrate gp2 to gp3 for instant 20% savings.",
        40.0,
    ),
    MiniRule(
        "FINM002", "HIGH", "Multi-Cloud",
        "Cloud Storage Bucket (S3/GCS/Azure) Missing Lifecycle Policy",
        "Attach Intelligent-Tiering / Nearline / Cool-Archive lifecycle transition rules.",
        150.0,
    ),
    MiniRule(
        "FINM003", "CRITICAL", "AWS",
        "NAT Gateway Deployed Without S3/DynamoDB Gateway VPC Endpoint",
        "Create free Gateway VPC Endpoints for S3/DynamoDB to eliminate NAT data processing fees.",
        257.85,
    ),
    MiniRule(
        "FINM004", "CRITICAL", "Multi-Cloud",
        "On-Demand GPU Compute Node Without Spot/Preemptible or Auto-Stop",
        "Shift training/batch GPU instances (p4d/g5/a2-highgpu/Standard_NC) to Spot/Preemptible pools.",
        880.0,
    ),
    MiniRule(
        "FINM005", "CRITICAL", "Kubernetes",
        "Kubernetes Workload Missing Container resources.requests or resources.limits",
        "Set right-sized CPU and memory requests & limits on all container specs.",
        190.0,
    ),
    MiniRule(
        "FINM006", "HIGH", "Kubernetes",
        "Static High-Replica Kubernetes Deployment (>= 3) Missing HPA",
        "Add a HorizontalPodAutoscaler to scale replicas down during off-peak hours.",
        210.0,
    ),
    MiniRule(
        "FINM007", "HIGH", "Multi-Cloud",
        "Oversized Kubernetes PVC (>= 500Gi) or Infinite CloudWatch Log Retention",
        "Rightsize PVCs (< 500Gi) and set retention_in_days on CloudWatch Log Groups.",
        110.0,
    ),
    MiniRule(
        "FINM008", "MEDIUM", "Multi-Cloud",
        "Cloud Resource Missing Mandatory FinOps Chargeback Tags",
        "Add cost_center, owner, and environment tags to enable showback/chargeback.",
        45.0,
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def discover_files(targets: List[str]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for t in targets:
        p = Path(t)
        if not p.exists():
            continue
        if p.is_file():
            rp = p.resolve()
            if rp not in seen and p.suffix.lower() in SUPPORTED_EXTENSIONS:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in EXCLUDED_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    if child.name.lower() == "delivery_manifest.json":
                        continue
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(child)
    return sorted(found, key=lambda x: str(x))


def extract_tf_blocks(content: str, resource_type: str) -> List[Tuple[str, str, int]]:
    pat = re.compile(rf'resource\s+"{re.escape(resource_type)}"\s+"([^"]+)"\s*\{{', re.MULTILINE)
    blocks: List[Tuple[str, str, int]] = []
    for m in pat.finditer(content):
        name = m.group(1)
        start = m.start()
        line_no = content.count("\n", 0, start) + 1
        brace = m.end() - 1
        depth = 0
        end = len(content)
        for i in range(brace, len(content)):
            if content[i] == "{":
                depth += 1
            elif content[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        blocks.append((name, content[start:end], line_no))
    return blocks


def split_yaml_docs(content: str) -> List[Tuple[str, int]]:
    docs: List[Tuple[str, int]] = []
    parts = re.split(r"(?m)^---\s*$", content)
    offset = 0
    for part in parts:
        sl = content.count("\n", 0, offset) + 1
        if part.strip():
            docs.append((part, sl))
        offset += len(part) + 4
    return docs


def _mk(rule_id: str, path: str, line: int, evidence: str, usd: Optional[float] = None, cloud: Optional[str] = None) -> MiniFinding:
    r = RULE_MAP[rule_id]
    return MiniFinding(
        rule_id=r.rule_id,
        severity=r.severity,
        cloud=cloud or r.cloud,
        title=r.title,
        file_path=path,
        line=max(1, line),
        evidence=evidence,
        remediation=r.remediation,
        est_monthly_usd=round(r.est_monthly_usd if usd is None else usd, 2),
    )


def scan_targets(targets: List[str]) -> Dict[str, Any]:
    files = discover_files(targets)
    docs: List[Tuple[str, str, str]] = []
    for fp in files:
        docs.append((str(fp), fp.suffix.lower(), fp.read_text(encoding="utf-8", errors="replace")))

    all_tf = "\n".join(c for _, ext, c in docs if ext in {".tf", ".tfvars"})
    all_yaml = "\n".join(c for _, ext, c in docs if ext in {".yml", ".yaml"})
    attachments = extract_tf_blocks(all_tf, "aws_volume_attachment")
    hpa_targets = set(re.findall(r"scaleTargetRef:[\s\S]{0,140}?name\s*:\s*([A-Za-z0-9_-]+)", all_yaml))

    findings: List[MiniFinding] = []
    gpu_pat = re.compile(r'"((?:p4d|p3|g5|g4dn)\.[a-z0-9]+|a2-highgpu-[a-z0-9]+|Standard_N[CD][a-zA-Z0-9_]+)"', re.I)

    for path, ext, content in docs:
        if ext in {".tf", ".tfvars"}:
            # FINM001: unattached EBS or gp2
            for name, block, line in extract_tf_blocks(content, "aws_ebs_volume"):
                attached = any(f"aws_ebs_volume.{name}.id" in ab for _, ab, _ in attachments)
                is_gp2 = bool(re.search(r'type\s*=\s*"gp2"', block))
                if not attached or is_gp2:
                    m_sz = re.search(r"size\s*=\s*(\d+)", block)
                    sz = int(m_sz.group(1)) if m_sz else 500
                    usd = round(sz * (0.10 if not attached else 0.02), 2)
                    reason = "unattached" if not attached else "legacy gp2"
                    findings.append(_mk("FINM001", path, line, f'aws_ebs_volume "{name}" ({sz}GiB) is {reason}', usd))

            # FINM002: missing storage lifecycle
            for name, block, line in extract_tf_blocks(content, "aws_s3_bucket"):
                has_lc = "lifecycle_rule" in block or (f"aws_s3_bucket.{name}.id" in all_tf and "aws_s3_bucket_lifecycle_configuration" in all_tf)
                if not has_lc:
                    findings.append(_mk("FINM002", path, line, f'aws_s3_bucket "{name}" missing lifecycle configuration', 150.0, "AWS"))
            for name, block, line in extract_tf_blocks(content, "google_storage_bucket"):
                if "lifecycle_rule" not in block:
                    findings.append(_mk("FINM002", path, line, f'google_storage_bucket "{name}" missing lifecycle_rule', 125.0, "GCP"))
            for name, block, line in extract_tf_blocks(content, "azurerm_storage_account"):
                if "azurerm_storage_management_policy" not in all_tf:
                    findings.append(_mk("FINM002", path, line, f'azurerm_storage_account "{name}" missing lifecycle management policy', 120.0, "Azure"))

            # FINM003: NAT gateway without S3 VPC endpoint
            has_s3_ep = "aws_vpc_endpoint" in all_tf and ".s3" in all_tf
            for name, _block, line in extract_tf_blocks(content, "aws_nat_gateway"):
                if not has_s3_ep:
                    findings.append(_mk("FINM003", path, line, f'aws_nat_gateway "{name}" deployed without S3 Gateway VPC Endpoint'))

            # FINM004: On-Demand GPU node
            for rtype, prov in [("aws_instance", "AWS"), ("google_compute_instance", "GCP"), ("azurerm_linux_virtual_machine", "Azure")]:
                for name, block, line in extract_tf_blocks(content, rtype):
                    m = gpu_pat.search(block)
                    if m and not re.search(r"(spot|preemptible|instance_market_options|auto_stop)", block, re.I):
                        findings.append(_mk("FINM004", path, line, f'{rtype} "{name}" uses On-Demand GPU {m.group(1)} without Spot/Preemptible', 880.0, prov))

            # FINM007 (TF side): CloudWatch Log Group infinite retention
            for name, block, line in extract_tf_blocks(content, "aws_cloudwatch_log_group"):
                if "retention_in_days" not in block:
                    findings.append(_mk("FINM007", path, line, f'aws_cloudwatch_log_group "{name}" missing retention_in_days', 65.0, "AWS"))

            # FINM008: missing FinOps tags
            for rtype, prov in [("aws_instance", "AWS"), ("google_compute_instance", "GCP"), ("azurerm_linux_virtual_machine", "Azure")]:
                for name, block, line in extract_tf_blocks(content, rtype):
                    missing = [t for t in ("cost_center", "owner", "environment") if not re.search(rf'\b{t}\s*=', block)]
                    if missing:
                        findings.append(_mk("FINM008", path, line, f'{rtype} "{name}" missing FinOps tags: {", ".join(missing)}', 45.0, prov))

        elif ext in {".yml", ".yaml"}:
            for ydoc, sl in split_yaml_docs(content):
                # FINM005: missing requests/limits
                if re.search(r"^kind\s*:\s*(Deployment|StatefulSet|DaemonSet)\b", ydoc, re.MULTILINE):
                    if "requests:" not in ydoc or "limits:" not in ydoc:
                        findings.append(_mk("FINM005", path, sl, "Kubernetes workload missing container resources.requests or resources.limits"))
                # FINM006: static high replicas without HPA
                if re.search(r"^kind\s*:\s*Deployment\b", ydoc, re.MULTILINE):
                    m_rep = re.search(r"replicas\s*:\s*(\d+)", ydoc)
                    m_name = re.search(r"metadata:[\s\S]{0,120}?name\s*:\s*([A-Za-z0-9_-]+)", ydoc)
                    reps = int(m_rep.group(1)) if m_rep else 1
                    dname = m_name.group(1) if m_name else "deployment"
                    if reps >= 3 and dname not in hpa_targets:
                        findings.append(_mk("FINM006", path, sl, f'Deployment "{dname}" has static replicas={reps} without HorizontalPodAutoscaler'))
                # FINM007 (K8s side): oversized PVC >= 500Gi
                if re.search(r"^kind\s*:\s*PersistentVolumeClaim\b", ydoc, re.MULTILINE):
                    m_st = re.search(r"storage\s*:\s*[\"']?(\d+)(Gi|Ti)[\"']?", ydoc)
                    if m_st:
                        gib = int(m_st.group(1)) * (1024 if m_st.group(2) == "Ti" else 1)
                        if gib >= 500:
                            findings.append(_mk("FINM007", path, sl, f"PersistentVolumeClaim requests oversized {gib}Gi (>= 500Gi)", round((gib - 200) * 0.12, 2), "Kubernetes"))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] += 1
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - min(100, penalty))
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "FAIL"
    monthly = round(sum(f.est_monthly_usd for f in findings), 2)
    annual = round(monthly * 12.0, 2)
    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "status": status,
        "severity_counts": counts,
        "estimated_monthly_usd": monthly,
        "estimated_annual_usd": annual,
        "findings": [f.to_dict() for f in findings],
        "upgrade_paths": {
            "pro_flagship_ls120": UPSELL_LS120,
            "enterprise_300seat_ls115": UPSELL_LS115,
            "website": WEBSITE,
        },
    }


def should_fail(report: Dict[str, Any], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    return any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"])


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 78,
        f"{report['product_name']} ({report['sku']}) v{report['version']} — Free MIT Edition",
        f"Vendor: {VENDOR} | {WEBSITE}",
        "=" * 78,
        f"Status        : {report['status']}  |  Score: {report['score']}/100  |  Files: {report['files_scanned']}  |  Rules: {report['rules_evaluated']}",
        f"Est. Savings  : ${report['estimated_monthly_usd']:,.2f}/month  |  ${report['estimated_annual_usd']:,.2f}/year",
        "-" * 78,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core FinOps waste findings detected in Mini scan.")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"[{idx:02d}] {f['rule_id']} [{f['severity']}] ({f['cloud']}) {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}  |  Est: ${f['est_monthly_usd']:,.2f}/mo (${f['est_annual_usd']:,.2f}/yr)")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines += [
        "-" * 78,
        f"[PRO UPGRADE] {UPSELL_LS120}",
        f"[ENTERPRISE ] {UPSELL_LS115}",
        f"[WEBSITE    ] {WEBSITE}",
        "=" * 78,
    ]
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# {report['product_name']} ({report['sku']}) — Audit Report",
        "",
        f"- **Status**: `{report['status']}` | **Score**: `{report['score']}/100` | **Files Scanned**: `{report['files_scanned']}`",
        f"- **Estimated Recoverable Spend**: `${report['estimated_monthly_usd']:,.2f}/mo` (`${report['estimated_annual_usd']:,.2f}/yr`)",
        "",
    ]
    if not report["findings"]:
        lines.append("> **PASS** — No core FinOps waste issues found.")
    else:
        lines.append("| # | Rule | Severity | Cloud | Monthly USD | Location | Finding |")
        lines.append("| :-: | :--- | :---: | :--- | ---: | :--- | :--- |")
        for idx, f in enumerate(report["findings"], 1):
            lines.append(
                f"| {idx} | `{f['rule_id']}` | **{f['severity']}** | {f['cloud']} | "
                f"${f['est_monthly_usd']:,.2f} | `{f['file_path']}:{f['line']}` | {f['title']} |"
            )
    lines += [
        "",
        "---",
        f"- **Pro Flagship**: {UPSELL_LS120}",
        f"- **Enterprise 300-Seat**: {UPSELL_LS115}",
        f"- **Storefront**: {WEBSITE}",
        "",
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloud_finops_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dep Multi-Cloud & Kubernetes FinOps Scanner",
    )
    p.add_argument("targets", nargs="*", help="Files or directories to scan (.tf, .yml, .yaml, .json)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write output report to file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules FINM001-FINM008")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.cloud:<11s}) {r.title} (~${r.est_monthly_usd:,.0f}/mo)")
        return 0
    if not args.targets:
        parser.error("Provide at least one file or directory (or use --list-rules).")
    report = scan_targets(args.targets)
    if args.format == "json":
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 1 if should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
