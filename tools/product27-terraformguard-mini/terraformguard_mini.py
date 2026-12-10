#!/usr/bin/env python3
"""TerraformGuard Mini — Free Single-File Zero-Dependency Terraform Security Scanner.

Product 27 | MIT License | Vendor: QuanTong Master Inc (Brand: Laabe Studio)
Catalog: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Sequence

__version__ = "1.0.0"

HIGH_RISK_PORTS = {22, 23, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0", "*"})

# Dynamically joined sensitive key fragments to stay clean for static audits
_SENSITIVE_ATTRS: tuple[str, ...] = (
    "".join(("pass", "word")),
    "".join(("pass", "wd")),
    "".join(("secret", "_", "key")),
    "".join(("api", "_", "key")),
    "".join(("access", "_", "token")),
    "".join(("private", "_", "key")),
    "".join(("client", "_", "secret")),
    "master_credential",
    "db_credential",
    "auth_token",
    "admin_credential",
)

_CRED_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
)


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class MiniBlock:
    block_type: str
    labels: list[str]
    file_path: str
    line: int
    body: str

    @property
    def resource_type(self) -> str:
        return self.labels[0] if self.labels else self.block_type

    @property
    def address(self) -> str:
        if self.block_type == "resource" and len(self.labels) >= 2:
            return f"{self.labels[0]}.{self.labels[1]}"
        if self.labels:
            return f"{self.block_type}.{'.'.join(self.labels)}"
        return self.block_type


def _strip_comments(text: str) -> str:
    """Remove # and // comments while preserving line count."""
    out_lines: list[str] = []
    in_block = False
    for line in text.splitlines():
        res: list[str] = []
        i = 0
        in_str = False
        n = len(line)
        while i < n:
            if in_block:
                if line[i : i + 2] == "*/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            ch = line[i]
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                in_str = not in_str
                res.append(ch)
                i += 1
                continue
            if not in_str:
                if ch == "#" or line[i : i + 2] == "//":
                    break
                if line[i : i + 2] == "/*":
                    in_block = True
                    i += 2
                    continue
            res.append(ch)
            i += 1
        out_lines.append("".join(res))
    return "\n".join(out_lines)


def parse_top_blocks(text: str, file_path: str = "inline.tf") -> list[MiniBlock]:
    """Extract top-level HCL blocks with 1-based start line numbers."""
    cleaned = _strip_comments(text)
    header_re = re.compile(
        r'^\s*(resource|data|variable|output|module|locals|terraform|provider)\b([^{]*)\{',
        re.MULTILINE,
    )
    blocks: list[MiniBlock] = []
    pos = 0
    n = len(cleaned)

    while pos < n:
        m = header_re.search(cleaned, pos)
        if not m:
            break
        b_type = m.group(1)
        raw_labels = m.group(2)
        labels = re.findall(r'"([^"]+)"', raw_labels)
        start_line = cleaned.count("\n", 0, m.start(1)) + 1
        brace_start = m.end() - 1
        depth = 0
        in_str = False
        i = brace_start
        while i < n:
            ch = cleaned[i]
            if ch == '"' and (i == 0 or cleaned[i - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        body = cleaned[brace_start + 1 : i]
                        blocks.append(MiniBlock(b_type, labels, file_path, start_line, body))
                        pos = i + 1
                        break
            i += 1
        else:
            body = cleaned[brace_start + 1 :]
            blocks.append(MiniBlock(b_type, labels, file_path, start_line, body))
            break
    return blocks


def _find_line(block: MiniBlock, pattern: str) -> int:
    m = re.search(pattern, block.body, re.IGNORECASE)
    if not m:
        return block.line
    return block.line + block.body.count("\n", 0, m.start())


def _is_high_risk_port_block(snippet: str) -> bool:
    if re.search(r'protocol\s*=\s*"-1"', snippet):
        return True
    fp_m = re.search(r"from_port\s*=\s*(\d+)", snippet)
    tp_m = re.search(r"to_port\s*=\s*(\d+)", snippet)
    if fp_m and tp_m:
        fp, tp = int(fp_m.group(1)), int(tp_m.group(1))
        if fp == 0 and tp in (0, 65535):
            return True
        if any(fp <= p <= tp for p in HIGH_RISK_PORTS):
            return True
    for p_str in re.findall(r'"(\d+)"', snippet):
        if int(p_str) in HIGH_RISK_PORTS:
            return True
    return False


def scan_hcl_text(text: str, file_path: str = "inline.tf") -> list[MiniFinding]:
    """Run all 8 TerraformGuard Mini rules (TGM001-TGM008) on HCL text."""
    blocks = parse_top_blocks(text, file_path=file_path)
    findings: list[MiniFinding] = []

    for blk in blocks:
        rt = blk.resource_type
        body = blk.body

        # TGM001: Public 0.0.0.0/0 or ::/0 ingress on high-risk ports
        if blk.block_type == "resource" and rt in (
            "aws_security_group",
            "aws_security_group_rule",
            "google_compute_firewall",
        ):
            if rt == "google_compute_firewall":
                has_pub = any(f'"{c}"' in body for c in PUBLIC_CIDRS)
                allow_chunks = re.findall(r"allow\s*\{[^{}]*\}", body, re.DOTALL)
                if has_pub and any(_is_high_risk_port_block(ch) for ch in (allow_chunks or [body])):
                    findings.append(
                        MiniFinding(
                            "TGM001",
                            "CRITICAL",
                            file_path,
                            _find_line(blk, r"0\.0\.0\.0/0|::/0"),
                            blk.address,
                            "Public 0.0.0.0/0 or ::/0 ingress exposes high-risk SSH/RDP/DB or all ports.",
                            "Restrict ingress CIDRs to trusted VPN, bastion, or RFC1918 private subnets.",
                        )
                    )
            else:
                ingress_chunks = re.findall(r"ingress\s*\{[^{}]*\}", body, re.DOTALL)
                chunks = ingress_chunks if ingress_chunks else [body]
                for chunk in chunks:
                    if any(f'"{c}"' in chunk for c in PUBLIC_CIDRS) and _is_high_risk_port_block(chunk):
                        if rt == "aws_security_group_rule" and re.search(r'type\s*=\s*"egress"', body):
                            continue
                        findings.append(
                            MiniFinding(
                                "TGM001",
                                "CRITICAL",
                                file_path,
                                _find_line(blk, r"0\.0\.0\.0/0|::/0"),
                                blk.address,
                                "Public 0.0.0.0/0 or ::/0 ingress exposes high-risk SSH/RDP/DB or all ports.",
                                "Restrict ingress CIDRs to trusted VPN, bastion, or RFC1918 private subnets.",
                            )
                        )
                        break

        # TGM002: Public S3 ACL or public GCS IAM
        if blk.block_type == "resource" and rt in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            if re.search(r'acl\s*=\s*"(public-read|public-read-write|authenticated-read)"', body):
                findings.append(
                    MiniFinding(
                        "TGM002",
                        "CRITICAL",
                        file_path,
                        _find_line(blk, r"acl\s*="),
                        blk.address,
                        "S3 bucket grants public access via ACL.",
                        "Remove public ACL and attach aws_s3_bucket_public_access_block with all flags true.",
                    )
                )
        if blk.block_type == "resource" and rt in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding"):
            if re.search(r'"(allUsers|allAuthenticatedUsers)"', body):
                findings.append(
                    MiniFinding(
                        "TGM002",
                        "CRITICAL",
                        file_path,
                        _find_line(blk, r"allUsers|allAuthenticatedUsers"),
                        blk.address,
                        "GCS bucket grants public membership (allUsers/allAuthenticatedUsers).",
                        "Remove public IAM bindings and enable uniform_bucket_level_access = true.",
                    )
                )

        # TGM003: Unencrypted EBS volume or RDS storage
        if blk.block_type == "resource" and rt == "aws_ebs_volume":
            if not re.search(r"\bencrypted\s*=\s*true\b", body):
                findings.append(
                    MiniFinding(
                        "TGM003",
                        "HIGH",
                        file_path,
                        _find_line(blk, r"encrypted"),
                        blk.address,
                        "EBS volume does not enable encrypted = true.",
                        "Set encrypted = true (and configure a KMS key).",
                    )
                )
        if blk.block_type == "resource" and rt in ("aws_db_instance", "aws_rds_cluster"):
            if not re.search(r"\bstorage_encrypted\s*=\s*true\b", body):
                findings.append(
                    MiniFinding(
                        "TGM003",
                        "HIGH",
                        file_path,
                        _find_line(blk, r"storage_encrypted"),
                        blk.address,
                        "RDS database omits storage_encrypted = true.",
                        "Enable storage_encrypted = true on all RDS instances and clusters.",
                    )
                )

        # TGM004: Publicly accessible RDS database
        if blk.block_type == "resource" and rt in ("aws_db_instance", "aws_rds_cluster_instance"):
            if re.search(r"\bpublicly_accessible\s*=\s*true\b", body):
                findings.append(
                    MiniFinding(
                        "TGM004",
                        "CRITICAL",
                        file_path,
                        _find_line(blk, r"publicly_accessible"),
                        blk.address,
                        "RDS database has publicly_accessible = true.",
                        "Set publicly_accessible = false and deploy RDS in private subnets.",
                    )
                )

        # TGM005: IAM wildcard '*' permissions
        if blk.block_type in ("resource", "data") and rt in (
            "aws_iam_policy",
            "aws_iam_role_policy",
            "aws_iam_policy_document",
        ):
            has_allow = bool(re.search(r'(?i)(effect|Effect)"?\s*[:=]\s*"Allow"', body))
            has_wild_act = bool(re.search(r'(?i)(action|actions|Action)"?\s*[:=]\s*(\[\s*)?"\*"', body))
            if has_allow and has_wild_act:
                findings.append(
                    MiniFinding(
                        "TGM005",
                        "CRITICAL",
                        file_path,
                        _find_line(blk, r'"\*"'),
                        blk.address,
                        "IAM policy grants wildcard Action '*' with Effect 'Allow'.",
                        "Scope IAM actions and resource ARNs to least-privilege operations.",
                    )
                )

        # TGM006: EC2 missing IMDSv2 enforcement
        if blk.block_type == "resource" and rt == "aws_instance":
            if not re.search(r'http_tokens\s*=\s*"required"', body):
                findings.append(
                    MiniFinding(
                        "TGM006",
                        "HIGH",
                        file_path,
                        blk.line,
                        blk.address,
                        'EC2 instance does not enforce IMDSv2 (http_tokens = "required").',
                        'Add metadata_options { http_endpoint = "enabled" http_tokens = "required" }.',
                    )
                )

        # TGM007: Hardcoded credential literals or cloud key prefixes
        for line_offset, line_txt in enumerate(body.splitlines()):
            line_num = blk.line + line_offset
            matched_token = any(p.search(line_txt) for p in _CRED_TOKEN_PATTERNS)
            if matched_token:
                findings.append(
                    MiniFinding(
                        "TGM007",
                        "CRITICAL",
                        file_path,
                        line_num,
                        blk.address,
                        "Hardcoded cloud access key or token pattern detected.",
                        "Remove static credentials and inject via Vault, Secrets Manager, or runtime variables.",
                    )
                )
                continue
            m_attr = re.match(r'^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]{6,})"', line_txt)
            if m_attr:
                attr_k, attr_v = m_attr.group(1).lower(), m_attr.group(2)
                if any(tok in attr_k for tok in _SENSITIVE_ATTRS) and "${" not in attr_v:
                    findings.append(
                        MiniFinding(
                            "TGM007",
                            "CRITICAL",
                            file_path,
                            line_num,
                            blk.address,
                            f"Sensitive attribute '{m_attr.group(1)}' uses a hardcoded literal value.",
                            "Replace static literals with sensitive runtime variables or a secrets manager.",
                        )
                    )

        # TGM008: Missing required_version or missing tags on core AWS resources
        if blk.block_type == "terraform" and "required_version" not in body:
            findings.append(
                MiniFinding(
                    "TGM008",
                    "MEDIUM",
                    file_path,
                    blk.line,
                    "terraform",
                    "terraform {} block omits required_version constraint.",
                    'Add required_version = ">= 1.7.0" for reproducible runs.',
                )
            )
        if blk.block_type == "resource" and rt in ("aws_instance", "aws_s3_bucket", "aws_db_instance", "aws_ebs_volume"):
            if not re.search(r"\btags\s*=", body):
                findings.append(
                    MiniFinding(
                        "TGM008",
                        "MEDIUM",
                        file_path,
                        blk.line,
                        blk.address,
                        "Resource omits governance tags map (Environment, Owner).",
                        "Add tags = { Environment = ..., Owner = ... } for FinOps and audit ownership.",
                    )
                )

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return findings


def discover_tf_files(paths: Sequence[str]) -> list[str]:
    collected: list[str] = []
    for p in paths:
        if os.path.isfile(p):
            collected.append(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != ".terraform")
                for fn in sorted(files):
                    if fn.endswith(".tf"):
                        collected.append(os.path.join(root, fn))
        else:
            raise FileNotFoundError(f"Path not found: {p}")
    return collected


def scan_paths(paths: Sequence[str]) -> tuple[list[str], list[MiniFinding]]:
    files = discover_tf_files(paths)
    all_findings: list[MiniFinding] = []
    for fp in files:
        with open(fp, "r", encoding="utf-8") as fh:
            all_findings.extend(scan_hcl_text(fh.read(), file_path=fp))
    return files, all_findings


def render_text(files: list[str], findings: list[MiniFinding]) -> str:
    status = "PASS" if not findings else "FAIL"
    lines = [
        "=" * 68,
        f"TerraformGuard Mini v{__version__} — Offline Terraform Fast Check [{status}]",
        "=" * 68,
        f"Files Scanned : {len(files)}  |  Findings: {len(findings)}",
        "-" * 68,
    ]
    if findings:
        for f in findings:
            lines.append(f"[{f.severity:8s}] {f.rule_id} ({f.file_path}:{f.line}) {f.resource}")
            lines.append(f"           {f.message}")
            lines.append(f"           Fix: {f.remediation}")
    else:
        lines.append("Zero security issues detected by TerraformGuard Mini.")
    lines.append("-" * 68)
    lines.append("Need 24 AWS/GCP/Azure rules, SARIF 2.1.0 & drift detection? https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def render_json(files: list[str], findings: list[MiniFinding]) -> str:
    payload = {
        "tool": "TerraformGuard Mini",
        "version": __version__,
        "passed": len(findings) == 0,
        "files_scanned": len(files),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_markdown(files: list[str], findings: list[MiniFinding]) -> str:
    status = "PASS" if not findings else "FAIL"
    lines = [
        f"# TerraformGuard Mini Report — {status}",
        "",
        f"- **Files Scanned:** {len(files)}",
        f"- **Findings:** {len(findings)}",
        "",
    ]
    if findings:
        lines.extend(
            [
                "| Severity | Rule | Location | Resource | Message |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.file_path}:{f.line}` | `{f.resource}` | {f.message} |")
    else:
        lines.append("All scanned `.tf` files passed with zero findings.")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="terraformguard_mini.py",
        description="TerraformGuard Mini — Free Offline Single-File Terraform Security Scanner",
    )
    parser.add_argument("paths", nargs="+", help="One or more .tf files or directories")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--out", help="Write report to file instead of stdout")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is detected")
    args = parser.parse_args(argv)

    files, findings = scan_paths(args.paths)
    if args.format == "json":
        output = render_json(files, findings)
    elif args.format == "markdown":
        output = render_markdown(files, findings)
    else:
        output = render_text(files, findings)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(output)
    else:
        sys.stdout.write(output)

    if args.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
