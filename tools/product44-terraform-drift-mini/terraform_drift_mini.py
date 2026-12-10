#!/usr/bin/env python3
"""TerraformDrift Mini (Product 44) — Free Zero-Dependency Terraform State & Drift Scanner.

MIT Licensed single-file Python 3.11+ CLI with 8 core rules (TFDM001-TFDM008).
Upgrade to TerraformDriftGuard Pro (LS-85, $89) for all 28 rules, --policy, HTML & SARIF 2.1.0,
or LS-87 ($599) 700-SKU 100-Seat Enterprise DevSecOps Ultimate Suite at https://laabe-studio.pages.dev/.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple


__version__ = "1.0.0"
__sku__ = "Product44"
__product__ = "TerraformDrift Mini"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


MINI_RULES: Dict[str, MiniRule] = {
    "TFDM001": MiniRule(
        "TFDM001", "CRITICAL",
        "Plaintext Cloud Access/Secret/Private Key in Terraform State",
        "Rotate exposed keys immediately and migrate secrets out of .tfstate into KMS/Vault.",
    ),
    "TFDM002": MiniRule(
        "TFDM002", "CRITICAL",
        "Plaintext Database or Admin Password in Terraform State/Plan",
        "Enable manage_master_user_password=true or ephemeral secrets and rotate passwords.",
    ),
    "TFDM003": MiniRule(
        "TFDM003", "HIGH",
        "Sensitive Terraform Output Missing 'sensitive = true'",
        "Mark secret-bearing outputs with 'sensitive = true' or remove them from outputs.",
    ),
    "TFDM004": MiniRule(
        "TFDM004", "CRITICAL",
        "Local Backend or Unencrypted/Unlocked Remote S3 State Backend",
        "Use remote S3 backend with encrypt=true, kms_key_id, and dynamodb_table or use_lockfile=true.",
    ),
    "TFDM005": MiniRule(
        "TFDM005", "CRITICAL",
        "Destructive Delete/Replace Planned on Database or KMS Key",
        "Block plan immediately, verify snapshot backups, and add lifecycle { prevent_destroy = true }.",
    ),
    "TFDM006": MiniRule(
        "TFDM006", "CRITICAL",
        "Destructive Delete/Replace Planned on Storage Bucket",
        "Halt bucket deletion until data retention and migration are verified.",
    ),
    "TFDM007": MiniRule(
        "TFDM007", "HIGH",
        "Out-of-Band Live Drift or Missing 'prevent_destroy' on Stateful Resource",
        "Reconcile manual console drift via reviewed PR and enforce lifecycle { prevent_destroy = true }.",
    ),
    "TFDM008": MiniRule(
        "TFDM008", "CRITICAL",
        "Wildcard IAM Privilege or 0.0.0.0/0 Sensitive Port Exposure",
        "Enforce least-privilege IAM actions/resources and restrict SSH/RDP/DB ingress CIDRs.",
    ),
}

DB_KMS_TYPES = {
    "aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table",
    "google_sql_database_instance", "azurerm_postgresql_flexible_server",
    "aws_kms_key", "google_kms_crypto_key", "azurerm_key_vault",
}
BUCKET_TYPES = {"aws_s3_bucket", "google_storage_bucket", "azurerm_storage_account"}
CRED_KEYS = {"secret_key", "access_key", "private_key_pem", "private_key", "client_secret", "api_key"}
PASS_KEYS = {"password", "master_password", "admin_password", "db_password", "connection_string"}
SENS_OUT_RE = re.compile(r"(password|secret|token|private_key|access_key|api_key|dsn)", re.IGNORECASE)
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 6379, 27017}


def _nonempty_literal(val: Any) -> bool:
    if val is None or isinstance(val, (bool, int, float)):
        return False
    s = str(val).strip()
    if not s or s.lower() in {"null", "none", '""', "''"}:
        return False
    return not s.startswith(("var.", "local.", "data.", "module.", "${"))


def _walk_pairs(obj: Any) -> Iterable[Tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k), v
            if isinstance(v, (dict, list)):
                yield from _walk_pairs(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_pairs(item)


def _add(findings: List[MiniFinding], rule_id: str, file_path: str, line: int, resource: str, msg: str) -> None:
    r = MINI_RULES[rule_id]
    findings.append(MiniFinding(r.rule_id, r.severity, r.title, file_path, max(1, line), resource, msg, r.remediation))


def _check_iam_and_sg(res_type: str, addr: str, attrs: Dict[str, Any], fp: str, findings: List[MiniFinding]) -> None:
    if res_type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_role_policy_attachment"}:
        pol_arn = str(attrs.get("policy_arn", ""))
        pol_doc = str(attrs.get("policy", ""))
        if "AdministratorAccess" in pol_arn or ('"Action"' in pol_doc and '"*"' in pol_doc and '"Resource"' in pol_doc):
            _add(findings, "TFDM008", fp, 1, addr, f"Wildcard or AdministratorAccess IAM grant on {addr}.")

    if res_type == "aws_security_group":
        for rule in attrs.get("ingress") or []:
            if not isinstance(rule, dict):
                continue
            cidrs = list(rule.get("cidr_blocks") or []) + list(rule.get("ipv6_cidr_blocks") or [])
            if not any(c in {"0.0.0.0/0", "::/0"} for c in cidrs):
                continue
            proto = str(rule.get("protocol", "")).lower()
            try:
                fp_port = int(rule.get("from_port", 0))
                tp_port = int(rule.get("to_port", 0))
            except (TypeError, ValueError):
                fp_port, tp_port = 0, 65535
            if proto in {"-1", "all"} or any(fp_port <= sp <= tp_port for sp in SENSITIVE_PORTS):
                _add(findings, "TFDM008", fp, 1, addr, f"Security group {addr} exposes sensitive ports {fp_port}-{tp_port} to 0.0.0.0/0.")
                break


def audit_tfstate_data(data: Dict[str, Any], fp: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    for oname, oobj in (data.get("outputs") or {}).items():
        if not isinstance(oobj, dict):
            continue
        if SENS_OUT_RE.search(oname) and not oobj.get("sensitive"):
            _add(findings, "TFDM003", fp, 1, f"output.{oname}", f"Sensitive output '{oname}' is not marked sensitive=true.")
        val = oobj.get("value")
        if _nonempty_literal(val):
            low = oname.lower()
            if "key" in low or ("-----BEGIN " in str(val) and "PRIVATE KEY-----" in str(val)):
                _add(findings, "TFDM001", fp, 1, f"output.{oname}", f"Plaintext key exported in output '{oname}'.")
            elif "password" in low or "connection_string" in low:
                _add(findings, "TFDM002", fp, 1, f"output.{oname}", f"Plaintext password exported in output '{oname}'.")

    for res in data.get("resources") or []:
        if not isinstance(res, dict):
            continue
        rtype = str(res.get("type", ""))
        addr = f"{rtype}.{res.get('name', '')}"
        for inst in res.get("instances") or []:
            attrs = (inst or {}).get("attributes") or {}
            if not isinstance(attrs, dict):
                continue
            seen_k = False
            seen_p = False
            for k, v in _walk_pairs(attrs):
                kl = k.lower()
                if not seen_k and (
                    (isinstance(v, str) and "-----BEGIN " in v and "PRIVATE KEY-----" in v)
                    or (kl in CRED_KEYS and _nonempty_literal(v))
                ):
                    _add(findings, "TFDM001", fp, 1, addr, f"Plaintext credential attribute '{k}' found in {addr}.")
                    seen_k = True
                elif not seen_p and kl in PASS_KEYS and _nonempty_literal(v):
                    _add(findings, "TFDM002", fp, 1, addr, f"Plaintext password attribute '{k}' found in {addr}.")
                    seen_p = True
            _check_iam_and_sg(rtype, addr, attrs, fp, findings)
    return findings


def audit_plan_data(data: Dict[str, Any], fp: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    for rc in data.get("resource_changes") or []:
        if not isinstance(rc, dict):
            continue
        addr = str(rc.get("address") or f"{rc.get('type', '')}.{rc.get('name', '')}")
        rtype = str(rc.get("type", ""))
        ch = rc.get("change") or {}
        actions = [str(a).lower() for a in (ch.get("actions") or [])]
        if "delete" in actions:
            if rtype in DB_KMS_TYPES:
                _add(findings, "TFDM005", fp, 1, addr, f"Destructive [{'/'.join(actions)}] planned on {addr}.")
            elif rtype in BUCKET_TYPES:
                _add(findings, "TFDM006", fp, 1, addr, f"Destructive [{'/'.join(actions)}] planned on storage bucket {addr}.")
        after = ch.get("after")
        if isinstance(after, dict):
            for k, v in _walk_pairs(after):
                if k.lower() in PASS_KEYS and _nonempty_literal(v):
                    _add(findings, "TFDM002", fp, 1, addr, f"Plaintext password '{k}' in planned change for {addr}.")
                    break
            _check_iam_and_sg(rtype, addr, after, fp, findings)

    for dr in data.get("resource_drift") or []:
        if not isinstance(dr, dict):
            continue
        addr = str(dr.get("address") or f"{dr.get('type', '')}.{dr.get('name', '')}")
        actions = [str(a).lower() for a in ((dr.get("change") or {}).get("actions") or [])]
        if any(a in {"update", "delete", "create"} for a in actions):
            _add(findings, "TFDM007", fp, 1, addr, f"Out-of-band live drift ({'/'.join(actions)}) detected on {addr}.")
    return findings


def audit_hcl_text(text: str, fp: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    # TFDM004: backend checks
    if re.search(r'backend\s+"local"\s*\{', text):
        _add(findings, "TFDM004", fp, 1, 'terraform.backend["local"]', "Local Terraform state backend configured.")
    m_s3 = re.search(r'backend\s+"s3"\s*\{([^}]*)\}', text, re.DOTALL)
    if m_s3:
        body = m_s3.group(1)
        has_enc = bool(re.search(r"\bencrypt\s*=\s*true\b", body))
        has_lock = bool(re.search(r"\b(?:dynamodb_table|use_lockfile)\s*=", body))
        if not has_enc or not has_lock:
            _add(findings, "TFDM004", fp, 1, 'terraform.backend["s3"]', "S3 remote backend missing encrypt=true or state locking.")

    # TFDM003: output missing sensitive = true
    for m_out in re.finditer(r'output\s+"([^"]+)"\s*\{([^}]*)\}', text, re.DOTALL):
        oname, obody = m_out.group(1), m_out.group(2)
        if SENS_OUT_RE.search(oname) and not re.search(r"\bsensitive\s*=\s*true\b", obody):
            line_no = text[: m_out.start()].count("\n") + 1
            _add(findings, "TFDM003", fp, line_no, f"output.{oname}", f"Sensitive output '{oname}' missing sensitive = true.")

    # TFDM007: stateful DB/KMS/S3 missing prevent_destroy = true
    for m_res in re.finditer(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text):
        rtype, rname = m_res.group(1), m_res.group(2)
        if rtype not in (DB_KMS_TYPES | BUCKET_TYPES):
            continue
        # Extract balanced block body
        depth = 0
        idx = m_res.end() - 1
        end = len(text)
        while idx < len(text):
            if text[idx] == "{":
                depth += 1
            elif text[idx] == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
            idx += 1
        rbody = text[m_res.end() : end]
        if not re.search(r"\bprevent_destroy\s*=\s*true\b", rbody):
            line_no = text[: m_res.start()].count("\n") + 1
            _add(findings, "TFDM007", fp, line_no, f"{rtype}.{rname}", f"Stateful resource {rtype}.{rname} missing lifecycle {{ prevent_destroy = true }}.")

    # TFDM008: AdministratorAccess or 0.0.0.0/0 SSH/DB in HCL
    if "AdministratorAccess" in text:
        _add(findings, "TFDM008", fp, 1, "hcl.iam", "AdministratorAccess policy attachment detected in HCL.")
    if '"0.0.0.0/0"' in text and re.search(r"\bfrom_port\s*=\s*(?:22|3389|3306|5432|6379|27017|0)\b", text):
        _add(findings, "TFDM008", fp, 1, "hcl.security_group", "Ingress exposes sensitive port to 0.0.0.0/0 in HCL.")
    return findings


def scan_files(targets: List[str]) -> Tuple[List[str], List[MiniFinding], int, str]:
    paths: List[Path] = []
    for raw in targets:
        p = Path(raw)
        if p.is_file():
            paths.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".tf", ".tfstate", ".json"}:
                    paths.append(child)

    scanned: List[str] = []
    findings: List[MiniFinding] = []
    for fp in paths:
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        low = fp.name.lower()
        if low.endswith(".tf"):
            scanned.append(str(fp))
            findings.extend(audit_hcl_text(text, str(fp)))
        elif low.endswith((".tfstate", ".json")):
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            if "resource_changes" in data or "resource_drift" in data:
                scanned.append(str(fp))
                findings.extend(audit_plan_data(data, str(fp)))
            elif "resources" in data or "outputs" in data or low.endswith(".tfstate"):
                scanned.append(str(fp))
                findings.extend(audit_tfstate_data(data, str(fp)))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 60 else "F")))
    return scanned, findings, score, grade


def format_output(scanned: List[str], findings: List[MiniFinding], score: int, grade: str, fmt: str) -> str:
    if fmt == "json":
        return json.dumps({
            "tool": __product__,
            "sku": __sku__,
            "version": __version__,
            "score": score,
            "grade": grade,
            "scanned_files": scanned,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }, indent=2) + "\n"
    if fmt in {"md", "markdown"}:
        lines = [
            f"# {__product__} Report ({__sku__})",
            "",
            f"- **Score**: `{score}/100` (Grade `{grade}`) | **Files**: `{len(scanned)}` | **Findings**: `{len(findings)}`",
            "",
        ]
        if not findings:
            lines.append("> **PASS** — Zero core Terraform drift or state secret findings.")
        else:
            lines.extend(["| Severity | Rule | Resource | Finding |", "| :--- | :--- | :--- | :--- |"])
            for f in findings:
                lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.resource}` | {f.message} |")
        lines.append("\n*Need all 28 rules, --policy, HTML & SARIF 2.1.0? Upgrade to **TerraformDriftGuard Pro (LS-85, $89)** or **700-SKU 100-Seat Ultimate Suite (LS-87, $599)** at https://laabe-studio.pages.dev/*\n")
        return "\n".join(lines)

    lines = [
        f"=== {__product__} ({__sku__}) v{__version__} ===",
        f"Score: {score}/100 (Grade {grade}) | Scanned: {len(scanned)} | Findings: {len(findings)}",
        "-" * 68,
    ]
    if not findings:
        lines.append("PASS: No core Terraform state or destructive drift issues detected.")
    else:
        for i, f in enumerate(findings, start=1):
            lines.append(f"[{i:02d}] [{f.severity}] {f.rule_id} — {f.resource} ({f.file_path}:{f.line})")
            lines.append(f"     {f.message}")
            lines.append(f"     Fix: {f.remediation}")
    lines.append("-" * 68)
    lines.append("Upgrade: LS-85 TerraformDriftGuard Pro ($89, 28 rules + SARIF) | LS-87 700-SKU 100-Seat Suite ($599)")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="terraform_drift_mini",
        description=f"{__product__} ({__sku__}) — Free Zero-Dependency Terraform State & Drift Scanner",
    )
    p.add_argument("targets", nargs="*", help="Files or directories (.tfstate, plan.json, .tf)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown", "md"], default="text")
    p.add_argument("--output", "-o", help="Write report to file")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules and exit")
    p.add_argument("--version", action="version", version=f"{__product__} {__version__} ({__sku__})")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid in sorted(MINI_RULES.keys()):
            r = MINI_RULES[rid]
            print(f"{r.rule_id} [{r.severity:8s}] — {r.title}")
        return 0

    if not args.targets:
        p.print_help(sys.stderr)
        return 1

    scanned, findings, score, grade = scan_files(args.targets)
    rendered = format_output(scanned, findings, score, grade, args.format)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on == "none":
        return 0
    thresh = SEVERITY_ORDER[args.fail_on.upper()]
    return 2 if any(SEVERITY_ORDER.get(f.severity, 0) >= thresh for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
