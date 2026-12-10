#!/usr/bin/env python3
"""Product 56 — VaultHCL Mini: Free Zero-Dependency HashiCorp Vault HCL & PKI Security Scanner (MIT).

8 Core Rules (VLTM001-VLTM008) with built-in Wildcard & Sudo Policy Risk Preview.
Upgrade Path:
  - LS-122 ($129 Dark-Gold Flagship): HashiCorp Vault & PKI Secrets Governance Guard Pro
    (32 rules VLT001-VLT032, policy_graph.py & --policy-graph escalation topology, Dark-Gold HTML, --policy, SARIF 2.1.0)
  - LS-115 ($799 = $2.66/seat): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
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
SKU = "Product56"
PRODUCT_NAME = "VaultHCL Mini"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
UPSELL_LS122 = (
    "Upgrade to LS-122 ($129 Dark-Gold Flagship) — HashiCorp Vault & PKI Secrets Governance Guard Pro "
    "(32 rules VLT001-VLT032, policy_graph.py --policy-graph, Dark-Gold Executive HTML, --policy, SARIF 2.1.0)"
)
UPSELL_LS115 = (
    "Or equip 300 engineers with LS-115 ($799 = $2.66/seat) — "
    "900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite"
)

SUPPORTED_EXTENSIONS = {".hcl", ".json", ".yml", ".yaml"}
EXCLUDED_DIRS = {".git", "__pycache__", ".terraform", "node_modules", ".venv", "venv"}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
SEVERITY_PENALTY = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 2}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    domain: str
    title: str
    remediation: str
    risk_weight: int


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    domain: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    risk_weight: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "risk_weight": self.risk_weight,
        }


RULES: List[MiniRule] = [
    MiniRule(
        "VLTM001", "CRITICAL", "Vault TLS",
        "Vault Listener Disables TLS (tls_disable = 1 / true)",
        "Set tls_disable = 0 and configure valid tls_cert_file & tls_key_file.",
        25,
    ),
    MiniRule(
        "VLTM002", "CRITICAL", "Vault ACL",
        "ACL Policy Grants Root-Equivalent 'sudo' Capability",
        "Remove 'sudo' from application policies and use break-glass workflows for root-protected endpoints.",
        30,
    ),
    MiniRule(
        "VLTM003", "CRITICAL", "Vault ACL",
        "ACL Policy Catch-All Wildcard path \"*\" or \"/*\"",
        "Replace path \"*\" with explicit mount- and app-scoped paths.",
        30,
    ),
    MiniRule(
        "VLTM004", "CRITICAL", "Vault ACL",
        "Self-Escalation Write Access on sys/policies/* or auth/token/create*",
        "Revoke create/update access on sys/policies/*, sys/auth/*, and auth/token/create* from non-admin roles.",
        28,
    ),
    MiniRule(
        "VLTM005", "CRITICAL", "Vault PKI",
        "PKI Role Sets allow_any_name = true or Excessive max_ttl (> 720h)",
        "Set allow_any_name = false, pin allowed_domains, and keep max_ttl <= 720h (ideally 24h-168h).",
        22,
    ),
    MiniRule(
        "VLTM006", "CRITICAL", "K8s Injector",
        "Hardcoded Vault Token (VAULT_TOKEN/hvs.) or tls-skip-verify: true",
        "Eliminate static tokens, set vault.hashicorp.com/tls-skip-verify: \"false\", and use Kubernetes/OIDC auth.",
        25,
    ),
    MiniRule(
        "VLTM007", "HIGH", "Vault Storage",
        "Missing Auto-Unseal KMS/HSM Seal Stanza or Insecure file/inmem Storage",
        "Migrate to storage \"raft\" with Auto-Unseal KMS/HSM (awskms/gcpckms/azurekeyvault/pkcs11).",
        15,
    ),
    MiniRule(
        "VLTM008", "HIGH", "Vault Audit",
        "Missing Audit Device, log_raw = true, or Excessive max_lease_ttl (> 768h)",
        "Enable file/syslog audit device with log_raw = false and keep max_lease_ttl <= 768h.",
        15,
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def _line_of(content: str, idx: int) -> int:
    return content[: max(0, idx)].count("\n") + 1


def parse_duration_hours(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) / 3600.0
    s = str(value).strip().strip('"').strip("'").lower()
    if not s:
        return None
    if s.isdigit():
        return float(int(s)) / 3600.0
    total = 0.0
    matched = False
    for num_str, unit in re.findall(r"(\d+(?:\.\d+)?)\s*(y|d|h|m|s)", s):
        matched = True
        n = float(num_str)
        total += n * (8760.0 if unit == "y" else 24.0 if unit == "d" else 1.0 if unit == "h" else (1.0 / 60.0) if unit == "m" else (1.0 / 3600.0))
    return total if matched else None


def extract_hcl_paths(content: str) -> List[Tuple[str, int, str]]:
    blocks: List[Tuple[str, int, str]] = []
    for m in re.finditer(r'path\s+"([^"]+)"\s*\{', content, re.MULTILINE):
        lstart = content.rfind("\n", 0, m.start()) + 1
        pref = content[lstart : m.start()].lstrip()
        if pref.startswith("#") or pref.startswith("//"):
            continue
        idx = m.end()
        depth = 1
        while idx < len(content) and depth > 0:
            if content[idx] == "{":
                depth += 1
            elif content[idx] == "}":
                depth -= 1
            idx += 1
        blocks.append((m.group(1), _line_of(content, m.start()), content[m.end() : max(m.end(), idx - 1)]))
    return blocks


def _mk(rule_id: str, path: str, line: int, evidence: str) -> MiniFinding:
    r = RULE_MAP[rule_id]
    return MiniFinding(r.rule_id, r.severity, r.domain, r.title, path, max(1, line), evidence, r.remediation, r.risk_weight)


def scan_content(path: str, content: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    ext = Path(path).suffix.lower()
    low = content.lower()

    # HCL Server checks
    is_server_hcl = ext == ".hcl" and bool(re.search(r"\b(listener|storage|seal|max_lease_ttl|api_addr)\b", low))
    if is_server_hcl:
        m1 = re.search(r'\btls_disable\s*=\s*(1|true|"1"|"true")', content, re.IGNORECASE)
        if m1:
            findings.append(_mk("VLTM001", path, _line_of(content, m1.start()), f"Listener disables TLS: {m1.group(0).strip()}"))

        m_stor = re.search(r'\bstorage\s+"(file|inmem)"\s*\{', content, re.IGNORECASE)
        has_seal = bool(re.search(r'\bseal\s+"(awskms|gcpckms|azurekeyvault|pkcs11|transit)"\s*\{', content, re.IGNORECASE))
        if m_stor or not has_seal:
            reason = f'insecure storage "{m_stor.group(1)}"' if m_stor else "missing Auto-Unseal KMS/HSM seal stanza"
            line = _line_of(content, m_stor.start()) if m_stor else 1
            findings.append(_mk("VLTM007", path, line, f"Vault storage/unseal risk: {reason}."))

        m_raw = re.search(r"\blog_raw\s*=\s*true\b", content, re.IGNORECASE)
        m_ttl = re.search(r'\bmax_lease_ttl\s*=\s*"?([0-9a-zA-Z]+)"?', content, re.IGNORECASE)
        ttl_over = False
        if m_ttl:
            hrs = parse_duration_hours(m_ttl.group(1))
            if hrs is not None and hrs > 768.0:
                ttl_over = True
        has_audit = bool(re.search(r"\baudit", content, re.IGNORECASE))
        if m_raw or ttl_over or not has_audit:
            if m_raw:
                findings.append(_mk("VLTM008", path, _line_of(content, m_raw.start()), "Audit config sets log_raw = true (plaintext secret logging)."))
            elif ttl_over and m_ttl:
                findings.append(_mk("VLTM008", path, _line_of(content, m_ttl.start()), f"max_lease_ttl={m_ttl.group(1)} exceeds 768h."))
            else:
                findings.append(_mk("VLTM008", path, 1, "Vault config.hcl has no audit device configured."))

    # HCL Policy checks
    blocks = extract_hcl_paths(content)
    for pat, line_no, body in blocks:
        m_caps = re.search(r"capabilities\s*=\s*\[([^\]]*)\]", body, re.IGNORECASE | re.DOTALL)
        caps = [c.strip().lower() for c in re.findall(r'"([^"]+)"', m_caps.group(1))] if m_caps else []
        caps_set = set(caps)
        if not caps_set or caps_set == {"deny"}:
            continue
        norm = pat.lstrip("/").lower()
        has_write = bool(caps_set & {"create", "update", "delete", "patch", "sudo"})
        if "sudo" in caps_set:
            findings.append(_mk("VLTM002", path, line_no, f'path "{pat}" grants sudo capability.'))
        if norm in {"*", ""}:
            findings.append(_mk("VLTM003", path, line_no, f'Catch-all wildcard path "{pat}" grants {caps}.'))
        if (norm.startswith("sys/policies") or norm.startswith("sys/auth") or norm.startswith("auth/token/create")) and has_write:
            findings.append(_mk("VLTM004", path, line_no, f'Self-escalation write access on "{pat}" with {caps}.'))

    # PKI Role JSON / YAML checks
    if ext == ".json":
        try:
            obj = json.loads(content)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            ttl_hrs = parse_duration_hours(obj.get("max_ttl") or obj.get("ttl"))
            if obj.get("allow_any_name") is True or (ttl_hrs is not None and ttl_hrs > 720.0):
                reason = "allow_any_name = true" if obj.get("allow_any_name") is True else f"max_ttl={obj.get('max_ttl') or obj.get('ttl')} > 720h"
                findings.append(_mk("VLTM005", path, 1, f"PKI role unsafe: {reason}."))
    elif ext in {".yml", ".yaml"}:
        m_any = re.search(r"\ballow_any_name\s*:\s*true\b", content, re.IGNORECASE)
        m_pki_ttl = re.search(r'\bmax_ttl\s*:\s*"?([0-9a-zA-Z]+)"?', content, re.IGNORECASE)
        pki_ttl_over = False
        if m_pki_ttl:
            hrs = parse_duration_hours(m_pki_ttl.group(1))
            if hrs is not None and hrs > 720.0:
                pki_ttl_over = True
        if m_any or pki_ttl_over:
            line = _line_of(content, m_any.start()) if m_any else _line_of(content, m_pki_ttl.start()) if m_pki_ttl else 1
            reason = "allow_any_name: true" if m_any else f"max_ttl: {m_pki_ttl.group(1)} > 720h" if m_pki_ttl else "unsafe PKI TTL"
            findings.append(_mk("VLTM005", path, line, f"PKI role config unsafe: {reason}."))

        # VLTM006: Hardcoded token or tls-skip-verify: true
        m_k8s = re.search(
            r'(\bhvs\.[A-Za-z0-9_\-]{12,}|\bVAULT_TOKEN["\']?\s*(?:[:=]\s*|\n\s*value\s*:\s*)["\']?(?!\$\{)[A-Za-z0-9._\-]{8,}|vault\.hashicorp\.com/tls-skip-verify["\']?\s*:\s*["\']?true["\']?)',
            content,
            re.IGNORECASE,
        )
        if m_k8s:
            findings.append(_mk("VLTM006", path, _line_of(content, m_k8s.start()), f"K8s Vault Injector / Token risk: {m_k8s.group(0).splitlines()[0][:48]}"))

    return findings


def _iter_targets(targets: List[str]) -> List[Path]:
    files: List[Path] = []
    seen: set[str] = set()
    for t in targets:
        p = Path(t)
        if not p.exists():
            raise FileNotFoundError(f"Target not found: {t}")
        if p.is_file():
            key = str(p.resolve())
            if key not in seen:
                seen.add(key)
                files.append(p)
        else:
            for item in sorted(p.rglob("*")):
                if any(part in EXCLUDED_DIRS for part in item.parts):
                    continue
                if item.is_file() and item.suffix.lower() in SUPPORTED_EXTENSIONS:
                    key = str(item.resolve())
                    if key not in seen:
                        seen.add(key)
                        files.append(item)
    return files


def compute_score(findings: List[MiniFinding]) -> Tuple[int, str, str, Dict[str, int], int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - min(100, penalty))
    grade = "A+" if score >= 92 and counts["CRITICAL"] == 0 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "FAIL"
    blast_preview = min(100, sum(f.risk_weight for f in findings))
    return score, grade, status, counts, blast_preview


def run_scan(targets: List[str]) -> Dict[str, Any]:
    files = _iter_targets(targets)
    all_findings: List[MiniFinding] = []
    for fp in files:
        all_findings.extend(scan_content(str(fp), fp.read_text(encoding="utf-8", errors="replace")))
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_findings.sort(key=lambda x: (sev_rank.get(x.severity, 9), x.rule_id, x.file_path, x.line))
    score, grade, status, counts, blast_preview = compute_score(all_findings)
    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "website": WEBSITE,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "status": status,
        "blast_radius_preview": blast_preview,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_paths": {
            "dark_gold_flagship": {"sku": "LS-122", "price_usd": 129, "summary": UPSELL_LS122, "url": WEBSITE},
            "enterprise_300_seat": {"sku": "LS-115", "price_usd": 799, "summary": UPSELL_LS115, "url": WEBSITE},
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 78,
        f"{report['product_name']} ({report['sku']}) v{report['version']} — Free MIT Vault HCL Scanner",
        f"{report['vendor']} | {report['website']}",
        "=" * 78,
        f"Status        : {report['status']}  |  Score: {report['score']}/100 (Grade {report['grade']})",
        f"Files Scanned : {report['files_scanned']}  |  Rules: {report['rules_evaluated']}  |  Blast Radius Preview: {report['blast_radius_preview']}/100",
        "-" * 78,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero critical Vault HCL, ACL Policy, or PKI issues detected by Mini checks.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] {f['rule_id']} [{f['severity']}] ({f['domain']}) {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines += [
        "-" * 78,
        f"[PRO FLAGSHIP] {UPSELL_LS122}",
        f"[300-SEAT]     {UPSELL_LS115}",
        f"Visit: {WEBSITE}",
        "=" * 78,
    ]
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# {report['product_name']} ({report['sku']}) — Vault HCL Security Preview",
        "",
        f"- **Status**: `{report['status']}` | **Score**: `{report['score']}/100` (Grade `{report['grade']}`) | **Blast Radius Preview**: `{report['blast_radius_preview']}/100`",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Rules Evaluated**: `{report['rules_evaluated']}`",
        "",
    ]
    if not report["findings"]:
        lines.append("> **PASS** — All 8 VaultHCL Mini core checks passed.")
    else:
        lines.append("| # | Rule | Severity | Domain | Location | Finding |")
        lines.append("| :-: | :--- | :---: | :--- | :--- | :--- |")
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | `{f['rule_id']}` | **{f['severity']}** | {f['domain']} | `{f['file_path']}:{f['line']}` | {f['title']} |")
    lines += [
        "",
        "---",
        f"- **Dark-Gold Flagship Upgrade**: {UPSELL_LS122} ({WEBSITE})",
        f"- **300-Seat Enterprise Throne**: {UPSELL_LS115} ({WEBSITE})",
        "",
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vault_hcl_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dependency HashiCorp Vault HCL & PKI Security Scanner (MIT)",
    )
    p.add_argument("targets", nargs="*", help="Files or directories to scan (.hcl, .json, .yml, .yaml)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report to output file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 VLTM001-VLTM008 rules and exit")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def should_fail(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    return any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in findings)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.domain:<13s}) {r.title}")
        return 0
    if not args.targets:
        parser.error("At least one target file or directory is required (or use --list-rules).")
    report = run_scan(args.targets)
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
    return 1 if should_fail(report["findings"], args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
