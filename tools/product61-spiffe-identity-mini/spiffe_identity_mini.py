#!/usr/bin/env python3
"""
SPIFFEIdentity Mini (Product 61) — Free Zero-Dependency SPIFFE/SPIRE Workload Identity Scanner
MIT License | Pure Python 3.11+ Standard Library | 8 Core Rules (SPFM001-SPFM008)

Upgrade Path:
  - Need all 32 SPIFFE/SPIRE rules (SPF001-SPF032), built-in SPIFFE Trust Domain & Workload
    Attestation Trust Graph Analyzer (trust_graph.py / --trust-graph), Dark-Gold Executive HTML,
    --policy, and native SARIF 2.1.0?
    -> LS-137: Zero-Trust SPIFFE/SPIRE & Workload Identity Guard Pro ($129 Dark-Gold Flagship)
  - Equipping an entire 500-engineer global organization across 8 security domains?
    -> LS-130: 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault ($999)
  - Visit: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKU = "Product61"
PRODUCT_NAME = "SPIFFEIdentity Mini: Free Zero-Dependency SPIFFE/SPIRE Workload Identity Scanner"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
__version__ = "1.0.0"

UPSELL_BANNER = (
    "UPGRADE TO PRO: Unlock all 32 rules (SPF001-SPF032), built-in SPIFFE Trust Graph "
    "Analyzer (trust_graph.py / --trust-graph), Dark-Gold Executive HTML, --policy & SARIF 2.1.0 "
    "in LS-137 ($129 Dark-Gold Flagship) — or equip 500 engineers with LS-130 ($999 Sovereign Master Vault) "
    f"at {WEBSITE}"
)

SEVERITY_ORDER: Dict[str, int] = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SUPPORTED_EXTENSIONS = {".conf", ".hcl", ".json", ".yaml", ".yml"}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    title: str
    severity: str
    domain: str
    remediation: str
    cwe: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MiniFinding:
    rule_id: str
    title: str
    severity: str
    domain: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MiniReport:
    sku: str
    product_name: str
    version: str
    files_scanned: int
    rules_evaluated: int
    score: int
    grade: str
    release_gate: str
    fail_on: str
    severity_counts: Dict[str, int]
    findings: List[MiniFinding]
    upgrade_hint: str = UPSELL_BANNER

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sku": self.sku,
            "product_name": self.product_name,
            "version": self.version,
            "files_scanned": self.files_scanned,
            "rules_evaluated": self.rules_evaluated,
            "score": self.score,
            "grade": self.grade,
            "release_gate": self.release_gate,
            "fail_on": self.fail_on,
            "severity_counts": dict(self.severity_counts),
            "total_findings": len(self.findings),
            "upgrade_hint": self.upgrade_hint,
            "findings": [f.to_dict() for f in self.findings],
        }


RULES: List[MiniRule] = [
    MiniRule(
        rule_id="SPFM001",
        title="Excessive SVID TTL Configured (>4h X.509 or >1h JWT)",
        severity="CRITICAL",
        domain="SVID Lifecycle",
        remediation="Enforce short-lived SVIDs: default_x509_svid_ttl <= 4h (14400s) and default_jwt_svid_ttl <= 1h (3600s).",
        cwe="CWE-613",
    ),
    MiniRule(
        rule_id="SPFM002",
        title="Overly Broad or Wildcard Workload Selector (k8s:ns:*, unix:uid:*, single ns)",
        severity="CRITICAL",
        domain="Selector Governance",
        remediation="Pin narrow multi-attribute selectors (k8s:ns:<ns> + k8s:sa:<sa> + container/image digest).",
        cwe="CWE-863",
    ),
    MiniRule(
        rule_id="SPFM003",
        title="SPIRE Agent insecure_bootstrap = true Enabled (MITM Risk)",
        severity="CRITICAL",
        domain="Agent Bootstrap",
        remediation="Disable insecure_bootstrap and configure pinned trust_bundle_path or verified HTTPS trust_bundle_url.",
        cwe="CWE-295",
    ),
    MiniRule(
        rule_id="SPFM004",
        title="Weak CA Key Algorithm (rsa-1024 / rsa-2048 / sha1 / dsa)",
        severity="CRITICAL",
        domain="Cryptography",
        remediation='Upgrade ca_key_type to "ec-p384" (or "ec-p256" / "rsa-4096") in server.conf.',
        cwe="CWE-326",
    ),
    MiniRule(
        rule_id="SPFM005",
        title="Missing Hardware/Platform Node Attestor (Join-Token Only)",
        severity="HIGH",
        domain="Node Attestation",
        remediation="Enable k8s_psat, aws_iid, gcp_iit, azure_msi, tpm_devid, or x509pop NodeAttestor.",
        cwe="CWE-287",
    ),
    MiniRule(
        rule_id="SPFM006",
        title="Cross-Trust-Domain Federation Wildcard (*) or Cleartext HTTP Endpoint",
        severity="CRITICAL",
        domain="Federation Security",
        remediation="Pin explicit partner trust domains and enforce HTTPS bundleEndpointURL / bundle_endpoint_url.",
        cwe="CWE-319",
    ),
    MiniRule(
        rule_id="SPFM007",
        title="Pod Mounts SPIRE Socket via hostPath Instead of SPIFFE CSI Driver",
        severity="CRITICAL",
        domain="K8s CSI Isolation",
        remediation='Replace hostPath /run/spire/sockets with ephemeral csi.spiffe.io driver volume.',
        cwe="CWE-732",
    ),
    MiniRule(
        rule_id="SPFM008",
        title="Admin Flag Escalation (admin: true) or Privileged Root/Default Selector",
        severity="CRITICAL",
        domain="Least Privilege",
        remediation="Remove admin: true and avoid unix:uid:0 or k8s:sa:default selectors on workload SVIDs.",
        cwe="CWE-269",
    ),
]

RULES_BY_ID: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}
_STRONG_ATTESTORS = {"k8s_psat", "aws_iid", "gcp_iit", "azure_msi", "tpm_devid", "x509pop", "sshpop"}
_WEAK_KEY_RE = re.compile(r'ca_key_type\s*=\s*"?(rsa-1024|rsa-2048|dsa|sha1|md5)"?', re.IGNORECASE)


def parse_duration_seconds(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return int(val)
    if not isinstance(val, str):
        return None
    s = val.strip().strip('"').strip("'").lower()
    if re.fullmatch(r"\d+", s):
        return int(s)
    total = 0
    matched = False
    for num_str, unit in re.findall(r"(\d+)\s*(d|h|m|s)", s):
        matched = True
        n = int(num_str)
        total += n * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total if matched else None


def _find_line(lines: List[str], pattern: str, regex: bool = False) -> int:
    for idx, line in enumerate(lines, 1):
        if regex:
            if re.search(pattern, line, re.IGNORECASE):
                return idx
        elif pattern.lower() in line.lower():
            return idx
    return 1


def _add(findings: List[MiniFinding], rule_id: str, path: str, line: int, evidence: str) -> None:
    r = RULES_BY_ID[rule_id]
    findings.append(
        MiniFinding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            domain=r.domain,
            file_path=path,
            line=max(1, line),
            evidence=evidence[:200],
            remediation=r.remediation,
            cwe=r.cwe,
        )
    )


def _scan_conf(path: str, content: str, findings: List[MiniFinding]) -> None:
    lines = content.splitlines()
    # SPFM001: Excessive SVID TTL
    for key, ceiling in (
        ("default_x509_svid_ttl", 14400),
        ("default_svid_ttl", 14400),
        ("default_jwt_svid_ttl", 3600),
    ):
        m = re.search(rf'\b{key}\s*=\s*"?([^"\s#]+)"?', content)
        if m:
            secs = parse_duration_seconds(m.group(1))
            if secs is not None and secs > ceiling:
                _add(findings, "SPFM001", path, _find_line(lines, key), f"{key}={m.group(1)} ({secs}s > {ceiling}s)")
                break

    # SPFM003: insecure_bootstrap = true
    if re.search(r"\binsecure_bootstrap\s*=\s*true\b", content, re.IGNORECASE):
        _add(findings, "SPFM003", path, _find_line(lines, "insecure_bootstrap"), "insecure_bootstrap = true")

    # SPFM004: Weak CA key algorithm
    km = _WEAK_KEY_RE.search(content)
    if km:
        _add(findings, "SPFM004", path, _find_line(lines, "ca_key_type"), f"ca_key_type = {km.group(1)}")

    # SPFM005: Join-token only / missing hardware NodeAttestor (on server configs)
    if re.search(r"^\s*server\s*\{", content, re.MULTILINE):
        attestors = re.findall(r'NodeAttestor\s+"([^"]+)"', content)
        if not any(a in _STRONG_ATTESTORS for a in attestors):
            _add(
                findings,
                "SPFM005",
                path,
                _find_line(lines, "NodeAttestor"),
                f"NodeAttestors={attestors or ['none']} lacks hardware/cloud attestation",
            )

    # SPFM006: Wildcard federation or cleartext http:// bundle_endpoint_url
    if re.search(r'federates_with\s+"[^"]*\*[^"]*"', content) or re.search(
        r'bundle_endpoint_url\s*=\s*"?http://', content, re.IGNORECASE
    ):
        _add(
            findings,
            "SPFM006",
            path,
            _find_line(lines, r"(?:federates_with|bundle_endpoint_url)", regex=True),
            "Wildcard federates_with or cleartext http:// bundle_endpoint_url",
        )


def _scan_entries_json(path: str, content: str, findings: List[MiniFinding]) -> None:
    lines = content.splitlines()
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return
    entries = data if isinstance(data, list) else data.get("entries", [])
    if not isinstance(entries, list):
        return

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        sid = str(entry.get("spiffe_id", ""))
        lno = _find_line(lines, sid) if sid else 1
        raw_sels = entry.get("selectors", []) or []
        sels = [
            s if isinstance(s, str) else f"{s.get('type', '')}:{s.get('value', '')}"
            for s in raw_sels
        ]

        # SPFM001: Entry TTL
        for k, limit in (("x509_svid_ttl", 14400), ("ttl", 14400), ("jwt_svid_ttl", 3600)):
            if k in entry:
                secs = parse_duration_seconds(entry[k])
                if secs is not None and secs > limit:
                    _add(findings, "SPFM001", path, lno, f"{sid} {k}={secs}s > {limit}s")
                    break

        # SPFM002: Wildcard or single broad selector
        has_wild = (not sels) or any(s.endswith(":*") or s == "*" for s in sels)
        single_ns = len(sels) == 1 and sels[0].startswith("k8s:ns:")
        if has_wild or single_ns:
            _add(findings, "SPFM002", path, lno, f"{sid} broad/wildcard selectors: {sels}")

        # SPFM006: Federation wildcard
        feds = entry.get("federates_with", []) or []
        if any("*" in str(f) for f in feds):
            _add(findings, "SPFM006", path, lno, f"{sid} wildcard federates_with: {feds}")

        # SPFM008: admin: true or root/default selector
        if entry.get("admin") is True or any(s.lower() in {"unix:uid:0", "k8s:sa:default", "k8s:ns:kube-system"} for s in sels):
            _add(findings, "SPFM008", path, lno, f"{sid} admin={entry.get('admin')} selectors={sels}")


def _scan_yaml(path: str, content: str, findings: List[MiniFinding]) -> None:
    lines = content.splitlines()
    # SPFM006: Cleartext federation bundleEndpointURL
    if re.search(r"bundleEndpointURL\s*:\s*['\"]?http://|insecureSkipVerify\s*:\s*true", content, re.IGNORECASE):
        _add(
            findings,
            "SPFM006",
            path,
            _find_line(lines, r"(?:bundleEndpointURL|insecureSkipVerify)", regex=True),
            "ClusterFederatedTrustDomain uses http:// or insecureSkipVerify: true",
        )
    # SPFM007: hostPath mount of /run/spire/sockets
    if re.search(r"hostPath\s*:[\s\S]{0,160}/run/spire/sockets", content):
        _add(
            findings,
            "SPFM007",
            path,
            _find_line(lines, "/run/spire/sockets"),
            "Direct hostPath mount of /run/spire/sockets instead of csi.spiffe.io",
        )


def expand_targets(raw_targets: List[str]) -> List[Path]:
    files: List[Path] = []
    for raw in raw_targets:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target path not found: {raw}")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    files.append(child)
        else:
            files.append(p)
    return files


def scan_paths(raw_targets: List[str], fail_on: str = "HIGH") -> MiniReport:
    files = expand_targets(raw_targets)
    findings: List[MiniFinding] = []
    for p in files:
        content = p.read_text(encoding="utf-8", errors="replace")
        suf = p.suffix.lower()
        if suf == ".json":
            _scan_entries_json(str(p), content, findings)
        elif suf in {".yaml", ".yml"}:
            _scan_yaml(str(p), content, findings)
        else:
            _scan_conf(str(p), content, findings)

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (rank.get(f.severity, 9), f.file_path, f.line, f.rule_id))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 45 else "F"
    thresh = SEVERITY_ORDER.get(fail_on.upper(), 3)
    gate = "FAIL" if (thresh > 0 and any(SEVERITY_ORDER.get(f.severity, 0) >= thresh for f in findings)) else "PASS"

    return MiniReport(
        sku=SKU,
        product_name=PRODUCT_NAME,
        version=__version__,
        files_scanned=len(files),
        rules_evaluated=len(RULES),
        score=score,
        grade=grade,
        release_gate=gate,
        fail_on=fail_on.upper(),
        severity_counts=counts,
        findings=findings,
    )


def render_text(report: MiniReport) -> str:
    lines = [
        "=" * 90,
        f"{report.product_name} ({report.sku}) v{report.version}",
        f"{VENDOR} | {WEBSITE}",
        "=" * 90,
        f"Release Gate   : {report.release_gate} (fail-on={report.fail_on})",
        f"Identity Score : {report.score}/100 (Grade {report.grade})",
        f"Files Scanned  : {report.files_scanned} | Rules Evaluated: {report.rules_evaluated}",
        f"Findings       : CRITICAL={report.severity_counts['CRITICAL']} HIGH={report.severity_counts['HIGH']} MEDIUM={report.severity_counts['MEDIUM']} LOW={report.severity_counts['LOW']} (Total={len(report.findings)})",
        "-" * 90,
    ]
    if not report.findings:
        lines.append("PASS — Zero core SPIFFE/SPIRE violations detected.")
    else:
        for idx, f in enumerate(report.findings, 1):
            lines.append(f"[{idx:02d}] {f.rule_id} [{f.severity}] ({f.domain}) {f.title}")
            lines.append(f"     Location    : {f.file_path}:{f.line}")
            lines.append(f"     Evidence    : {f.evidence}")
            lines.append(f"     Remediation : {f.remediation}")
    lines.append("-" * 90)
    lines.append(UPSELL_BANNER)
    lines.append("=" * 90)
    return "\n".join(lines) + "\n"


def render_markdown(report: MiniReport) -> str:
    lines = [
        f"# {report.product_name} ({report.sku})",
        "",
        f"- **Release Gate**: `{report.release_gate}` (`fail-on={report.fail_on}`)",
        f"- **Score**: `{report.score}/100` (Grade **{report.grade}**)",
        f"- **Files Scanned**: `{report.files_scanned}` | **Findings**: `{len(report.findings)}`",
        "",
    ]
    if not report.findings:
        lines.append("> **PASS** — Zero core SPIFFE/SPIRE violations detected.")
    else:
        lines.append("| # | Rule | Severity | Location | Evidence | Remediation |")
        lines.append("| :-: | :--- | :---: | :--- | :--- | :--- |")
        for idx, f in enumerate(report.findings, 1):
            ev = f.evidence.replace("|", "\\|")
            rem = f.remediation.replace("|", "\\|")
            lines.append(f"| {idx} | `{f.rule_id}` | **{f.severity}** | `{f.file_path}:{f.line}` | {ev} | {rem} |")
    lines.extend(["", f"> 🚀 **{UPSELL_BANNER}**", ""])
    return "\n".join(lines)


def render_json(report: MiniReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="spiffe_identity_mini.py", description=f"{PRODUCT_NAME} ({SKU})")
    p.add_argument("targets", nargs="*", help="SPIRE server.conf/agent.conf, entries.json, or K8s SPIFFE YAML")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report output to file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules (SPFM001-SPFM008)")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def _emit(content: str, output_path: Optional[str]) -> None:
    if output_path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        if args.format == "json":
            _emit(json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False) + "\n", args.output)
        else:
            lines = [f"{r.rule_id} [{r.severity:<8}] ({r.domain}) {r.title} [{r.cwe}]" for r in RULES]
            lines.append("")
            lines.append(UPSELL_BANNER)
            _emit("\n".join(lines) + "\n", args.output)
        return 0
    if not args.targets:
        parser.print_help(sys.stderr)
        return 2
    try:
        report = scan_paths(args.targets, fail_on=args.fail_on)
    except FileNotFoundError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    out = render_json(report) if args.format == "json" else render_markdown(report) if args.format == "markdown" else render_text(report)
    _emit(out, args.output)
    return 0 if report.release_gate == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
