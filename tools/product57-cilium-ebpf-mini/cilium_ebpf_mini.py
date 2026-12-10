#!/usr/bin/env python3
"""Product 57 — CiliumEBPF Mini: Free Zero-Dependency Cilium eBPF, Falco & Tetragon Security Scanner (MIT).

8 Core Rules (EBPM001-EBPM008) with built-in Egress Blast Radius Preview.
Upgrade Path:
  - LS-125 ($129 125th Edition Milestone Dark-Gold Flagship): Cilium eBPF & Falco Runtime Security Guard Pro
    (32 rules EBP001-EBP032, ebpf_graph.py & --net-graph Pod-to-Pod Zero-Trust Network Graph & Conflict Analyzer,
     Dark-Gold Executive HTML, --policy, SARIF 2.1.0)
  - LS-115 ($799 = $2.66/seat): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
Website: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
SKU = "Product57"
PRODUCT_NAME = "CiliumEBPF Mini"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
UPSELL_LS125 = (
    "Upgrade to LS-125 ($129 — 125th Edition Milestone Dark-Gold Flagship) — "
    "Cilium eBPF & Falco Runtime Security Guard Pro "
    "(32 rules EBP001-EBP032, ebpf_graph.py --net-graph Pod-to-Pod Zero-Trust Network Graph & Conflict Analyzer, "
    "Dark-Gold Executive HTML, --policy, SARIF 2.1.0)"
)
UPSELL_LS115 = (
    "Or equip 300 engineers with LS-115 ($799 = $2.66/seat) — "
    "900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite"
)

SUPPORTED_EXTENSIONS = {".yaml", ".yml", ".json"}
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
        "EBPM001", "CRITICAL", "Cilium Egress",
        "Cilium Policy Allows Unrestricted Egress to 'world' or 'all'",
        "Replace toEntities: [\"world\"] with explicit toFQDNs or scoped toCIDRSet allowlists.",
        30,
    ),
    MiniRule(
        "EBPM002", "CRITICAL", "Cilium Egress",
        "Cilium Policy Permits 0.0.0.0/0 or ::/0 Egress Without Exclusions",
        "Use toCIDRSet with explicit `except:` exclusions for RFC1918 and Cloud IMDS.",
        25,
    ),
    MiniRule(
        "EBPM003", "CRITICAL", "Cloud IMDS",
        "Missing Cloud IMDS (169.254.169.254/32) Egress Block",
        "Block 169.254.169.254/32 via toCIDRSet `except:` or an explicit egressDeny policy.",
        30,
    ),
    MiniRule(
        "EBPM004", "HIGH", "Cilium L7",
        "Missing L7 DNS/HTTP Enforcement (rules.dns / rules.http) on Egress Ports",
        "Add Cilium L7 `rules.dns` on port 53 and `rules.http` on HTTP/API egress ports.",
        15,
    ),
    MiniRule(
        "EBPM005", "CRITICAL", "Falco Integrity",
        "Falco Rule Disabled (enabled: false) or Audit Output Silenced",
        "Keep critical Falco rules enabled (`enabled: true`) and enable json_output/stdout_output or grpc_output.",
        25,
    ),
    MiniRule(
        "EBPM006", "CRITICAL", "Falco Runtime",
        "Missing Container Escape or Kernel Module Load (init_module) Detection",
        "Add Falco rules alerting on privileged container escape (nsenter/unshare) and init_module/finit_module.",
        25,
    ),
    MiniRule(
        "EBPM007", "HIGH", "Tetragon eBPF",
        "Tetragon Critical Kprobe Runs in Log-Only Mode Without Sigkill/Override",
        "Add `action: Sigkill` or `action: Override` to matchActions on critical kernel kprobes.",
        20,
    ),
    MiniRule(
        "EBPM008", "HIGH", "Cilium Ingress",
        "Wildcard endpointSelector: {} Combined With Unrestricted 'world' Ingress",
        "Restrict endpointSelector matchLabels and remove fromEntities: [\"world\"] / 0.0.0.0/0 ingress.",
        20,
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def discover_files(targets: List[str]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for target in targets:
        p = Path(target)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in EXCLUDED_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(child)
    return found


def split_yaml_docs(text: str) -> List[Tuple[int, str]]:
    lines = text.splitlines()
    docs: List[Tuple[int, str]] = []
    buf: List[str] = []
    start = 1
    for idx, line in enumerate(lines, 1):
        if re.match(r"^\s*---\s*(#.*)?$", line):
            if any(s.strip() and not s.strip().startswith("#") for s in buf):
                docs.append((start, "\n".join(buf)))
            buf = []
            start = idx + 1
        else:
            if not buf and not line.strip():
                start = idx + 1
                continue
            buf.append(line)
    if any(s.strip() and not s.strip().startswith("#") for s in buf):
        docs.append((start, "\n".join(buf)))
    return docs


def _find_line(text: str, start_line: int, pattern: str) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for offset, line in enumerate(text.splitlines()):
        if rx.search(line):
            return start_line + offset
    return start_line


def _emit(findings: List[MiniFinding], rule_id: str, file_path: str, line: int, evidence: str) -> None:
    r = RULE_MAP[rule_id]
    findings.append(
        MiniFinding(
            rule_id=r.rule_id,
            severity=r.severity,
            domain=r.domain,
            title=r.title,
            file_path=file_path,
            line=line,
            evidence=evidence,
            remediation=r.remediation,
            risk_weight=r.risk_weight,
        )
    )


def scan_targets(targets: List[str]) -> Dict[str, Any]:
    files = discover_files(targets)
    findings: List[MiniFinding] = []
    cilium_chunks: List[Tuple[str, int, str]] = []
    falco_rule_chunks: List[Tuple[str, int, str]] = []
    falco_cfg_chunks: List[Tuple[str, int, str]] = []
    tetragon_chunks: List[Tuple[str, int, str]] = []

    for fp in files:
        raw = fp.read_text(encoding="utf-8", errors="replace")
        for start_line, chunk in split_yaml_docs(raw):
            kind_m = re.search(r"^\s*kind\s*:\s*['\"]?([^'\"#\n]+)['\"]?", chunk, re.MULTILINE)
            kind = kind_m.group(1).strip() if kind_m else ""
            if kind in {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}:
                cilium_chunks.append((str(fp), start_line, chunk))
            elif kind in {"TracingPolicy", "TracingPolicyNamespaced"}:
                tetragon_chunks.append((str(fp), start_line, chunk))
            elif re.search(r"^\s*-\s+rule\s*:", chunk, re.MULTILINE):
                falco_rule_chunks.append((str(fp), start_line, chunk))
            elif any(k in chunk for k in ("stdout_output:", "json_output:", "syslog_output:", "grpc_output:")):
                falco_cfg_chunks.append((str(fp), start_line, chunk))

    has_imds_deny = any(
        "egressDeny" in chunk and ("169.254.169.254" in chunk or "169.254.0.0/16" in chunk)
        for _, _, chunk in cilium_chunks
    )

    for fp, start_line, chunk in cilium_chunks:
        has_world_egress = bool(re.search(r"toEntities\s*:[\s\S]{0,120}\b(world|all)\b", chunk, re.IGNORECASE))
        has_zero_cidr = bool(re.search(r"(?:toCIDR|cidr)\s*:[\s\S]{0,80}(?:0\.0\.0\.0/0|::/0)", chunk))
        has_except = bool(re.search(r"\bexcept\s*:", chunk))

        if has_world_egress:
            _emit(findings, "EBPM001", fp, _find_line(chunk, start_line, r"toEntities"), "Cilium policy allows toEntities world/all egress")

        if has_zero_cidr and not has_except:
            _emit(findings, "EBPM002", fp, _find_line(chunk, start_line, r"(0\.0\.0\.0/0|::/0)"), "Cilium policy permits 0.0.0.0/0 or ::/0 egress without except exclusions")

        if has_world_egress or has_zero_cidr or "169.254.169.254" in chunk:
            blocks_imds = ("169.254.169.254" in chunk and ("except" in chunk or "egressDeny" in chunk)) or has_imds_deny
            if not blocks_imds:
                _emit(findings, "EBPM003", fp, _find_line(chunk, start_line, r"(toEntities|toCIDR|cidr)"), "Broad Cilium egress omits 169.254.169.254/32 Cloud IMDS block")

        has_l7_port = bool(re.search(r"port\s*:\s*['\"]?(53|80|443|8080|8443)['\"]?", chunk))
        if has_l7_port and not (re.search(r"\b(dns|http)\s*:", chunk) or "toFQDNs" in chunk):
            _emit(findings, "EBPM004", fp, _find_line(chunk, start_line, r"port\s*:"), "Egress port 53/80/443/8080 lacks L7 rules.dns or rules.http enforcement")

        empty_sel = bool(re.search(r"endpointSelector\s*:\s*\{\s*\}", chunk))
        world_in = bool(re.search(r"fromEntities\s*:[\s\S]{0,120}\b(world|all)\b", chunk, re.IGNORECASE)) or bool(
            re.search(r"fromCIDR\s*:[\s\S]{0,80}(?:0\.0\.0\.0/0|::/0)", chunk)
        )
        if empty_sel and world_in:
            _emit(findings, "EBPM008", fp, _find_line(chunk, start_line, r"(endpointSelector|fromEntities|fromCIDR)"), "Wildcard endpointSelector: {} combined with world/0.0.0.0/0 ingress")

    if falco_rule_chunks:
        all_falco = "\n".join(c for _, _, c in falco_rule_chunks)
        first_fp, first_ln, _ = falco_rule_chunks[0]
        if not (
            re.search(r"(container\.privileged|nsenter|unshare|CAP_SYS_ADMIN)", all_falco, re.IGNORECASE)
            and re.search(r"(init_module|finit_module|insmod|modprobe)", all_falco, re.IGNORECASE)
        ):
            _emit(findings, "EBPM006", first_fp, first_ln, "Falco ruleset missing privileged container escape and/or kernel module load detection")

        for fp, start_line, chunk in falco_rule_chunks:
            if re.search(r"^\s+enabled\s*:\s*false\b", chunk, re.MULTILINE | re.IGNORECASE):
                _emit(findings, "EBPM005", fp, _find_line(chunk, start_line, r"enabled\s*:\s*false"), "Falco detection rule explicitly disabled (enabled: false)")

    for fp, start_line, chunk in falco_cfg_chunks:
        stdout_off = bool(re.search(r"stdout_output\s*:\s*\n\s+enabled\s*:\s*false", chunk, re.IGNORECASE))
        other_on = bool(re.search(r"(syslog_output|grpc_output|http_output)\s*:\s*\n\s+enabled\s*:\s*true", chunk, re.IGNORECASE))
        if stdout_off and not other_on:
            _emit(findings, "EBPM005", fp, _find_line(chunk, start_line, r"stdout_output"), "Falco audit output silenced (stdout_output disabled with no alternate sink)")

    for fp, start_line, chunk in tetragon_chunks:
        if re.search(r"(sys_mount|do_init_module|commit_creds|sys_ptrace|sys_setns)", chunk, re.IGNORECASE) and not re.search(
            r"action\s*:\s*['\"]?(Sigkill|Override)['\"]?", chunk, re.IGNORECASE
        ):
            _emit(findings, "EBPM007", fp, _find_line(chunk, start_line, r"(sys_mount|do_init_module|commit_creds|sys_ptrace|sys_setns)"), "Tetragon critical kprobe runs log-only without Sigkill or Override action")

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_rank.get(x.severity, 9), x.rule_id, x.file_path, x.line))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    blast_radius = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 2)
        blast_radius += f.risk_weight
    score = max(0, 100 - penalty)
    blast_radius = min(100, blast_radius)
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F"))))
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "FAIL"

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
        "egress_blast_radius_preview": blast_radius,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
        "upgrade_paths": {
            "flagship_pro": {
                "sku": "LS-125",
                "price_usd": 129,
                "edition": "125th Edition Milestone Dark-Gold Flagship",
                "summary": UPSELL_LS125,
                "url": WEBSITE,
            },
            "enterprise_suite": {
                "sku": "LS-115",
                "price_usd": 799,
                "seats": 300,
                "summary": UPSELL_LS115,
                "url": WEBSITE,
            },
        },
    }


def render_text(result: Dict[str, Any]) -> str:
    c = result["severity_counts"]
    lines = [
        "=" * 84,
        f"{PRODUCT_NAME} ({SKU}) v{__version__} — Free MIT Zero-Dependency eBPF Scanner",
        f"{VENDOR} | {WEBSITE}",
        "=" * 84,
        f"Status        : {result['status']}  |  Score: {result['score']}/100 (Grade {result['grade']})",
        f"Files Scanned : {result['files_scanned']}  |  Core Rules: {result['rules_evaluated']}  |  Egress Blast Radius Preview: {result['egress_blast_radius_preview']}/100",
        f"Findings      : CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} MEDIUM={c['MEDIUM']} LOW={c['LOW']} (Total={len(result['findings'])})",
        "-" * 84,
    ]
    if not result["findings"]:
        lines.append("PASS — Zero core Cilium eBPF, Falco, or Tetragon violations detected.")
    else:
        for idx, f in enumerate(result["findings"], 1):
            lines.append(f"[{idx:02d}] {f['rule_id']} [{f['severity']}] ({f['domain']}) {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.extend([
        "-" * 84,
        f"[NEXT LEVEL] {UPSELL_LS125}",
        f"[ENTERPRISE] {UPSELL_LS115}",
        f"Explore      : {WEBSITE}",
        "=" * 84,
    ])
    return "\n".join(lines) + "\n"


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {PRODUCT_NAME} ({SKU}) — Free Cilium eBPF & Falco Scan Report",
        "",
        f"- **Status**: `{result['status']}` | **Score**: `{result['score']}/100` (Grade `{result['grade']}`)",
        f"- **Egress Blast Radius Preview**: `{result['egress_blast_radius_preview']}/100` | **Files Scanned**: `{result['files_scanned']}`",
        "",
    ]
    if not result["findings"]:
        lines.append("> **PASS** — All 8 core eBPF & runtime security checks passed.")
    else:
        lines.append("| # | Rule | Severity | Domain | Location | Finding | Remediation |")
        lines.append("| :-: | :--- | :---: | :--- | :--- | :--- | :--- |")
        for idx, f in enumerate(result["findings"], 1):
            lines.append(
                f"| {idx} | `{f['rule_id']}` | **{f['severity']}** | {f['domain']} | "
                f"`{f['file_path']}:{f['line']}` | {f['title']} | {f['remediation']} |"
            )
    lines.extend([
        "",
        "---",
        f"> 🚀 **Need full 32-rule coverage (`EBP001`–`EBP032`), Pod-to-Pod Zero-Trust Network Graph & Conflict Analyzer (`--net-graph`), Dark-Gold Executive HTML & SARIF 2.1.0?**",
        f"> - **{UPSELL_LS125}**",
        f"> - **{UPSELL_LS115}**",
        f"> - Website: {WEBSITE}",
        "",
    ])
    return "\n".join(lines)


def render_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n"


def should_fail(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    if threshold >= 99:
        return False
    return any(SEVERITY_ORDER.get(f["severity"].upper(), 0) >= threshold for f in findings)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cilium_ebpf_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dependency Cilium eBPF, Falco & Tetragon Scanner (MIT)",
    )
    p.add_argument("targets", nargs="*", help="Files or directories to scan (.yaml, .yml, .json)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write output report to file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core EBPM001-EBPM008 rules and exit")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.domain:<14s}) {r.title}")
        return 0
    if not args.targets:
        parser.error("At least one target file or directory is required (or use --list-rules).")
    result = scan_targets(args.targets)
    if args.format == "json":
        rendered = render_json(result)
    elif args.format == "markdown":
        rendered = render_markdown(result)
    else:
        rendered = render_text(result)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 1 if should_fail(result["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
