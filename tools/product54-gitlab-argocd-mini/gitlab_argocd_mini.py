#!/usr/bin/env python3
"""GitLabArgoCD Mini (Product 54) — Free Zero-Dependency GitLab CI, ArgoCD & Helm Scanner (MIT).

Single-file pure Python 3.11+ scanner implementing 8 core GitOps supply chain rules (GLGM001–GLGM008).
Vendor: QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
Upgrade to LS-117 ($89, 30 rules + SARIF + --policy) or LS-115 ($799, 900th Empire 300-Seat Master Suite).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKU = "Product54"
PRODUCT_NAME = "GitLabArgoCD Mini"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
__version__ = "1.0.0"

UPSELL_PRO_SKU = "LS-117"
UPSELL_PRO_NAME = "GitLabCIAndArgoCDGitOpsSupplyChainGuard Pro ($89 One-Time, 30 Rules GLG001-GLG030 + --policy + SARIF 2.1.0)"
UPSELL_EMPIRE_SKU = "LS-115"
UPSELL_EMPIRE_NAME = "Laabe 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite ($799 One-Time = $2.66/seat, 36 Rules, 6 Domains & 5 Frameworks)"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
SEVERITY_PENALTY = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 1}
SHA256_RE = re.compile(r"@sha256:[a-f0-9]{64}\b", re.IGNORECASE)


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


RULES: Tuple[MiniRule, ...] = (
    MiniRule(
        "GLGM001",
        "CRITICAL",
        "GitLab CI Privileged Runner or Docker-in-Docker Without TLS",
        "Disable privileged: true or enable DOCKER_TLS_CERTDIR: '/certs' (or switch to rootless Kaniko).",
    ),
    MiniRule(
        "GLGM002",
        "CRITICAL",
        "Hardcoded Secret (glpat-/AKIA), masked:false Variable, or CI_DEBUG_TRACE Enabled",
        "Remove plaintext credentials, enforce masked/protected CI variables, and disable CI_DEBUG_TRACE.",
    ),
    MiniRule(
        "GLGM003",
        "HIGH",
        "Production Deploy Job Missing Protected Branch/Manual Approval or environment:",
        "Gate production deployments with CI_COMMIT_REF_PROTECTED == 'true', when: manual, and environment: production.",
    ),
    MiniRule(
        "GLGM004",
        "CRITICAL",
        "Remote Script Piped to Shell (curl/wget | sh) or Unpinned Remote CI include:",
        "Pin CI includes to 40-char commit SHAs and never pipe remote scripts directly into sh/bash.",
    ),
    MiniRule(
        "GLGM005",
        "CRITICAL",
        "ArgoCD AppProject Wildcard clusterResourceWhitelist ('*') or sourceRepos/destinations '*'",
        "Remove wildcard clusterResourceWhitelist and explicitly allowlist sourceRepos and destination namespaces.",
    ),
    MiniRule(
        "GLGM006",
        "HIGH",
        "ArgoCD Missing namespaceResourceBlacklist or Automated Prune Without allowEmpty: false",
        "Add namespaceResourceBlacklist on AppProject and set allowEmpty: false + selfHeal: true on automated sync.",
    ),
    MiniRule(
        "GLGM007",
        "CRITICAL",
        "Container Image Uses Mutable :latest Tag or Missing Immutable @sha256 Digest",
        "Pin every container image in GitLab CI and Helm values to an immutable @sha256:<64-hex> digest.",
    ),
    MiniRule(
        "GLGM008",
        "CRITICAL",
        "Helm Workload Runs as Root (runAsNonRoot: false / runAsUser: 0) or privileged: true",
        "Set privileged: false, runAsNonRoot: true, and a non-zero UID (e.g., 10001) in Helm securityContext.",
    ),
)

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def _split_yaml_docs(text: str) -> List[Tuple[int, str]]:
    docs: List[Tuple[int, str]] = []
    buf: List[str] = []
    start = 1
    for idx, line in enumerate(text.splitlines(keepends=True), start=1):
        if re.match(r"^\s*---\s*$", line):
            if "".join(buf).strip():
                docs.append((start, "".join(buf)))
            buf = []
            start = idx + 1
        else:
            buf.append(line)
    if "".join(buf).strip():
        docs.append((start, "".join(buf)))
    return docs


def _line_no(base: int, text: str, pos: int) -> int:
    return base + text[:pos].count("\n")


def _classify(path: str, content: str) -> str:
    fname = Path(path).name.lower()
    if re.search(r"^\s*kind\s*:\s*AppProject\b", content, re.MULTILINE):
        return "argocd_project"
    if re.search(r"^\s*kind\s*:\s*(Application|ApplicationSet)\b", content, re.MULTILINE):
        return "argocd_app"
    if "gitlab" in fname or re.search(r"^(stages|before_script|after_script)\s*:", content, re.MULTILINE) or re.search(r"^\s+script\s*:", content, re.MULTILINE):
        return "gitlab_ci"
    if "values" in fname or re.search(r"^(image|securityContext|serviceAccount|ingress)\s*:", content, re.MULTILINE):
        return "helm_values"
    return "generic"


def scan_text(content: str, file_path: str = "<memory>") -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    seen = set()

    def add(rule_id: str, line: int, evidence: str) -> None:
        key = (rule_id, file_path, line, evidence)
        if key in seen:
            return
        seen.add(key)
        r = RULE_MAP[rule_id]
        findings.append(
            MiniFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                title=r.title,
                file_path=file_path,
                line=max(1, line),
                evidence=evidence,
                remediation=r.remediation,
            )
        )

    for base_line, doc in _split_yaml_docs(content):
        kind = _classify(file_path, doc)

        if kind == "gitlab_ci":
            # GLGM001
            m1 = re.search(r'(privileged\s*:\s*true|DOCKER_TLS_CERTDIR\s*:\s*["\']\s*["\'])', doc, re.IGNORECASE)
            if m1:
                add("GLGM001", _line_no(base_line, doc, m1.start()), f"Insecure runner/DinD: `{m1.group(0).strip()}`")
            elif re.search(r"docker:[\w.-]*dind", doc, re.IGNORECASE) and not re.search(
                r'DOCKER_TLS_CERTDIR\s*:\s*["\']?/certs', doc, re.IGNORECASE
            ):
                md = re.search(r"docker:[\w.-]*dind", doc, re.IGNORECASE)
                add("GLGM001", _line_no(base_line, doc, md.start()), "docker:dind without DOCKER_TLS_CERTDIR: '/certs'")

            # GLGM002
            for m2 in re.finditer(
                r"(glpat-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|CI_DEBUG_TRACE\s*:\s*['\"]?true['\"]?|\bmasked\s*:\s*false\b|(?:AWS_SECRET_ACCESS_KEY|DB_PASSWORD|API_TOKEN)\s*:\s*['\"]?[A-Za-z0-9/+_=!-]{10,}['\"]?)",
                doc,
                re.IGNORECASE,
            ):
                snip = m2.group(0)
                if "$" in snip:
                    continue
                add("GLGM002", _line_no(base_line, doc, m2.start()), f"Secret/trace exposure: `{snip[:42]}`")

            # GLGM003
            if re.search(r"^(deploy[\w-]*|release[\w-]*)\s*:", doc, re.MULTILINE | re.IGNORECASE):
                m3 = re.search(r"^(deploy[\w-]*|release[\w-]*)\s*:", doc, re.MULTILINE | re.IGNORECASE)
                has_guard = bool(re.search(r"(CI_COMMIT_REF_PROTECTED|when\s*:\s*manual)", doc, re.IGNORECASE))
                has_env = bool(re.search(r"^\s+environment\s*:", doc, re.MULTILINE))
                if not has_guard or not has_env:
                    add("GLGM003", _line_no(base_line, doc, m3.start()), f"Deploy job `{m3.group(1)}` missing protected/manual gate or `environment:`")

            # GLGM004
            for m4 in re.finditer(
                r"((?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b|remote\s*:\s*https?://\S+|ref\s*:\s*['\"]?(?:main|master|HEAD)['\"]?)",
                doc,
                re.IGNORECASE,
            ):
                add("GLGM004", _line_no(base_line, doc, m4.start()), f"Unverified remote code/include: `{m4.group(0).strip()}`")

            # GLGM007
            for m7 in re.finditer(r"^\s*image\s*:\s*['\"]?([A-Za-z0-9._/@:-]+)['\"]?", doc, re.MULTILINE):
                img = m7.group(1)
                if img.startswith("$") or img == "name":
                    continue
                if not SHA256_RE.search(img) or img.endswith(":latest"):
                    add("GLGM007", _line_no(base_line, doc, m7.start()), f"Unpinned container image: `{img}`")

        elif kind == "argocd_project":
            # GLGM005
            if re.search(r"clusterResourceWhitelist\s*:[\s\S]*?(group\s*:\s*['\"]?\*['\"]?|kind\s*:\s*['\"]?\*['\"]?)", doc):
                m5 = re.search(r"clusterResourceWhitelist", doc)
                add("GLGM005", _line_no(base_line, doc, m5.start()), "ArgoCD AppProject wildcard clusterResourceWhitelist '*'")
            elif re.search(r"sourceRepos\s*:[\s\S]{0,80}-\s*['\"]?\*['\"]?", doc) or re.search(
                r"destinations\s*:[\s\S]{0,160}(server\s*:\s*['\"]?\*['\"]?|namespace\s*:\s*['\"]?\*['\"]?)", doc
            ):
                add("GLGM005", base_line, "ArgoCD AppProject wildcard sourceRepos or destinations '*'")

            # GLGM006
            if not re.search(r"\bnamespaceResourceBlacklist\s*:", doc):
                add("GLGM006", base_line, "ArgoCD AppProject missing `namespaceResourceBlacklist`")

        elif kind == "argocd_app":
            # GLGM006
            m_auto = re.search(r"automated\s*:", doc)
            if m_auto:
                has_prune = bool(re.search(r"prune\s*:\s*true", doc, re.IGNORECASE))
                has_allow_empty_false = bool(re.search(r"allowEmpty\s*:\s*false", doc, re.IGNORECASE))
                has_allow_empty_true = bool(re.search(r"allowEmpty\s*:\s*true", doc, re.IGNORECASE))
                if (has_prune and not has_allow_empty_false) or has_allow_empty_true:
                    add("GLGM006", _line_no(base_line, doc, m_auto.start()), "ArgoCD automated prune enabled without `allowEmpty: false`")

        elif kind == "helm_values":
            # GLGM007
            m_repo = re.search(r"repository\s*:\s*['\"]?([A-Za-z0-9._/-]+)['\"]?", doc)
            m_tag = re.search(r"tag\s*:\s*['\"]?([A-Za-z0-9._@:-]+)['\"]?", doc)
            m_dig = re.search(r"digest\s*:\s*['\"]?(sha256:[a-f0-9]{64})['\"]?", doc, re.IGNORECASE)
            if m_repo:
                tag = m_tag.group(1) if m_tag else ""
                has_dig = bool(m_dig) or bool(SHA256_RE.search(m_repo.group(1))) or bool(SHA256_RE.search(tag))
                if not has_dig or tag == "latest":
                    add("GLGM007", _line_no(base_line, doc, m_repo.start()), f"Helm image `{m_repo.group(1)}:{tag}` not pinned to @sha256 digest")

            # GLGM008
            m8 = re.search(r"(privileged\s*:\s*true|runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0\b)", doc, re.IGNORECASE)
            if m8:
                add("GLGM008", _line_no(base_line, doc, m8.start()), f"Helm root/privileged workload: `{m8.group(0).strip()}`")

    findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    return findings


def scan_paths(targets: List[str]) -> Dict[str, Any]:
    files: List[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and (child.suffix.lower() in {".yml", ".yaml"} or child.name == ".gitlab-ci.yml"):
                    files.append(child)
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"Target not found: {t}")

    all_findings: List[MiniFinding] = []
    for fp in files:
        all_findings.extend(scan_text(fp.read_text(encoding="utf-8"), str(fp)))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        if f.severity in counts:
            counts[f.severity] += 1
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in all_findings)
    score = max(0, 100 - min(100, penalty))
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 60 else "F")))
    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_paths": {
            "pro_edition": {"sku": UPSELL_PRO_SKU, "price_usd": 89, "summary": UPSELL_PRO_NAME, "url": WEBSITE},
            "enterprise_throne": {"sku": UPSELL_EMPIRE_SKU, "price_usd": 799, "summary": UPSELL_EMPIRE_NAME, "url": WEBSITE},
        },
    }


def render_text(result: Dict[str, Any]) -> str:
    lines = [
        "=" * 88,
        f" {PRODUCT_NAME} ({SKU} v{__version__}) — Free MIT GitLab CI & ArgoCD Scanner",
        "=" * 88,
        f" Score: {result['score']}/100 (Grade {result['grade']}) | Files Scanned: {result['files_scanned']} | Core Rules: {result['rules_evaluated']}",
        f" Findings: CRITICAL={result['severity_counts']['CRITICAL']}  HIGH={result['severity_counts']['HIGH']}  MEDIUM={result['severity_counts']['MEDIUM']}  LOW={result['severity_counts']['LOW']}",
        "",
    ]
    if not result["findings"]:
        lines.append("[PASS] Zero core GitLab CI / ArgoCD / Helm violations detected.")
    else:
        for f in result["findings"]:
            lines.append(f"[{f['severity']:<8}] {f['rule_id']} — {f['title']}")
            lines.append(f"           Location   : {f['file_path']}:{f['line']}")
            lines.append(f"           Evidence   : {f['evidence']}")
            lines.append(f"           Remediation: {f['remediation']}")
    lines.extend(
        [
            "",
            "-" * 88,
            f" [UPGRADE PRO]    {UPSELL_PRO_SKU}: {UPSELL_PRO_NAME}",
            f" [UPGRADE EMPIRE] {UPSELL_EMPIRE_SKU}: {UPSELL_EMPIRE_NAME}",
            f" Website: {WEBSITE}",
            "=" * 88,
        ]
    )
    return "\n".join(lines) + "\n"


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {PRODUCT_NAME} ({SKU}) — Free GitLab CI & ArgoCD Scan Report",
        "",
        f"- **Score**: **{result['score']}/100** (Grade **{result['grade']}**) | **Files Scanned**: `{result['files_scanned']}`",
        "",
    ]
    if not result["findings"]:
        lines.append("Zero findings detected across all 8 core rules (`GLGM001`–`GLGM008`).")
    else:
        lines.append("| Rule | Severity | Title | Location | Evidence |")
        lines.append("| :--- | :---: | :--- | :--- | :--- |")
        for f in result["findings"]:
            lines.append(f"| `{f['rule_id']}` | **{f['severity']}** | {f['title']} | `{f['file_path']}:{f['line']}` | {f['evidence']} |")
    lines.extend(
        [
            "",
            "---",
            "### Upgrade Paths (Laabe Studio)",
            f"- **Pro Edition (`{UPSELL_PRO_SKU}`, `$89`)**: {UPSELL_PRO_NAME}",
            f"- **900th Empire 300-Seat Crown Throne (`{UPSELL_EMPIRE_SKU}`, `$799`)**: {UPSELL_EMPIRE_NAME}",
            f"- Visit: {WEBSITE}",
        ]
    )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gitlab_argocd_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dep GitLab CI, ArgoCD & Helm Scanner (8 Rules)",
    )
    p.add_argument("targets", nargs="*", help="YAML files or directories to scan")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 GLGM001-GLGM008 rules")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] {r.title}")
        return 0
    if not args.targets:
        parser.error("Provide at least one target file/directory or use --list-rules.")
    result = scan_paths(args.targets)
    if args.format == "json":
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(result))
    else:
        sys.stdout.write(render_text(result))
    threshold = SEVERITY_ORDER.get(args.fail_on.upper(), 3)
    blocked = any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in result["findings"])
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
