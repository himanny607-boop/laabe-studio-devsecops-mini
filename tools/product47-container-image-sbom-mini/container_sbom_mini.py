#!/usr/bin/env python3
"""
ContainerImageSBOM Mini (Product47) — Free Zero-Dependency Dockerfile Security Scanner
MIT License | Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/

Audits Dockerfiles / Containerfiles across 8 core rules (CIGM001-CIGM008) completely offline.
Upgrade to ContainerImageSBOMGuard Pro (LS-94, $89) for 28 rules (Dockerfile + OCI + CycloneDX/SPDX
SBOM CVE Gate + --policy + SARIF 2.1.0), or LS-87 ($599, 700-SKU 100-Seat Enterprise Ultimate Suite).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

__version__ = "1.0.0"
__sku__ = "Product47"
__tool_name__ = "ContainerImageSBOM Mini"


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
            Severity.CRITICAL: 20,
            Severity.HIGH: 12,
            Severity.MEDIUM: 6,
            Severity.LOW: 2,
        }[self]


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    category: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    stage: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "stage": self.stage,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class DockerInstruction:
    op: str
    args: str
    line: int
    raw: str


@dataclass
class DockerStage:
    index: int
    alias: str
    base_image: str
    from_line: int
    instructions: List[DockerInstruction]


RULES: Dict[str, RuleMeta] = {
    "CIGM001": RuleMeta(
        "CIGM001", "Container Runs as Root User", Severity.CRITICAL, "Privilege Escalation",
        "Add a non-root USER (e.g., USER 65532:65532) in the final runtime stage.",
    ),
    "CIGM002": RuleMeta(
        "CIGM002", "Unpinned Mutable Base Image Tag", Severity.HIGH, "Supply Chain",
        "Pin FROM base images to an immutable @sha256: digest instead of :latest or floating tags.",
    ),
    "CIGM003": RuleMeta(
        "CIGM003", "Hardcoded Secret in ENV or ARG", Severity.CRITICAL, "Secrets Exposure",
        "Remove credentials from ENV/ARG and inject at runtime or use BuildKit --mount=type=secret.",
    ),
    "CIGM004": RuleMeta(
        "CIGM004", "Remote Script Piped Into Shell (curl | sh)", Severity.HIGH, "Supply Chain",
        "Download version-pinned release binaries, verify SHA-256 checksums, and avoid curl|sh.",
    ),
    "CIGM005": RuleMeta(
        "CIGM005", "Untrusted ADD With Remote URL or Archive", Severity.HIGH, "Supply Chain",
        "Use COPY for local build files and verified downloads for remote assets.",
    ),
    "CIGM006": RuleMeta(
        "CIGM006", "Dangerous chmod 777 or SUID/SGID Escalation", Severity.CRITICAL, "Privilege Escalation",
        "Use least-privilege permissions (0555/0444) and avoid world-writable or setuid bits.",
    ),
    "CIGM007": RuleMeta(
        "CIGM007", "Sensitive Secret or VCS File Copied Into Image", Severity.HIGH, "Secrets Exposure",
        "Exclude .env, .git, .ssh, and *.pem/*.key files via .dockerignore and explicit COPY paths.",
    ),
    "CIGM008": RuleMeta(
        "CIGM008", "Missing HEALTHCHECK or Non-Distroless Bloated Base Image", Severity.MEDIUM, "Hardening",
        "Add HEALTHCHECK and prefer distroless/scratch minimal runtime images.",
    ),
}

DOCKER_OPS = {
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "HEALTHCHECK", "SHELL",
}

SECRET_KEY_RE = re.compile(
    r"(?:^|[\s\"'])(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|API_KEY|API_SECRET|"
    r"PRIVATE_KEY|SECRET_KEY|DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|JWT_SECRET|PASSWORD)"
    r"\s*(?:=|\s+)\s*([^\s\"'\$][^\s\"']*)",
    re.IGNORECASE,
)

SENSITIVE_COPY_RE = re.compile(
    r"(?:^|[\s/])(\.env(?:\.\w+)?|\.git\b|\.ssh\b|id_rsa|[\w\-]+\.pem|[\w\-]+\.key)\b",
    re.IGNORECASE,
)

BLOATED_PREFIXES = ("ubuntu", "debian", "centos", "fedora", "alpine", "python", "node", "golang", "nginx")


def is_dockerfile_path(path: Path) -> bool:
    name = path.name.lower()
    return (
        name in ("dockerfile", "containerfile")
        or name.startswith(("dockerfile.", "containerfile."))
        or name.endswith((".dockerfile", ".containerfile"))
        or "dockerfile" in name
    )


def parse_dockerfile(text: str) -> List[DockerStage]:
    lines = text.splitlines()
    instrs: List[DockerInstruction] = []
    idx = 0
    total = len(lines)
    while idx < total:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        start_line = idx + 1
        combined = stripped
        while combined.endswith("\\") and idx + 1 < total:
            combined = combined[:-1].rstrip()
            idx += 1
            nxt = lines[idx].strip()
            if nxt.startswith("#"):
                continue
            combined = f"{combined} {nxt}"
        idx += 1
        m = re.match(r"^([A-Za-z]+)\s*(.*)$", combined)
        if not m:
            continue
        op = m.group(1).upper()
        if op in DOCKER_OPS:
            instrs.append(DockerInstruction(op=op, args=m.group(2).strip(), line=start_line, raw=combined))

    stages: List[DockerStage] = []
    current: Optional[DockerStage] = None
    for ins in instrs:
        if ins.op == "FROM":
            tokens = [t for t in ins.args.split() if not t.startswith("--")]
            base = tokens[0] if tokens else ""
            alias = f"stage-{len(stages)}"
            for i, tok in enumerate(tokens):
                if tok.upper() == "AS" and i + 1 < len(tokens):
                    alias = tokens[i + 1]
                    break
            current = DockerStage(len(stages), alias, base, ins.line, [ins])
            stages.append(current)
        elif current is not None:
            current.instructions.append(ins)
    return stages


def _add(findings: List[Finding], rule_id: str, file_path: str, line: int, stage: str, msg: str) -> None:
    meta = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=meta.rule_id,
            title=meta.title,
            severity=meta.severity,
            category=meta.category,
            file_path=file_path,
            line=line,
            stage=stage,
            message=msg,
            remediation=meta.remediation,
        )
    )


def audit_dockerfile_text(text: str, file_path: str = "Dockerfile") -> List[Finding]:
    stages = parse_dockerfile(text)
    if not stages:
        return []
    findings: List[Finding] = []
    aliases = {s.alias.lower() for s in stages}
    final = stages[-1]

    for stage in stages:
        base = stage.base_image
        base_low = base.lower()
        if base_low != "scratch" and base_low not in aliases and not base.startswith("$"):
            if "@sha256:" not in base_low:
                _add(
                    findings, "CIGM002", file_path, stage.from_line, stage.alias,
                    f"Base image '{base}' lacks immutable @sha256: digest pinning.",
                )

        for ins in stage.instructions:
            if ins.op in ("ENV", "ARG") and SECRET_KEY_RE.search(ins.args):
                _add(findings, "CIGM003", file_path, ins.line, stage.alias, f"Hardcoded secret detected in {ins.op}.")
            if ins.op == "RUN":
                if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", ins.args, re.I):
                    _add(findings, "CIGM004", file_path, ins.line, stage.alias, "Remote script piped directly into shell.")
                if re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777|0?666|[ugo]*\+s|[246]7\d\d)\b", ins.args):
                    _add(findings, "CIGM006", file_path, ins.line, stage.alias, "Unsafe chmod 777 or SUID/SGID bit set in RUN.")
            if ins.op == "ADD":
                if re.search(r"https?://", ins.args, re.I) or re.search(r"\.(?:tar|tar\.gz|tgz|zip)\b", ins.args, re.I):
                    _add(findings, "CIGM005", file_path, ins.line, stage.alias, "Untrusted ADD with remote URL or auto-extracting archive.")
            if ins.op in ("COPY", "ADD") and SENSITIVE_COPY_RE.search(ins.args):
                _add(findings, "CIGM007", file_path, ins.line, stage.alias, "Sensitive secret/key/VCS file copied into container.")

    # Final stage checks
    users = [i for i in final.instructions if i.op == "USER"]
    if not users:
        if ":nonroot" not in final.base_image.lower():
            _add(findings, "CIGM001", file_path, final.from_line, final.alias, "Final stage omits non-root USER instruction.")
    else:
        primary = users[-1].args.strip().lower().split(":")[0]
        if primary in ("root", "0", ""):
            _add(findings, "CIGM001", file_path, users[-1].line, final.alias, f"Final stage runs as root ('USER {users[-1].args}').")

    has_hc = any(i.op == "HEALTHCHECK" and not i.args.upper().startswith("NONE") for i in final.instructions)
    base_repo = final.base_image.lower().split("@")[0].split(":")[0].split("/")[-1]
    is_bloated = (
        "distroless" not in final.base_image.lower()
        and base_repo != "scratch"
        and any(base_repo == p or base_repo.startswith(f"{p}-") for p in BLOATED_PREFIXES)
    )
    if not has_hc or is_bloated:
        reasons = []
        if not has_hc:
            reasons.append("missing HEALTHCHECK")
        if is_bloated:
            reasons.append(f"non-distroless final image '{final.base_image}'")
        _add(findings, "CIGM008", file_path, final.from_line, final.alias, "Final runtime stage issue: " + ", ".join(reasons) + ".")

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line))
    return findings


def discover_files(paths: Sequence[str]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            continue
        if p.is_file():
            k = str(p.resolve())
            if k not in seen:
                seen.add(k)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and is_dockerfile_path(child):
                    k = str(child.resolve())
                    if k not in seen:
                        seen.add(k)
                        found.append(child)
    return found


def compute_score(findings: List[Finding]) -> tuple[int, str]:
    penalty = sum(f.severity.penalty for f in findings)
    score = max(0, 100 - penalty)
    if score >= 95 and not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        return score, "A+"
    if score >= 85:
        return score, "A"
    if score >= 70:
        return score, "B"
    if score >= 50:
        return score, "C"
    return score, "F"


def audit_paths(paths: Sequence[str]) -> Dict[str, Any]:
    files = discover_files(paths)
    all_findings: List[Finding] = []
    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(audit_dockerfile_text(text, str(fp)))
    all_findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line))
    score, grade = compute_score(all_findings)
    counts = {s.value: 0 for s in Severity}
    for f in all_findings:
        counts[f.severity.value] += 1
    return {
        "tool": __tool_name__,
        "version": __version__,
        "sku": __sku__,
        "files_scanned": [str(p) for p in files],
        "score": score,
        "grade": grade,
        "total_findings": len(all_findings),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade": {
            "pro_sku": "LS-94 ContainerImageSBOMGuard Pro ($89) — 28 rules (Dockerfile + OCI + CycloneDX/SPDX SBOM CVE Gate + --policy + SARIF 2.1.0)",
            "enterprise_sku": "LS-87 700-SKU Enterprise 100-Seat DevSecOps Ultimate Suite ($599 = $5.99/seat)",
            "url": "https://laabe-studio.pages.dev/",
        },
    }


def render_report(report: Dict[str, Any], fmt: str) -> str:
    f = fmt.lower()
    if f == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if f in ("md", "markdown"):
        lines = [
            f"# {report['tool']} Report (`{report['sku']}`)",
            "",
            f"- **Score**: **`{report['score']}/100` (Grade `{report['grade']}`)**",
            f"- **Files Scanned**: `{len(report['files_scanned'])}` | **Total Findings**: `{report['total_findings']}`",
            "",
        ]
        if not report["findings"]:
            lines.append("> **PASS**: Zero core Dockerfile security issues detected.")
        else:
            lines.extend(["| Severity | Rule | Location | Stage | Detail |", "| :--- | :--- | :--- | :--- | :--- |"])
            for item in report["findings"]:
                lines.append(
                    f"| **{item['severity']}** | `{item['rule_id']}` | `{item['file_path']}:{item['line']}` | `{item['stage']}` | {item['message']} |"
                )
        lines.extend([
            "",
            "> **Upgrade**: Unlock all **28 rules** (OCI Manifest + CycloneDX/SPDX SBOM CVE Gate + `--policy` + **SARIF 2.1.0**) with **LS-94 ContainerImageSBOMGuard Pro (`$89`)** or the **LS-87 700-SKU 100-Seat Enterprise Ultimate Suite (`$599`)** at https://laabe-studio.pages.dev/",
        ])
        return "\n".join(lines) + "\n"
    if f == "text":
        lines = [
            f"{report['tool']} v{report['version']} ({report['sku']})",
            "=" * 70,
            f"Files Scanned : {len(report['files_scanned'])}",
            f"Security Score: {report['score']}/100 (Grade {report['grade']})",
            f"Findings      : {report['total_findings']} {report['severity_counts']}",
            "-" * 70,
        ]
        if not report["findings"]:
            lines.append("PASS: Zero core Dockerfile security issues detected.")
        else:
            for item in report["findings"]:
                lines.append(f"[{item['severity']}] {item['rule_id']} {item['title']}")
                lines.append(f"  Location   : {item['file_path']}:{item['line']} (stage:{item['stage']})")
                lines.append(f"  Detail     : {item['message']}")
                lines.append(f"  Remediation: {item['remediation']}")
        lines.append("-" * 70)
        lines.append("Pro Upgrade: LS-94 ContainerImageSBOMGuard Pro ($89) | Enterprise 100-Seat: LS-87 ($599) -> https://laabe-studio.pages.dev/")
        return "\n".join(lines) + "\n"
    raise ValueError(f"Unsupported format: {fmt}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="container_sbom_mini.py",
        description="ContainerImageSBOM Mini (Product47) — Free Zero-Dependency Dockerfile Security Scanner",
    )
    p.add_argument("paths", nargs="*", help="Dockerfile / Containerfile paths or directories to scan")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format")
    p.add_argument("--out", help="Write report to file instead of stdout")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Exit 2 if finding >= severity")
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (CIGM001-CIGM008)")
    p.add_argument("--version", action="version", version=f"{__tool_name__} {__version__} ({__sku__})")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULES.keys()):
            r = RULES[rid]
            print(f"{r.rule_id} [{r.severity.value:8s}] {r.title}")
        return 0

    if not args.paths:
        parser.error("Provide at least one Dockerfile path or directory (or use --list-rules).")

    report = audit_paths(args.paths)
    rendered = render_report(report, args.format)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on:
        thresh = Severity(args.fail_on)
        if any(Severity(item["severity"]).rank >= thresh.rank for item in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
