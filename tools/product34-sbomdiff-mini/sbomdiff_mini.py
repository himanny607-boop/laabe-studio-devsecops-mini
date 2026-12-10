#!/usr/bin/env python3
"""SBOMDiff Mini — Free Zero-Dependency Offline CycloneDX SBOM Fast Diff Scanner.

Gumroad Product #34 ($0+ Free Forever, MIT License)
Vendor: QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/

Covers 8 high-impact supply-chain & license checks (SBM001-SBM008) in a single
pure-Python 3.11+ file with zero external dependencies.

Upgrade to SBOMDiff Pro (LS-55, $89) for 26 rules, full SPDX 2.2-2.3 cross-format
normalization, typosquatting/homoglyph detection, custom policy.json & SARIF 2.1.0,
or unlock 500 SKUs & 25 seats in Laabe Complete 500-SKU Enterprise Master Vault (LS-57, $399).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__version__ = "1.0.0"
__sku__ = "Product34"

STRONG_COPYLEFT = ("AGPL-", "GPL-", "SSPL-", "EUPL-", "OSL-")
PERMISSIVE = ("MIT", "APACHE-2.0", "BSD-", "ISC", "0BSD", "UNLICENSE", "ZLIB", "CC0-1.0")
STRONG_HASHES = {"SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512"}
WEAK_HASHES = {"MD5", "SHA-1", "SHA1"}
UNPINNED = {"", "*", "latest", "main", "master", "head", "dev", "unknown", "none"}

SEMVER_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?")

MINI_RULES = [
    ("SBM001", "CRITICAL", "Silent Package Downgrade (SemVer Regression)"),
    ("SBM002", "CRITICAL", "Cryptographic Hash Mismatch on Identical Version"),
    ("SBM003", "CRITICAL", "Strong Copyleft License Introduced (AGPL/GPL/SSPL)"),
    ("SBM004", "HIGH", "Permissive-to-Copyleft License Drift"),
    ("SBM005", "HIGH", "Missing or NOASSERTION License Metadata"),
    ("SBM006", "MEDIUM", "Missing SHA-256/SHA-512 Hash or Weak MD5/SHA-1 Only"),
    ("SBM007", "MEDIUM", "Missing Package URL (purl) Identifier"),
    ("SBM008", "HIGH", "Major Breaking Upgrade or Unpinned Version Specifier"),
]


@dataclass
class MiniComponent:
    name: str
    version: str
    purl: str
    licenses: list[str]
    hashes: dict[str, str]

    @property
    def key(self) -> str:
        if self.purl:
            body = self.purl.split("?", 1)[0].split("#", 1)[0]
            if "@" in body:
                body = body.rsplit("@", 1)[0]
            return body.lower()
        return self.name.strip().lower()


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    component: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "component": self.component,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class MiniReport:
    baseline_path: str
    target_path: str
    baseline_count: int
    target_count: int
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    upgraded: list[str] = field(default_factory=list)
    downgraded: list[str] = field(default_factory=list)
    findings: list[MiniFinding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "SBOMDiff Mini",
            "sku": __sku__,
            "version": __version__,
            "baseline_path": self.baseline_path,
            "target_path": self.target_path,
            "baseline_count": self.baseline_count,
            "target_count": self.target_count,
            "added": self.added,
            "removed": self.removed,
            "upgraded": self.upgraded,
            "downgraded": self.downgraded,
            "score": self.score,
            "grade": self.grade,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _parse_ver(v: str) -> tuple[int, int, int, int] | None:
    s = (v or "").strip()
    if not s or s.lower() in UNPINNED or s.startswith(("^", "~", ">", "<")):
        return None
    m = SEMVER_RE.match(s)
    if not m:
        return None
    maj = int(m.group(1))
    min_v = int(m.group(2) or 0)
    pat = int(m.group(3) or 0)
    stable = 0 if m.group(4) else 1
    return (maj, min_v, pat, stable)


def _is_unpinned(v: str) -> bool:
    s = (v or "").strip().lower()
    return s in UNPINNED or "*" in s or s.startswith(("^", "~", ">=", "<=", ">", "<"))


def _is_strong_copyleft(lic: str) -> bool:
    up = lic.strip().upper()
    return any(up.startswith(p) or up == p.rstrip("-") for p in STRONG_COPYLEFT)


def _is_permissive(lic: str) -> bool:
    up = lic.strip().upper()
    return any(up.startswith(p) or up == p.rstrip("-") for p in PERMISSIVE)


def load_cyclonedx(path: str | Path) -> list[MiniComponent]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"SBOM file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or (data.get("bomFormat") != "CycloneDX" and "components" not in data):
        raise ValueError(f"{p}: expected CycloneDX JSON (upgrade to LS-55 SBOMDiff Pro for full SPDX 2.2-2.3 cross-format support)")

    comps: list[MiniComponent] = []
    for raw in data.get("components") or []:
        if not isinstance(raw, dict):
            continue
        lics: list[str] = []
        for entry in raw.get("licenses") or []:
            if isinstance(entry, dict):
                if entry.get("expression"):
                    lics.append(str(entry["expression"]).strip())
                elif isinstance(entry.get("license"), dict):
                    lid = entry["license"].get("id") or entry["license"].get("name")
                    if lid:
                        lics.append(str(lid).strip())
        hashes: dict[str, str] = {}
        for h in raw.get("hashes") or []:
            if isinstance(h, dict) and h.get("alg") and h.get("content"):
                alg = str(h["alg"]).strip().upper().replace("SHA256", "SHA-256").replace("SHA512", "SHA-512")
                hashes[alg] = str(h["content"]).strip().lower()
        comps.append(
            MiniComponent(
                name=str(raw.get("name", "")).strip(),
                version=str(raw.get("version", "")).strip(),
                purl=str(raw.get("purl", "")).strip(),
                licenses=lics,
                hashes=hashes,
            )
        )
    return comps


def run_mini_diff(baseline_path: str | Path, target_path: str | Path) -> MiniReport:
    base_list = load_cyclonedx(baseline_path)
    targ_list = load_cyclonedx(target_path)
    base_map = {c.key: c for c in base_list}
    targ_map = {c.key: c for c in targ_list}

    report = MiniReport(
        baseline_path=str(baseline_path),
        target_path=str(target_path),
        baseline_count=len(base_list),
        target_count=len(targ_list),
    )

    for key in sorted(set(base_map) | set(targ_map)):
        bc = base_map.get(key)
        tc = targ_map.get(key)
        if bc is None and tc is not None:
            report.added.append(f"{tc.name}@{tc.version}")
        elif bc is not None and tc is None:
            report.removed.append(f"{bc.name}@{bc.version}")
        elif bc is not None and tc is not None:
            bv = _parse_ver(bc.version)
            tv = _parse_ver(tc.version)
            if bc.version == tc.version:
                # SBM002: Same version hash tampering
                common_algs = set(bc.hashes) & set(tc.hashes)
                if any(bc.hashes[a] != tc.hashes[a] for a in common_algs):
                    report.findings.append(
                        MiniFinding(
                            "SBM002",
                            "CRITICAL",
                            f"{tc.name}@{tc.version}",
                            f"Cryptographic hash changed for identical version '{tc.name}@{tc.version}'.",
                            "Halt release and inspect artifact checksums for tampering.",
                        )
                    )
            elif bv and tv:
                if tv < bv:
                    report.downgraded.append(f"{tc.name} ({bc.version} -> {tc.version})")
                    report.findings.append(
                        MiniFinding(
                            "SBM001",
                            "CRITICAL",
                            f"{tc.name}@{tc.version}",
                            f"Silent downgrade detected: {tc.name} moved {bc.version} -> {tc.version}.",
                            "Verify lockfiles and prevent rollback to older vulnerable releases.",
                        )
                    )
                elif tv > bv:
                    report.upgraded.append(f"{tc.name} ({bc.version} -> {tc.version})")
                    if tv[0] > bv[0]:
                        report.findings.append(
                            MiniFinding(
                                "SBM008",
                                "HIGH",
                                f"{tc.name}@{tc.version}",
                                f"Major breaking version jump: {tc.name} {bc.version} -> {tc.version}.",
                                "Review major release notes for security and license changes.",
                            )
                        )

            # SBM004: Permissive -> Copyleft drift
            if any(_is_permissive(l) for l in bc.licenses) and any(_is_strong_copyleft(l) for l in tc.licenses):
                report.findings.append(
                    MiniFinding(
                        "SBM004",
                        "HIGH",
                        f"{tc.name}@{tc.version}",
                        f"License drifted from permissive {bc.licenses} to copyleft {tc.licenses}.",
                        "Pin last permissive version or obtain legal approval.",
                    )
                )

        # Target component hygiene rules
        if tc is not None:
            label = f"{tc.name}@{tc.version}" if tc.version else tc.name
            base_had_strong = bc is not None and any(_is_strong_copyleft(l) for l in bc.licenses)
            if any(_is_strong_copyleft(l) for l in tc.licenses) and not base_had_strong:
                report.findings.append(
                    MiniFinding(
                        "SBM003",
                        "CRITICAL",
                        label,
                        f"Strong copyleft license introduced: {tc.licenses}.",
                        "Replace dependency or secure commercial license.",
                    )
                )
            if not tc.licenses or all(l.upper() in {"", "NONE", "NOASSERTION", "UNKNOWN"} for l in tc.licenses):
                report.findings.append(
                    MiniFinding(
                        "SBM005",
                        "HIGH",
                        label,
                        "Component has missing or NOASSERTION license metadata.",
                        "Resolve exact SPDX license identifier.",
                    )
                )
            algs = set(tc.hashes.keys())
            if not (algs & STRONG_HASHES):
                detail = "weak hash only (MD5/SHA-1)" if (algs & WEAK_HASHES) else "no cryptographic hash"
                report.findings.append(
                    MiniFinding(
                        "SBM006",
                        "MEDIUM",
                        label,
                        f"Component has {detail}; SHA-256 or SHA-512 required.",
                        "Attach SHA-256/SHA-512 checksums during SBOM generation.",
                    )
                )
            if not tc.purl:
                report.findings.append(
                    MiniFinding(
                        "SBM007",
                        "MEDIUM",
                        label,
                        "Component is missing canonical Package URL (purl).",
                        "Add purl (e.g., pkg:pypi/requests@2.32.3).",
                    )
                )
            if _is_unpinned(tc.version):
                report.findings.append(
                    MiniFinding(
                        "SBM008",
                        "HIGH",
                        tc.name,
                        f"Component uses unpinned/floating version '{tc.version or '<empty>'}'.",
                        "Pin an exact immutable version.",
                    )
                )

    penalties = {"CRITICAL": 22, "HIGH": 11, "MEDIUM": 5, "LOW": 2}
    report.score = max(0, 100 - sum(penalties.get(f.severity, 0) for f in report.findings))
    report.grade = "A" if report.score >= 90 else ("B" if report.score >= 80 else ("C" if report.score >= 70 else ("D" if report.score >= 55 else "F")))
    return report


def format_report(report: MiniReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2) + "\n"
    if fmt in {"md", "markdown"}:
        lines = [
            f"# SBOMDiff Mini v{__version__} Report",
            "",
            f"- **Score**: **{report.score}/100** (Grade **{report.grade}**)",
            f"- **Components**: `{report.baseline_count}` -> `{report.target_count}` | Added: `{len(report.added)}` | Removed: `{len(report.removed)}` | Downgraded: `{len(report.downgraded)}`",
            "",
        ]
        if not report.findings:
            lines.append("PASS: All 8 SBOMDiff Mini checks passed.")
        else:
            lines.extend(["| Severity | Rule | Component | Message |", "| --- | --- | --- | --- |"])
            for f in report.findings:
                lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.component}` | {f.message} |")
        return "\n".join(lines) + "\n"

    lines = [
        f"SBOMDiff Mini v{__version__} (Free Edition — Gumroad Product #34)",
        "=" * 68,
        f"Baseline : {report.baseline_path} ({report.baseline_count} components)",
        f"Target   : {report.target_path} ({report.target_count} components)",
        f"Diff     : +{len(report.added)} added | -{len(report.removed)} removed | ^{len(report.upgraded)} upgraded | v{len(report.downgraded)} downgraded",
        f"Score    : {report.score}/100 (Grade {report.grade}) | Findings: {len(report.findings)}",
        "-" * 68,
    ]
    if not report.findings:
        lines.append("PASS: Zero supply-chain or license findings detected.")
    else:
        for i, f in enumerate(report.findings, 1):
            lines.append(f"{i:02d}. [{f.severity}] {f.rule_id} [{f.component}] {f.message}")
            lines.append(f"    Fix: {f.remediation}")
    lines.append("-" * 68)
    lines.append("Need 26 rules, SPDX 2.2-2.3 cross-format diff, SARIF 2.1.0 & policy.json?")
    lines.append("-> SBOMDiff Pro (LS-55, $89) | IAMLeastPriv Pro (LS-56, $99) | 500-SKU Enterprise Vault (LS-57, $399)")
    lines.append("-> https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sbomdiff_mini",
        description="SBOMDiff Mini — Free Zero-Dependency CycloneDX SBOM Fast Diff Scanner",
    )
    parser.add_argument("baseline", nargs="?", help="Baseline CycloneDX JSON file")
    parser.add_argument("target", nargs="?", help="Target CycloneDX JSON file")
    parser.add_argument("--format", choices=["text", "json", "markdown", "md"], default="text")
    parser.add_argument("--strict", action="store_true", help="Exit 2 on any finding")
    parser.add_argument("--rules", action="store_true", help="List the 8 built-in Mini rules")
    parser.add_argument("--version", action="store_true", help="Show version info")
    args = parser.parse_args(argv)

    if args.version:
        print(f"SBOMDiff Mini v{__version__} ({__sku__}) — Laabe Studio")
        return 0
    if args.rules:
        for rid, sev, title in MINI_RULES:
            print(f"{rid} [{sev:8s}] {title}")
        return 0
    if not args.baseline or not args.target:
        parser.print_help()
        return 1

    try:
        rep = run_mini_diff(args.baseline, args.target)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    sys.stdout.write(format_report(rep, args.format))
    if args.strict and rep.findings:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
