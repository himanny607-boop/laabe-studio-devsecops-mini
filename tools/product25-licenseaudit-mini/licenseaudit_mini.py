#!/usr/bin/env python3
"""LicenseAudit Mini — Free Single-File Zero-Dependency OSS License & Copyleft CLI.

Product 25 (Laabe Studio / QuanTong Master Inc) — MIT License.
Scans package.json, requirements.txt, and pyproject.toml using only the Python 3.11+
standard library (json, tomllib, re, argparse, pathlib).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

__version__ = "1.0.0"

RISK_PERMISSIVE = "permissive"
RISK_WEAK_COPYLEFT = "weak-copyleft"
RISK_STRONG_COPYLEFT = "strong-copyleft"
RISK_UNKNOWN = "unknown"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
}

SPDX_TIERS: dict[str, str] = {
    "MIT": RISK_PERMISSIVE,
    "MIT-0": RISK_PERMISSIVE,
    "Apache-2.0": RISK_PERMISSIVE,
    "BSD-2-Clause": RISK_PERMISSIVE,
    "BSD-3-Clause": RISK_PERMISSIVE,
    "0BSD": RISK_PERMISSIVE,
    "ISC": RISK_PERMISSIVE,
    "Unlicense": RISK_PERMISSIVE,
    "CC0-1.0": RISK_PERMISSIVE,
    "Zlib": RISK_PERMISSIVE,
    "PSF-2.0": RISK_PERMISSIVE,
    "Python-2.0": RISK_PERMISSIVE,
    "MPL-2.0": RISK_WEAK_COPYLEFT,
    "LGPL-2.1-only": RISK_WEAK_COPYLEFT,
    "LGPL-2.1-or-later": RISK_WEAK_COPYLEFT,
    "LGPL-3.0-only": RISK_WEAK_COPYLEFT,
    "LGPL-3.0-or-later": RISK_WEAK_COPYLEFT,
    "EPL-2.0": RISK_WEAK_COPYLEFT,
    "CDDL-1.0": RISK_WEAK_COPYLEFT,
    "GPL-2.0-only": RISK_STRONG_COPYLEFT,
    "GPL-2.0-or-later": RISK_STRONG_COPYLEFT,
    "GPL-3.0-only": RISK_STRONG_COPYLEFT,
    "GPL-3.0-or-later": RISK_STRONG_COPYLEFT,
    "AGPL-3.0-only": RISK_STRONG_COPYLEFT,
    "AGPL-3.0-or-later": RISK_STRONG_COPYLEFT,
    "SSPL-1.0": RISK_STRONG_COPYLEFT,
}

ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "mpl 2.0": "MPL-2.0",
    "mpl-2.0": "MPL-2.0",
    "lgpl": "LGPL-3.0-or-later",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgplv3": "LGPL-3.0-only",
    "gpl": "GPL-3.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gplv2": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-3.0+": "GPL-3.0-or-later",
    "agpl": "AGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "sspl": "SSPL-1.0",
    "noassertion": "NOASSERTION",
    "unknown": "NOASSERTION",
}

COMMON_HINTS: dict[tuple[str, str], str] = {
    ("pypi", "requests"): "Apache-2.0",
    ("pypi", "flask"): "BSD-3-Clause",
    ("pypi", "django"): "BSD-3-Clause",
    ("pypi", "fastapi"): "MIT",
    ("pypi", "pydantic"): "MIT",
    ("pypi", "pytest"): "MIT",
    ("pypi", "numpy"): "BSD-3-Clause",
    ("pypi", "pandas"): "BSD-3-Clause",
    ("pypi", "sqlalchemy"): "MIT",
    ("pypi", "httpx"): "BSD-3-Clause",
    ("pypi", "certifi"): "MPL-2.0",
    ("pypi", "psycopg2-binary"): "LGPL-3.0-or-later",
    ("pypi", "chardet"): "LGPL-2.1-only",
    ("pypi", "pymupdf"): "AGPL-3.0-only",
    ("npm", "express"): "MIT",
    ("npm", "react"): "MIT",
    ("npm", "next"): "MIT",
    ("npm", "typescript"): "Apache-2.0",
    ("npm", "axios"): "MIT",
    ("npm", "zod"): "MIT",
    ("npm", "lodash"): "MIT",
    ("npm", "vite"): "MIT",
    ("npm", "vitest"): "MIT",
    ("npm", "pg"): "MIT",
}

_CANONICAL_LOWER = {k.lower(): k for k in SPDX_TIERS}
_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([^;#]*)")
_INLINE_SPDX_RE = re.compile(r"#\s*(?:spdx|license)\s*:\s*([^\n]+)", re.IGNORECASE)
_RISK_RANK = {
    RISK_PERMISSIVE: 0,
    RISK_WEAK_COPYLEFT: 1,
    RISK_UNKNOWN: 2,
    RISK_STRONG_COPYLEFT: 3,
}


@dataclass(slots=True)
class DependencyItem:
    name: str
    version: str
    ecosystem: str
    manifest: str
    line_number: int = 1
    scope: str = "runtime"
    license_id: str = "NOASSERTION"
    risk_tier: str = RISK_UNKNOWN
    source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "manifest": self.manifest,
            "line_number": self.line_number,
            "scope": self.scope,
            "license_id": self.license_id,
            "risk_tier": self.risk_tier,
            "source": self.source,
        }


@dataclass(slots=True)
class MiniAuditReport:
    target: str
    manifests_scanned: int
    total_dependencies: int
    risk_counts: dict[str, int]
    copyleft_alerts: list[DependencyItem]
    unknown_alerts: list[DependencyItem]
    score: float
    grade: str
    passed: bool
    items: list[DependencyItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "LicenseAudit Mini",
            "version": __version__,
            "target": self.target,
            "manifests_scanned": self.manifests_scanned,
            "total_dependencies": self.total_dependencies,
            "risk_counts": dict(self.risk_counts),
            "copyleft_alert_count": len(self.copyleft_alerts),
            "unknown_count": len(self.unknown_alerts),
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "copyleft_alerts": [x.to_dict() for x in self.copyleft_alerts],
            "items": [x.to_dict() for x in self.items],
        }


def normalize_spdx(raw: str) -> str:
    """Normalize a license string or classifier to canonical SPDX ID."""
    if not raw or not raw.strip():
        return "NOASSERTION"
    cleaned = " ".join(raw.strip().strip("\"'").split())
    lower = cleaned.lower()
    if lower in _CANONICAL_LOWER:
        return _CANONICAL_LOWER[lower]
    if lower in ALIASES:
        return ALIASES[lower]
    if "::" in cleaned:
        tail = cleaned.split("::")[-1].strip().lower()
        if tail in ALIASES:
            return ALIASES[tail]
        if "mit" in tail:
            return "MIT"
        if "apache" in tail:
            return "Apache-2.0"
        if "bsd" in tail:
            return "BSD-3-Clause"
        if "mozilla" in tail:
            return "MPL-2.0"
        if "affero" in tail:
            return "AGPL-3.0-only"
        if "lesser general public" in tail:
            return "LGPL-3.0-only"
        if "general public" in tail:
            return "GPL-3.0-only"
    return cleaned


def classify_spdx(raw: str) -> tuple[str, str]:
    """Return (normalized_spdx, risk_tier) supporting simple OR / AND / slash expressions."""
    if not raw or not raw.strip():
        return "NOASSERTION", RISK_UNKNOWN
    text = raw.strip().strip("\"'")
    if "/" in text and "::" not in text and "://" not in text:
        parts = [p.strip() for p in text.split("/") if p.strip()]
        if len(parts) >= 2:
            text = " OR ".join(parts)

    if re.search(r"\bOR\b", text, re.IGNORECASE):
        terms = [normalize_spdx(p) for p in re.split(r"\bOR\b", text, flags=re.IGNORECASE)]
        tiers = [SPDX_TIERS.get(t, RISK_UNKNOWN) for t in terms]
        best = min(tiers, key=lambda t: _RISK_RANK[t])
        return " OR ".join(terms), best

    if re.search(r"\bAND\b", text, re.IGNORECASE):
        terms = [normalize_spdx(p) for p in re.split(r"\bAND\b", text, flags=re.IGNORECASE)]
        tiers = [SPDX_TIERS.get(t, RISK_UNKNOWN) for t in terms]
        worst = max(tiers, key=lambda t: _RISK_RANK[t])
        return " AND ".join(terms), worst

    norm = normalize_spdx(text)
    return norm, SPDX_TIERS.get(norm, RISK_UNKNOWN)


def parse_package_json(path: Path, rel: str, include_dev: bool = False) -> list[DependencyItem]:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    data = json.loads(text)
    items: list[DependencyItem] = []

    inline_map = data.get("x-license-map") if isinstance(data.get("x-license-map"), dict) else {}
    lock_licenses = _read_npm_lock(path)

    root_lic = data.get("license")
    if isinstance(root_lic, dict):
        root_lic = root_lic.get("type", "")
    if isinstance(root_lic, str) and root_lic.strip():
        items.append(
            DependencyItem(
                name=str(data.get("name") or path.parent.name),
                version=str(data.get("version") or "0.0.0"),
                ecosystem="npm",
                manifest=rel,
                line_number=_line_of(lines, '"license"'),
                scope="root",
                license_id=root_lic.strip(),
                source="manifest",
            )
        )

    sections = [("dependencies", "runtime")]
    if include_dev:
        sections.append(("devDependencies", "dev"))
    for sec, scope in sections:
        deps = data.get(sec)
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            lic = "NOASSERTION"
            src = "unknown"
            if name in inline_map and isinstance(inline_map[name], str):
                lic = inline_map[name]
                src = "manifest"
            elif name in lock_licenses:
                lic = lock_licenses[name]
                src = "lockfile"
            items.append(
                DependencyItem(
                    name=name,
                    version=str(ver),
                    ecosystem="npm",
                    manifest=rel,
                    line_number=_line_of(lines, f'"{name}"'),
                    scope=scope,
                    license_id=lic,
                    source=src,
                )
            )
    return items


def _read_npm_lock(pkg_path: Path) -> dict[str, str]:
    lock_file = pkg_path.parent / "package-lock.json"
    if not lock_file.is_file():
        return {}
    try:
        data = json.loads(lock_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    out: dict[str, str] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for k, meta in packages.items():
            if k.startswith("node_modules/") and isinstance(meta, dict) and isinstance(meta.get("license"), str):
                out[k.split("node_modules/")[-1]] = meta["license"].strip()
    return out


def parse_requirements_txt(path: Path, rel: str) -> list[DependencyItem]:
    items: list[DependencyItem] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-", "--")):
            continue
        inline = _INLINE_SPDX_RE.search(line)
        lic = inline.group(1).strip() if inline else "NOASSERTION"
        code = stripped.split("#")[0].strip().split(";")[0].strip()
        m = _PEP508_RE.match(code)
        if not m:
            continue
        name = m.group(1).strip()
        ver = m.group(2).strip() or "*"
        items.append(
            DependencyItem(
                name=name,
                version=ver,
                ecosystem="pypi",
                manifest=rel,
                line_number=idx,
                scope="runtime",
                license_id=lic,
                source="manifest" if inline else "unknown",
            )
        )
    return items


def parse_pyproject_toml(path: Path, rel: str, include_dev: bool = False) -> list[DependencyItem]:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    data = tomllib.loads(text)
    items: list[DependencyItem] = []

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    root_lic = ""
    raw_lic = project.get("license")
    if isinstance(raw_lic, str):
        root_lic = raw_lic.strip()
    elif isinstance(raw_lic, dict) and isinstance(raw_lic.get("text"), str):
        root_lic = raw_lic["text"].strip()
    elif isinstance(project.get("classifiers"), list):
        for clf in project["classifiers"]:
            if isinstance(clf, str) and clf.startswith("License ::"):
                root_lic = clf
                break

    if project.get("name"):
        items.append(
            DependencyItem(
                name=str(project["name"]),
                version=str(project.get("version") or "0.0.0"),
                ecosystem="pypi",
                manifest=rel,
                line_number=_line_of(lines, "license"),
                scope="root",
                license_id=root_lic or "NOASSERTION",
                source="manifest" if root_lic else "unknown",
            )
        )

    deps = project.get("dependencies")
    if isinstance(deps, list):
        for spec in deps:
            if not isinstance(spec, str):
                continue
            m = _PEP508_RE.match(spec.split(";")[0].strip())
            if m:
                items.append(
                    DependencyItem(
                        name=m.group(1).strip(),
                        version=m.group(2).strip() or "*",
                        ecosystem="pypi",
                        manifest=rel,
                        line_number=_line_of(lines, m.group(1).strip()),
                        scope="runtime",
                    )
                )

    if include_dev and isinstance(project.get("optional-dependencies"), dict):
        for grp, entries in project["optional-dependencies"].items():
            if not isinstance(entries, list):
                continue
            for spec in entries:
                if not isinstance(spec, str):
                    continue
                m = _PEP508_RE.match(spec.split(";")[0].strip())
                if m:
                    items.append(
                        DependencyItem(
                            name=m.group(1).strip(),
                            version=m.group(2).strip() or "*",
                            ecosystem="pypi",
                            manifest=rel,
                            line_number=_line_of(lines, m.group(1).strip()),
                            scope=f"dev:{grp}",
                        )
                    )
    return items


def _line_of(lines: list[str], needle: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def discover_manifests(target: Path) -> list[Path]:
    supported = {"package.json", "requirements.txt", "pyproject.toml"}
    if target.is_file():
        if target.name.lower() not in supported:
            raise ValueError(f"Unsupported manifest for LicenseAudit Mini: {target.name}")
        return [target]
    if not target.exists():
        raise FileNotFoundError(f"Target path not found: {target}")
    found: list[Path] = []
    for item in sorted(target.rglob("*")):
        if any(p in SKIP_DIRS for p in item.parts):
            continue
        if item.is_file() and item.name.lower() in supported:
            found.append(item)
    return found


def scan_path(
    target: Path | str,
    include_dev: bool = False,
    use_hints: bool = True,
    strict: bool = False,
) -> MiniAuditReport:
    """Scan package.json, requirements.txt, and pyproject.toml and classify SPDX risk tiers."""
    target_path = Path(target).resolve()
    manifests = discover_manifests(target_path)
    base_dir = target_path.parent if target_path.is_file() else target_path

    items: list[DependencyItem] = []
    for mpath in manifests:
        rel = mpath.relative_to(base_dir).as_posix() if mpath.is_relative_to(base_dir) else mpath.name
        lname = mpath.name.lower()
        if lname == "package.json":
            items.extend(parse_package_json(mpath, rel, include_dev=include_dev))
        elif lname == "requirements.txt":
            items.extend(parse_requirements_txt(mpath, rel))
        elif lname == "pyproject.toml":
            items.extend(parse_pyproject_toml(mpath, rel, include_dev=include_dev))

    risk_counts = {
        RISK_PERMISSIVE: 0,
        RISK_WEAK_COPYLEFT: 0,
        RISK_STRONG_COPYLEFT: 0,
        RISK_UNKNOWN: 0,
    }
    copyleft_alerts: list[DependencyItem] = []
    unknown_alerts: list[DependencyItem] = []

    for item in items:
        if item.license_id == "NOASSERTION" and use_hints and item.scope != "root":
            hint = COMMON_HINTS.get((item.ecosystem, item.name.lower()))
            if hint:
                item.license_id = hint
                item.source = "hint"
        norm, tier = classify_spdx(item.license_id)
        item.license_id = norm
        item.risk_tier = tier
        risk_counts[tier] = risk_counts.get(tier, 0) + 1
        if tier in (RISK_STRONG_COPYLEFT, RISK_WEAK_COPYLEFT):
            copyleft_alerts.append(item)
        elif tier == RISK_UNKNOWN:
            unknown_alerts.append(item)

    strong = risk_counts[RISK_STRONG_COPYLEFT]
    weak = risk_counts[RISK_WEAK_COPYLEFT]
    unk = risk_counts[RISK_UNKNOWN]
    score = max(0.0, round(100.0 - strong * 20.0 - weak * 7.0 - unk * 4.0, 2))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    passed = (strong == 0 and weak == 0 and unk == 0) if strict else (strong == 0)

    return MiniAuditReport(
        target=target_path.name or ".",
        manifests_scanned=len(manifests),
        total_dependencies=len(items),
        risk_counts=risk_counts,
        copyleft_alerts=copyleft_alerts,
        unknown_alerts=unknown_alerts,
        score=score,
        grade=grade,
        passed=passed,
        items=items,
    )


def format_text(report: MiniAuditReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"LicenseAudit Mini v{__version__} — Free OSS License & Copyleft Scanner",
        f"Target      : {report.target} ({report.manifests_scanned} manifests, {report.total_dependencies} entries)",
        f"Score       : {report.score:.2f} / 100 (Grade {report.grade}) | Status: {status}",
        (
            "SPDX Tiers  : "
            f"Permissive={report.risk_counts[RISK_PERMISSIVE]} | "
            f"Weak-Copyleft={report.risk_counts[RISK_WEAK_COPYLEFT]} | "
            f"Strong-Copyleft={report.risk_counts[RISK_STRONG_COPYLEFT]} | "
            f"Unknown={report.risk_counts[RISK_UNKNOWN]}"
        ),
    ]
    if report.copyleft_alerts:
        lines.append("")
        lines.append("Copyleft Alerts:")
        for item in report.copyleft_alerts:
            lines.append(
                f"  [{item.risk_tier.upper()}] {item.ecosystem}/{item.name}@{item.version} "
                f"({item.license_id}) -> {item.manifest}:{item.line_number}"
            )
    return "\n".join(lines)


def format_markdown(report: MiniAuditReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        "# LicenseAudit Mini — OSS License Summary",
        "",
        f"- **Target**: `{report.target}` | **Manifests**: `{report.manifests_scanned}` | **Entries**: `{report.total_dependencies}`",
        f"- **Score**: **{report.score:.2f} / 100 (Grade {report.grade})** | **Gate**: **{status}**",
        "",
        "| Risk Tier | Count |",
        "| --- | ---: |",
        f"| `permissive` | {report.risk_counts[RISK_PERMISSIVE]} |",
        f"| `weak-copyleft` | {report.risk_counts[RISK_WEAK_COPYLEFT]} |",
        f"| `strong-copyleft` | {report.risk_counts[RISK_STRONG_COPYLEFT]} |",
        f"| `unknown` | {report.risk_counts[RISK_UNKNOWN]} |",
        "",
        "## Dependencies",
        "",
        "| Name | Version | Ecosystem | License (SPDX) | Risk Tier | Manifest |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for it in report.items:
        lines.append(
            f"| `{it.name}` | `{it.version}` | `{it.ecosystem}` | `{it.license_id}` "
            f"| `{it.risk_tier}` | `{it.manifest}:{it.line_number}` |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="licenseaudit_mini.py",
        description="Free single-file zero-dependency OSS license & copyleft scanner.",
    )
    parser.add_argument("target", help="Directory or manifest (package.json, requirements.txt, pyproject.toml).")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format.")
    parser.add_argument("--out", help="Optional file path to write report.")
    parser.add_argument("--include-dev", action="store_true", help="Include devDependencies / optional-dependencies.")
    parser.add_argument("--no-hints", action="store_true", help="Disable built-in OSS license hints.")
    parser.add_argument("--strict", action="store_true", help="Fail on any copyleft or unknown license.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args(argv)
    report = scan_path(
        args.target,
        include_dev=args.include_dev,
        use_hints=not args.no_hints,
        strict=args.strict,
    )

    if args.format == "text":
        output = format_text(report)
    elif args.format == "json":
        output = json.dumps(report.to_dict(), indent=2)
    else:
        output = format_markdown(report)

    if args.out:
        dest = Path(args.out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(output + "\n", encoding="utf-8")
    else:
        sys.stdout.write(output + "\n")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
