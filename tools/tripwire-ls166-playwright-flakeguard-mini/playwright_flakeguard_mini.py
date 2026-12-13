#!/usr/bin/env python3
"""PlaywrightFlakeGuard Mini — MIT 8-Rule Offline Playwright E2E Flake & CI Cost Validator.

Open-source companion to LS-166 ($19 Pro Kit at https://laabe-studio.pages.dev/).
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("PWFM001", "CRITICAL", "Hard-coded waitForTimeout() causes flaky timing failures", r"\bwaitForTimeout\s*\(\s*\d+", "Use web-first assertions like await expect(locator).toBeVisible()."),
    MiniRule("PWFM002", "HIGH", "waitUntil: 'networkidle' hangs on analytics and websockets", r"networkidle", "Wait on a visible UI locator or explicit waitForResponse()."),
    MiniRule("PWFM003", "HIGH", "force: true bypasses Playwright actionability checks", r"force\s*:\s*true", "Fix element visibility or scroll state instead of forcing clicks."),
    MiniRule("PWFM004", "CRITICAL", "test.only() or forbidOnly: false left in E2E suite", r"(?:forbidOnly\s*:\s*false|\btest\.only\s*\()", "Set forbidOnly: !!process.env.CI and remove test.only()."),
    MiniRule("PWFM005", "HIGH", "Always-on trace: 'on' or video: 'on' inflates CI minutes & storage", r"\b(?:trace|video)\s*:\s*['\"]on['\"]", "Use trace: 'on-first-retry' and video: 'retain-on-failure'."),
    MiniRule("PWFM006", "HIGH", "toHaveScreenshot() without animations: 'disabled' triggers visual jitter", r"toHaveScreenshot\s*\(\s*(?:\)|['\"][^'\"]+['\"]\s*\))", "Pass { animations: 'disabled', maxDiffPixelRatio: 0.01 }."),
    MiniRule("PWFM007", "HIGH", "CI workflow runs Playwright without --shard parallelization", r"npx\s+playwright\s+test(?![^\n]*--shard)", "Use matrix sharding: npx playwright test --shard=1/4."),
    MiniRule("PWFM008", "CRITICAL", "ignoreHTTPSErrors: true enabled globally", r"ignoreHTTPSErrors\s*:\s*true", "Require valid TLS certificates outside local dev servers."),
)

SEV_WEIGHT = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}


def scan_text(content: str, file_label: str = "<stdin>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        s = line.strip()
        if s.startswith("//") or s.startswith("#"):
            continue
        for r in RULES:
            if re.search(r.pattern, line, re.IGNORECASE):
                findings.append({
                    "rule_id": r.rule_id,
                    "severity": r.severity,
                    "title": r.title,
                    "file": file_label,
                    "line": idx,
                    "remediation": r.remediation,
                })
    return findings


def estimate_shard_speedup(tests: int, avg_sec: float, shards: int) -> dict[str, Any]:
    if tests <= 0 or avg_sec <= 0 or shards <= 0:
        raise ValueError("tests, avg_sec, and shards must be positive")
    serial_min = (tests * avg_sec) / 60.0
    sharded_min = serial_min / shards
    saved_pct = (1.0 - (sharded_min / serial_min)) * 100.0
    return {
        "tests": tests,
        "shards": shards,
        "serial_minutes": round(serial_min, 2),
        "sharded_minutes": round(sharded_min, 2),
        "wall_time_saved_pct": round(saved_pct, 1),
    }


def compute_score(findings: list[dict[str, Any]]) -> int:
    return max(0, 100 - sum(SEV_WEIGHT.get(f["severity"], 5) for f in findings))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="playwright_flakeguard_mini")
    p.add_argument("target", nargs="?", help="File or directory to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--calc-shards", nargs=3, metavar=("TESTS", "AVG_SEC", "SHARDS"))
    p.add_argument("--fail-on-findings", action="store_true")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.calc_shards:
        t, s, sh = int(args.calc_shards[0]), float(args.calc_shards[1]), int(args.calc_shards[2])
        print(json.dumps(estimate_shard_speedup(t, s, sh), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    files = [target] if target.is_file() else sorted(f for f in target.rglob("*") if f.is_file() and f.suffix.lower() in {".ts", ".js", ".yml", ".yaml"})
    all_findings: list[dict[str, Any]] = []
    for f in files:
        all_findings.extend(scan_text(f.read_text(encoding="utf-8", errors="replace"), f.name))
    print(json.dumps({"files_scanned": len(files), "score": compute_score(all_findings), "findings": all_findings}, indent=2))
    return 1 if (args.fail_on_findings and all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
