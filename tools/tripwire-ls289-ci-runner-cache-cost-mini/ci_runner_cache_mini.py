#!/usr/bin/env python3
"""CiRunnerCacheCost Mini (LS-289 Companion) — Open-Source MIT Companion to LS-289 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "GHA_CONCURRENCY_CANCEL_PR": [
        "GHA-PR-CancelInProgress-Auto",
        0.64,
        240000,
        64.0
    ],
    "DOCKER_BUILDX_REMOTE_CACHE_MAX": [
        "Buildx-TypeGHA-S3-ModeMax",
        0.65,
        256000,
        65.0
    ],
    "ARM64_GRAVITON_RUNNER_SHIFT": [
        "AWS-Graviton4-ARM64-45pctCheaper",
        0.63,
        236000,
        63.0
    ],
    "SPOT_EPHEMERAL_ARC_AUTOSCALE": [
        "K8s-ARC-Spot-ScaleToZero",
        0.64,
        246000,
        64.0
    ],
    "PATHS_FILTER_MONOREPO_SKIP": [
        "Monorepo-ChangedPaths-Skip",
        0.62,
        228000,
        62.0
    ],
    "MACOS_RUNNER_MINUTE_GUARD": [
        "Cap-10x-MacOS-Runner-Minutes",
        0.63,
        238000,
        63.0
    ]
}
RULES = [
    ('CIRNM001', 'CRITICAL', 'PR Concurrency Cancel-In-Progress', 'Set `concurrency: { group: ..., cancel-in-progress: true }` on all pull_request workflows', lambda c: bool(c.get('pr_concurrency_cancel_on'))),
    ('CIRNM002', 'CRITICAL', 'Docker Buildx Remote Cache Mode=Max', 'Configure `cache-from` / `cache-to` with `mode=max` on GHA/S3/R2/registry remote BuildKit cache', lambda c: bool(c.get('docker_remote_cache_max_on'))),
    ('CIRNM003', 'CRITICAL', 'Job Timeout <= 30 Minutes Enforced', 'Mandate explicit `timeout-minutes <= 30` on all CI jobs (never default 360-minute hang)', lambda c: 0 < float(c.get('max_job_timeout_minutes', 999999)) <= 30.0),
    ('CIRNM004', 'CRITICAL', 'Paths-Ignore / Monorepo Change Filter', 'Skip build/test jobs on docs/markdown-only commits and untouched monorepo packages', lambda c: bool(c.get('paths_filter_enabled'))),
    ('CIRNM005', 'CRITICAL', 'macOS 10x Minute Runner Guard', 'Restrict 10x-priced macOS runners strictly to signed iOS/macOS release & tagged builds', lambda c: bool(c.get('macos_runner_guarded'))),
    ('CIRNM006', 'CRITICAL', 'Spot / Preemptible Runner Pool', 'Run stateless PR/test workloads on Spot/Preemptible autoscaling runners with scale-to-zero', lambda c: bool(c.get('spot_autoscaling_runners_on'))),
    ('CIRNM007', 'CRITICAL', 'ARM64 Graviton Runner Migration', 'Route multi-arch builds and Linux test suites to ARM64 Graviton runners where supported', lambda c: bool(c.get('arm64_runners_enabled'))),
    ('CIRNM008', 'CRITICAL', 'Draft PR Lightweight Matrix', 'Gate full OS/version test matrices to ready-for-review PRs and main merges only', lambda c: bool(c.get('draft_pr_matrix_trimmed'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='CiRunnerCacheCost Mini (LS-289 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-ci-runner', nargs=4, metavar=('PROFILE', 'MONTHLY_CI_MINUTES', 'DOCKER_BUILD_RUNS', 'CACHE_HIT_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_ci_runner')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
