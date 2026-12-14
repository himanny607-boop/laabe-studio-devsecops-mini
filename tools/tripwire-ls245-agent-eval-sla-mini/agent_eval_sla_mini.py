#!/usr/bin/env python3
"""LS-245 MIT Mini — Production AI Agent Eval, Regression Testing & Cost SLA Gatekeeper."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "CODING_AGENT_REPO_PATCH": [
        "Coding-Agent",
        8
    ],
    "CUSTOMER_SUPPORT_RAG_AGENT": [
        "Support-RAG",
        2
    ],
    "FINTECH_INVOICE_EXTRACTION_AGENT": [
        "Fintech-OCR",
        4
    ],
    "SQL_BI_ANALYTICS_AGENT": [
        "SQL-Copilot",
        5
    ],
    "MCP_TOOL_ORCHESTRATOR_AGENT": [
        "MCP-Orchestrator",
        6
    ],
    "LEGAL_CONTRACT_REVIEW_AGENT": [
        "Legal-Review",
        10
    ],
    "DEVOPS_INCIDENT_RESPONDER": [
        "DevOps-SRE",
        7
    ],
    "SECURITY_TRIAGE_SOC_AGENT": [
        "SOC-Triage",
        6
    ],
    "MULTI_AGENT_SWARM_PLANNER": [
        "Swarm-Planner",
        12
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('AEVLM001', 'CRITICAL', 'Golden eval dataset (>= 100 cases) pinned in Git CI', lambda c: float(c.get('golden_dataset_cases_min', -1)) >= 100),
    Rule('AEVLM002', 'CRITICAL', 'Tool call arguments validated strictly against JSON Schema', lambda c: bool(c.get('tool_schema_strict_validated'))),
    Rule('AEVLM003', 'CRITICAL', 'Agent step loop hard-capped <= 12 turns', lambda c: float(c.get('max_agent_steps_cap', 999999)) <= 12),
    Rule('AEVLM004', 'CRITICAL', 'Per-run USD cost circuit breaker active', lambda c: bool(c.get('per_run_cost_breaker_active'))),
    Rule('AEVLM005', 'CRITICAL', 'CI blocks PR merge on >= 2% eval accuracy regression', lambda c: bool(c.get('ci_accuracy_regression_blocked'))),
    Rule('AEVLM006', 'HIGH', 'Model snapshots pinned to immutable dated IDs', lambda c: bool(c.get('model_snapshot_pinned'))),
    Rule('AEVLM007', 'HIGH', 'P95 agent trajectory latency <= 4500 ms', lambda c: float(c.get('p95_latency_ms_max', 999999)) <= 4500),
    Rule('AEVLM008', 'HIGH', 'SHA-256 tamper seal generated on signed eval scorecard', lambda c: bool(c.get('eval_scorecard_sha256_sealed'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_eval(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    stack, f1 = PROFILES.get(profile.upper(), PROFILES["CODING_AGENT_REPO_PATCH"])
    a = max(10.0, float(v1))
    b = max(0.5, float(v2))
    c = max(0.5, float(v3))
    monthly = round((a * 0.008) + (b * 12.0) + (c * 8.0) + (f1 * 100.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{profile.upper()}:{a:.1f}:{annual:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "stack": stack,
        "monthly_protected_usd": monthly,
        "annual_protected_usd": annual,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-245 MIT Mini — Production AI Agent Eval, Regression Testing & Cost SLA Gatekeeper")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-eval", nargs=4, metavar=("PROFILE", "DAILY_RUNS", "TOKENS_PER_RUN", "PASS_RATE_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    val = getattr(args, "analyze_eval")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_eval(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
