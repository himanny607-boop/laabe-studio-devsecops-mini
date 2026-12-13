#!/usr/bin/env python3
"""AgentFinOps Mini (MIT) — 6-Rule Offline LLM Token Cost & Infinite-Loop Checker."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RULES = [
    ("FINM001", "CRITICAL", "Exact consecutive tool-call infinite loop (>=3 repeats)"),
    ("FINM002", "HIGH", "Consecutive API/tool error retry storm (>=3 failures)"),
    ("FINM003", "HIGH", "Critically low prompt cache hit ratio (<25%)"),
    ("FINM004", "HIGH", "Dynamic timestamp/UUID in system prompt prefix busts cache"),
    ("FINM005", "CRITICAL", "Single session exceeded USD cost ceiling"),
    ("FINM006", "CRITICAL", "Potential API secret leaked inside LLM trace"),
]

RATES = {
    "claude-opus-4-6": (15.0, 75.0, 1.50),
    "claude-sonnet-4-6": (3.0, 15.0, 0.30),
    "gpt-4.1": (2.0, 8.0, 0.50),
    "gpt-4.1-mini": (0.40, 1.60, 0.10),
    "gemini-2.5-flash": (0.30, 2.50, 0.075),
}
DYN_RE = re.compile(r"(202\d-\d{2}-\d{2}T\d{2}:\d{2}|current_time=|request_id=)", re.IGNORECASE)
KEY_RE = re.compile(r"\b" + "sk" + r"-(?:ant|proj|live)-[A-Za-z0-9_-]{12,}\b")


def estimate_cost(model: str, in_tok: int, out_tok: int, cache_read: int = 0) -> float:
    rin, rout, rcache = RATES.get(model, (3.0, 12.0, 0.5))
    return (in_tok * rin + out_tok * rout + cache_read * rcache) / 1_000_000.0


def audit_events(events: list[dict[str, Any]], max_usd: float = 5.0) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    tot_in = tot_out = tot_cr = 0
    tot_cost = 0.0
    repeat_run = 0
    prev_tool = None
    err_run = 0
    found_repeat = found_err = found_dyn = found_key = False

    for idx, ev in enumerate(events, start=1):
        m = str(ev.get("model", "claude-sonnet-4-6"))
        i_t = int(ev.get("input_tokens", 0))
        o_t = int(ev.get("output_tokens", 0))
        c_r = int(ev.get("cache_read_tokens", 0))
        tot_in += i_t
        tot_out += o_t
        tot_cr += c_r
        tot_cost += estimate_cost(m, i_t, o_t, c_r)

        sig = (ev.get("tool_name"), json.dumps(ev.get("tool_args", {}), sort_keys=True)) if ev.get("tool_name") else None
        if sig and sig == prev_tool:
            repeat_run += 1
            if repeat_run >= 3 and not found_repeat:
                found_repeat = True
                findings.append({"rule_id": "FINM001", "severity": "CRITICAL", "line": idx, "message": f"Tool '{sig[0]}' repeated >=3x consecutively."})
        else:
            prev_tool = sig
            repeat_run = 1 if sig else 0

        if int(ev.get("status_code", 200)) >= 400 or ev.get("error"):
            err_run += 1
            if err_run >= 3 and not found_err:
                found_err = True
                findings.append({"rule_id": "FINM002", "severity": "HIGH", "line": idx, "message": "Consecutive error retry storm (>=3 failures)."})
        else:
            err_run = 0

        if not found_dyn and DYN_RE.search(str(ev.get("system_prompt_preview", ""))):
            found_dyn = True
            findings.append({"rule_id": "FINM004", "severity": "HIGH", "line": idx, "message": "Volatile timestamp/request_id in system prompt prefix."})

        if not found_key and KEY_RE.search(json.dumps(ev)):
            found_key = True
            findings.append({"rule_id": "FINM006", "severity": "CRITICAL", "line": idx, "message": "Potential API secret leaked in trace."})

    denom = tot_in + tot_cr
    hit_ratio = (tot_cr / denom) if denom > 0 else 0.0
    if len(events) >= 3 and denom >= 6000 and hit_ratio < 0.25:
        findings.append({"rule_id": "FINM003", "severity": "HIGH", "line": 1, "message": f"Low prompt cache hit ratio ({hit_ratio*100:.1f}%)."})
    if tot_cost > max_usd:
        findings.append({"rule_id": "FINM005", "severity": "CRITICAL", "line": len(events), "message": f"Session spend ${tot_cost:.4f} exceeded ${max_usd:.2f}."})

    score = max(0, 100 - sum(20 if f["severity"] == "CRITICAL" else 12 for f in findings))
    return {"tool": "agent_finops_mini", "events": len(events), "total_cost_usd": round(tot_cost, 6), "cache_hit_ratio": round(hit_ratio, 4), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="AgentFinOps Mini (MIT)")
    p.add_argument("target", nargs="?")
    p.add_argument("--budget-usd", type=float, default=5.0)
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, title in RULES:
            print(f"{rid} [{sev}] — {title}")
        return 0
    if not args.target:
        p.print_help()
        return 1
    rows = [json.loads(ln) for ln in Path(args.target).read_text(encoding="utf-8").splitlines() if ln.strip()]
    res = audit_events(rows, max_usd=args.budget_usd)
    print(json.dumps(res, indent=2) if args.format == "json" else f"Score: {res['score']}/100 | Spend: ${res['total_cost_usd']:.4f} | Findings: {len(res['findings'])}")
    return 2 if res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
