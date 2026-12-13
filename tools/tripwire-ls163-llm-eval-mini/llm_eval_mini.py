#!/usr/bin/env python3
"""LLMEvalGuard Mini (MIT Open-Source Companion for LS-163 $19).

Zero-dependency Python 3.11+ offline validator:
- 8 core LLM eval & hallucination CI rules (LEVM001-LEVM008)
- Unbiased Pass@k estimator + lexical cosine drift check
"""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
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
    MiniRule("LEVM001", "CRITICAL", "Non-deterministic high temperature in CI eval", r"temperature\s*=\s*(?:0\.[5-9]|1(?:\.0)?)", "Pin temperature=0.0 and explicit seed in CI evaluations."),
    MiniRule("LEVM002", "HIGH", "Floating model alias (latest/preview)", r"model\s*[:=]\s*['\"][^'\"]*(?:latest|preview)['\"]", "Pin exact dated model snapshot IDs."),
    MiniRule("LEVM003", "CRITICAL", "Self-grading LLM judge equals target model", r"judge_model\s*=\s*(?:target_model|eval_model)", "Use deterministic assertions or an independent judge."),
    MiniRule("LEVM004", "HIGH", "Citation verification disabled in RAG eval", r"verify_citations\s*[:=]\s*False", "Enable inline citation grounding checks against sources."),
    MiniRule("LEVM005", "CRITICAL", "CI eval workflow ignores failures", r"continue-on-error\s*:\s*true", "Fail PRs whenever hallucination or Pass@k regresses."),
    MiniRule("LEVM006", "HIGH", "Biased naive pass@k formula", r"pass_at_k\s*=\s*correct\s*/\s*total", "Use unbiased Codex estimator 1 - C(n-c,k)/C(n,k)."),
    MiniRule("LEVM007", "CRITICAL", "Unsafe eval()/exec() on raw LLM output", r"\b(?:eval|exec)\s*\(\s*(?:llm_output|completion|response)", "Never execute raw completions outside isolated sandboxes."),
    MiniRule("LEVM008", "HIGH", "Unbounded CI eval cost budget", r"max_cost_usd\s*[:=]\s*(?:None|0)\b", "Set a strict per-PR USD spend cap."),
)


def unbiased_pass_at_k(n: int, c: int, k: int) -> float:
    if n <= 0 or k <= 0 or k > n or c < 0 or c > n:
        raise ValueError("Invalid parameters for unbiased_pass_at_k")
    if c == 0:
        return 0.0
    if n - c < k:
        return 1.0
    return round(1.0 - (math.comb(n - c, k) / math.comb(n, k)), 6)


def lexical_drift(reference: str, candidate: str) -> float:
    ta = Counter(re.findall(r"[a-z0-9]+", reference.lower()))
    tb = Counter(re.findall(r"[a-z0-9]+", candidate.lower()))
    if not ta and not tb:
        return 0.0
    if not ta or not tb:
        return 1.0
    dot = sum(v * tb.get(k, 0) for k, v in ta.items())
    denom = math.sqrt(sum(v * v for v in ta.values())) * math.sqrt(sum(v * v for v in tb.values()))
    sim = (dot / denom) if denom else 0.0
    return round(max(0.0, 1.0 - sim), 6)


def scan_text(text: str, filename: str = "<input>") -> dict[str, Any]:
    findings = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, flags=re.IGNORECASE | re.MULTILINE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "rule_id": r.rule_id,
                "severity": r.severity,
                "title": r.title,
                "file": filename,
                "line": line_no,
                "remediation": r.remediation,
            })
    score = max(0, 100 - sum(15 if f["severity"] == "CRITICAL" else 10 for f in findings))
    return {"tool": "LLMEvalGuard Mini", "rules_total": len(RULES), "findings_count": len(findings), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="llm-eval-mini", description="LLMEvalGuard Mini (MIT)")
    p.add_argument("target", nargs="?", help="File to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--passk", nargs=3, type=int, metavar=("N", "C", "K"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.passk:
        n, c, k = args.passk
        print(json.dumps({"n": n, "c": c, "k": k, "pass_at_k": unbiased_pass_at_k(n, c, k)}, indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    path = Path(args.target)
    rep = scan_text(path.read_text(encoding="utf-8", errors="ignore"), path.name)
    print(json.dumps(rep, indent=2))
    return 1 if rep["findings_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
