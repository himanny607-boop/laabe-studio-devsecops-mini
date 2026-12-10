#!/usr/bin/env python3
"""PromptBench Mini — Free Offline LLM Output Regression Checker (Zero-Dep Python).

Brand: Laabe Studio (QuanTong Master Inc) | SKU: Product13 (Free $0+ PWYW)
Upgrade to PromptBench Pro (LS-13, $69) for local Ollama/OpenAI runners,
full JSON Schema validation, SQLite history & baseline-vs-candidate diff dashboards.

3 Core Offline Regression Checks:
  1. Required & Forbidden Substring Check (expected_contains / forbidden_contains)
  2. JSON Validity & Required Top-Level Keys Check (require_json / required_keys)
  3. Latency SLA & Output Character Budget Check (max_latency_ms / max_chars)
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import html
import json
import pathlib
import re
import statistics
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAIL = 2

FENCE_RE = re.compile(r"```(?:json|JSON)?\s*\n(.*?)\n```", re.DOTALL)


@dataclasses.dataclass
class MiniCase:
    """Single offline regression check record."""

    case_id: str
    output: str
    latency_ms: float = 0.0
    expected_contains: List[str] = dataclasses.field(default_factory=list)
    forbidden_contains: List[str] = dataclasses.field(default_factory=list)
    require_json: bool = False
    required_keys: List[str] = dataclasses.field(default_factory=list)
    max_latency_ms: Optional[float] = None
    max_chars: Optional[int] = None


@dataclasses.dataclass
class MiniResult:
    """Evaluation result for one MiniCase."""

    case_id: str
    passed: bool
    latency_ms: float
    char_count: int
    checks_run: int
    checks_passed: int
    failures: List[str]
    output: str


DEMO_CASES: List[Dict[str, Any]] = [
    {
        "id": "triage_json_contract",
        "output": '{"category": "billing", "priority": 2, "escalate": true}',
        "latency_ms": 92.4,
        "require_json": True,
        "required_keys": ["category", "priority", "escalate"],
        "max_latency_ms": 500,
    },
    {
        "id": "sql_safety_check",
        "output": "SELECT id, email FROM users WHERE org_id = :org_id;",
        "latency_ms": 118.0,
        "expected_contains": ["SELECT", "WHERE"],
        "forbidden_contains": ["DROP TABLE", "DELETE FROM"],
        "max_latency_ms": 500,
        "max_chars": 200,
    },
    {
        "id": "concise_summary_budget",
        "output": "Zero-dependency local evaluation catches prompt regressions before deployment.",
        "latency_ms": 64.5,
        "expected_contains": ["regressions"],
        "max_latency_ms": 250,
        "max_chars": 120,
    },
]


def _extract_json(text: str) -> Tuple[Optional[Any], Optional[str]]:
    stripped = text.strip()
    if not stripped:
        return None, "empty output is not valid JSON"
    try:
        return json.loads(stripped), None
    except json.JSONDecodeError:
        pass
    match = FENCE_RE.search(stripped)
    if match:
        try:
            return json.loads(match.group(1).strip()), None
        except json.JSONDecodeError as exc:
            return None, f"invalid fenced JSON ({exc.msg})"
    return None, "output is not valid JSON"


def load_mini_cases(path: pathlib.Path) -> List[MiniCase]:
    """Load MiniCase items from a JSONL file."""
    if not path.exists():
        raise FileNotFoundError(f"Cases file not found: {path}")
    cases: List[MiniCase] = []
    seen: set = set()
    for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Line {line_no}: invalid JSON ({exc.msg})") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Line {line_no}: expected JSON object")
        cid = str(obj.get("id", "")).strip()
        if not cid:
            raise ValueError(f"Line {line_no}: missing 'id'")
        if cid in seen:
            raise ValueError(f"Line {line_no}: duplicate id '{cid}'")
        seen.add(cid)
        cases.append(
            MiniCase(
                case_id=cid,
                output=str(obj.get("output", "")),
                latency_ms=float(obj.get("latency_ms", 0.0)),
                expected_contains=[str(x) for x in (obj.get("expected_contains") or [])],
                forbidden_contains=[str(x) for x in (obj.get("forbidden_contains") or [])],
                require_json=bool(obj.get("require_json", False) or obj.get("required_keys")),
                required_keys=[str(x) for x in (obj.get("required_keys") or [])],
                max_latency_ms=(
                    float(obj["max_latency_ms"]) if obj.get("max_latency_ms") is not None else None
                ),
                max_chars=(int(obj["max_chars"]) if obj.get("max_chars") is not None else None),
            )
        )
    if not cases:
        raise ValueError("JSONL file contains zero test cases")
    return cases


def evaluate_mini_case(case: MiniCase) -> MiniResult:
    """Run the 3 core regression checks on a single LLM output record."""
    failures: List[str] = []
    checks_run = 0
    checks_passed = 0

    # Check 1: Required & Forbidden Substrings
    for needle in case.expected_contains:
        checks_run += 1
        if needle in case.output:
            checks_passed += 1
        else:
            failures.append(f"[Check 1] missing expected substring: {needle!r}")

    for banned in case.forbidden_contains:
        checks_run += 1
        if banned not in case.output:
            checks_passed += 1
        else:
            failures.append(f"[Check 1] found forbidden substring: {banned!r}")

    # Check 2: JSON Validity & Required Keys
    if case.require_json or case.required_keys:
        checks_run += 1
        parsed, err = _extract_json(case.output)
        if err is not None:
            failures.append(f"[Check 2] {err}")
        elif case.required_keys and not isinstance(parsed, dict):
            failures.append("[Check 2] JSON output must be an object to check required_keys")
        else:
            missing_keys = [k for k in case.required_keys if k not in parsed] if isinstance(parsed, dict) else []
            if missing_keys:
                failures.append(f"[Check 2] missing required JSON keys: {missing_keys}")
            else:
                checks_passed += 1

    # Check 3: Latency SLA & Character Budget
    if case.max_latency_ms is not None:
        checks_run += 1
        if case.latency_ms <= case.max_latency_ms:
            checks_passed += 1
        else:
            failures.append(
                f"[Check 3] latency {case.latency_ms:.1f}ms exceeded SLA {case.max_latency_ms:.1f}ms"
            )

    if case.max_chars is not None:
        checks_run += 1
        if len(case.output) <= case.max_chars:
            checks_passed += 1
        else:
            failures.append(
                f"[Check 3] output length {len(case.output)} exceeded max_chars {case.max_chars}"
            )

    if checks_run == 0:
        checks_run = 1
        if case.output.strip():
            checks_passed = 1
        else:
            failures.append("empty output")

    return MiniResult(
        case_id=case.case_id,
        passed=(len(failures) == 0),
        latency_ms=round(case.latency_ms, 2),
        char_count=len(case.output),
        checks_run=checks_run,
        checks_passed=checks_passed,
        failures=failures,
        output=case.output,
    )


def summarize_mini_run(results: Sequence[MiniResult]) -> Dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    lats = [r.latency_ms for r in results]
    return {
        "total_cases": total,
        "passed_cases": passed,
        "failed_cases": total - passed,
        "pass_rate": round((passed / total) * 100.0, 2) if total else 0.0,
        "avg_latency_ms": round(statistics.mean(lats), 2) if lats else 0.0,
        "max_latency_ms": round(max(lats), 2) if lats else 0.0,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def generate_mini_html_report(summary: Dict[str, Any], results: Sequence[MiniResult]) -> str:
    """Generate a self-contained zero-external-link HTML sample report."""
    esc = lambda s: html.escape(str(s), quote=True)
    rows = "\n".join(
        f"<tr>"
        f"<td class='mono'>{esc(r.case_id)}</td>"
        f"<td><span class='badge {'ok' if r.passed else 'fail'}'>{'PASS' if r.passed else 'FAIL'}</span></td>"
        f"<td class='mono'>{r.latency_ms:.1f}ms</td>"
        f"<td class='mono'>{r.char_count} chars</td>"
        f"<td class='fail-msg'>{esc('; '.join(r.failures) if r.failures else 'All checks passed')}</td>"
        f"<td><pre>{esc(r.output)}</pre></td>"
        f"</tr>"
        for r in results
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PromptBench Mini — Offline Regression Sample Report</title>
<style>
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 28px 20px 56px; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #111827; border: 1px solid #263449; border-radius: 10px; padding: 14px; }}
  .lbl {{ display: block; font-size: 11px; text-transform: uppercase; color: #94a3b8; }}
  .val {{ display: block; font-size: 24px; font-weight: 700; margin-top: 5px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #263449; font-size: 13px; }}
  th, td {{ padding: 10px; border-bottom: 1px solid #263449; text-align: left; vertical-align: top; }}
  th {{ color: #94a3b8; font-size: 11px; text-transform: uppercase; }}
  .mono {{ font-family: ui-monospace, Menlo, monospace; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .ok {{ background: rgba(34,197,94,0.18); color: #4ade80; }}
  .fail {{ background: rgba(239,68,68,0.2); color: #f87171; }}
  .fail-msg {{ color: #cbd5e1; }}
  pre {{ margin: 0; white-space: pre-wrap; word-break: break-word; background: #090e1a; padding: 8px; border-radius: 6px; font-size: 12px; }}
  .cta {{ margin-top: 22px; background: #0f1c33; border: 1px solid #1e3a5f; border-radius: 10px; padding: 16px; font-size: 13px; color: #cbd5e1; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>PromptBench Mini — Offline Regression Report</h1>
  <div class="sub mono">Generated UTC: {esc(summary['generated_utc'])} | Zero External Dependencies | 100% Offline</div>
  <section class="kpis">
    <div class="card"><span class="lbl">Pass Rate</span><span class="val">{summary['pass_rate']:.2f}%</span></div>
    <div class="card"><span class="lbl">Passed / Total</span><span class="val mono">{summary['passed_cases']} / {summary['total_cases']}</span></div>
    <div class="card"><span class="lbl">Avg Latency</span><span class="val mono">{summary['avg_latency_ms']:.1f}ms</span></div>
    <div class="card"><span class="lbl">Max Latency</span><span class="val mono">{summary['max_latency_ms']:.1f}ms</span></div>
  </section>
  <table>
    <thead><tr><th>Case ID</th><th>Status</th><th>Latency</th><th>Length</th><th>Diagnostics</th><th>Output</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <div class="cta">
    <strong>Need live local Ollama / OpenAI-compatible benchmarking, full JSON Schema validation, SQLite run history &amp; baseline-vs-candidate regression diffing?</strong><br>
    Upgrade to <strong>PromptBench Pro (LS-13, $69 One-Time)</strong> at <span class="mono">laabe-studio.pages.dev</span>.
  </div>
</div>
</body>
</html>
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptbench_mini.py",
        description="PromptBench Mini — 3 Core Offline LLM Output Regression Checks + Sample Report",
    )
    parser.add_argument("cases", nargs="?", help="Path to JSONL cases file (omit when using --demo)")
    parser.add_argument("--demo", action="store_true", help="Run built-in offline sample cases")
    parser.add_argument("--html-report", default=None, help="Write standalone offline HTML report")
    parser.add_argument("--json-out", default=None, help="Write JSON summary file")
    parser.add_argument("--version", action="version", version=f"PromptBench Mini {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            cases = [
                MiniCase(
                    case_id=c["id"],
                    output=c["output"],
                    latency_ms=float(c.get("latency_ms", 0.0)),
                    expected_contains=list(c.get("expected_contains") or []),
                    forbidden_contains=list(c.get("forbidden_contains") or []),
                    require_json=bool(c.get("require_json", False)),
                    required_keys=list(c.get("required_keys") or []),
                    max_latency_ms=c.get("max_latency_ms"),
                    max_chars=c.get("max_chars"),
                )
                for c in DEMO_CASES
            ]
        elif args.cases:
            cases = load_mini_cases(pathlib.Path(args.cases))
        else:
            parser.error("Provide a JSONL cases file or pass --demo")
            return EXIT_ERROR
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return EXIT_ERROR

    results = [evaluate_mini_case(c) for c in cases]
    summary = summarize_mini_run(results)

    print(
        f"PromptBench Mini | Pass: {summary['passed_cases']}/{summary['total_cases']} "
        f"({summary['pass_rate']:.2f}%) | Avg Latency: {summary['avg_latency_ms']:.1f}ms"
    )
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        detail = "" if r.passed else " -> " + "; ".join(r.failures)
        print(f"  [{tag}] {r.case_id} ({r.latency_ms:.1f}ms, {r.char_count} chars){detail}")

    if args.html_report:
        html_doc = generate_mini_html_report(summary, results)
        out_p = pathlib.Path(args.html_report)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(html_doc, encoding="utf-8")
        print(f"Offline HTML report written: {out_p}")

    if args.json_out:
        out_j = pathlib.Path(args.json_out)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(
            json.dumps(
                {"summary": summary, "results": [dataclasses.asdict(r) for r in results]},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    return EXIT_OK if summary["failed_cases"] == 0 else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
