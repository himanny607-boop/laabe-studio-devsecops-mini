#!/usr/bin/env python3
"""
CostPulse Mini (Free Edition) — Offline LLM Token Cost Calculator &
Cloud API vs Local Ollama Payback Estimator CLI.

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/ | Free Tools: https://laabe-studio.pages.dev/tools/
Upgrade to CostPulse Pro (LS-26, $99): https://laabe-studio.pages.dev/
Python 3.9+ Standard Library Only — Zero Third-Party Dependencies, 100% Offline.
"""

from __future__ import annotations

import argparse
import csv
import decimal
import json
import pathlib
import sys
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

ONE_MILLION = Decimal("1000000")
Q2 = Decimal("0.01")
Q6 = Decimal("0.000001")

MODEL_PRICING: Dict[str, Dict[str, str]] = {
    "gpt-4o": {"input": "2.50", "cached_input": "1.25", "output": "10.00"},
    "gpt-4o-mini": {"input": "0.15", "cached_input": "0.075", "output": "0.60"},
    "gpt-4.1": {"input": "2.00", "cached_input": "0.50", "output": "8.00"},
    "gpt-4.1-mini": {"input": "0.40", "cached_input": "0.10", "output": "1.60"},
    "claude-3.7-sonnet": {"input": "3.00", "cached_input": "0.30", "output": "15.00"},
    "claude-3.5-sonnet": {"input": "3.00", "cached_input": "0.30", "output": "15.00"},
    "claude-3.5-haiku": {"input": "0.80", "cached_input": "0.08", "output": "4.00"},
    "claude-opus-4": {"input": "15.00", "cached_input": "1.50", "output": "75.00"},
    "gemini-2.5-pro": {"input": "1.25", "cached_input": "0.3125", "output": "10.00"},
    "gemini-2.5-flash": {"input": "0.30", "cached_input": "0.075", "output": "2.50"},
    "deepseek-chat": {"input": "0.27", "cached_input": "0.07", "output": "1.10"},
    "ollama/llama3.3-70b": {"input": "0.00", "cached_input": "0.00", "output": "0.00"},
    "ollama/qwen2.5-32b": {"input": "0.00", "cached_input": "0.00", "output": "0.00"},
}


def d_money(val: Decimal) -> str:
    return f"{val.quantize(Q2, rounding=ROUND_HALF_UP):.2f}"


def resolve_rates(model: str) -> Dict[str, str]:
    key = model.strip().lower()
    if key in MODEL_PRICING:
        return MODEL_PRICING[key]
    if key.startswith("ollama/") or key.startswith("local/"):
        return {"input": "0.00", "cached_input": "0.00", "output": "0.00"}
    for known in sorted(MODEL_PRICING.keys(), key=len, reverse=True):
        if key.startswith(known):
            return MODEL_PRICING[known]
    return {"input": "1.00", "cached_input": "0.50", "output": "3.00"}


def compute_row_cost(
    model: str,
    input_tokens: int,
    cached_tokens: int,
    output_tokens: int,
    explicit_cost_usd: Optional[str] = None,
) -> Tuple[Decimal, Decimal, Decimal]:
    """Return (actual_cost_usd, uncached_baseline_usd, cache_savings_usd)."""
    rates = resolve_rates(model)
    r_in = Decimal(rates["input"])
    r_cache = Decimal(rates["cached_input"])
    r_out = Decimal(rates["output"])

    inp = max(0, int(input_tokens))
    cached = max(0, min(inp, int(cached_tokens)))
    outp = max(0, int(output_tokens))

    uncached = (Decimal(inp) * r_in + Decimal(outp) * r_out) / ONE_MILLION
    computed = (Decimal(inp - cached) * r_in + Decimal(cached) * r_cache + Decimal(outp) * r_out) / ONE_MILLION

    if explicit_cost_usd is not None and str(explicit_cost_usd).strip() != "":
        actual = Decimal(str(explicit_cost_usd).strip())
        if actual < 0:
            raise ValueError(f"Negative cost_usd: {actual}")
    else:
        actual = computed

    savings = max(Decimal("0"), uncached - actual)
    return (
        actual.quantize(Q6, rounding=ROUND_HALF_UP),
        uncached.quantize(Q6, rounding=ROUND_HALF_UP),
        savings.quantize(Q6, rounding=ROUND_HALF_UP),
    )


def _pick(row: Dict[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    for k in keys:
        if k in row and row[k] is not None and str(row[k]).strip() != "":
            return row[k]
    return default


def _parse_int(val: Any) -> int:
    if val is None or str(val).strip() == "":
        return 0
    n = int(float(str(val).strip()))
    if n < 0:
        raise ValueError(f"Negative token count: {n}")
    return n


def load_usage_records(path: str) -> List[Dict[str, Any]]:
    p = pathlib.Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Usage log not found: {path}")
    records: List[Dict[str, Any]] = []
    if p.suffix.lower() == ".csv":
        with p.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                records.append(dict(row))
    else:
        text = p.read_text(encoding="utf-8").strip()
        if not text:
            return []
        if text.startswith("["):
            arr = json.loads(text)
            if not isinstance(arr, list):
                raise ValueError("Expected JSON array.")
            records.extend(arr)
        else:
            for idx, line in enumerate(text.splitlines(), start=1):
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if not isinstance(obj, dict):
                    raise ValueError(f"Line {idx} must be a JSON object.")
                records.append(obj)
    return records


def build_demo_records() -> List[Dict[str, Any]]:
    return [
        {"day": "2026-03-01", "model": "claude-3.7-sonnet", "input_tokens": 2_400_000, "cached_tokens": 1_500_000, "output_tokens": 360_000},
        {"day": "2026-03-02", "model": "claude-3.7-sonnet", "input_tokens": 2_800_000, "cached_tokens": 1_700_000, "output_tokens": 410_000},
        {"day": "2026-03-03", "model": "gpt-4o", "input_tokens": 3_200_000, "cached_tokens": 1_200_000, "output_tokens": 580_000},
        {"day": "2026-03-04", "model": "gpt-4o-mini", "input_tokens": 8_000_000, "cached_tokens": 2_500_000, "output_tokens": 1_200_000},
        {"day": "2026-03-05", "model": "gemini-2.5-flash", "input_tokens": 6_500_000, "cached_tokens": 4_000_000, "output_tokens": 900_000},
        {"day": "2026-03-06", "model": "ollama/qwen2.5-32b", "input_tokens": 4_000_000, "cached_tokens": 0, "output_tokens": 600_000},
    ]


def estimate_ollama_payback(
    monthly_cloud_usd: Decimal,
    hardware_usd: Decimal = Decimal("3200.00"),
    offload_pct: Decimal = Decimal("75"),
    power_watts: Decimal = Decimal("135"),
    kwh_usd: Decimal = Decimal("0.18"),
) -> Dict[str, Any]:
    if monthly_cloud_usd < 0 or hardware_usd < 0 or power_watts < 0 or kwh_usd < 0:
        raise ValueError("Payback parameters must be non-negative.")
    if offload_pct < 0 or offload_pct > 100:
        raise ValueError("offload_pct must be between 0 and 100.")

    monthly_power = ((power_watts * Decimal("720") / Decimal("1000")) * kwh_usd).quantize(Q2, rounding=ROUND_HALF_UP)
    gross_monthly_saved = (monthly_cloud_usd * offload_pct / Decimal("100")).quantize(Q2, rounding=ROUND_HALF_UP)
    net_monthly_saved = gross_monthly_saved - monthly_power

    if net_monthly_saved > 0:
        payback_months: Optional[str] = f"{(hardware_usd / net_monthly_saved).quantize(Decimal('0.1'), rounding=ROUND_HALF_UP)}"
    else:
        payback_months = None

    savings_12m = net_monthly_saved * Decimal("12") - hardware_usd
    savings_36m = net_monthly_saved * Decimal("36") - hardware_usd

    return {
        "monthly_cloud_usd": d_money(monthly_cloud_usd),
        "hardware_usd": d_money(hardware_usd),
        "offload_pct": str(offload_pct),
        "monthly_power_usd": d_money(monthly_power),
        "net_monthly_savings_usd": d_money(net_monthly_saved),
        "payback_months": payback_months,
        "net_12m_savings_usd": d_money(savings_12m),
        "net_36m_savings_usd": d_money(savings_36m),
        "verdict": "PAYS_BACK_WITHIN_36M" if savings_36m > 0 else "STAY_CLOUD_OR_REDUCE_CAPEX",
    }


def analyze_records(
    records: Iterable[Dict[str, Any]],
    hardware_usd: Decimal = Decimal("3200.00"),
    offload_pct: Decimal = Decimal("75"),
    power_watts: Decimal = Decimal("135"),
    kwh_usd: Decimal = Decimal("0.18"),
    monthly_cloud_override: Optional[Decimal] = None,
) -> Dict[str, Any]:
    by_model: Dict[str, Dict[str, Any]] = {}
    tot_cost = Decimal("0")
    tot_uncached = Decimal("0")
    tot_savings = Decimal("0")
    tot_in = 0
    tot_cached = 0
    tot_out = 0
    days = set()
    req_count = 0

    for row in records:
        model = str(_pick(row, ("model", "model_name", "llm"), "")).strip()
        if not model:
            raise ValueError("Missing 'model' field in usage record.")
        in_t = _parse_int(_pick(row, ("input_tokens", "prompt_tokens", "tokens_in"), 0))
        c_t = _parse_int(_pick(row, ("cached_tokens", "cached_input_tokens", "cache_read_tokens"), 0))
        out_t = _parse_int(_pick(row, ("output_tokens", "completion_tokens", "tokens_out"), 0))
        explicit = _pick(row, ("cost_usd", "actual_cost_usd"), None)
        day_raw = str(_pick(row, ("day", "date", "timestamp", "ts"), "")).strip()
        if len(day_raw) >= 10:
            days.add(day_raw[:10])

        actual, uncached, saved = compute_row_cost(model, in_t, c_t, out_t, explicit)
        req_count += 1
        tot_cost += actual
        tot_uncached += uncached
        tot_savings += saved
        tot_in += in_t
        tot_cached += min(in_t, c_t)
        tot_out += out_t

        m = by_model.setdefault(
            model,
            {"model": model, "requests": 0, "input_tokens": 0, "cached_tokens": 0, "output_tokens": 0, "cost": Decimal("0"), "savings": Decimal("0")},
        )
        m["requests"] += 1
        m["input_tokens"] += in_t
        m["cached_tokens"] += min(in_t, c_t)
        m["output_tokens"] += out_t
        m["cost"] += actual
        m["savings"] += saved

    models_out: List[Dict[str, Any]] = []
    for m in sorted(by_model.values(), key=lambda x: x["cost"], reverse=True):
        share = (m["cost"] / tot_cost * Decimal("100")).quantize(Q2, rounding=ROUND_HALF_UP) if tot_cost > 0 else Decimal("0.00")
        models_out.append({
            "model": m["model"],
            "requests": m["requests"],
            "total_tokens": m["input_tokens"] + m["output_tokens"],
            "cache_savings_usd": d_money(m["savings"]),
            "actual_cost_usd": d_money(m["cost"]),
            "share_pct": f"{share:.2f}",
        })

    active_days = max(1, len(days))
    inferred_monthly = (tot_cost / Decimal(active_days) * Decimal("30")).quantize(Q2, rounding=ROUND_HALF_UP)
    monthly_for_roi = monthly_cloud_override if monthly_cloud_override is not None else inferred_monthly
    payback = estimate_ollama_payback(
        monthly_cloud_usd=monthly_for_roi,
        hardware_usd=hardware_usd,
        offload_pct=offload_pct,
        power_watts=power_watts,
        kwh_usd=kwh_usd,
    )

    cache_pct = (tot_savings / tot_uncached * Decimal("100")).quantize(Q2, rounding=ROUND_HALF_UP) if tot_uncached > 0 else Decimal("0.00")
    return {
        "tool": "CostPulse Mini",
        "version": __version__,
        "summary": {
            "requests": req_count,
            "active_days": active_days,
            "input_tokens": tot_in,
            "cached_tokens": tot_cached,
            "output_tokens": tot_out,
            "total_tokens": tot_in + tot_out,
            "actual_cost_usd": d_money(tot_cost),
            "uncached_baseline_usd": d_money(tot_uncached),
            "cache_savings_usd": d_money(tot_savings),
            "cache_savings_pct": f"{cache_pct:.2f}",
            "estimated_monthly_cloud_usd": d_money(inferred_monthly),
        },
        "models": models_out,
        "ollama_payback": payback,
        "upgrade": {
            "pro_product": "CostPulse Pro (LS-26, $99 One-Time)",
            "storefront": "https://laabe-studio.pages.dev/",
            "free_tools": "https://laabe-studio.pages.dev/tools/",
        },
    }


def format_markdown(res: Dict[str, Any]) -> str:
    s = res["summary"]
    p = res["ollama_payback"]
    pb = f"{p['payback_months']} months" if p["payback_months"] else "No payback (power >= savings)"
    lines = [
        "# CostPulse Mini — Offline LLM Token Cost & Local Ollama Payback Report",
        "",
        f"- **Actual Spend**: **`${s['actual_cost_usd']}`** (Uncached Baseline: `${s['uncached_baseline_usd']}`)",
        f"- **Prompt Cache Saved**: **`${s['cache_savings_usd']}`** (`{s['cache_savings_pct']}%`) | **Total Tokens**: `{s['total_tokens']:,}` across `{s['requests']}` record(s)",
        f"- **Estimated Monthly Cloud Run-Rate**: `${s['estimated_monthly_cloud_usd']}/mo`",
        "",
        "## Model Cost Breakdown",
        "| Model | Requests | Total Tokens | Cache Saved ($) | Actual Cost ($) | Share % |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in res["models"]:
        lines.append(
            f"| `{m['model']}` | {m['requests']} | {m['total_tokens']:,} | ${m['cache_savings_usd']} | **${m['actual_cost_usd']}** | {m['share_pct']}% |"
        )
    lines.extend([
        "",
        "## Cloud API vs Local Ollama Hardware Payback",
        f"- **Monthly Cloud Baseline**: `${p['monthly_cloud_usd']}/mo` | **Hardware CapEx**: `${p['hardware_usd']}` | **Local Offload**: `{p['offload_pct']}%`",
        f"- **Monthly Power**: `${p['monthly_power_usd']}/mo` | **Net Monthly Savings**: `${p['net_monthly_savings_usd']}/mo`",
        f"- **Estimated Payback Period**: **`{pb}`** | **12M Net**: `${p['net_12m_savings_usd']}` | **36M Net**: **`${p['net_36m_savings_usd']}`** (`{p['verdict']}`)",
        "",
        "---",
        "Need SQLite FinOps ledgers, Z-Score spend anomaly detection, per-team `--strict` budget CI gates & dark HTML SVG dashboards?",
        "Upgrade to **CostPulse Pro (LS-26, $99 One-Time)** at https://laabe-studio.pages.dev/ · Free browser tools: https://laabe-studio.pages.dev/tools/",
    ])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="costpulse_mini",
        description="CostPulse Mini (Free) — Offline LLM Token Cost & Local Ollama Payback Estimator CLI.",
    )
    parser.add_argument("--version", action="version", version=f"CostPulse Mini {__version__}")
    parser.add_argument("--input", help="Path to JSONL, JSON array, or CSV token usage log.")
    parser.add_argument("--demo", action="store_true", help="Run offline demo with built-in multi-model token data.")
    parser.add_argument("--monthly-cloud-usd", help="Override monthly cloud API spend for Ollama payback calculation.")
    parser.add_argument("--hardware-usd", default="3200.00", help="Local Ollama hardware cost in USD (default: 3200.00).")
    parser.add_argument("--offload-pct", default="75", help="Percent of cloud traffic offloaded locally (default: 75).")
    parser.add_argument("--power-watts", default="135", help="Average local hardware draw in Watts (default: 135).")
    parser.add_argument("--kwh-usd", default="0.18", help="Electricity rate per kWh in USD (default: 0.18).")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown report.")
    parser.add_argument("--output", help="Write report to file instead of stdout.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.demo:
            records = build_demo_records()
        elif args.input:
            records = load_usage_records(args.input)
        elif args.monthly_cloud_usd:
            records = []
        else:
            parser.error("Provide --input <file>, --demo, or --monthly-cloud-usd <usd>.")
            return 2

        res = analyze_records(
            records=records,
            hardware_usd=Decimal(str(args.hardware_usd)),
            offload_pct=Decimal(str(args.offload_pct)),
            power_watts=Decimal(str(args.power_watts)),
            kwh_usd=Decimal(str(args.kwh_usd)),
            monthly_cloud_override=Decimal(str(args.monthly_cloud_usd)) if args.monthly_cloud_usd else None,
        )

        if args.json:
            text = json.dumps(res, indent=2)
        elif args.markdown:
            text = format_markdown(res)
        else:
            s = res["summary"]
            p = res["ollama_payback"]
            pb = f"{p['payback_months']} months" if p["payback_months"] else "N/A"
            lines = [
                f"CostPulse Mini | Spend=${s['actual_cost_usd']} (Cache Saved=${s['cache_savings_usd']}, {s['cache_savings_pct']}%) | Tokens={s['total_tokens']:,}",
                f"Ollama Payback | Hardware=${p['hardware_usd']} vs Cloud=${p['monthly_cloud_usd']}/mo -> Payback={pb} | 36M Net=${p['net_36m_savings_usd']}",
            ]
            for m in res["models"]:
                lines.append(f"  {m['model']:<22} tokens={m['total_tokens']:<12,} cost=${m['actual_cost_usd']:>8} ({m['share_pct']}%)")
            lines.append("Upgrade to CostPulse Pro (LS-26, $99): https://laabe-studio.pages.dev/")
            text = "\n".join(lines)

        if args.output:
            out_p = pathlib.Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(text + "\n", encoding="utf-8")
        else:
            sys.stdout.write(text + "\n")
        return 0
    except (FileNotFoundError, ValueError, decimal.InvalidOperation) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
