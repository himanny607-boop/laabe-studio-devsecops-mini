#!/usr/bin/env python3
"""CronLint Mini — Free Zero-Dependency 5-Field Cron Validator, Explainer & Schedule Forecaster.

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio).
Website: https://laabe-studio.pages.dev/
Upgrade to CronLint Pro (LS-31, $89) for full crontab & GitHub Actions fleet auditing,
Thundering Herd overlap heatmaps, DST 01:00-03:00 risk detection, SLO checks, and .ics export.
"""

from __future__ import annotations

import argparse
import calendar
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

__version__ = "1.0.0"

MACROS: dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}

MONTH_NAMES: dict[str, int] = {
    "JAN": 1,
    "FEB": 2,
    "MAR": 3,
    "APR": 4,
    "MAY": 5,
    "JUN": 6,
    "JUL": 7,
    "AUG": 8,
    "SEP": 9,
    "OCT": 10,
    "NOV": 11,
    "DEC": 12,
}

DOW_NAMES: dict[str, int] = {
    "SUN": 0,
    "MON": 1,
    "TUE": 2,
    "WED": 3,
    "THU": 4,
    "FRI": 5,
    "SAT": 6,
}

DOW_LABELS: dict[int, str] = {
    0: "Sunday",
    1: "Monday",
    2: "Tuesday",
    3: "Wednesday",
    4: "Thursday",
    5: "Friday",
    6: "Saturday",
}

MONTH_LABELS: dict[int, str] = {
    1: "January",
    2: "February",
    3: "March",
    4: "April",
    5: "May",
    6: "June",
    7: "July",
    8: "August",
    9: "September",
    10: "October",
    11: "November",
    12: "December",
}

MONTH_MAX_DAYS: dict[int, int] = {
    1: 31,
    2: 29,
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}


class CronSyntaxError(ValueError):
    """Raised when a 5-field cron expression is syntactically invalid."""


@dataclass(frozen=True)
class ParsedCron:
    """Validated 5-field POSIX cron expression."""

    raw: str
    normalized: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]
    dom_is_wildcard: bool
    dow_is_wildcard: bool
    macro_source: str | None = None

    def matches(self, dt: datetime) -> bool:
        if dt.minute not in self.minutes or dt.hour not in self.hours or dt.month not in self.months:
            return False
        cron_dow = (dt.weekday() + 1) % 7
        dom_ok = dt.day in self.days_of_month
        dow_ok = cron_dow in self.days_of_week
        if not self.dom_is_wildcard and not self.dow_is_wildcard:
            return dom_ok or dow_ok
        return dom_ok and dow_ok


def _parse_atom(
    token: str,
    min_val: int,
    max_val: int,
    aliases: dict[str, int] | None = None,
    allow_seven_as_zero: bool = False,
) -> int:
    upper = token.strip().upper()
    if aliases and upper in aliases:
        return aliases[upper]
    if not re.fullmatch(r"\d+", upper):
        raise CronSyntaxError(f"Invalid cron token: {token!r}")
    val = int(upper)
    if allow_seven_as_zero and val == 7:
        return 0
    if val < min_val or val > max_val:
        raise CronSyntaxError(f"Value {val} out of range [{min_val}..{max_val}]")
    return val


def _parse_field(
    field_text: str,
    min_val: int,
    max_val: int,
    field_name: str,
    aliases: dict[str, int] | None = None,
    allow_seven_as_zero: bool = False,
) -> tuple[frozenset[int], bool]:
    text = field_text.strip()
    if not text:
        raise CronSyntaxError(f"Empty {field_name} field")
    is_wildcard = text == "*"
    values: set[int] = set()

    for segment in text.split(","):
        segment = segment.strip()
        if not segment:
            raise CronSyntaxError(f"Empty list segment in {field_name}: {field_text!r}")
        step = 1
        if "/" in segment:
            parts = segment.split("/")
            if len(parts) != 2 or not re.fullmatch(r"\d+", parts[1].strip()):
                raise CronSyntaxError(f"Invalid step syntax in {field_name}: {segment!r}")
            base, step = parts[0].strip(), int(parts[1].strip())
            if step <= 0:
                raise CronSyntaxError(f"Step must be >= 1 in {field_name}")
        else:
            base = segment

        if base == "*":
            values.update(range(min_val, max_val + 1, step))
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2:
                raise CronSyntaxError(f"Invalid range in {field_name}: {base!r}")
            start_v = _parse_atom(bounds[0], min_val, max_val, aliases, allow_seven_as_zero)
            end_v = (
                7
                if (allow_seven_as_zero and bounds[1].strip() == "7")
                else _parse_atom(bounds[1], min_val, max_val, aliases, allow_seven_as_zero)
            )
            if start_v > end_v:
                raise CronSyntaxError(f"Range start ({start_v}) > end ({end_v}) in {field_name}")
            for v in range(start_v, end_v + 1, step):
                values.add(0 if (allow_seven_as_zero and v == 7) else v)
        else:
            single = _parse_atom(base, min_val, max_val, aliases, allow_seven_as_zero)
            if "/" in segment:
                for v in range(single, max_val + 1, step):
                    values.add(0 if (allow_seven_as_zero and v == 7) else v)
            else:
                values.add(single)

    if not values:
        raise CronSyntaxError(f"Field {field_name} produced no valid values")
    return frozenset(values), is_wildcard


def parse_cron(expr: str) -> ParsedCron:
    """Validate and parse a 5-field cron expression or standard @macro."""
    raw = expr.strip()
    if not raw:
        raise CronSyntaxError("Cron expression cannot be empty")

    macro_source: str | None = None
    working = raw
    if raw.lower() in MACROS:
        macro_source = raw.lower()
        working = MACROS[macro_source]
    elif raw.startswith("@"):
        raise CronSyntaxError(
            f"Unsupported macro {raw!r}. Supported: {', '.join(sorted(MACROS))}"
        )

    fields = working.split()
    if len(fields) != 5:
        raise CronSyntaxError(
            f"Expected 5 fields (minute hour dom month dow), got {len(fields)} in {raw!r}"
        )

    minutes, _ = _parse_field(fields[0], 0, 59, "minute")
    hours, _ = _parse_field(fields[1], 0, 23, "hour")
    doms, dom_wild = _parse_field(fields[2], 1, 31, "day_of_month")
    months, _ = _parse_field(fields[3], 1, 12, "month", aliases=MONTH_NAMES)
    dows, dow_wild = _parse_field(
        fields[4], 0, 6, "day_of_week", aliases=DOW_NAMES, allow_seven_as_zero=True
    )

    parsed = ParsedCron(
        raw=raw,
        normalized=" ".join(fields),
        minutes=minutes,
        hours=hours,
        days_of_month=doms,
        months=months,
        days_of_week=dows,
        dom_is_wildcard=dom_wild,
        dow_is_wildcard=dow_wild,
        macro_source=macro_source,
    )
    if is_impossible_date(parsed):
        raise CronSyntaxError(
            f"Impossible calendar date in {raw!r}: no matching day exists in selected month(s)."
        )
    return parsed


def is_impossible_date(parsed: ParsedCron) -> bool:
    if parsed.dom_is_wildcard or not parsed.dow_is_wildcard:
        return False
    return all(
        not any(d <= MONTH_MAX_DAYS[m] for d in parsed.days_of_month)
        for m in parsed.months
    )


def explain_cron(expr: ParsedCron | str) -> str:
    """Return a concise human-readable English explanation of the schedule."""
    parsed = parse_cron(expr) if isinstance(expr, str) else expr
    m_raw, h_raw, _, mon_raw, _ = parsed.normalized.split()

    if m_raw == "*" and h_raw == "*":
        time_part = "Every minute"
    elif m_raw.startswith("*/") and h_raw == "*":
        time_part = f"Every {m_raw[2:]} minutes"
    elif len(parsed.minutes) == 1 and h_raw == "*":
        minute = next(iter(parsed.minutes))
        time_part = f"Every hour at minute :{minute:02d}"
    elif len(parsed.minutes) == 1 and h_raw.startswith("*/"):
        minute = next(iter(parsed.minutes))
        time_part = f"Every {h_raw[2:]} hours at minute :{minute:02d}"
    elif len(parsed.minutes) == 1 and len(parsed.hours) == 1:
        time_part = f"At {next(iter(parsed.hours)):02d}:{next(iter(parsed.minutes)):02d}"
    elif len(parsed.minutes) == 1:
        minute = next(iter(parsed.minutes))
        times = ", ".join(f"{h:02d}:{minute:02d}" for h in sorted(parsed.hours))
        time_part = f"At {times}"
    else:
        mins = ", ".join(str(m) for m in sorted(parsed.minutes))
        if h_raw == "*":
            time_part = f"At minute(s) {mins} of every hour"
        else:
            hrs = ", ".join(str(h) for h in sorted(parsed.hours))
            time_part = f"At minute(s) {mins} during hour(s) {hrs}"

    parts = [time_part]
    if not parsed.dom_is_wildcard and not parsed.dow_is_wildcard:
        doms = ", ".join(str(d) for d in sorted(parsed.days_of_month))
        dows = ", ".join(DOW_LABELS[d] for d in sorted(parsed.days_of_week))
        parts.append(f"on day {doms} of the month or on {dows}")
    elif not parsed.dom_is_wildcard:
        doms = ", ".join(str(d) for d in sorted(parsed.days_of_month))
        parts.append(f"on day {doms} of the month")
    elif not parsed.dow_is_wildcard:
        dows_sorted = sorted(parsed.days_of_week)
        if dows_sorted == [1, 2, 3, 4, 5]:
            parts.append("on weekdays (Mon-Fri)")
        elif dows_sorted == [0, 6]:
            parts.append("on weekends (Sat-Sun)")
        else:
            parts.append("on " + ", ".join(DOW_LABELS[d] for d in dows_sorted))

    if mon_raw != "*":
        parts.append("in " + ", ".join(MONTH_LABELS[m] for m in sorted(parsed.months)))

    return ", ".join(parts)


def forecast_runs(
    expr: ParsedCron | str,
    count: int = 5,
    start: datetime | None = None,
    max_search_days: int = 1466,
) -> list[datetime]:
    """Compute the next `count` trigger timestamps starting at or after `start`."""
    parsed = parse_cron(expr) if isinstance(expr, str) else expr
    if count <= 0:
        return []

    sorted_months = sorted(parsed.months)
    sorted_hours = sorted(parsed.hours)
    sorted_minutes = sorted(parsed.minutes)

    base = (start or datetime.now()).replace(second=0, microsecond=0)
    if start is not None and (start.second > 0 or start.microsecond > 0):
        base += timedelta(minutes=1)
    limit = base + timedelta(days=max_search_days)

    cur = base
    runs: list[datetime] = []

    while len(runs) < count and cur <= limit:
        if cur.month not in parsed.months:
            nxt_m = [m for m in sorted_months if m > cur.month]
            if nxt_m:
                cur = cur.replace(month=nxt_m[0], day=1, hour=0, minute=0)
            else:
                cur = cur.replace(year=cur.year + 1, month=sorted_months[0], day=1, hour=0, minute=0)
            continue

        cron_dow = (cur.weekday() + 1) % 7
        dom_ok = cur.day in parsed.days_of_month
        dow_ok = cron_dow in parsed.days_of_week
        day_ok = (
            (dom_ok or dow_ok)
            if (not parsed.dom_is_wildcard and not parsed.dow_is_wildcard)
            else (dom_ok and dow_ok)
        )
        if not day_ok:
            days_in_m = calendar.monthrange(cur.year, cur.month)[1]
            if cur.day < days_in_m:
                cur = cur.replace(day=cur.day + 1, hour=0, minute=0)
            elif cur.month == 12:
                cur = cur.replace(year=cur.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                cur = cur.replace(month=cur.month + 1, day=1, hour=0, minute=0)
            continue

        if cur.hour not in parsed.hours:
            nxt_h = [h for h in sorted_hours if h > cur.hour]
            if nxt_h:
                cur = cur.replace(hour=nxt_h[0], minute=0)
            else:
                cur = (cur + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if cur.minute not in parsed.minutes:
            nxt_min = [m for m in sorted_minutes if m > cur.minute]
            if nxt_min:
                cur = cur.replace(minute=nxt_min[0])
            else:
                cur = (cur + timedelta(hours=1)).replace(minute=0)
            continue

        runs.append(cur)
        cur = cur + timedelta(minutes=1)

    return runs


def inspect_expression(
    expr_str: str,
    count: int = 5,
    start: datetime | None = None,
) -> dict[str, Any]:
    """Validate, explain, and forecast a cron expression into a structured dictionary."""
    parsed = parse_cron(expr_str)
    runs = forecast_runs(parsed, count=count, start=start)
    return {
        "valid": True,
        "expression": parsed.raw,
        "normalized": parsed.normalized,
        "macro_source": parsed.macro_source,
        "description": explain_cron(parsed),
        "next_runs": [dt.isoformat() for dt in runs],
        "fields": {
            "minutes": sorted(parsed.minutes),
            "hours": sorted(parsed.hours),
            "days_of_month": sorted(parsed.days_of_month),
            "months": sorted(parsed.months),
            "days_of_week": sorted(parsed.days_of_week),
        },
    }


def render_markdown(result: dict[str, Any]) -> str:
    """Render inspection output as clean Markdown."""
    lines = [
        "# CronLint Mini — Cron Schedule Forecast",
        "",
        f"- **Expression:** `{result['expression']}`",
        f"- **Normalized:** `{result['normalized']}`",
        f"- **Description:** {result['description']}",
        "",
        f"## Next {len(result['next_runs'])} Scheduled Runs",
        "",
        "| # | Trigger Timestamp (ISO-8601) |",
        "| ---: | :--- |",
    ]
    for idx, ts in enumerate(result["next_runs"], start=1):
        lines.append(f"| {idx} | `{ts}` |")
    lines.append("")
    return "\n".join(lines)


def render_text(result: dict[str, Any]) -> str:
    """Render concise CLI text output."""
    lines = [
        f"Status      : VALID",
        f"Expression  : {result['expression']}",
        f"Normalized  : {result['normalized']}",
        f"Description : {result['description']}",
        f"Next {len(result['next_runs'])} runs :",
    ]
    for idx, ts in enumerate(result["next_runs"], start=1):
        lines.append(f"  {idx:>2}. {ts}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cronlint_mini",
        description="CronLint Mini — Free Zero-Dep 5-Field Cron Validator, Explainer & Next-N Forecaster",
    )
    parser.add_argument("expression", help="5-field cron expression or @macro (e.g. '*/15 9-17 * * 1-5')")
    parser.add_argument(
        "--count",
        "-n",
        type=int,
        default=5,
        help="Number of upcoming trigger timestamps to compute (default: 5)",
    )
    parser.add_argument(
        "--start",
        default=None,
        help="Forecast start timestamp in ISO-8601 (default: now)",
    )
    parser.add_argument(
        "--format",
        "-f",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format: text, json, or markdown (default: text)",
    )
    parser.add_argument("--version", action="version", version=f"CronLint Mini {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    start_dt: datetime | None = None
    if args.start:
        try:
            cleaned = args.start.strip()
            if cleaned.endswith("Z"):
                cleaned = cleaned[:-1]
            start_dt = datetime.fromisoformat(cleaned)
        except ValueError as exc:
            print(f"Error: invalid --start timestamp: {exc}", file=sys.stderr)
            return 2

    try:
        result = inspect_expression(args.expression, count=args.count, start=start_dt)
    except CronSyntaxError as exc:
        if args.format == "json":
            sys.stdout.write(json.dumps({"valid": False, "expression": args.expression, "error": str(exc)}, indent=2) + "\n")
        else:
            print(f"INVALID CRON: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(result))
    else:
        sys.stdout.write(render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
