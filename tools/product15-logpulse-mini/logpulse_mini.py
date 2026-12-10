#!/usr/bin/env python3
"""
LogPulse Mini v1.0 — Free Offline Log Health Check CLI (Nginx Combined & JSONL)
Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Pure Python 3.9+ standard library. Zero external dependencies.

Free Capabilities:
  - Auto-parse Nginx Combined (with rt=/request_time=/latency_ms=) and JSONL logs (+ .gz)
  - Status code class breakdown (2xx/3xx/4xx/5xx) & exact code counts
  - Top-10 Slowest Endpoints ranked by Avg / Max latency
  - 5xx Error Summary (top failing endpoints & sample 5xx lines)
  - Export clean JSON & Markdown health-check reports (+ built-in --demo mode)

Upgrade to LogPulse Pro (LS-17, $79) at https://laabe-studio.pages.dev/ for Syslog
RFC 3164/5424 parsing, P50/P95/P99 latency percentiles, Z-score anomaly detection,
SQLite historical trend tracking, CI --strict gates & dark HTML SVG ops dashboards.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import json
import pathlib
import re
import statistics
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence

__version__ = "1.0.0"

NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"\s]+)(?:\s+HTTP/[^"]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?P<tail>.*)$'
)
TAIL_RT_RE = re.compile(
    r'(?:(?:rt|request_time|latency_ms|duration_ms)\s*=\s*"?(?P<val>\d+(?:\.\d+)?)(?P<unit>ms|s)?"?'
    r'|\s+(?P<bare>\d+\.\d+)\s*$)'
)


def normalize_path(path: str) -> str:
    if not path:
        return "/"
    base = path.split("?", 1)[0]
    base = re.sub(r'/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '/:uuid', base)
    base = re.sub(r'/\d+(?=/|$)', '/:id', base)
    return base or "/"


def status_bucket(code: Optional[int]) -> str:
    if code is None:
        return "other"
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    if 500 <= code < 600:
        return "5xx"
    return "other"


def parse_nginx_line(line: str) -> Optional[Dict[str, Any]]:
    m = NGINX_RE.match(line.strip())
    if not m:
        return None
    tail = m.group("tail") or ""
    latency_ms: Optional[float] = None
    tm = TAIL_RT_RE.search(tail)
    if tm:
        if tm.group("val") is not None:
            val = float(tm.group("val"))
            if tm.group("unit") == "ms" or "latency_ms" in tail or "duration_ms" in tail:
                latency_ms = val
            else:
                latency_ms = round(val * 1000.0, 3)
        elif tm.group("bare") is not None:
            latency_ms = round(float(tm.group("bare")) * 1000.0, 3)

    return {
        "format": "nginx",
        "ip": m.group("ip"),
        "method": m.group("method"),
        "path": m.group("path"),
        "endpoint": normalize_path(m.group("path")),
        "status": int(m.group("status")),
        "latency_ms": latency_ms,
        "raw": line.strip()[:200],
    }


def parse_jsonl_line(line: str) -> Optional[Dict[str, Any]]:
    s = line.strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    raw_status = obj.get("status", obj.get("status_code", obj.get("code")))
    status: Optional[int] = None
    if isinstance(raw_status, int) and not isinstance(raw_status, bool):
        status = raw_status
    elif isinstance(raw_status, str) and raw_status.isdigit():
        status = int(raw_status)

    latency_ms: Optional[float] = None
    for k in ("latency_ms", "duration_ms", "response_time_ms"):
        if k in obj and obj[k] is not None:
            try:
                latency_ms = float(obj[k])
                break
            except (ValueError, TypeError):
                pass
    if latency_ms is None:
        for k in ("request_time", "rt", "duration_s"):
            if k in obj and obj[k] is not None:
                try:
                    latency_ms = round(float(obj[k]) * 1000.0, 3)
                    break
                except (ValueError, TypeError):
                    pass

    path = str(obj.get("path") or obj.get("uri") or obj.get("url") or obj.get("endpoint") or "/")
    return {
        "format": "jsonl",
        "ip": str(obj.get("ip") or obj.get("client_ip") or obj.get("remote_addr") or "unknown"),
        "method": str(obj.get("method") or "REQ").upper(),
        "path": path,
        "endpoint": normalize_path(path),
        "status": status,
        "latency_ms": latency_ms,
        "raw": s[:200],
    }


def parse_line(line: str, fmt: str = "auto") -> Optional[Dict[str, Any]]:
    if not line or not line.strip():
        return None
    if fmt == "nginx":
        return parse_nginx_line(line)
    if fmt == "jsonl":
        return parse_jsonl_line(line)
    if line.lstrip().startswith("{"):
        rec = parse_jsonl_line(line)
        if rec is not None:
            return rec
    return parse_nginx_line(line)


def iter_lines(paths: Sequence[str]) -> Iterable[str]:
    for raw in paths:
        p = pathlib.Path(raw)
        if p.suffix.lower() == ".gz":
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    yield line
        else:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    yield line


def analyze_lines(lines: Iterable[str], fmt: str = "auto", source_label: str = "stdin") -> Dict[str, Any]:
    total = 0
    parsed = 0
    unparsed = 0

    format_counts: collections.Counter = collections.Counter()
    class_counts: collections.Counter = collections.Counter()
    code_counts: collections.Counter = collections.Counter()

    ep_hits: collections.Counter = collections.Counter()
    ep_latencies: Dict[str, List[float]] = collections.defaultdict(list)
    ep_5xx: collections.Counter = collections.Counter()
    err_5xx_codes: collections.Counter = collections.Counter()
    err_5xx_samples: List[Dict[str, Any]] = []

    for raw in lines:
        if not raw.strip():
            continue
        total += 1
        rec = parse_line(raw, fmt=fmt)
        if rec is None:
            unparsed += 1
            continue
        parsed += 1
        format_counts[rec["format"]] += 1

        code = rec["status"]
        cls = status_bucket(code)
        class_counts[cls] += 1
        if code is not None:
            code_counts[str(code)] += 1

        ep = rec["endpoint"]
        ep_hits[ep] += 1
        if rec["latency_ms"] is not None:
            ep_latencies[ep].append(float(rec["latency_ms"]))

        if cls == "5xx":
            ep_5xx[ep] += 1
            err_5xx_codes[str(code)] += 1
            if len(err_5xx_samples) < 10:
                err_5xx_samples.append({
                    "status": code,
                    "method": rec["method"],
                    "path": rec["path"],
                    "ip": rec["ip"],
                    "latency_ms": rec["latency_ms"],
                })

    slow_endpoints: List[Dict[str, Any]] = []
    for ep, hits in ep_hits.items():
        lats = ep_latencies.get(ep, [])
        slow_endpoints.append({
            "endpoint": ep,
            "requests": hits,
            "avg_ms": round(statistics.fmean(lats), 2) if lats else 0.0,
            "max_ms": round(max(lats), 2) if lats else 0.0,
            "err_5xx": ep_5xx.get(ep, 0),
        })
    top_10_slow = sorted(
        slow_endpoints, key=lambda x: (x["avg_ms"], x["max_ms"], x["requests"]), reverse=True
    )[:10]

    top_5xx_endpoints = [
        {"endpoint": ep, "err_5xx": cnt, "requests": ep_hits[ep]}
        for ep, cnt in ep_5xx.most_common(10)
    ]

    err_5xx_total = class_counts["5xx"]
    err_5xx_rate = round((err_5xx_total / parsed) * 100.0, 2) if parsed else 0.0

    return {
        "tool": "LogPulse Mini",
        "version": __version__,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_label": source_label,
        "summary": {
            "total_lines": total,
            "parsed_lines": parsed,
            "unparsed_lines": unparsed,
            "formats": dict(format_counts),
            "status_classes": {
                "2xx": class_counts["2xx"],
                "3xx": class_counts["3xx"],
                "4xx": class_counts["4xx"],
                "5xx": err_5xx_total,
                "other": class_counts["other"],
            },
            "status_codes": dict(sorted(code_counts.items())),
            "err_5xx_rate_pct": err_5xx_rate,
        },
        "top_10_slow_endpoints": top_10_slow,
        "errors_5xx_summary": {
            "total_5xx": err_5xx_total,
            "rate_pct": err_5xx_rate,
            "by_status_code": dict(sorted(err_5xx_codes.items())),
            "top_endpoints": top_5xx_endpoints,
            "samples": err_5xx_samples,
        },
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    sc = s["status_classes"]
    e5 = report["errors_5xx_summary"]
    lines = [
        f"# LogPulse Mini — Offline Log Health Report ({report['source_label']})",
        "",
        f"- **Generated (UTC)**: `{report['generated_at']}`",
        f"- **Parsed Lines**: `{s['parsed_lines']}` / `{s['total_lines']}` (`{s['unparsed_lines']}` skipped)",
        f"- **Status Distribution**: `2xx={sc['2xx']}` | `3xx={sc['3xx']}` | `4xx={sc['4xx']}` | `5xx={sc['5xx']}` (`{s['err_5xx_rate_pct']}%`)",
        "",
        "## Top-10 Slow Endpoints",
        "| Endpoint | Reqs | Avg (ms) | Max (ms) | 5xx |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    if report["top_10_slow_endpoints"]:
        for ep in report["top_10_slow_endpoints"]:
            lines.append(f"| `{ep['endpoint']}` | {ep['requests']} | {ep['avg_ms']} | {ep['max_ms']} | {ep['err_5xx']} |")
    else:
        lines.append("| *(none)* | 0 | 0 | 0 | 0 |")

    lines.extend(["", f"## 5xx Error Summary ({e5['total_5xx']} total, {e5['rate_pct']}%)"])
    if e5["top_endpoints"]:
        for item in e5["top_endpoints"]:
            lines.append(f"- `{item['endpoint']}`: **{item['err_5xx']}** errors out of {item['requests']} requests")
    else:
        lines.append("- Zero 5xx server errors detected.")

    lines.extend([
        "",
        "---",
        "> **Need P50/P95/P99 percentiles, Syslog parsing, Z-score anomaly detection, SQLite history & dark HTML SVG dashboards?**  ",
        "> Upgrade to **LogPulse Pro (`LS-17`, `$79`)** or the **Complete Master Vault (`LS-12`, `$149`)** at https://laabe-studio.pages.dev/",
    ])
    return "\n".join(lines) + "\n"


def build_demo_lines() -> List[str]:
    return [
        '203.0.113.10 - - [08/Dec/2026:10:00:01 +0000] "GET /api/v1/catalog HTTP/1.1" 200 1840 "-" "Demo/1" rt=0.042',
        '203.0.113.11 - - [08/Dec/2026:10:00:04 +0000] "GET /api/v1/orders/501 HTTP/1.1" 200 920 "-" "Demo/1" rt=0.088',
        '203.0.113.12 - - [08/Dec/2026:10:00:09 +0000] "POST /api/v1/checkout HTTP/1.1" 502 310 "-" "Demo/1" rt=1.640',
        '203.0.113.13 - - [08/Dec/2026:10:00:12 +0000] "POST /api/v1/checkout HTTP/1.1" 503 310 "-" "Demo/1" rt=1.920',
        '203.0.113.14 - - [08/Dec/2026:10:00:15 +0000] "GET /admin/probe HTTP/1.1" 404 162 "-" "Bot/1" rt=0.015',
        json.dumps({"timestamp": "2026-12-08T10:00:20Z", "ip": "192.0.2.20", "method": "POST", "path": "/v2/reports/export", "status": 200, "latency_ms": 620.5}),
        json.dumps({"timestamp": "2026-12-08T10:00:25Z", "ip": "192.0.2.21", "method": "POST", "path": "/v2/billing/charge", "status": 500, "latency_ms": 1480.0}),
    ]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logpulse_mini",
        description="LogPulse Mini — Free Offline Nginx & JSONL Log Health Check CLI",
    )
    p.add_argument("inputs", nargs="*", help="Nginx or JSONL log file(s) (supports .gz)")
    p.add_argument("--format", choices=("auto", "nginx", "jsonl"), default="auto")
    p.add_argument("--demo", action="store_true", help="Run built-in demo log health check")
    p.add_argument("--out-json", help="Write JSON summary report")
    p.add_argument("--out-md", help="Write Markdown summary report")
    p.add_argument("--version", action="version", version=f"LogPulse Mini {__version__}")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        report = analyze_lines(build_demo_lines(), fmt="auto", source_label="demo_sample.log")
    elif args.inputs:
        label = ", ".join(pathlib.Path(x).name for x in args.inputs)
        report = analyze_lines(iter_lines(args.inputs), fmt=args.format, source_label=label)
    else:
        parser.error("Provide at least one log file path or pass --demo.")
        return 2

    if args.out_json:
        pathlib.Path(args.out_json).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.out_md:
        pathlib.Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")

    s = report["summary"]
    sc = s["status_classes"]
    print(
        f"[LogPulse Mini] Parsed {s['parsed_lines']}/{s['total_lines']} | "
        f"2xx={sc['2xx']} 3xx={sc['3xx']} 4xx={sc['4xx']} 5xx={sc['5xx']} ({s['err_5xx_rate_pct']}%) | "
        f"TopSlow={len(report['top_10_slow_endpoints'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
