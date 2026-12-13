#!/usr/bin/env python3
"""FastAPIWorkerGuard Mini — MIT Open-Source 8-Rule Async Worker Validator (LS-159 Companion)."""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import sys
from typing import Any

VERSION = "1.0.0"

RULES = [
    ("FAWM001", "critical", "Blocking `time.sleep()` inside `async def`"),
    ("FAWM002", "high", "Blocking `requests.*` HTTP call inside `async def`"),
    ("FAWM003", "high", "Unbounded `asyncio.Queue()` missing `maxsize`"),
    ("FAWM004", "high", "Fire-and-forget `asyncio.create_task()` without reference"),
    ("FAWM005", "high", "Unbounded `lru_cache(maxsize=None)` memory growth"),
    ("FAWM006", "critical", "Wildcard CORS `allow_origins=['*']` with `allow_credentials=True`"),
    ("FAWM007", "critical", "`subprocess.*(..., shell=True)` injection risk"),
    ("FAWM008", "critical", "Unsafe `pickle.loads()` deserialization"),
]


def _cname(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        parts = [fn.attr]
        cur = fn.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def audit_python(text: str, filename: str = "worker.py") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(rid: str, sev: str, line: int, detail: str) -> None:
        findings.append({"rule_id": rid, "severity": sev, "file": filename, "line": line, "detail": detail})

    tree = ast.parse(text, filename=filename)
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    cn = _cname(sub)
                    if cn == "time.sleep":
                        add("FAWM001", "critical", sub.lineno, "Blocking time.sleep() inside async def")
                    if cn.startswith("requests."):
                        add("FAWM002", "high", sub.lineno, f"Blocking {cn}() inside async def")
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and _cname(node.value) == "asyncio.create_task":
            add("FAWM004", "high", node.lineno, "Unreferenced asyncio.create_task()")
        if isinstance(node, ast.Call):
            cn = _cname(node)
            if cn == "asyncio.Queue" and not node.args and not any(k.arg == "maxsize" for k in node.keywords):
                add("FAWM003", "high", node.lineno, "Unbounded asyncio.Queue()")
            if cn in ("lru_cache", "functools.lru_cache"):
                for k in node.keywords:
                    if k.arg == "maxsize" and isinstance(k.value, ast.Constant) and k.value.value is None:
                        add("FAWM005", "high", node.lineno, "lru_cache(maxsize=None)")
            if cn.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                add("FAWM007", "critical", node.lineno, "subprocess shell=True")
            if cn in ("pickle.loads", "pickle.load"):
                add("FAWM008", "critical", node.lineno, "Unsafe pickle deserialization")

    if re.search(r"allow_origins['\"]?\s*[:=]\s*\[\s*['\"]\*['\"]\s*\]", text) and re.search(r"allow_credentials['\"]?\s*[:=]\s*True", text):
        add("FAWM006", "critical", 1, "CORS wildcard with allow_credentials=True")
    return findings


def estimate_capacity(workers: int, concurrency: int, avg_ms: float) -> dict[str, float]:
    if workers <= 0 or concurrency <= 0 or avg_ms <= 0:
        raise ValueError("Inputs must be positive")
    inflight = workers * concurrency
    rps = inflight / (avg_ms / 1000.0)
    ram_mb = workers * (110.0 + concurrency * 2.5) * 1.25
    return {"inflight": float(inflight), "safe_rps": round(rps * 0.75, 2), "ram_budget_mb": round(ram_mb, 1)}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fastapi_worker_guard_mini.py")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("target", nargs="?")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, desc in RULES:
            print(f"{rid} [{sev.upper():8}] {desc}")
        return 0
    if not args.target:
        p.print_help()
        return 0
    tp = pathlib.Path(args.target)
    if not tp.is_file():
        return 2
    fs = audit_python(tp.read_text(encoding="utf-8", errors="ignore"), tp.name)
    if args.json:
        print(json.dumps({"tool": "fastapi_worker_guard_mini", "version": VERSION, "findings": fs}, indent=2))
    else:
        print(f"Findings: {len(fs)}")
    return 1 if fs else 0


if __name__ == "__main__":
    raise SystemExit(main())
