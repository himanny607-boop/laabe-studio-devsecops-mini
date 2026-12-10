#!/usr/bin/env python3
"""
LocalDoc Vault Mini (Free Edition v1.0) — Environment Doctor, Docker Bridge Fixer & Lite Local Search
By Laabe Studio (https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20)

Zero third-party dependencies (Pure Python 3.9+ stdlib).
Upgrade to LocalDoc Vault Pro ($69 one-time) for:
  - Persistent SQLite incremental document vault
  - Hybrid BM25 + Semantic RRF search + Ollama embeddings
  - Strict JSON Schema recursive validator with auto-retry repair & offline fallback
  - 16 automated unittest checks + Commercial Team license + Stripe tax-compliant invoice
"""

from __future__ import annotations

import sys

# Enforce zero bytecode generation
sys.dont_write_bytecode = True

import argparse
import collections
import json
import math
import os
import pathlib
import platform
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0-mini"
UPGRADE_URL = "https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20"
SUPPORTED_EXT = {".md", ".txt", ".log", ".json", ".csv"}

_LATIN_RE = re.compile(r"[a-z0-9]+(?:['_-][a-z0-9]+)*", re.IGNORECASE)
_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+")


def tokenize(text: str) -> List[str]:
    lowered = text.lower()
    tokens: List[str] = [m.group(0) for m in _LATIN_RE.finditer(lowered)]
    for m in _CJK_RE.finditer(lowered):
        seq = m.group(0)
        tokens.extend(list(seq))
        tokens.extend(seq[i : i + 2] for i in range(len(seq) - 1))
    return tokens


def run_mini_doctor(endpoint: Optional[str] = None) -> Dict[str, Any]:
    raw_host = endpoint or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434"
    if not raw_host.startswith("http://") and not raw_host.startswith("https://"):
        raw_host = f"http://{raw_host}"
    raw_host = raw_host.rstrip("/")

    parsed = urllib.parse.urlparse(raw_host)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 11434

    port_open = False
    api_ok = False
    models: List[str] = []
    note = ""
    try:
        with socket.create_connection((host, port), timeout=0.8):
            port_open = True
    except OSError as exc:
        note = f"Ollama not listening on {host}:{port} ({exc.__class__.__name__}). Offline search still works."

    if port_open:
        try:
            with urllib.request.urlopen(f"{raw_host}/api/tags", timeout=0.8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
                api_ok = True
                note = f"Ollama reachable ({len(models)} local model(s) detected)."
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            note = f"Port {port} open but /api/tags failed ({exc.__class__.__name__})."

    inside_docker = pathlib.Path("/.dockerenv").exists() or os.environ.get("container") == "docker"
    docker_host_ok = False
    try:
        socket.getaddrinfo("host.docker.internal", 11434)
        docker_host_ok = True
    except OSError:
        docker_host_ok = False

    return {
        "edition": "LocalDoc Vault Mini (Free)",
        "version": __version__,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_ok": sys.version_info >= (3, 9),
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "ollama_endpoint": raw_host,
        "ollama_port_open": port_open,
        "ollama_api_ok": api_ok,
        "installed_models": models,
        "note": note,
        "inside_docker": inside_docker,
        "host_docker_internal_ok": docker_host_ok,
        "docker_compose_fix": (
            'extra_hosts: ["host.docker.internal:host-gateway"] + '
            "OLLAMA_HOST=http://host.docker.internal:11434"
        ),
        "upgrade_url": UPGRADE_URL,
    }


def lite_bm25_search(target_dir: str, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
    root = pathlib.Path(target_dir).expanduser().resolve()
    files = [root] if root.is_file() else [
        p for p in sorted(root.rglob("*")) if p.is_file() and p.suffix.lower() in SUPPORTED_EXT
    ]
    docs: List[Tuple[str, str, collections.Counter[str], int]] = []
    df: collections.Counter[str] = collections.Counter()

    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        toks = tokenize(text)
        tf = collections.Counter(toks)
        for t in tf.keys():
            df[t] += 1
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        docs.append((rel, text, tf, max(1, len(toks))))

    if not docs:
        return []

    q_tokens = tokenize(query)
    n_docs = len(docs)
    avg_dl = sum(d[3] for d in docs) / n_docs
    k1, b = 1.5, 0.75
    scored: List[Tuple[float, str, str]] = []

    for rel, text, tf, dl in docs:
        score = 0.0
        for qt in q_tokens:
            freq = tf.get(qt, 0)
            if freq <= 0:
                continue
            idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
            score += idf * (freq * (k1 + 1.0)) / (freq + k1 * (1.0 - b + b * (dl / avg_dl)))
        if score > 0:
            snippet = re.sub(r"\s+", " ", text).strip()[:220]
            scored.append((score, rel, snippet))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [
        {"rank": i + 1, "file": rel, "bm25_score": round(sc, 4), "snippet": snip}
        for i, (sc, rel, snip) in enumerate(scored[: max(1, top_k)])
    ]


VERIFIED_OLLAMA_PROMPTS: List[Dict[str, Any]] = [
    {
        "id": "PROMPT-01",
        "use_case": "Contract Key Terms Extraction (Strict JSON)",
        "recommended_model": "qwen2.5:7b",
        "system": "Extract only explicit contract fields into strict JSON. Never guess missing dates or amounts.",
        "schema_fields": ["document_id", "effective_date", "expiration_date", "contract_value_usd", "liability_cap", "termination_notice_days"],
    },
    {
        "id": "PROMPT-02",
        "use_case": "Invoice Line-Item Audit (Strict JSON)",
        "recommended_model": "llama3.2:3b",
        "system": "Parse invoice header and numeric totals into strict JSON. Verify subtotal + tax == total_due.",
        "schema_fields": ["invoice_number", "vendor", "issue_date", "due_date", "currency", "total_due"],
    },
    {
        "id": "PROMPT-03",
        "use_case": "Meeting Minutes Action-Item Extractor (Strict JSON)",
        "recommended_model": "llama3.2:3b",
        "system": "Return a JSON array of action items containing owner, due_date (YYYY-MM-DD), and task description.",
        "schema_fields": ["meeting_date", "decisions", "action_items[{owner, due_date, task}]", "open_risks"],
    },
]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="LocalDoc_Mini_Diagnostic.py",
        description="LocalDoc Vault Mini (Free) — Environment Doctor, Docker Bridge Fixer & Lite Local Search",
    )
    parser.add_argument("--doctor", action="store_true", help="Check Python, Ollama port 11434, and Docker bridge.")
    parser.add_argument("--prompts", action="store_true", help="Print 3 verified Ollama Strict JSON prompt blueprints.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    parser.add_argument("--ollama-host", default=None, help="Override Ollama endpoint.")

    sub = parser.add_subparsers(dest="command")
    p_search = sub.add_parser("search", help="Run lightweight offline BM25 search across a local folder.")
    p_search.add_argument("target", help="Folder or file to search.")
    p_search.add_argument("query", help="Search keywords (EN/ZH/ES/DE/JA supported).")
    p_search.add_argument("--top-k", type=int, default=3)
    p_search.add_argument("--json", action="store_true", dest="search_json", help="Print JSON output.")

    args = parser.parse_args(argv)

    if args.prompts:
        print(json.dumps(VERIFIED_OLLAMA_PROMPTS, ensure_ascii=False, indent=2))
        return 0

    if args.command == "search":
        hits = lite_bm25_search(args.target, args.query, top_k=args.top_k)
        if args.json or getattr(args, "search_json", False):
            print(json.dumps({"query": args.query, "hits": hits, "upgrade_url": UPGRADE_URL}, ensure_ascii=False, indent=2))
        else:
            print(f"=== LocalDoc Mini Lite Search: '{args.query}' ({len(hits)} hit(s)) ===")
            for h in hits:
                print(f"  #{h['rank']} [{h['file']}] score={h['bm25_score']} -> {h['snippet']}")
            print(f"\nNeed persistent SQLite RAG, Hybrid Semantic RRF & Strict JSON Schema Retry? -> {UPGRADE_URL}")
        return 0

    # Default or --doctor
    report = run_mini_doctor(endpoint=args.ollama_host)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"=== {report['edition']} v{report['version']} ===")
        print(f"Python       : {report['python_version']} ({report['platform']}) | OK={report['python_ok']}")
        print(f"Ollama       : {report['ollama_endpoint']} | port_open={report['ollama_port_open']} | api_ok={report['ollama_api_ok']}")
        print(f"Status Note  : {report['note']}")
        print(f"Docker Bridge: inside_docker={report['inside_docker']} | host.docker.internal={report['host_docker_internal_ok']}")
        print(f"Bridge Fix   : {report['docker_compose_fix']}")
        print(f"\nUpgrade to Full LocalDoc Vault Pro ($69) + 20% Welcome Offer:\n  {UPGRADE_URL}")
    return 0 if report["python_ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
