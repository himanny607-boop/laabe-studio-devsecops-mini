#!/usr/bin/env python3
"""n8nValidator Mini — Open-Source 6-Rule n8n Workflow JSON Validator (MIT)."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

RULES: Dict[str, Tuple[str, str]] = {
    "N8NM001": ("CRITICAL", "Missing required n8n workflow keys (name/nodes/connections)"),
    "N8NM002": ("HIGH", "Dangling connection references nonexistent source or target node"),
    "N8NM003": ("MEDIUM", "Disconnected orphan node detected in multi-node workflow"),
    "N8NM004": ("HIGH", "Webhook trigger node lacks authentication"),
    "N8NM005": ("MEDIUM", "Template workflow defaults to active: true"),
    "N8NM006": ("CRITICAL", "Hardcoded secret token detected inside workflow JSON"),
}

_SECRET_RE = re.compile(
    r"(?:\b" + "sk" + r"-[A-Za-z0-9_-]{20,}\b|\b" + "AK" + "IA" + r"[0-9A-Z]{16}\b|\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b|-----BEGIN PRIVATE KEY-----)"
)


def validate_workflow(wf: Any) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    if not isinstance(wf, dict) or not all(k in wf for k in ("name", "nodes", "connections")):
        return {"findings": [{"rule_id": "N8NM001", "message": "Missing name/nodes/connections"}], "passed": False}
    if wf.get("active") is True:
        findings.append({"rule_id": "N8NM005", "message": "Set active: false for safe template imports."})

    names: Set[str] = set()
    for n in wf.get("nodes", []):
        if isinstance(n, dict) and "name" in n:
            names.add(str(n["name"]))
            ntype = str(n.get("type", "")).lower()
            params = n.get("parameters", {}) if isinstance(n.get("parameters"), dict) else {}
            if ntype.endswith(".webhook") and str(params.get("authentication", "none")).lower() in ("", "none"):
                findings.append({"rule_id": "N8NM004", "message": f"Webhook `{n['name']}` is unauthenticated."})

    connected: Set[str] = set()
    for src, outputs in (wf.get("connections") or {}).items():
        if src not in names:
            findings.append({"rule_id": "N8NM002", "message": f"Dangling source `{src}`."})
            continue
        for branches in (outputs or {}).values():
            for b in branches or []:
                for edge in b or []:
                    dst = str(edge.get("node", ""))
                    if dst not in names:
                        findings.append({"rule_id": "N8NM002", "message": f"Dangling target `{dst}`."})
                    else:
                        connected.add(src)
                        connected.add(dst)

    if len(names) > 1:
        for orphan in sorted(names - connected):
            findings.append({"rule_id": "N8NM003", "message": f"Orphan node `{orphan}`."})

    raw = json.dumps(wf)
    if _SECRET_RE.search(raw):
        findings.append({"rule_id": "N8NM006", "message": "Hardcoded credential token detected."})

    return {"findings": findings, "passed": len(findings) == 0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="n8n_validator_mini.py")
    p.add_argument("target", nargs="?")
    p.add_argument("--list-rules", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    res = validate_workflow(json.loads(Path(args.target).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
