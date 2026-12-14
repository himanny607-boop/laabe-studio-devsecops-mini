#!/usr/bin/env python3
"""Git Internals, Rebase, Bisect & Reflog Recovery Triage Mini (MIT · 8 Core Rules · Product85 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "GRCM001", "severity": "CRITICAL", "title": "transfer.fsckObjects / fetch.fsckObjects disabled"},
    {"rule_id": "GRCM002", "severity": "CRITICAL", "title": "Reflog disabled or gc.reflogExpire < 30 days"},
    {"rule_id": "GRCM003", "severity": "CRITICAL", "title": "Unprotected force-push allowed on protected branches"},
    {"rule_id": "GRCM004", "severity": "CRITICAL", "title": "Pre-commit / pre-push secret scan hook disabled"},
    {"rule_id": "GRCM005", "severity": "HIGH", "title": "Commit or tag cryptographic signing disabled"},
    {"rule_id": "GRCM006", "severity": "HIGH", "title": "merge.conflictStyle not set to zdiff3/diff3"},
    {"rule_id": "GRCM007", "severity": "HIGH", "title": "core.commitGraph or core.multiPackIndex disabled for large repos"},
    {"rule_id": "GRCM008", "severity": "HIGH", "title": "gc.pruneExpire < 14 days risks losing unreachable rescue commits"},
]

INCIDENTS = {
    "detached-head": "git switch -c rescue/detached-work",
    "force-push": "git reflog show --date=iso HEAD -n 40 && git reset --hard ORIG_HEAD",
    "corrupt-object": "git fsck --full && rm -f .git/index && git reset",
    "large-blob": "git filter-repo --strip-blobs-bigger-than 50M",
    "lost-stash": "git fsck --unreachable | awk '/commit/{print $3}' | xargs git log --merges --no-walk --grep=WIP --oneline",
    "regression-bug": "git bisect start HEAD v1.0.0 && git bisect run pytest -q",
}


def audit_git_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("transfer_fsck_objects", False)):
        out.append(RULES[0])
    if int(cfg.get("reflog_expire_days", 0)) < 30:
        out.append(RULES[1])
    if bool(cfg.get("allow_unprotected_force_push", True)):
        out.append(RULES[2])
    if not bool(cfg.get("secret_scan_hook_enabled", False)):
        out.append(RULES[3])
    if not (bool(cfg.get("commit_gpgsign", False)) and bool(cfg.get("tag_gpgsign", False))):
        out.append(RULES[4])
    if str(cfg.get("conflict_style", "merge")).lower() not in {"zdiff3", "diff3"}:
        out.append(RULES[5])
    if not (bool(cfg.get("commit_graph_enabled", False)) and bool(cfg.get("multi_pack_index_enabled", False))):
        out.append(RULES[6])
    if int(cfg.get("gc_prune_expire_days", 0)) < 14:
        out.append(RULES[7])
    return out


def triage_incident(incident: str) -> str | None:
    return INCIDENTS.get(incident.strip().lower())


def is_safe_blob_size_mb(size_mb: int) -> bool:
    return 0 <= size_mb <= 25


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Git Internals & Reflog Recovery Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-incident", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_incident:
        cmd = triage_incident(args.triage_incident)
        if not cmd:
            print(json.dumps({"incident": args.triage_incident, "known": sorted(INCIDENTS.keys())}))
            return 2
        print(json.dumps({"incident": args.triage_incident, "rescue_command": cmd}))
        return 0
    if args.audit:
        findings = audit_git_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
