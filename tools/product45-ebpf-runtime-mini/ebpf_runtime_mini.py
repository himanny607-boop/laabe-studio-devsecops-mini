#!/usr/bin/env python3
"""eBPFRuntime Mini (Product45) — Free Zero-Dependency Tetragon, Falco & Seccomp Security Scanner.

MIT Licensed Open-Source Lead Magnet by QuanTong Master Inc (Brand: Laabe Studio).
Website: https://laabe-studio.pages.dev/
Upgrade to eBPFRuntimeGuard Pro (LS-88, $89) for all 28 rules, AppArmor, --policy & SARIF 2.1.0,
or the 700-SKU 100-Seat Enterprise Ultimate Suite (LS-87, $599).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

__product__ = "eBPFRuntime Mini"
__sku__ = "Product45"
__version__ = "1.0.0"
__vendor__ = "QuanTong Master Inc (Brand: Laabe Studio)"
__website__ = "https://laabe-studio.pages.dev/"

SEVERITY_ORDER: Dict[str, int] = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    category: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file_path: str
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "file_path": self.file_path,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


RULES_CATALOG: Dict[str, RuleMeta] = {
    "EBPM001": RuleMeta(
        "EBPM001",
        "Unscoped Tetragon TracingPolicy Kprobe/LSM Hook",
        "HIGH",
        "Tetragon",
        "Add matchNamespaces, matchBinaries, or podSelector scoping to avoid kernel event drops.",
    ),
    "EBPM002": RuleMeta(
        "EBPM002",
        "Reckless Tetragon Sigkill/Override or LSM MAC Bypass (argError: 0)",
        "CRITICAL",
        "Tetragon",
        "Restrict Sigkill/Override to narrow non-Host selectors and never return argError: 0 on security_* LSM hooks.",
    ),
    "EBPM003": RuleMeta(
        "EBPM003",
        "Critical Falco Runtime Threat Rule Disabled",
        "CRITICAL",
        "Falco",
        "Re-enable critical Falco rules and suppress benign noise via targeted exceptions instead.",
    ),
    "EBPM004": RuleMeta(
        "EBPM004",
        "Overly Permissive or Tautological Falco Condition",
        "CRITICAL",
        "Falco",
        "Replace 'always'/'or true'/unbounded evt.type conditions with scoped container and process predicates.",
    ),
    "EBPM005": RuleMeta(
        "EBPM005",
        "Broad Falco Trusted List/Macro Permits Wildcards or Shells",
        "HIGH",
        "Falco",
        "Remove '*', sh, bash, curl, wget, and nc from trusted Falco lists and macros.",
    ),
    "EBPM006": RuleMeta(
        "EBPM006",
        "Seccomp Profile Uses Allow-By-Default (SCMP_ACT_ALLOW)",
        "CRITICAL",
        "Seccomp",
        "Set defaultAction to SCMP_ACT_ERRNO or SCMP_ACT_KILL_PROCESS and allowlist only needed syscalls.",
    ),
    "EBPM007": RuleMeta(
        "EBPM007",
        "Seccomp Profile Permits Kernel-Exploit or Container-Escape Syscalls",
        "CRITICAL",
        "Seccomp",
        "Remove bpf, init_module, kexec_load, unshare, setns, mount, and ptrace from SCMP_ACT_ALLOW.",
    ),
    "EBPM008": RuleMeta(
        "EBPM008",
        "Kubernetes Workload Unconfined Seccomp or Privileged Container",
        "CRITICAL",
        "K8s Runtime",
        "Set securityContext.seccompProfile.type: RuntimeDefault and privileged: false.",
    ),
}

DANGEROUS_SYSCALLS: Set[str] = {
    "bpf",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "userfaultfd",
    "unshare",
    "setns",
    "mount",
    "umount2",
    "pivot_root",
    "ptrace",
}

DANGEROUS_FALCO_ITEMS: Set[str] = {"*", "", "sh", "/bin/sh", "bash", "/bin/bash", "curl", "wget", "nc", "ncat"}
CRITICAL_FALCO_TOPICS = ("shell", "escape", "privilege", "ptrace", "kernel module", "shadow", "sensitive file")


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _strip_comment(line: str) -> str:
    in_s = False
    in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if s in ("", "null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(p) for p in inner.split(",")]
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def _split_kv(text: str) -> Optional[Tuple[str, str]]:
    in_s = False
    in_d = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip().strip('"').strip("'"), text[idx + 1 :].strip()
    return None


def parse_yaml_documents(text: str) -> List[Any]:
    raw_docs: List[str] = []
    cur: List[str] = []
    for ln in text.splitlines():
        if re.match(r"^\s*---\s*$", ln):
            if cur:
                raw_docs.append("\n".join(cur))
                cur = []
        else:
            cur.append(ln)
    if cur:
        raw_docs.append("\n".join(cur))

    out: List[Any] = []
    for doc_str in raw_docs:
        lines: List[Tuple[int, str]] = []
        for r in doc_str.splitlines():
            c = _strip_comment(r)
            if c.strip():
                lines.append((len(c) - len(c.lstrip(" ")), c.lstrip(" ")))
        if lines:
            val, _ = _parse_block(lines, 0, lines[0][0])
            if val is not None:
                out.append(val)
    return out


def _parse_block(lines: List[Tuple[int, str]], start: int, base: int) -> Tuple[Any, int]:
    if start >= len(lines):
        return None, start
    if lines[start][1] == "-" or lines[start][1].startswith("- "):
        return _parse_seq(lines, start, base)
    return _parse_map(lines, start, base)


def _parse_seq(lines: List[Tuple[int, str]], start: int, base: int) -> Tuple[List[Any], int]:
    items: List[Any] = []
    i = start
    while i < len(lines) and lines[i][0] == base and (lines[i][1] == "-" or lines[i][1].startswith("- ")):
        rest = lines[i][1][1:].strip()
        kv = _split_kv(rest)
        if kv:
            m: Dict[str, Any] = {}
            k, v = kv
            i += 1
            if v == "" and i < len(lines) and lines[i][0] > base:
                child, i = _parse_block(lines, i, lines[i][0])
                m[k] = child
            else:
                m[k] = _parse_scalar(v)
            while i < len(lines) and lines[i][0] > base:
                sub_ind = lines[i][0]
                skv = _split_kv(lines[i][1])
                if not skv:
                    i += 1
                    continue
                i += 1
                if skv[1] == "" and i < len(lines) and lines[i][0] > sub_ind:
                    child, i = _parse_block(lines, i, lines[i][0])
                    m[skv[0]] = child
                else:
                    m[skv[0]] = _parse_scalar(skv[1])
            items.append(m)
        else:
            items.append(_parse_scalar(rest))
            i += 1
    return items, i


def _parse_map(lines: List[Tuple[int, str]], start: int, base: int) -> Tuple[Dict[str, Any], int]:
    mapping: Dict[str, Any] = {}
    i = start
    while i < len(lines) and lines[i][0] == base:
        if lines[i][1] == "-" or lines[i][1].startswith("- "):
            break
        kv = _split_kv(lines[i][1])
        if not kv:
            i += 1
            continue
        k, v = kv
        i += 1
        if v == "":
            if i < len(lines) and lines[i][0] > base:
                child, i = _parse_block(lines, i, lines[i][0])
                mapping[k] = child
            else:
                mapping[k] = None
        else:
            mapping[k] = _parse_scalar(v)
    return mapping, i


def _emit(findings: List[Finding], rule_id: str, file_path: str, resource: str, message: str) -> None:
    meta = RULES_CATALOG[rule_id]
    findings.append(
        Finding(
            rule_id=rule_id,
            title=meta.title,
            severity=meta.severity,
            category=meta.category,
            file_path=file_path,
            resource=resource,
            message=message,
            remediation=meta.remediation,
        )
    )


def _audit_doc(doc: Any, file_path: str, findings: List[Finding]) -> None:
    if isinstance(doc, dict):
        kind = str(doc.get("kind", ""))
        api_ver = str(doc.get("apiVersion", ""))

        # Tetragon TracingPolicy
        if kind in ("TracingPolicy", "TracingPolicyNamespaced") or "cilium.io" in api_ver:
            meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
            name = str(meta.get("name", "policy"))
            spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
            has_pod_sel = isinstance(spec.get("podSelector"), dict) and bool(spec.get("podSelector"))
            for sec in ("kprobes", "lsmhooks", "tracepoints"):
                for idx, hook in enumerate(_as_list(spec.get(sec))):
                    if not isinstance(hook, dict):
                        continue
                    call = str(hook.get("call") or hook.get("hook") or hook.get("event") or "hook")
                    res = f"{kind}/{name}.{sec}[{idx}]({call})"
                    sels = [s for s in _as_list(hook.get("selectors")) if isinstance(s, dict)]
                    has_scope = has_pod_sel or kind == "TracingPolicyNamespaced"
                    for sel in sels:
                        bins = _as_list(sel.get("matchBinaries"))
                        ns = _as_list(sel.get("matchNamespaces"))
                        pids = _as_list(sel.get("matchPIDs"))
                        args = _as_list(sel.get("matchArgs"))
                        if bins or ns or pids:
                            has_scope = True
                        wildcard_bin = any(
                            isinstance(mb, dict) and any(str(v).strip() in ("*", "/") for v in _as_list(mb.get("values")))
                            for mb in bins
                        )
                        for act in _as_list(sel.get("matchActions")):
                            if not isinstance(act, dict):
                                continue
                            aname = str(act.get("action", ""))
                            if aname in ("Sigkill", "Override"):
                                narrow = bool(args) or (bool(bins) and not wildcard_bin)
                                if not narrow or wildcard_bin or (not ns and not has_pod_sel and kind != "TracingPolicyNamespaced"):
                                    _emit(findings, "EBPM002", file_path, res, f"Reckless '{aname}' on '{call}' lacks narrow non-Host scoping.")
                            if aname == "Override" and ("security_" in call or sec == "lsmhooks") and str(act.get("argError")) == "0":
                                _emit(findings, "EBPM002", file_path, res, f"LSM hook '{call}' returns argError: 0 (MAC bypass).")
                    if not has_scope:
                        _emit(findings, "EBPM001", file_path, res, f"Tetragon hook '{call}' lacks matchBinaries/matchNamespaces/podSelector scoping.")
            return

        # Seccomp JSON
        if "defaultAction" in doc or "syscalls" in doc:
            res = f"seccomp/{Path(file_path).name}"
            if str(doc.get("defaultAction", "")) == "SCMP_ACT_ALLOW":
                _emit(findings, "EBPM006", file_path, res, "Seccomp defaultAction is SCMP_ACT_ALLOW (allow-by-default).")
            for idx, entry in enumerate(_as_list(doc.get("syscalls"))):
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("action", "")) == "SCMP_ACT_ALLOW":
                    bad = sorted(set(str(n) for n in _as_list(entry.get("names"))) & DANGEROUS_SYSCALLS)
                    if bad:
                        _emit(findings, "EBPM007", file_path, f"{res}.syscalls[{idx}]", f"Seccomp allows dangerous syscalls: {', '.join(bad)}.")
            return

        # K8s Workload
        if kind in ("Pod", "Deployment", "DaemonSet", "StatefulSet", "Job"):
            meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
            name = str(meta.get("name", "workload"))
            spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
            pod_spec = spec if kind == "Pod" else (spec.get("template", {}).get("spec", {}) if isinstance(spec.get("template"), dict) else {})
            if not isinstance(pod_spec, dict):
                pod_spec = {}
            pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
            pod_sec = str((pod_sc.get("seccompProfile") or {}).get("type", "")) if isinstance(pod_sc.get("seccompProfile"), dict) else ""
            for c in _as_list(pod_spec.get("containers")):
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name", "container"))
                csc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
                c_sec = str((csc.get("seccompProfile") or {}).get("type", "")) if isinstance(csc.get("seccompProfile"), dict) else ""
                eff_sec = c_sec or pod_sec
                if eff_sec == "" or eff_sec.lower() == "unconfined" or csc.get("privileged") is True:
                    _emit(
                        findings,
                        "EBPM008",
                        file_path,
                        f"{kind}/{name}/container/{cname}",
                        f"Container '{cname}' has unsafe runtime posture (seccomp={eff_sec or 'missing'}, privileged={csc.get('privileged', False)}).",
                    )
            return

        # Falco dict wrapper
        if isinstance(doc.get("rules"), list):
            _audit_doc(doc["rules"], file_path, findings)
            return

    if isinstance(doc, list):
        for idx, entry in enumerate(doc):
            if not isinstance(entry, dict):
                continue
            if "list" in entry or "macro" in entry:
                lname = str(entry.get("list") or entry.get("macro") or f"item[{idx}]")
                items = [str(x).strip().lower() for x in _as_list(entry.get("items"))]
                cond = str(entry.get("condition", "")).lower()
                bad_items = [x for x in items if x in DANGEROUS_FALCO_ITEMS]
                if bad_items or ("macro" in entry and any(t in lname.lower() for t in ("trusted", "allowed")) and ("always" in cond or "*" in cond)):
                    _emit(findings, "EBPM005", file_path, f"falco/{lname}", f"Trusted Falco list/macro '{lname}' contains wildcards or dangerous binaries.")
                continue
            if "rule" not in entry:
                continue
            rname = str(entry.get("rule", f"rule[{idx}]"))
            res = f"falco/rule/{rname}"
            cond = str(entry.get("condition", "") or "").lower().strip()
            if entry.get("enabled") is False and any(kw in rname.lower() or kw in cond for kw in CRITICAL_FALCO_TOPICS):
                _emit(findings, "EBPM003", file_path, res, f"Critical Falco rule '{rname}' is disabled (enabled: false).")
            if cond in ("always", "true", "evt.type exists") or re.search(r"\bor\s+true\b|\bor\s+always\b", cond):
                _emit(findings, "EBPM004", file_path, res, f"Falco rule '{rname}' uses tautological/unbounded condition '{cond}'.")


def scan_paths(targets: List[str]) -> Dict[str, Any]:
    files: List[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not child.name.startswith(".") and child.suffix.lower() in {".yaml", ".yml", ".json"}:
                    files.append(child)

    findings: List[Finding] = []
    scanned: List[str] = []
    for fpath in files:
        try:
            raw = fpath.read_text(encoding="utf-8")
        except Exception:
            continue
        if fpath.suffix.lower() == ".json":
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            scanned.append(str(fpath))
            _audit_doc(obj, str(fpath), findings)
        else:
            docs = parse_yaml_documents(raw)
            if docs:
                scanned.append(str(fpath))
                for d in docs:
                    _audit_doc(d, str(fpath), findings)

    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 else ("A" if score >= 88 else ("B" if score >= 78 else ("C" if score >= 65 else ("D" if score >= 50 else "F"))))
    return {
        "tool": __product__,
        "sku": __sku__,
        "version": __version__,
        "vendor": __vendor__,
        "scanned_files": scanned,
        "score": score,
        "grade": grade,
        "summary": summary,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def render_report(report: Dict[str, Any], fmt: str) -> str:
    f = fmt.lower()
    if f == "json":
        return json.dumps(report, indent=2) + "\n"
    if f in ("markdown", "md"):
        lines = [
            f"# {__product__} ({__sku__}) — Runtime Security Scan",
            "",
            f"- **Score**: **{report['score']}/100** (Grade **{report['grade']}**)",
            f"- **Findings**: `{report['total_findings']}`",
            "",
        ]
        if not report["findings"]:
            lines.append("> **PASS**: Zero runtime violations detected.")
        else:
            lines.append("| # | Severity | Rule | Resource | Message |")
            lines.append("| :-: | :-: | :-: | :--- | :--- |")
            for i, item in enumerate(report["findings"], 1):
                lines.append(f"| {i} | **{item['severity']}** | `{item['rule_id']}` | `{item['resource']}` | {item['message']} |")
        lines.append(
            "\n> Upgrade to **eBPFRuntimeGuard Pro (`LS-88`, $89)** for 28 full rules, AppArmor, `--policy` & SARIF 2.1.0, "
            "or the **700-SKU 100-Seat Enterprise Ultimate Suite (`LS-87`, $599)** at https://laabe-studio.pages.dev/"
        )
        return "\n".join(lines) + "\n"

    lines = [
        "=" * 74,
        f"{__product__} ({__sku__}) v{__version__} — Free eBPF/Falco/Seccomp Scanner",
        f"Score: {report['score']}/100 (Grade: {report['grade']}) | Findings: {report['total_findings']}",
        "-" * 74,
    ]
    if not report["findings"]:
        lines.append("PASS: No runtime policy violations detected.")
    else:
        for i, item in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] [{item['severity']:8s}] {item['rule_id']} — {item['title']}")
            lines.append(f"     Target: {item['file_path']} ({item['resource']})")
            lines.append(f"     Detail: {item['message']}")
            lines.append(f"     Fix   : {item['remediation']}")
    lines.append("-" * 74)
    lines.append("Upgrade -> eBPFRuntimeGuard Pro (LS-88, $89) or 700-SKU 100-Seat Suite (LS-87, $599): https://laabe-studio.pages.dev/")
    lines.append("=" * 74)
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ebpf_runtime_mini",
        description=f"{__product__} ({__sku__}) v{__version__} — Free Zero-Dependency Tetragon/Falco/Seccomp Scanner",
    )
    parser.add_argument("targets", nargs="*", help="Files or directories to scan")
    parser.add_argument("--format", "-f", choices=["text", "json", "markdown", "md"], default="text")
    parser.add_argument("--output", "-o", help="Write report to file")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    parser.add_argument("--version", action="version", version=f"{__product__} {__version__} ({__sku__})")
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULES_CATALOG.keys()):
            m = RULES_CATALOG[rid]
            print(f"{m.rule_id} [{m.severity:8s}] ({m.category}) — {m.title}")
        return 0

    if not args.targets:
        parser.print_help(sys.stderr)
        return 1

    report = scan_paths(args.targets)
    rendered = render_report(report, args.format)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on == "none":
        return 0
    thresh = SEVERITY_ORDER[args.fail_on.upper()]
    return 2 if any(SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
