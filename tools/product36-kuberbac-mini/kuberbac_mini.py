#!/usr/bin/env python3
"""KubeRBAC Mini — Free Zero-Dependency Offline Kubernetes RBAC Privilege Escalation Scanner.

Gumroad Product #36 ($0+ Pay What You Want — MIT License)
Vendor: QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/

Covers 8 core high-impact Kubernetes RBAC security checks (KRBM001–KRBM008).
Need all 28 rules, cross-namespace lateral movement graph, CSR/webhook/node checks,
enterprise policy JSON, and SARIF 2.1.0 for GitHub Code Scanning?
Upgrade to KubeRBACGuard Pro (LS-63, $99) or LS-57 500-SKU Enterprise Master Vault ($399, 25 seats).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


__version__ = "1.0.0"

RULE_CATALOG: List[Dict[str, str]] = [
    {"id": "KRBM001", "severity": "CRITICAL", "cwe": "CWE-269", "title": "cluster-admin ClusterRole bound to non-system subject"},
    {"id": "KRBM002", "severity": "CRITICAL", "cwe": "CWE-250", "title": "Wildcard '*' verb, resource, or apiGroup in Role/ClusterRole"},
    {"id": "KRBM003", "severity": "CRITICAL", "cwe": "CWE-522", "title": "Broad read access (get/list/watch) to Kubernetes Secrets"},
    {"id": "KRBM004", "severity": "CRITICAL", "cwe": "CWE-78", "title": "Interactive container execution via pods/exec, attach, or portforward"},
    {"id": "KRBM005", "severity": "CRITICAL", "cwe": "CWE-269", "title": "Direct privilege escalation via bind, escalate, or impersonate verbs"},
    {"id": "KRBM006", "severity": "CRITICAL", "cwe": "CWE-306", "title": "Role bound to system:anonymous, system:unauthenticated, or system:authenticated"},
    {"id": "KRBM007", "severity": "HIGH", "cwe": "CWE-269", "title": "Workload creation (pods/deployments/daemonsets) or serviceaccounts/token minting"},
    {"id": "KRBM008", "severity": "HIGH", "cwe": "CWE-250", "title": "Binding to 'default' ServiceAccount or automountServiceAccountToken not disabled"},
]

RULE_MAP = {r["id"]: r for r in RULE_CATALOG}
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_PENALTIES = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

DEMO_VULN_YAML = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-bot
  namespace: staging
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: demo-risky-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
  - apiGroups: [""]
    resources: ["secrets", "pods/exec", "pods", "serviceaccounts/token"]
    verbs: ["get", "create"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles"]
    verbs: ["bind", "escalate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: demo-admin-binding
roleRef:
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: default
    namespace: staging
  - kind: Group
    name: system:unauthenticated
"""


@dataclass
class Finding:
    rule_id: str
    severity: str
    cwe: str
    title: str
    source_file: str
    line_number: int
    resource_name: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "title": self.title,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "resource_name": self.resource_name,
            "message": self.message,
            "remediation": self.remediation,
        }


def _strip_comment(line: str) -> str:
    in_s = in_d = esc = False
    out: List[str] = []
    for i, ch in enumerate(line):
        if esc:
            out.append(ch)
            esc = False
            continue
        if ch == "\\" and in_d:
            out.append(ch)
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in (" ", "\t")):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _split_flow(inner: str) -> List[str]:
    items: List[str] = []
    buf: List[str] = []
    depth = 0
    in_s = in_d = False
    for ch in inner:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                if "".join(buf).strip():
                    items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if "".join(buf).strip():
        items.append("".join(buf).strip())
    return items


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [_parse_scalar(x) for x in _split_flow(inner)] if inner else []
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        res: Dict[str, Any] = {}
        for pair in _split_flow(inner):
            if ":" in pair:
                k, v = pair.split(":", 1)
                res[str(_parse_scalar(k))] = _parse_scalar(v)
        return res
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if s.lstrip("-").isdigit():
        return int(s)
    return s


def _find_colon(text: str) -> int:
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if i + 1 == len(text) or text[i + 1] in (" ", "\t"):
                return i
    return -1


def _parse_block(lines: List[Tuple[int, str]], start: int, min_indent: int) -> Tuple[Any, int]:
    n = len(lines)
    if start >= n or lines[start][0] < min_indent:
        return None, start
    first_indent, first_text = lines[start]
    if first_text == "-" or first_text.startswith("- "):
        seq: List[Any] = []
        i = start
        while i < n and lines[i][0] == first_indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")):
            rest = lines[i][1][1:].strip()
            if not rest:
                i += 1
                if i < n and lines[i][0] > first_indent:
                    val, i = _parse_block(lines, i, lines[i][0])
                    seq.append(val)
                else:
                    seq.append(None)
                continue
            ci = _find_colon(rest)
            if ci != -1 and not rest.startswith("{") and not rest.startswith("["):
                item_indent = first_indent + 2
                sub_lines = [(item_indent, rest)]
                i += 1
                while i < n and lines[i][0] > first_indent:
                    sub_lines.append(lines[i])
                    i += 1
                val, _ = _parse_block(sub_lines, 0, item_indent)
                seq.append(val)
            else:
                seq.append(_parse_scalar(rest))
                i += 1
        return seq, i

    mapping: Dict[str, Any] = {}
    i = start
    while i < n:
        ind, txt = lines[i]
        if ind < first_indent:
            break
        if ind > first_indent:
            i += 1
            continue
        if txt == "-" or txt.startswith("- "):
            break
        ci = _find_colon(txt)
        if ci == -1:
            i += 1
            continue
        key = str(_parse_scalar(txt[:ci]))
        val_part = txt[ci + 1 :].strip()
        i += 1
        if val_part:
            mapping[key] = _parse_scalar(val_part)
        elif i < n and (lines[i][0] > first_indent or (lines[i][0] == first_indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")))):
            child, i = _parse_block(lines, i, lines[i][0])
            mapping[key] = child
        else:
            mapping[key] = None
    return mapping, i


def parse_manifests(text: str) -> List[Tuple[int, Dict[str, Any]]]:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        loaded = json.loads(text)
        raw_docs = [loaded] if isinstance(loaded, dict) else [d for d in loaded if isinstance(d, dict)]
        out_json: List[Tuple[int, Dict[str, Any]]] = []
        for d in raw_docs:
            if str(d.get("kind", "")).endswith("List") and isinstance(d.get("items"), list):
                for item in d["items"]:
                    if isinstance(item, dict):
                        out_json.append((1, item))
            else:
                out_json.append((1, d))
        return out_json

    docs_raw: List[Tuple[int, List[Tuple[int, str]]]] = []
    cur: List[Tuple[int, str]] = []
    cur_start = 1
    for ln, raw in enumerate(text.splitlines(), 1):
        clean = _strip_comment(raw)
        s = clean.strip()
        if s == "---" or s.startswith("--- ") or s == "...":
            if cur:
                docs_raw.append((cur_start, cur))
                cur = []
            cur_start = ln + 1
            continue
        if not s:
            continue
        if not cur:
            cur_start = ln
        cur.append((len(clean) - len(clean.lstrip(" ")), s))
    if cur:
        docs_raw.append((cur_start, cur))

    out: List[Tuple[int, Dict[str, Any]]] = []
    for sl, dlines in docs_raw:
        parsed, _ = _parse_block(dlines, 0, dlines[0][0])
        if isinstance(parsed, dict):
            if str(parsed.get("kind", "")).endswith("List") and isinstance(parsed.get("items"), list):
                for item in parsed["items"]:
                    if isinstance(item, dict):
                        out.append((sl, item))
            else:
                out.append((sl, parsed))
    return out


def _mk(rule_id: str, src: str, ln: int, res_name: str, msg: str, fix: str) -> Finding:
    meta = RULE_MAP[rule_id]
    return Finding(rule_id, meta["severity"], meta["cwe"], meta["title"], src, ln, res_name, msg, fix)


def scan_yaml_text(text: str, source_file: str = "<memory>") -> Dict[str, Any]:
    docs = parse_manifests(text)
    findings: List[Finding] = []
    roles_count = bindings_count = sa_count = 0

    for ln, doc in docs:
        kind = str(doc.get("kind") or "")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(meta.get("name") or "<unnamed>")
        ns = str(meta.get("namespace") or "")
        label = f"{kind}/{ns + '/' if ns else ''}{name}"

        if kind in ("Role", "ClusterRole"):
            roles_count += 1
            for r in doc.get("rules") or []:
                if not isinstance(r, dict):
                    continue
                verbs = {str(x) for x in (r.get("verbs") or [])}
                resources = {str(x) for x in (r.get("resources") or [])}
                groups = {str(x) for x in (r.get("apiGroups") or [])}

                if "*" in verbs or "*" in resources or "*" in groups:
                    findings.append(_mk(
                        "KRBM002", source_file, ln, label,
                        f"{label} grants wildcard '*' permission (apiGroups={sorted(groups)}, resources={sorted(resources)}, verbs={sorted(verbs)}).",
                        "Replace '*' with explicit minimal apiGroups, resources, and verbs.",
                    ))
                if (verbs & {"get", "list", "watch", "*"}) and (resources & {"secrets", "*"}):
                    findings.append(_mk(
                        "KRBM003", source_file, ln, label,
                        f"{label} grants read access to Kubernetes Secrets.",
                        "Avoid Secret read in RBAC or scope tightly with explicit resourceNames.",
                    ))
                if (verbs & {"create", "get", "*"}) and (resources & {"pods/exec", "pods/attach", "pods/portforward", "pods/*"}):
                    findings.append(_mk(
                        "KRBM004", source_file, ln, label,
                        f"{label} allows interactive container execution ({sorted(resources & {'pods/exec', 'pods/attach', 'pods/portforward', 'pods/*'})}).",
                        "Remove pods/exec, pods/attach, and pods/portforward from workload roles.",
                    ))
                if (verbs & {"bind", "escalate", "impersonate"}):
                    findings.append(_mk(
                        "KRBM005", source_file, ln, label,
                        f"{label} grants direct privilege escalation verb(s): {sorted(verbs & {'bind', 'escalate', 'impersonate'})}.",
                        "Remove bind, escalate, and impersonate verbs immediately.",
                    ))
                if (verbs & {"create", "update", "patch", "*"}) and (
                    resources & {"pods", "deployments", "daemonsets", "statefulsets", "serviceaccounts/token"}
                ):
                    findings.append(_mk(
                        "KRBM007", source_file, ln, label,
                        f"{label} permits workload creation or serviceaccounts/token minting.",
                        "Restrict workload creation and TokenRequest permissions to trusted controllers.",
                    ))

        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings_count += 1
            rref = doc.get("roleRef") if isinstance(doc.get("roleRef"), dict) else {}
            ref_name = str(rref.get("name") or "")
            subjects = [s for s in (doc.get("subjects") or []) if isinstance(s, dict)]

            if ref_name == "cluster-admin":
                bad = [str(s.get("name") or "") for s in subjects if str(s.get("name") or "") != "system:masters"]
                if bad:
                    findings.append(_mk(
                        "KRBM001", source_file, ln, label,
                        f"{label} binds 'cluster-admin' to non-system subject(s): {bad}.",
                        "Replace cluster-admin with custom namespace-scoped least-privilege Roles.",
                    ))
            for s in subjects:
                sname = str(s.get("name") or "")
                skind = str(s.get("kind") or "")
                if sname in ("system:anonymous", "system:unauthenticated", "system:authenticated"):
                    findings.append(_mk(
                        "KRBM006", source_file, ln, label,
                        f"{label} grants '{ref_name}' to overly broad/unauthenticated identity '{sname}'.",
                        "Bind roles only to explicit OIDC groups or dedicated workload ServiceAccounts.",
                    ))
                if skind == "ServiceAccount" and sname == "default":
                    findings.append(_mk(
                        "KRBM008", source_file, ln, label,
                        f"{label} binds permissions to the 'default' ServiceAccount.",
                        "Create a dedicated ServiceAccount per workload instead of binding 'default'.",
                    ))

        elif kind == "ServiceAccount":
            sa_count += 1
            if doc.get("automountServiceAccountToken") is not False:
                findings.append(_mk(
                    "KRBM008", source_file, ln, label,
                    f"{label} does not disable automountServiceAccountToken (set to false).",
                    "Add 'automountServiceAccountToken: false' to the ServiceAccount manifest.",
                ))

    findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.line_number, x.resource_name))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    seen: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        base = SEVERITY_PENALTIES.get(f.severity, 0)
        penalty += base if seen.get(f.rule_id, 0) == 0 else max(1, base // 2)
        seen[f.rule_id] = seen.get(f.rule_id, 0) + 1
    score = max(0, 100 - penalty)
    if counts["CRITICAL"] > 0:
        score = min(score, 45)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    return {
        "tool": "KubeRBAC Mini",
        "product": "Product36",
        "version": __version__,
        "source": source_file,
        "roles_audited": roles_count,
        "bindings_audited": bindings_count,
        "service_accounts_audited": sa_count,
        "rules_evaluated": len(RULE_CATALOG),
        "score": score,
        "grade": grade,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


def render_text(res: Dict[str, Any]) -> str:
    lines = [
        "=" * 76,
        f"KubeRBAC Mini v{__version__} (Free MIT Edition — Product36)",
        "=" * 76,
        f"Source           : {res['source']}",
        f"Objects Audited  : Roles={res['roles_audited']}  Bindings={res['bindings_audited']}  ServiceAccounts={res['service_accounts_audited']}",
        f"Security Score   : {res['score']}/100 (Grade {res['grade']})",
        f"Findings Summary : CRITICAL={res['severity_counts']['CRITICAL']}  HIGH={res['severity_counts']['HIGH']}",
        "-" * 76,
    ]
    if not res["findings"]:
        lines.append("PASS: Zero core Kubernetes RBAC privilege escalation issues detected.")
    else:
        for i, f in enumerate(res["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['cwe']}) — {f['title']}")
            lines.append(f"     Target : {f['source_file']}:{f['line_number']} [{f['resource_name']}]")
            lines.append(f"     Detail : {f['message']}")
            lines.append(f"     Fix    : {f['remediation']}")
    lines.append("-" * 76)
    lines.append("Need all 28 RBAC rules, cross-namespace escalation graph & SARIF 2.1.0?")
    lines.append("-> KubeRBACGuard Pro (LS-63, $99) | Enterprise Master Vault (LS-57, $399)")
    lines.append("-> https://laabe-studio.pages.dev/")
    lines.append("=" * 76)
    return "\n".join(lines) + "\n"


def render_markdown(res: Dict[str, Any]) -> str:
    lines = [
        "# KubeRBAC Mini Audit Report",
        "",
        f"- **Security Score:** `{res['score']}/100` (**Grade {res['grade']}**)",
        f"- **Audited:** Roles `{res['roles_audited']}` | Bindings `{res['bindings_audited']}` | ServiceAccounts `{res['service_accounts_audited']}`",
        "",
    ]
    if not res["findings"]:
        lines.append("> **PASS** — Zero core Kubernetes RBAC privilege escalation issues detected.")
    else:
        lines.append("| Rule | Severity | Resource | Summary |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for f in res["findings"]:
            lines.append(f"| `{f['rule_id']}` | **{f['severity']}** | `{f['resource_name']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="kuberbac_mini",
        description="KubeRBAC Mini — Free Zero-Dependency Offline Kubernetes RBAC Scanner (Product36)",
    )
    p.add_argument("target", nargs="?", help="Kubernetes RBAC YAML/JSON file to scan")
    p.add_argument("--demo", action="store_true", help="Run built-in vulnerable RBAC demo scan")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--strict", action="store_true", help="Exit with code 2 if any finding is detected")
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in KubeRBAC Mini rules")
    p.add_argument("--version", action="version", version=f"KubeRBAC Mini {__version__} (Product36 — MIT)")
    args = p.parse_args(argv)

    if args.list_rules:
        for r in RULE_CATALOG:
            print(f"{r['id']}  [{r['severity']:8s}]  ({r['cwe']})  {r['title']}")
        return 0

    if args.demo:
        res = scan_yaml_text(DEMO_VULN_YAML, "<demo>")
    elif args.target:
        with open(args.target, "r", encoding="utf-8") as fh:
            res = scan_yaml_text(fh.read(), args.target)
    else:
        p.error("Provide a YAML/JSON file path or use --demo / --list-rules.")

    if args.format == "json":
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(res))
    else:
        sys.stdout.write(render_text(res))

    if args.strict and res["findings"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
