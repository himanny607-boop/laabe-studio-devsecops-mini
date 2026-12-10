#!/usr/bin/env python3
"""K8sAdmission Mini (Product43) — Free Zero-Dependency Kubernetes Webhook & Kyverno Bypass Scanner.

License: MIT
Vendor: QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
Upgrade to Pro: K8sAdmissionGuard Pro (LS-82, $89) — 28 rules (KAD001-KAD028), OPA Gatekeeper Rego,
                Kubernetes CEL ValidatingAdmissionPolicy, --policy overrides & SARIF 2.1.0.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
__sku__ = "Product43"

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0}
SUPPORTED_EXTENSIONS = {".yaml", ".yml", ".json"}
CA_INJECT_ANNOS = (
    "cert-manager.io/inject-ca-from",
    "cert-manager.io/inject-ca-from-secret",
    "service.beta.openshift.io/inject-cabundle",
)


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    resource_kind: str
    resource_name: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file_path": self.file_path,
            "resource_kind": self.resource_kind,
            "resource_name": self.resource_name,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
        }


RULES: Dict[str, MiniRule] = {
    "KADM001": MiniRule(
        "KADM001",
        "CRITICAL",
        "Webhook failurePolicy Set to Ignore (Fail-Open Bypass)",
        "Set failurePolicy: Fail on security-critical admission webhooks.",
    ),
    "KADM002": MiniRule(
        "KADM002",
        "HIGH",
        "Webhook Does Not Exclude kube-system (Cluster Deadlock Risk)",
        "Add namespaceSelector matchExpressions excluding kube-system via NotIn.",
    ),
    "KADM003": MiniRule(
        "KADM003",
        "CRITICAL",
        "Plaintext HTTP Endpoint in Webhook clientConfig.url",
        "Switch clientConfig.url to https:// with a pinned caBundle.",
    ),
    "KADM004": MiniRule(
        "KADM004",
        "CRITICAL",
        "Missing TLS caBundle Without CA Injection Annotation",
        "Provide clientConfig.caBundle or add cert-manager.io/inject-ca-from annotation.",
    ),
    "KADM005": MiniRule(
        "KADM005",
        "HIGH",
        "Overly Broad Wildcard Scope in Webhook Rules",
        "Replace '*' wildcards with explicit apiGroups, resources, and operations.",
    ),
    "KADM006": MiniRule(
        "KADM006",
        "CRITICAL",
        "Kyverno Policy Not Enforcing (Audit Mode or Missing Action)",
        "Set spec.validationFailureAction: Enforce to block non-compliant workloads.",
    ),
    "KADM007": MiniRule(
        "KADM007",
        "CRITICAL",
        "Kyverno Policy failurePolicy Set to Ignore",
        "Set spec.failurePolicy: Fail so policy evaluation errors fail closed.",
    ),
    "KADM008": MiniRule(
        "KADM008",
        "HIGH",
        "Permissive Kyverno Exclude Bypass or Weakened verifyImages Digest Check",
        "Restrict exclude blocks and enforce verifyDigest: true / mutateDigest: true.",
    ),
}


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or line[i - 1] != "\\"):
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line.rstrip()


def _find_colon(text: str) -> int:
    in_s = in_d = False
    depth = 0
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or text[i - 1] != "\\"):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0 and (i + 1 == len(text) or text[i + 1].isspace()):
                return i
    return -1


def _split_flow(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or text[i - 1] != "\\"):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    rem = "".join(buf).strip()
    if rem:
        parts.append(rem)
    return parts


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if s in ("", "null", "Null", "~"):
        return None
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [] if not inner else [_parse_scalar(p) for p in _split_flow(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: Dict[str, Any] = {}
        for item in _split_flow(inner):
            c = _find_colon(item)
            if c != -1:
                out[str(_parse_scalar(item[:c]))] = _parse_scalar(item[c + 1 :])
        return out
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def parse_yaml_document(text: str) -> Any:
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except Exception:
            pass

    lines = text.splitlines()
    n = len(lines)

    def next_ne(idx: int) -> int:
        while idx < n:
            if _strip_comment(lines[idx].replace("\t", "  ")).strip():
                return idx
            idx += 1
        return n

    def info(idx: int) -> Tuple[int, str]:
        exp = lines[idx].replace("\t", "  ")
        cl = _strip_comment(exp)
        return len(exp) - len(exp.lstrip(" ")), cl.strip()

    def parse_block(idx: int, min_ind: int) -> Tuple[Any, int]:
        idx = next_ne(idx)
        if idx >= n:
            return None, idx
        ind, content = info(idx)
        if ind < min_ind:
            return None, idx
        if content == "-" or content.startswith("- "):
            return parse_list(idx, ind)
        return parse_dict(idx, ind)

    def parse_list(idx: int, list_ind: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while True:
            idx = next_ne(idx)
            if idx >= n:
                break
            ind, content = info(idx)
            if ind != list_ind or not (content == "-" or content.startswith("- ")):
                break
            after = content[1:].strip()
            if after == "":
                val, idx = parse_block(idx + 1, list_ind + 1)
                items.append(val)
                continue
            c = _find_colon(after)
            if c != -1 and not after.startswith(("{", "[", '"', "'")):
                item: Dict[str, Any] = {}
                key = str(_parse_scalar(after[:c]))
                vs = after[c + 1 :].strip()
                item_ind = list_ind + 2
                if vs == "":
                    nxt = next_ne(idx + 1)
                    if nxt < n and info(nxt)[0] >= item_ind:
                        item[key], idx = parse_block(nxt, info(nxt)[0])
                    else:
                        item[key] = None
                        idx += 1
                else:
                    item[key] = _parse_scalar(vs)
                    idx += 1
                while True:
                    idx = next_ne(idx)
                    if idx >= n:
                        break
                    si, sc = info(idx)
                    if si < item_ind or sc == "-" or sc.startswith("- "):
                        break
                    sc_idx = _find_colon(sc)
                    if sc_idx == -1:
                        idx += 1
                        continue
                    sk = str(_parse_scalar(sc[:sc_idx]))
                    sv = sc[sc_idx + 1 :].strip()
                    if sv == "":
                        nxt = next_ne(idx + 1)
                        if nxt < n and (info(nxt)[0] > si or (info(nxt)[0] == si and info(nxt)[1].startswith("- "))):
                            item[sk], idx = parse_block(nxt, info(nxt)[0])
                        else:
                            item[sk] = None
                            idx += 1
                    else:
                        item[sk] = _parse_scalar(sv)
                        idx += 1
                items.append(item)
            else:
                items.append(_parse_scalar(after))
                idx += 1
        return items, idx

    def parse_dict(idx: int, dict_ind: int) -> Tuple[Dict[str, Any], int]:
        mapping: Dict[str, Any] = {}
        while True:
            idx = next_ne(idx)
            if idx >= n:
                break
            ind, content = info(idx)
            if ind < dict_ind or content == "-" or content.startswith("- "):
                break
            if ind > dict_ind:
                idx += 1
                continue
            c = _find_colon(content)
            if c == -1:
                idx += 1
                continue
            key = str(_parse_scalar(content[:c]))
            vs = content[c + 1 :].strip()
            if vs == "":
                nxt = next_ne(idx + 1)
                if nxt < n and (info(nxt)[0] > dict_ind or (info(nxt)[0] == dict_ind and info(nxt)[1].startswith("- "))):
                    mapping[key], idx = parse_block(nxt, info(nxt)[0])
                else:
                    mapping[key] = None
                    idx += 1
            else:
                mapping[key] = _parse_scalar(vs)
                idx += 1
        return mapping, idx

    doc, _ = parse_block(0, 0)
    return doc


def split_yaml_docs(text: str) -> List[Tuple[int, str]]:
    docs: List[Tuple[int, str]] = []
    cur: List[str] = []
    start = 1
    for lineno, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if st == "---" or st.startswith("--- ") or st == "...":
            if any(x.strip() and not x.strip().startswith("#") for x in cur):
                docs.append((start, "\n".join(cur)))
            cur = []
            start = lineno + 1
        else:
            if not cur and st and not st.startswith("#"):
                start = lineno
            cur.append(line)
    if any(x.strip() and not x.strip().startswith("#") for x in cur):
        docs.append((start, "\n".join(cur)))
    return docs


def load_manifests(paths: List[str]) -> Tuple[int, List[Tuple[str, int, Dict[str, Any]]]]:
    files: List[str] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(str(p))
        elif p.is_dir():
            for root, dirs, fnames in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                for fn in sorted(fnames):
                    fp = Path(root) / fn
                    if fp.suffix.lower() in SUPPORTED_EXTENSIONS:
                        files.append(str(fp))

    docs: List[Tuple[str, int, Dict[str, Any]]] = []
    for fp in files:
        raw = Path(fp).read_text(encoding="utf-8", errors="replace")
        if fp.lower().endswith(".json"):
            obj = json.loads(raw)
            if isinstance(obj, dict):
                docs.append((fp, 1, obj))
        else:
            for sline, dtxt in split_yaml_docs(raw):
                parsed = parse_yaml_document(dtxt)
                if isinstance(parsed, dict):
                    docs.append((fp, sline, parsed))
    return len(files), docs


def _excludes_kube_system(selector: Any) -> bool:
    if not isinstance(selector, dict):
        return False
    if isinstance(selector.get("matchLabels"), dict) and selector["matchLabels"]:
        return True
    for expr in selector.get("matchExpressions") or []:
        if not isinstance(expr, dict):
            continue
        if expr.get("key") in ("kubernetes.io/metadata.name", "name") and expr.get("operator") == "NotIn":
            vals = [str(v) for v in (expr.get("values") or [])]
            if "kube-system" in vals:
                return True
    return False


def scan_documents(docs: List[Tuple[str, int, Dict[str, Any]]]) -> List[MiniFinding]:
    findings: List[MiniFinding] = []

    def add(rid: str, fp: str, kind: str, name: str, line: int, msg: str) -> None:
        r = RULES[rid]
        findings.append(MiniFinding(r.rule_id, r.severity, r.title, fp, kind, name, line, msg, r.remediation))

    for fp, line, data in docs:
        kind = str(data.get("kind", "Unknown"))
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        name = str(meta.get("name", "unnamed"))
        annos = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}

        if kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            has_ca_anno = any(k in annos for k in CA_INJECT_ANNOS)
            for wh in data.get("webhooks") or []:
                if not isinstance(wh, dict):
                    continue
                wn = str(wh.get("name", "webhook"))
                if str(wh.get("failurePolicy", "Fail")).lower() == "ignore":
                    add("KADM001", fp, kind, name, line, f"Webhook '{wn}' sets failurePolicy: Ignore.")
                if not _excludes_kube_system(wh.get("namespaceSelector")):
                    add("KADM002", fp, kind, name, line, f"Webhook '{wn}' does not exclude kube-system.")
                cc = wh.get("clientConfig") if isinstance(wh.get("clientConfig"), dict) else {}
                url = str(cc.get("url", "") or "")
                if url.lower().startswith("http://"):
                    add("KADM003", fp, kind, name, line, f"Webhook '{wn}' uses cleartext HTTP URL '{url}'.")
                if not str(cc.get("caBundle", "") or "").strip() and not has_ca_anno:
                    add("KADM004", fp, kind, name, line, f"Webhook '{wn}' lacks caBundle and CA injection annotation.")
                for r in wh.get("rules") or []:
                    if isinstance(r, dict):
                        if "*" in (r.get("apiGroups") or []) or "*" in (r.get("resources") or []) or "*" in (r.get("operations") or []):
                            add("KADM005", fp, kind, name, line, f"Webhook '{wn}' contains wildcard rule matcher '*'.")
                            break

        elif kind in ("ClusterPolicy", "Policy"):
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            rules = spec.get("rules") if isinstance(spec.get("rules"), list) else []
            has_validate = any(isinstance(r, dict) and "validate" in r for r in rules)
            vfa = str(spec.get("validationFailureAction", "") or "")
            if has_validate and vfa.lower() != "enforce":
                add("KADM006", fp, kind, name, line, f"Kyverno {kind} '{name}' uses validationFailureAction='{vfa or 'missing'}'.")
            if str(spec.get("failurePolicy", "Fail")).lower() == "ignore":
                add("KADM007", fp, kind, name, line, f"Kyverno {kind} '{name}' sets spec.failurePolicy: Ignore.")
            for r in rules:
                if not isinstance(r, dict):
                    continue
                rn = str(r.get("name", "rule"))
                excl = r.get("exclude")
                if isinstance(excl, dict):
                    es = str(excl)
                    if "system:authenticated" in es or "'*'" in es or '"*"' in es or "'prod'" in es or "'production'" in es:
                        add("KADM008", fp, kind, name, line, f"Kyverno rule '{rn}' defines overly permissive exclude bypass.")
                for vi in r.get("verifyImages") or []:
                    if isinstance(vi, dict) and (vi.get("verifyDigest") is False or vi.get("mutateDigest") is False):
                        add("KADM008", fp, kind, name, line, f"Kyverno rule '{rn}' weakens verifyImages digest enforcement.")

    findings.sort(key=lambda x: (x.file_path, x.line, x.rule_id, x.resource_name))
    return findings


def compute_score(findings: List[MiniFinding]) -> Tuple[int, str]:
    deduction = sum(PENALTY.get(f.severity, 5) for f in findings)
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 45 else "F"
    return score, grade


def render_output(files_scanned: int, docs_scanned: int, findings: List[MiniFinding], fmt: str) -> str:
    score, grade = compute_score(findings)
    if fmt == "json":
        return json.dumps(
            {
                "tool": "K8sAdmission Mini",
                "sku": __sku__,
                "version": __version__,
                "files_scanned": files_scanned,
                "documents_scanned": docs_scanned,
                "score": score,
                "grade": grade,
                "total_findings": len(findings),
                "findings": [f.to_dict() for f in findings],
                "upgrade_pro": "K8sAdmissionGuard Pro (LS-82, $89) — 28 rules (KAD001-KAD028), OPA Gatekeeper Rego, CEL & SARIF 2.1.0 at https://laabe-studio.pages.dev/",
            },
            indent=2,
        ) + "\n"
    if fmt in ("md", "markdown"):
        lines = [
            f"# K8sAdmission Mini (`{__sku__}`) Scan Report",
            "",
            f"- **Score**: `{score}/100` (Grade **{grade}**) | **Files**: `{files_scanned}` | **Findings**: `{len(findings)}`",
            "",
        ]
        if not findings:
            lines.append("> **PASS**: Zero core admission bypasses found.")
        else:
            lines.extend(["| Severity | Rule | Resource | Issue |", "| :--- | :--- | :--- | :--- |"])
            for f in findings:
                lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.resource_kind}/{f.resource_name}` | {f.message} |")
        lines.extend([
            "",
            "> Need all **28 rules (`KAD001`–`KAD028`)**, OPA Gatekeeper Rego auditing, CEL `ValidatingAdmissionPolicy`, `--policy`, HTML & **SARIF 2.1.0**? Upgrade to **K8sAdmissionGuard Pro (`LS-82`, `$89`)** or the **50-Seat 600-SKU Enterprise Vault (`LS-72`, `$499`)** at https://laabe-studio.pages.dev/",
        ])
        return "\n".join(lines) + "\n"

    lines = [
        f"K8sAdmission Mini ({__sku__}) v{__version__} — Free K8s Webhook & Kyverno Bypass Scanner",
        f"Files: {files_scanned} | Manifests: {docs_scanned} | Score: {score}/100 (Grade {grade}) | Findings: {len(findings)}",
        "-" * 74,
    ]
    if not findings:
        lines.append("PASS: No core Webhook or Kyverno bypass issues found.")
    else:
        for f in findings:
            lines.append(f"[{f.severity}] {f.rule_id} | {f.resource_kind}/{f.resource_name} ({f.file_path}:{f.line})")
            lines.append(f"  Issue: {f.message}")
            lines.append(f"  Fix:   {f.remediation}")
    lines.append("-" * 74)
    lines.append("Pro Upgrade: LS-82 K8sAdmissionGuard Pro ($89, 28 rules + OPA/CEL + SARIF 2.1.0)")
    lines.append("Enterprise : LS-72 Complete 600-SKU Master Vault ($499, 50 seats) -> https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="k8s_admission_mini.py",
        description="K8sAdmission Mini (Product43) — Free Zero-Dependency K8s Webhook & Kyverno Bypass Scanner",
    )
    parser.add_argument("paths", nargs="*", help="YAML/JSON manifest files or directories to scan.")
    parser.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules (KADM001-KADM008).")
    parser.add_argument("--version", action="version", version=f"K8sAdmission Mini ({__sku__}) v{__version__}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid, r in RULES.items():
            print(f"{rid} [{r.severity:<8}] — {r.title}")
        return 0

    if not args.paths:
        parser.error("provide at least one YAML/JSON file or directory path (or --list-rules)")

    fcount, docs = load_manifests(args.paths)
    findings = scan_documents(docs)
    sys.stdout.write(render_output(fcount, len(docs), findings, args.format))

    if args.fail_on:
        thresh = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= thresh for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
