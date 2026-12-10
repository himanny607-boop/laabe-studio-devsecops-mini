#!/usr/bin/env python3
"""ServiceMeshMTLS Mini — Free Zero-Dependency Istio, Linkerd & Cilium mTLS/AuthZ Scanner (MIT).

8 Core Rules (SMTM001-SMTM008) for offline Kubernetes Service Mesh security auditing.
Upgrade to ServiceMeshMTLSGuard Pro (LS-91, $89) for all 28 rules, --policy overrides,
Executive HTML & SARIF 2.1.0, or the 700-SKU 100-Seat Enterprise Suite (LS-87, $599):
https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
__sku__ = "Product46"
__license__ = "MIT"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}[self]

    @property
    def penalty(self) -> int:
        return {Severity.CRITICAL: 20, Severity.HIGH: 12, Severity.MEDIUM: 6, Severity.LOW: 2}[self]


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    engine: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    engine: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "engine": self.engine,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


RULES: Dict[str, RuleMeta] = {
    "SMTM001": RuleMeta(
        "SMTM001",
        "Istio PeerAuthentication Disables mTLS",
        Severity.CRITICAL,
        "Istio",
        "Set spec.mtls.mode to STRICT.",
    ),
    "SMTM002": RuleMeta(
        "SMTM002",
        "Istio PeerAuthentication Uses PERMISSIVE Downgrade",
        Severity.HIGH,
        "Istio",
        "Migrate workloads to sidecar injection and enforce spec.mtls.mode: STRICT.",
    ),
    "SMTM003": RuleMeta(
        "SMTM003",
        "Istio DestinationRule Disables TLS or Skips Cert Verification",
        Severity.CRITICAL,
        "Istio",
        "Use trafficPolicy.tls.mode: ISTIO_MUTUAL and remove insecureSkipVerify: true.",
    ),
    "SMTM004": RuleMeta(
        "SMTM004",
        "Istio AuthorizationPolicy Permits Unauthenticated or Wildcard ALLOW",
        Severity.CRITICAL,
        "Istio",
        "Bind every ALLOW rule to explicit SPIFFE principals (cluster.local/ns/<ns>/sa/<sa>).",
    ),
    "SMTM005": RuleMeta(
        "SMTM005",
        "Istio AuthorizationPolicy Uses Wildcard Methods or Paths",
        Severity.HIGH,
        "Istio",
        "Replace wildcard methods ('*') and paths ('*', '/*') with explicit API routes.",
    ),
    "SMTM006": RuleMeta(
        "SMTM006",
        "Linkerd Policy Allows Unauthenticated Access or Wildcard MeshTLS",
        Severity.CRITICAL,
        "Linkerd",
        "Set accessPolicy: deny and restrict ServerAuthorization/MeshTLS to explicit identities.",
    ),
    "SMTM007": RuleMeta(
        "SMTM007",
        "CiliumNetworkPolicy Exposes Unrestricted World/All Ingress or Egress",
        Severity.CRITICAL,
        "Cilium",
        "Replace fromEntities/toEntities world/all with explicit fromEndpoints or toFQDNs.",
    ),
    "SMTM008": RuleMeta(
        "SMTM008",
        "CiliumNetworkPolicy Permits Broad 0.0.0.0/0 or ::/0 CIDR",
        Severity.HIGH,
        "Cilium",
        "Restrict CIDRs to minimal private ranges or identity-based endpoints.",
    ),
}

SUPPORTED_EXTENSIONS = {".yaml", ".yml", ".json"}


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or line[i - 1] != "\\"):
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
    return line.rstrip()


def _split_top(text: str) -> List[str]:
    parts, buf = [], []
    sq = cur = 0
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or text[i - 1] != "\\"):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch == "[":
                sq += 1
            elif ch == "]":
                sq = max(0, sq - 1)
            elif ch == "{":
                cur += 1
            elif ch == "}":
                cur = max(0, cur - 1)
            elif ch == "," and sq == 0 and cur == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    t = "".join(buf).strip()
    if t:
        parts.append(t)
    return parts


def _find_colon(text: str) -> int:
    in_s = in_d = False
    sq = cur = 0
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or text[i - 1] != "\\"):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch == "[":
                sq += 1
            elif ch == "]":
                sq = max(0, sq - 1)
            elif ch == "{":
                cur += 1
            elif ch == "}":
                cur = max(0, cur - 1)
            elif ch == ":" and sq == 0 and cur == 0:
                if i + 1 == len(text) or text[i + 1].isspace():
                    return i
    return -1


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (s.startswith("'") and s.endswith("'") and len(s) >= 2):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [_parse_scalar(x) for x in _split_top(inner)] if inner else []
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: Dict[str, Any] = {}
        for item in _split_top(inner):
            c = _find_colon(item)
            if c == -1:
                c = item.find(":")
            if c != -1:
                out[str(_parse_scalar(item[:c]))] = _parse_scalar(item[c + 1 :])
        return out
    low = s.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", "none"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def _parse_yaml_block(lines: List[Tuple[int, int, str]], idx: int, base_indent: int) -> Tuple[Any, int]:
    if idx >= len(lines):
        return {}, idx
    _, first_indent, first_content = lines[idx]
    if first_indent < base_indent:
        return {}, idx
    if first_content == "-" or first_content.startswith("- "):
        res_list: List[Any] = []
        list_indent = first_indent
        while idx < len(lines):
            _, ind, content = lines[idx]
            if ind != list_indent or not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip() if content.startswith("- ") else ""
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][1] > list_indent:
                    v, idx = _parse_yaml_block(lines, idx, lines[idx][1])
                    res_list.append(v)
                else:
                    res_list.append({})
                continue
            colon = _find_colon(rest)
            if colon != -1:
                k = str(_parse_scalar(rest[:colon]))
                vs = rest[colon + 1 :].strip()
                item_d: Dict[str, Any] = {}
                inline_ind = list_indent + 2
                if vs:
                    item_d[k] = _parse_scalar(vs)
                elif idx < len(lines) and (
                    lines[idx][1] > inline_ind or (lines[idx][1] == inline_ind and lines[idx][2].startswith("-"))
                ):
                    item_d[k], idx = _parse_yaml_block(lines, idx, lines[idx][1])
                else:
                    item_d[k] = {}
                while idx < len(lines) and lines[idx][1] == inline_ind and not lines[idx][2].startswith("-"):
                    sc = _find_colon(lines[idx][2])
                    if sc == -1:
                        idx += 1
                        continue
                    sk = str(_parse_scalar(lines[idx][2][:sc]))
                    svs = lines[idx][2][sc + 1 :].strip()
                    sub_ind = lines[idx][1]
                    idx += 1
                    if svs:
                        item_d[sk] = _parse_scalar(svs)
                    elif idx < len(lines) and (
                        lines[idx][1] > sub_ind or (lines[idx][1] == sub_ind and lines[idx][2].startswith("-"))
                    ):
                        item_d[sk], idx = _parse_yaml_block(lines, idx, lines[idx][1])
                    else:
                        item_d[sk] = {}
                res_list.append(item_d)
            else:
                res_list.append(_parse_scalar(rest))
        return res_list, idx

    res_dict: Dict[str, Any] = {}
    map_indent = first_indent
    while idx < len(lines):
        _, ind, content = lines[idx]
        if ind < map_indent or (ind == map_indent and (content == "-" or content.startswith("- "))):
            break
        if ind > map_indent:
            idx += 1
            continue
        colon = _find_colon(content)
        if colon == -1:
            idx += 1
            continue
        k = str(_parse_scalar(content[:colon]))
        vs = content[colon + 1 :].strip()
        idx += 1
        if vs:
            res_dict[k] = _parse_scalar(vs)
        elif idx < len(lines) and (
            lines[idx][1] > map_indent or (lines[idx][1] == map_indent and (lines[idx][2] == "-" or lines[idx][2].startswith("- ")))
        ):
            res_dict[k], idx = _parse_yaml_block(lines, idx, lines[idx][1])
        else:
            res_dict[k] = {}
    return res_dict, idx


def parse_yaml_documents(text: str) -> List[Tuple[int, Dict[str, Any]]]:
    docs: List[Tuple[int, Dict[str, Any]]] = []
    chunks: List[Tuple[int, List[str]]] = []
    cur: List[str] = []
    cur_start = 1
    for lineno, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if st == "---" or st.startswith("--- ") or st == "...":
            if any(_strip_comment(l).strip() for l in cur):
                chunks.append((cur_start, cur))
            cur = []
            cur_start = lineno + 1
        else:
            cur.append(line)
    if any(_strip_comment(l).strip() for l in cur):
        chunks.append((cur_start, cur))

    for start_line, raw_lines in chunks:
        pre: List[Tuple[int, int, str]] = []
        for offset, rline in enumerate(raw_lines):
            c = _strip_comment(rline)
            if not c.strip():
                continue
            pre.append((start_line + offset, len(c) - len(c.lstrip(" ")), c.strip()))
        if not pre:
            continue
        parsed, _ = _parse_yaml_block(pre, 0, pre[0][1])
        if isinstance(parsed, dict):
            docs.append((start_line, parsed))
    return docs


def parse_file(path: str | Path) -> List[Tuple[int, Dict[str, Any]]]:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix.lower() == ".json":
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            return []
        if isinstance(loaded, dict):
            return [(1, loaded)]
        if isinstance(loaded, list):
            return [(1, item) for item in loaded if isinstance(item, dict)]
        return []
    return parse_yaml_documents(text)


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else []


def _emit(findings: List[Finding], rule_id: str, fp: str, line: int, res: str, msg: str) -> None:
    meta = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=meta.rule_id,
            title=meta.title,
            severity=meta.severity,
            engine=meta.engine,
            file_path=fp,
            line=max(1, line),
            resource=res,
            message=msg,
            remediation=meta.remediation,
        )
    )


def audit_document(doc: Dict[str, Any], file_path: str = "<memory>", start_line: int = 1) -> List[Finding]:
    findings: List[Finding] = []
    kind = str(doc.get("kind", ""))
    api = str(doc.get("apiVersion", "")).lower()
    meta = _as_dict(doc.get("metadata"))
    name = str(meta.get("name", "unnamed"))
    ns = str(meta.get("namespace", "default"))
    res = f"{kind}/{ns}/{name}"
    spec = _as_dict(doc.get("spec"))

    if kind == "PeerAuthentication":
        mode = str(_as_dict(spec.get("mtls")).get("mode", "")).upper()
        if mode == "DISABLE":
            _emit(findings, "SMTM001", file_path, start_line, res, "PeerAuthentication sets mtls.mode=DISABLE.")
        elif mode == "PERMISSIVE":
            _emit(findings, "SMTM002", file_path, start_line, res, "PeerAuthentication uses PERMISSIVE mTLS downgrade.")
        for port, pcfg in _as_dict(spec.get("portLevelMtls")).items():
            pmode = str(_as_dict(pcfg).get("mode", "")).upper()
            if pmode == "DISABLE":
                _emit(findings, "SMTM001", file_path, start_line, res, f"portLevelMtls port {port} sets DISABLE.")
            elif pmode == "PERMISSIVE":
                _emit(findings, "SMTM002", file_path, start_line, res, f"portLevelMtls port {port} sets PERMISSIVE.")

    elif kind == "DestinationRule":
        tls = _as_dict(_as_dict(spec.get("trafficPolicy")).get("tls"))
        mode = str(tls.get("mode", "")).upper()
        if mode == "DISABLE" or tls.get("insecureSkipVerify") is True:
            _emit(findings, "SMTM003", file_path, start_line, res, f"DestinationRule disables TLS (mode={mode}) or sets insecureSkipVerify=true.")

    elif kind == "AuthorizationPolicy" and "linkerd" not in api:
        action = str(spec.get("action", "ALLOW")).upper()
        rules = _as_list(spec.get("rules"))
        if action == "ALLOW" and rules:
            for idx, r in enumerate(rules):
                if not isinstance(r, dict):
                    continue
                flist = _as_list(r.get("from"))
                if not flist:
                    _emit(findings, "SMTM004", file_path, start_line, res, f"ALLOW rule[{idx}] omits 'from' clause (unauthenticated access).")
                else:
                    for fi in flist:
                        src = _as_dict(_as_dict(fi).get("source"))
                        principals = [str(p) for p in _as_list(src.get("principals"))]
                        if not src or any(p == "*" or p.endswith("/*") for p in principals):
                            _emit(findings, "SMTM004", file_path, start_line, res, f"ALLOW rule[{idx}] uses wildcard/empty principal source.")
                for ti in _as_list(r.get("to")):
                    op = _as_dict(_as_dict(ti).get("operation"))
                    methods = [str(m) for m in _as_list(op.get("methods"))]
                    paths = [str(p) for p in _as_list(op.get("paths"))]
                    if "*" in methods or any(p in ("*", "/*") for p in paths):
                        _emit(findings, "SMTM005", file_path, start_line, res, f"ALLOW rule[{idx}] uses wildcard methods/paths.")

    elif kind == "Server" and "linkerd" in api:
        if str(spec.get("accessPolicy", "")).lower() in ("all-unauthenticated", "cluster-unauthenticated"):
            _emit(findings, "SMTM006", file_path, start_line, res, f"Linkerd Server uses accessPolicy={spec.get('accessPolicy')}.")

    elif kind == "ServerAuthorization":
        client = _as_dict(spec.get("client"))
        mtls = _as_dict(client.get("meshTLS"))
        ids = [str(x) for x in _as_list(mtls.get("identities"))]
        if client.get("unauthenticated") is True or "*" in ids or mtls.get("unauthenticatedTLS") is True:
            _emit(findings, "SMTM006", file_path, start_line, res, "Linkerd ServerAuthorization allows unauthenticated or wildcard meshTLS.")

    elif kind == "MeshTLSAuthentication" and "linkerd" in api:
        ids = [str(x) for x in _as_list(spec.get("identities"))]
        if "*" in ids or (not ids and not _as_list(spec.get("identityRefs"))):
            _emit(findings, "SMTM006", file_path, start_line, res, "Linkerd MeshTLSAuthentication uses wildcard or empty identities.")

    elif kind in ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"):
        for r in _as_list(spec.get("ingress")):
            if not isinstance(r, dict):
                continue
            fe = [str(x).lower() for x in _as_list(r.get("fromEntities"))]
            if "world" in fe or "all" in fe:
                _emit(findings, "SMTM007", file_path, start_line, res, f"Cilium ingress allows fromEntities={fe}.")
            for c in [str(x) for x in _as_list(r.get("fromCIDR"))]:
                if c in ("0.0.0.0/0", "::/0"):
                    _emit(findings, "SMTM008", file_path, start_line, res, f"Cilium ingress allows broad CIDR {c}.")
        for r in _as_list(spec.get("egress")):
            if not isinstance(r, dict):
                continue
            te = [str(x).lower() for x in _as_list(r.get("toEntities"))]
            if ("world" in te or "all" in te) and not r.get("toFQDNs"):
                _emit(findings, "SMTM007", file_path, start_line, res, f"Cilium egress allows toEntities={te}.")
            for c in [str(x) for x in _as_list(r.get("toCIDR"))]:
                if c in ("0.0.0.0/0", "::/0"):
                    _emit(findings, "SMTM008", file_path, start_line, res, f"Cilium egress allows broad CIDR {c}.")

    return findings


def discover_files(targets: List[str | Path]) -> List[str]:
    files: List[str] = []
    seen = set()
    for t in targets:
        p = Path(t)
        if p.is_file():
            s = str(p)
            if s not in seen:
                seen.add(s)
                files.append(s)
        elif p.is_dir():
            for root, dirs, fns in os.walk(p):
                dirs.sort()
                dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__"]
                for fn in sorted(fns):
                    if Path(fn).suffix.lower() in SUPPORTED_EXTENSIONS:
                        full = str(Path(root) / fn)
                        if full not in seen:
                            seen.add(full)
                            files.append(full)
    return sorted(files)


def scan_paths(targets: List[str | Path]) -> Dict[str, Any]:
    files = discover_files(targets)
    findings: List[Finding] = []
    docs_count = 0
    for fp in files:
        for start_line, doc in parse_file(fp):
            docs_count += 1
            findings.extend(audit_document(doc, file_path=fp, start_line=start_line))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line))
    penalty = sum(f.severity.penalty for f in findings)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 and not findings else ("A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F"))))
    return {
        "tool": "ServiceMeshMTLS Mini",
        "version": __version__,
        "sku": __sku__,
        "license": __license__,
        "scanned_files": files,
        "documents_analyzed": docs_count,
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
        "upgrade": {
            "pro": "ServiceMeshMTLSGuard Pro (LS-91, $89) — 28 Rules + --policy + SARIF 2.1.0 + HTML",
            "enterprise": "700-SKU 100-Seat Enterprise DevSecOps Ultimate Suite (LS-87, $599)",
            "url": "https://laabe-studio.pages.dev/",
        },
    }


def render_report(data: Dict[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if fmt in ("md", "markdown"):
        lines = [
            f"# ServiceMeshMTLS Mini Audit Report (v{data['version']}, MIT)",
            "",
            f"- **Score**: `{data['score']}/100` (Grade `{data['grade']}`) | **Findings**: `{data['total_findings']}`",
            "",
        ]
        if not data["findings"]:
            lines.append("> **PASS**: Zero core mTLS/AuthZ violations found.")
        else:
            lines.extend(["| Severity | Rule | Engine | Resource | Detail |", "| :--- | :--- | :--- | :--- | :--- |"])
            for f in data["findings"]:
                lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | {f['engine']} | `{f['resource']}` | {f['message']} |")
        lines.extend(["", "---", f"> Need all 28 rules, `--policy`, HTML & SARIF 2.1.0? Upgrade to **LS-91 ($89)** or **LS-87 ($599, 100 seats)** at https://laabe-studio.pages.dev/"])
        return "\n".join(lines) + "\n"
    if fmt == "text":
        lines = [
            f"ServiceMeshMTLS Mini v{data['version']} (MIT Free Edition — 8 Core Rules)",
            "=" * 70,
            f"Files: {len(data['scanned_files'])} | Manifests: {data['documents_analyzed']} | Score: {data['score']}/100 ({data['grade']}) | Findings: {data['total_findings']}",
            "-" * 70,
        ]
        if not data["findings"]:
            lines.append("PASS: Zero core Istio/Linkerd/Cilium mTLS violations detected.")
        else:
            for f in data["findings"]:
                lines.append(f"[{f['severity']}] {f['rule_id']} ({f['engine']}) {f['title']}")
                lines.append(f"  {f['file_path']}:{f['line']} [{f['resource']}] — {f['message']}")
                lines.append(f"  Fix: {f['remediation']}")
        lines.append("-" * 70)
        lines.append("Upgrade: LS-91 ServiceMeshMTLSGuard Pro ($89, 28 rules + SARIF 2.1.0) | LS-87 100-Seat Suite ($599) -> https://laabe-studio.pages.dev/")
        return "\n".join(lines) + "\n"
    raise ValueError(f"Unsupported format: {fmt}")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="servicemesh_mtls_mini.py",
        description="ServiceMeshMTLS Mini — Free Zero-Dependency Istio/Linkerd/Cilium mTLS & AuthZ Scanner (MIT)",
    )
    p.add_argument("paths", nargs="*", help="YAML/JSON manifest files or directories to scan")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--out", help="Write report to output file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (SMTM001-SMTM008)")
    p.add_argument("--version", action="version", version=f"ServiceMeshMTLS Mini {__version__} ({__sku__})")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULES.keys()):
            r = RULES[rid]
            print(f"{r.rule_id} [{r.severity.value:8s}] ({r.engine:8s}) {r.title}")
        return 0
    if not args.paths:
        p.error("At least one manifest path is required (or use --list-rules).")

    res = scan_paths(args.paths)
    out = render_report(res, args.format)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(Severity(f["severity"]).rank >= threshold for f in res["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
