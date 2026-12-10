#!/usr/bin/env python3
"""KubeGuard Mini — Free Single-File Zero-Dependency Kubernetes YAML Security Scanner.

Product 26 | Free Forever (MIT License) | Python 3.11+ Standard Library Only
Vendor: QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/

Upgrade to KubeGuard Pro (LS-39, $89) for 22 PSS Baseline/Restricted + RBAC rules,
SARIF 2.1.0 GitHub Code Scanning, custom JSON policies, and 0-100 posture grading.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:[0-9]+\.[0-9]*|\.[0-9]+)$")


@dataclass
class MiniFinding:
    rule_id: str
    severity: str  # critical, high, medium
    file_path: str
    line: int
    resource: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
        }


def _strip_comment(line: str) -> str:
    in_s = in_d = esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_d:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_d = False
            continue
        if in_s:
            if ch == "'":
                in_s = False
            continue
        if ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def _split_kv(content: str) -> tuple[str, str | None]:
    in_s = in_d = esc = False
    sq = curly = 0
    for idx, ch in enumerate(content):
        if esc:
            esc = False
            continue
        if in_d:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_d = False
            continue
        if in_s:
            if ch == "'":
                in_s = False
            continue
        if ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch == "[":
            sq += 1
        elif ch == "]":
            sq = max(0, sq - 1)
        elif ch == "{":
            curly += 1
        elif ch == "}":
            curly = max(0, curly - 1)
        elif ch == ":" and sq == 0 and curly == 0:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                return _unquote(content[:idx].strip()), content[idx + 1 :].strip()
    return content, None


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "":
        return None
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return _unquote(val)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(x) for x in inner.split(",") if x.strip()]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in inner.split(","):
            k, v = _split_kv(part.strip())
            if v is not None:
                out[k] = _parse_scalar(v)
        return out
    low = val.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.match(val):
        return int(val)
    if _FLOAT_RE.match(val):
        return float(val)
    return val


class _MiniYAMLParser:
    def __init__(self, lines: list[tuple[int, str]]) -> None:
        self.lines = lines
        self.pos = 0
        self.line_map: dict[str, int] = {}

    def _peek(self) -> tuple[int, int, str] | None:
        while self.pos < len(self.lines):
            lineno, raw = self.lines[self.pos]
            cleaned = _strip_comment(raw)
            if cleaned.strip() == "":
                self.pos += 1
                continue
            lead = len(raw) - len(raw.lstrip(" \t"))
            if "\t" in raw[:lead]:
                raise ValueError(f"Line {lineno}: tabs are not allowed in YAML indentation")
            return lineno, lead, cleaned.strip()
        return None

    def parse(self) -> Any:
        first = self._peek()
        if first is None:
            return None
        return self._parse_block(first[1], "")

    def _parse_block(self, min_indent: int, path: str) -> Any:
        first = self._peek()
        if first is None or first[1] < min_indent:
            return None
        if first[2] == "-" or first[2].startswith("- "):
            return self._parse_seq(first[1], path)
        return self._parse_map(first[1], path)

    def _parse_seq(self, seq_indent: int, path: str) -> list[Any]:
        items: list[Any] = []
        while True:
            cur = self._peek()
            if cur is None or cur[1] != seq_indent or not (cur[2] == "-" or cur[2].startswith("- ")):
                break
            idx = len(items)
            ipath = f"{path}.{idx}" if path else str(idx)
            self.line_map[ipath] = cur[0]
            self.pos += 1
            after = cur[2][1:].strip()
            if after == "":
                nxt = self._peek()
                items.append(self._parse_block(nxt[1], ipath) if (nxt and nxt[1] > seq_indent) else None)
                continue
            k, v = _split_kv(after)
            if v is not None:
                item_indent = seq_indent + 2
                kpath = f"{ipath}.{k}"
                self.line_map[kpath] = cur[0]
                obj: dict[str, Any] = {k: self._resolve_val(v, item_indent, kpath)}
                nxt = self._peek()
                if nxt is not None and nxt[1] == item_indent and not (nxt[2] == "-" or nxt[2].startswith("- ")):
                    obj.update(self._parse_map(item_indent, ipath))
                items.append(obj)
            else:
                items.append(_parse_scalar(after))
        return items

    def _parse_map(self, map_indent: int, path: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while True:
            cur = self._peek()
            if cur is None or cur[1] != map_indent or (cur[2] == "-" or cur[2].startswith("- ")):
                break
            k, v = _split_kv(cur[2])
            if v is None:
                raise ValueError(f"Line {cur[0]}: expected mapping entry, got {cur[2]!r}")
            self.pos += 1
            kpath = f"{path}.{k}" if path else k
            self.line_map[kpath] = cur[0]
            out[k] = self._resolve_val(v, map_indent, kpath)
        return out

    def _resolve_val(self, raw_val: str, parent_indent: int, kpath: str) -> Any:
        if raw_val == "":
            nxt = self._peek()
            if nxt is None:
                return None
            if nxt[1] > parent_indent:
                return self._parse_block(nxt[1], kpath)
            if nxt[1] == parent_indent and (nxt[2] == "-" or nxt[2].startswith("- ")):
                return self._parse_seq(nxt[1], kpath)
            return None
        return _parse_scalar(raw_val)


def parse_multi_yaml(text: str) -> list[tuple[int, dict[str, Any], dict[str, int]]]:
    """Parse a multi-document Kubernetes YAML string into `(start_line, doc, line_map)` tuples."""
    chunks: list[tuple[int, list[tuple[int, str]]]] = []
    cur: list[tuple[int, str]] = []
    start = 1
    for lineno, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if s == "---" or s.startswith("--- ") or s == "...":
            if cur:
                chunks.append((start, cur))
                cur = []
            start = lineno + 1
            continue
        if not cur and s and not s.startswith("#"):
            start = lineno
        cur.append((lineno, raw))
    if cur:
        chunks.append((start, cur))

    docs: list[tuple[int, dict[str, Any], dict[str, int]]] = []
    for st, lines in chunks:
        if not any(_strip_comment(r).strip() for _, r in lines):
            continue
        p = _MiniYAMLParser(lines)
        parsed = p.parse()
        if isinstance(parsed, dict):
            docs.append((st, parsed, p.line_map))
    return docs


def _line_for(line_map: dict[str, int], fallback: int, *paths: str) -> int:
    for p in paths:
        if p in line_map:
            return line_map[p]
        parts = p.split(".")
        while len(parts) > 1:
            parts.pop()
            pref = ".".join(parts)
            if pref in line_map:
                return line_map[pref]
    return fallback


def _extract_pod_spec(doc: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    kind = str(doc.get("kind") or "")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None, ""
    if kind == "Pod":
        return spec, "spec"
    if kind == "CronJob":
        jt = spec.get("jobTemplate")
        if isinstance(jt, dict) and isinstance(jt.get("spec"), dict):
            tpl = jt["spec"].get("template")
            if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
                return tpl["spec"], "spec.jobTemplate.spec.template.spec"
        return None, ""
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        return tpl["spec"], "spec.template.spec"
    return None, ""


def _is_mutable_image(image: str) -> bool:
    img = image.strip()
    if not img:
        return True
    if "@sha256:" in img:
        return False
    tail = img.rsplit("/", 1)[-1]
    if ":" not in tail:
        return True
    tag = tail.rsplit(":", 1)[1].strip().lower()
    return tag in ("", "latest")


def scan_yaml_text(text: str, file_path: str = "<stdin>") -> dict[str, Any]:
    """Audit Kubernetes YAML text and return a structured result dictionary."""
    docs = parse_multi_yaml(text)
    findings: list[MiniFinding] = []

    for start_line, doc, lmap in docs:
        kind = str(doc.get("kind") or "Unknown")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(meta.get("name") or "<unnamed>")
        ns = str(meta.get("namespace") or "default")
        resource = f"{kind}/{ns}/{name}"

        if kind in WORKLOAD_KINDS:
            pod_spec, prefix = _extract_pod_spec(doc)
            if pod_spec:
                for flag in ("hostNetwork", "hostPID", "hostIPC"):
                    if pod_spec.get(flag) is True:
                        findings.append(
                            MiniFinding(
                                "KGM002",
                                "critical",
                                file_path,
                                _line_for(lmap, start_line, f"{prefix}.{flag}", prefix),
                                resource,
                                f"Pod enables {flag}: true.",
                            )
                        )
                vols = pod_spec.get("volumes")
                if isinstance(vols, list):
                    for idx, vol in enumerate(vols):
                        if isinstance(vol, dict) and vol.get("hostPath") is not None:
                            findings.append(
                                MiniFinding(
                                    "KGM003",
                                    "high",
                                    file_path,
                                    _line_for(lmap, start_line, f"{prefix}.volumes.{idx}.hostPath", f"{prefix}.volumes.{idx}"),
                                    resource,
                                    f"Volume '{vol.get('name', idx)}' mounts a node hostPath.",
                                )
                            )
                pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
                for group in ("containers", "initContainers"):
                    clist = pod_spec.get(group)
                    if not isinstance(clist, list):
                        continue
                    for idx, c in enumerate(clist):
                        if not isinstance(c, dict):
                            continue
                        cname = str(c.get("name") or f"{group}[{idx}]")
                        cp = f"{prefix}.{group}.{idx}"
                        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
                        if sc.get("privileged") is True:
                            findings.append(
                                MiniFinding(
                                    "KGM001",
                                    "critical",
                                    file_path,
                                    _line_for(lmap, start_line, f"{cp}.securityContext.privileged", cp),
                                    resource,
                                    f"Container '{cname}' runs with privileged: true.",
                                )
                            )
                        uid = sc.get("runAsUser") if sc.get("runAsUser") is not None else pod_sc.get("runAsUser")
                        non_root = sc.get("runAsNonRoot") if sc.get("runAsNonRoot") is not None else pod_sc.get("runAsNonRoot")
                        if uid == 0 or non_root is not True:
                            findings.append(
                                MiniFinding(
                                    "KGM004",
                                    "high",
                                    file_path,
                                    _line_for(lmap, start_line, f"{cp}.securityContext.runAsUser", f"{cp}.securityContext", cp),
                                    resource,
                                    f"Container '{cname}' runs as root (UID 0) or misses runAsNonRoot: true.",
                                )
                            )
                        img = str(c.get("image") or "")
                        if _is_mutable_image(img):
                            findings.append(
                                MiniFinding(
                                    "KGM005",
                                    "medium",
                                    file_path,
                                    _line_for(lmap, start_line, f"{cp}.image", cp),
                                    resource,
                                    f"Container '{cname}' uses mutable/untagged image '{img or '<missing>'}'.",
                                )
                            )
                        res = c.get("resources") if isinstance(c.get("resources"), dict) else {}
                        lim = res.get("limits") if isinstance(res.get("limits"), dict) else {}
                        req = res.get("requests") if isinstance(res.get("requests"), dict) else {}
                        if not (lim.get("cpu") and lim.get("memory") and req.get("cpu") and req.get("memory")):
                            findings.append(
                                MiniFinding(
                                    "KGM006",
                                    "medium",
                                    file_path,
                                    _line_for(lmap, start_line, f"{cp}.resources", cp),
                                    resource,
                                    f"Container '{cname}' is missing CPU/memory requests or limits.",
                                )
                            )

        if kind in ("ClusterRole", "Role"):
            rules = doc.get("rules")
            if isinstance(rules, list):
                for ridx, rule in enumerate(rules):
                    if not isinstance(rule, dict):
                        continue
                    for field in ("verbs", "resources", "apiGroups"):
                        vals = rule.get(field)
                        if isinstance(vals, list) and "*" in [str(x) for x in vals]:
                            findings.append(
                                MiniFinding(
                                    "KGM007",
                                    "critical",
                                    file_path,
                                    _line_for(lmap, start_line, f"rules.{ridx}.{field}", f"rules.{ridx}"),
                                    resource,
                                    f"{kind} '{name}' grants wildcard '*' in {field}.",
                                )
                            )
                            break

        if kind in ("ClusterRoleBinding", "RoleBinding"):
            ref = doc.get("roleRef") if isinstance(doc.get("roleRef"), dict) else {}
            if str(ref.get("name") or "") == "cluster-admin":
                findings.append(
                    MiniFinding(
                        "KGM008",
                        "critical",
                        file_path,
                        _line_for(lmap, start_line, "roleRef.name", "roleRef"),
                        resource,
                        f"{kind} '{name}' binds superuser role 'cluster-admin'.",
                    )
                )

    counts = {"critical": 0, "high": 0, "medium": 0}
    penalty = 0
    weights = {"critical": 20, "high": 12, "medium": 6}
    for f in findings:
        counts[f.severity] += 1
        penalty += weights[f.severity]
    score = max(0, 100 - penalty)

    return {
        "tool": "KubeGuard Mini",
        "version": __version__,
        "file_path": file_path,
        "documents_parsed": len(docs),
        "total_findings": len(findings),
        "score": score,
        "severity_counts": counts,
        "passed": len(findings) == 0,
        "findings": [f.to_dict() for f in findings],
    }


def scan_paths(targets: list[str]) -> dict[str, Any]:
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {p}")
        if p.is_file():
            files.append(p)
        else:
            for item in sorted(p.rglob("*")):
                if item.is_file() and item.suffix.lower() in (".yaml", ".yml"):
                    files.append(item)

    all_findings: list[dict[str, Any]] = []
    total_docs = 0
    counts = {"critical": 0, "high": 0, "medium": 0}
    weights = {"critical": 20, "high": 12, "medium": 6}
    penalty = 0

    for f in files:
        res = scan_yaml_text(f.read_text(encoding="utf-8"), file_path=f.as_posix())
        total_docs += res["documents_parsed"]
        for item in res["findings"]:
            all_findings.append(item)
            counts[item["severity"]] += 1
            penalty += weights[item["severity"]]

    return {
        "tool": "KubeGuard Mini",
        "version": __version__,
        "scanned_files": [f.as_posix() for f in files],
        "documents_parsed": total_docs,
        "total_findings": len(all_findings),
        "score": max(0, 100 - penalty),
        "severity_counts": counts,
        "passed": len(all_findings) == 0,
        "findings": all_findings,
    }


def render_output(report: dict[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        status = "PASS" if report["passed"] else "FAIL"
        lines = [
            f"# KubeGuard Mini Audit — {status}",
            "",
            f"- **Documents Parsed:** {report['documents_parsed']}",
            f"- **Score:** {report['score']} / 100",
            f"- **Findings:** {report['total_findings']} (Critical: {report['severity_counts']['critical']}, High: {report['severity_counts']['high']}, Medium: {report['severity_counts']['medium']})",
            "",
        ]
        if report["findings"]:
            lines.extend(["| Severity | Rule | Location | Resource | Message |", "| --- | --- | --- | --- | --- |"])
            for f in report["findings"]:
                lines.append(
                    f"| `{f['severity'].upper()}` | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | `{f['resource']}` | {f['message']} |"
                )
        else:
            lines.append("Zero security issues detected.")
        return "\n".join(lines) + "\n"

    status = "PASS" if report["passed"] else "FAIL"
    lines = [
        "=" * 68,
        f"KubeGuard Mini v{__version__} — Offline K8s YAML Security Scan [{status}]",
        "=" * 68,
        f"Documents : {report['documents_parsed']}  |  Score: {report['score']} / 100",
        f"Findings  : {report['total_findings']} (critical={report['severity_counts']['critical']}, high={report['severity_counts']['high']}, medium={report['severity_counts']['medium']})",
        "-" * 68,
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"[{f['severity'].upper():8s}] {f['rule_id']} ({f['file_path']}:{f['line']}) {f['resource']} — {f['message']}")
    else:
        lines.append("No security issues found.")
    lines.append("-" * 68)
    lines.append("Need 22 PSS/RBAC rules + SARIF 2.1.0 + JSON policies? Upgrade to KubeGuard Pro (LS-39) at https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kubeguard_mini.py",
        description="KubeGuard Mini — Free Zero-Dependency Kubernetes YAML Security Scanner",
    )
    parser.add_argument("targets", nargs="+", help="Kubernetes YAML file(s) or directory")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 when any finding is detected")
    parser.add_argument("--out", type=str, default=None, help="Write report to a file")
    args = parser.parse_args(argv)

    try:
        report = scan_paths(args.targets)
        output = render_output(report, fmt=args.format)
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        if args.strict and not report["passed"]:
            return 1
        return 0
    except Exception as exc:
        sys.stderr.write(f"kubeguard_mini error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
