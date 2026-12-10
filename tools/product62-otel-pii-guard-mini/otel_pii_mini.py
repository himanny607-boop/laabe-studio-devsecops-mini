#!/usr/bin/env python3
"""Product 62 — OtelPIIGuard Mini: Free Zero-Dependency OpenTelemetry Collector PII & Secret Scanner (MIT).

8 Core Rules (OTELM001-OTELM008) | Text / JSON / Markdown / SARIF 2.1.0 | Pure Python 3.11+ Stdlib Only.
Companion Lead Magnet to LS-139 (OpenTelemetry & Observability PII Vault Guard Pro, $99, 28 Rules).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

__version__ = "1.0.0"
SKU = "Product62"
PRODUCT_NAME = "OtelPIIGuard Mini: Free Zero-Dependency OpenTelemetry PII & Secret Scanner"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_WEIGHTS: Dict[str, int] = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL: Dict[str, str] = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    cwe: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "remediation": self.remediation,
        }


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


RULES: List[RuleMeta] = [
    RuleMeta(
        "OTELM001",
        "OTLP Receiver Bound to 0.0.0.0 Without TLS",
        "CRITICAL",
        "CWE-319",
        "Configure tls.cert_file and tls.key_file or bind receiver strictly to 127.0.0.1.",
    ),
    RuleMeta(
        "OTELM002",
        "OTLP Exporter Disables TLS or Certificate Verification",
        "CRITICAL",
        "CWE-295",
        "Set tls.insecure: false and tls.insecure_skip_verify: false; use https:// endpoints.",
    ),
    RuleMeta(
        "OTELM003",
        "Hardcoded Plaintext Secret or Authorization Token in OTel Config",
        "CRITICAL",
        "CWE-798",
        "Replace hardcoded secrets with ${env:OTEL_TOKEN} or secret-manager references.",
    ),
    RuleMeta(
        "OTELM004",
        "Collector Pipeline Missing PII Redaction or Scrubbing Processor",
        "CRITICAL",
        "CWE-359",
        "Attach redaction (allow_all_keys: false), transform, or attributes scrubbing processor to pipelines.",
    ),
    RuleMeta(
        "OTELM005",
        "Plaintext PII or Credential Leaked in Telemetry Span/Log Sample",
        "CRITICAL",
        "CWE-359",
        "Scrub emails, SSNs, payment cards, JWTs, and API tokens before exporting telemetry.",
    ),
    RuleMeta(
        "OTELM006",
        "Debug/Logging Exporter Configured With Detailed Verbosity",
        "HIGH",
        "CWE-532",
        "Remove debug/logging exporters from production or set verbosity: basic.",
    ),
    RuleMeta(
        "OTELM007",
        "Unbounded High-Cardinality Attribute Used as Metric Dimension",
        "HIGH",
        "CWE-400",
        "Remove user_id, session_id, request_id, email, ip_address, or uuid from metric dimensions.",
    ),
    RuleMeta(
        "OTELM008",
        "Collector Pipeline Missing memory_limiter Processor First",
        "HIGH",
        "CWE-789",
        "Place memory_limiter as the first processor in every Collector pipeline to prevent OOM crashes.",
    ),
]

RULE_MAP: Dict[str, RuleMeta] = {r.rule_id: r for r in RULES}

HIGH_CARDINALITY_KEYS: Set[str] = {
    "user_id",
    "userid",
    "user.id",
    "session_id",
    "sessionid",
    "request_id",
    "trace_id",
    "ip_address",
    "client_ip",
    "email",
    "user.email",
    "uuid",
    "url.full",
}

SECRET_KEY_RE = re.compile(r"(authorization|api[_-]?key|x-api-key|token|secret|password)", re.IGNORECASE)
ENV_REF_RE = re.compile(r"\$\{?(env:)?[A-Z0-9_]+\}?")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_RE = re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
TOKEN_VAL_RE = re.compile(
    r"(?:Bearer\s+[A-Za-z0-9._-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|sk[-_](?:live|proj|test)[-_A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,})"
)


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if not s or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (
        s.startswith("'") and s.endswith("'") and len(s) >= 2
    ):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [] if not inner else [_parse_scalar(p) for p in inner.split(",")]
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def _strip_comment(line: str) -> str:
    quote: Optional[str] = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _split_kv(text: str) -> Tuple[str, str]:
    quote: Optional[str] = None
    for idx, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == ":" and (idx + 1 == len(text) or text[idx + 1].isspace()):
            return str(_parse_scalar(text[:idx])).strip(), text[idx + 1 :].strip()
    k, _, v = text.partition(":")
    return str(_parse_scalar(k)).strip(), v.strip()


def _parse_yaml_block(lines: List[Tuple[int, str]], start: int, base_indent: int) -> Tuple[Any, int]:
    if start >= len(lines):
        return {}, start
    if lines[start][1].startswith("- ") or lines[start][1] == "-":
        arr: List[Any] = []
        i = start
        while i < len(lines):
            ind, txt = lines[i]
            if ind < base_indent:
                break
            if ind > base_indent:
                i += 1
                continue
            if not (txt.startswith("- ") or txt == "-"):
                break
            rest = txt[2:].strip() if txt.startswith("- ") else ""
            if re.search(r":(?:\s|$)", rest) and not rest.startswith(("{", "[", '"', "'", "http://", "https://")):
                k, v = _split_kv(rest)
                item: Dict[str, Any] = {}
                i += 1
                item[k] = _parse_scalar(v) if v != "" else {}
                while i < len(lines) and lines[i][0] > ind:
                    sk, sv = _split_kv(lines[i][1])
                    item[sk] = _parse_scalar(sv)
                    i += 1
                arr.append(item)
            else:
                arr.append(_parse_scalar(rest))
                i += 1
        return arr, i

    obj: Dict[str, Any] = {}
    i = start
    while i < len(lines):
        ind, txt = lines[i]
        if ind < base_indent:
            break
        if ind > base_indent:
            i += 1
            continue
        if txt.startswith("- ") or ":" not in txt:
            i += 1
            continue
        k, v = _split_kv(txt)
        i += 1
        if v == "":
            if i < len(lines) and lines[i][0] > ind:
                val, i = _parse_yaml_block(lines, i, lines[i][0])
                obj[k] = val
            else:
                obj[k] = {}
        else:
            obj[k] = _parse_scalar(v)
    return obj, i


def parse_yaml_or_json(file_path: str) -> Tuple[Any, List[str], Optional[str]]:
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError as exc:
        return {}, [], str(exc)

    lines = raw.splitlines()
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".json" or raw.lstrip().startswith(("{", "[")):
        try:
            return json.loads(raw), lines, None
        except json.JSONDecodeError as exc:
            return {}, lines, str(exc)

    cleaned: List[Tuple[int, str]] = []
    for raw_line in lines:
        if not raw_line.strip() or raw_line.lstrip().startswith("#") or raw_line.strip() in ("---", "..."):
            continue
        ind = len(raw_line) - len(raw_line.lstrip(" "))
        c = _strip_comment(raw_line).rstrip()
        if c.strip():
            cleaned.append((ind, c.lstrip(" ")))
    if not cleaned:
        return {}, lines, None
    data, _ = _parse_yaml_block(cleaned, 0, cleaned[0][0])
    return data, lines, None


def find_line(lines: List[str], *needles: str) -> int:
    for needle in [n.lower() for n in needles if n]:
        for idx, line in enumerate(lines, 1):
            if needle in line.lower():
                return idx
    return 1


def _walk_kv(obj: Any, path: str = "") -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path}.{k}" if path else str(k)
            out.append((cur, v))
            out.extend(_walk_kv(v, cur))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_walk_kv(item, f"{path}[{idx}]"))
    return out


def _detect_pii(text: str) -> Optional[str]:
    if EMAIL_RE.search(text):
        return "email address"
    if SSN_RE.search(text):
        return "US SSN"
    if CARD_RE.search(text):
        return "payment card PAN"
    if JWT_RE.search(text):
        return "JWT token"
    if TOKEN_VAL_RE.search(text):
        return "secret/API token"
    return None


def _is_plaintext_secret(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if len(s) < 10 or ENV_REF_RE.search(s):
        return False
    if s.lower() in ("none", "null", "true", "false", "redacted", "[redacted]"):
        return False
    if s.startswith(("/", "http://", "https://")):
        return False
    return True


def _add(findings: List[Finding], rule_id: str, file_path: str, line: int, evidence: str) -> None:
    m = RULE_MAP[rule_id]
    findings.append(
        Finding(m.rule_id, m.title, m.severity, file_path, max(1, line), evidence, m.remediation, m.cwe)
    )


def scan_data(data: Any, file_path: str, lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings

    # 1. Collector YAML checks
    if any(k in data for k in ("receivers", "processors", "exporters", "connectors", "service")):
        receivers = data.get("receivers") if isinstance(data.get("receivers"), dict) else {}
        processors = data.get("processors") if isinstance(data.get("processors"), dict) else {}
        exporters = data.get("exporters") if isinstance(data.get("exporters"), dict) else {}
        connectors = data.get("connectors") if isinstance(data.get("connectors"), dict) else {}
        service = data.get("service") if isinstance(data.get("service"), dict) else {}
        pipelines = service.get("pipelines") if isinstance(service.get("pipelines"), dict) else {}

        # OTELM001: Receiver 0.0.0.0 without TLS
        for r_name, r_cfg in receivers.items():
            if not isinstance(r_cfg, dict):
                continue
            subs = list(r_cfg["protocols"].items()) if isinstance(r_cfg.get("protocols"), dict) else [(r_name, r_cfg)]
            for s_name, s_cfg in subs:
                if not isinstance(s_cfg, dict):
                    continue
                ep = str(s_cfg.get("endpoint", ""))
                tls = s_cfg.get("tls")
                if ("0.0.0.0" in ep or ep.startswith(":")) and (
                    not isinstance(tls, dict) or tls.get("insecure") is True or not tls.get("cert_file")
                ):
                    _add(findings, "OTELM001", file_path, find_line(lines, ep, s_name), f"Receiver '{s_name}' binds '{ep}' without TLS.")

        # OTELM002 & OTELM006: Exporters
        for e_name, e_cfg in exporters.items():
            if not isinstance(e_cfg, dict):
                continue
            tls = e_cfg.get("tls") if isinstance(e_cfg.get("tls"), dict) else {}
            ep = str(e_cfg.get("endpoint", ""))
            if e_cfg.get("insecure") is True or tls.get("insecure") is True or tls.get("insecure_skip_verify") is True or ep.lower().startswith("http://"):
                _add(findings, "OTELM002", file_path, find_line(lines, "insecure", ep, e_name), f"Exporter '{e_name}' disables TLS verification (endpoint='{ep}').")
            if e_name.lower().startswith(("debug", "logging")):
                if str(e_cfg.get("verbosity", "")).lower() == "detailed" or str(e_cfg.get("loglevel", "")).lower() == "debug":
                    _add(findings, "OTELM006", file_path, find_line(lines, e_name, "verbosity"), f"Exporter '{e_name}' sets detailed/debug verbosity in production.")

        # OTELM003: Hardcoded secrets
        for path, val in _walk_kv(data):
            leaf = path.split(".")[-1]
            if SECRET_KEY_RE.search(leaf) and _is_plaintext_secret(val):
                _add(findings, "OTELM003", file_path, find_line(lines, leaf), f"Hardcoded credential detected at '{path}'.")

        # OTELM004 & OTELM008: Pipeline redaction & memory_limiter
        has_safe_redact = False
        for p_name, p_cfg in processors.items():
            pl = p_name.lower()
            if pl.startswith("redaction") and isinstance(p_cfg, dict):
                if p_cfg.get("allow_all_keys") is False or bool(p_cfg.get("blocked_values")):
                    has_safe_redact = True
            elif pl.startswith(("attributes", "transform")) and isinstance(p_cfg, dict):
                if any(w in str(p_cfg).lower() for w in ("delete", "hash", "replace_pattern", "redact")):
                    has_safe_redact = True

        for pipe_name, pipe_cfg in pipelines.items():
            if not isinstance(pipe_cfg, dict):
                continue
            plist = [str(p).lower() for p in (pipe_cfg.get("processors") or [])]
            if not plist or not plist[0].startswith("memory_limiter"):
                _add(findings, "OTELM008", file_path, find_line(lines, pipe_name, "processors"), f"Pipeline '{pipe_name}' lacks memory_limiter as first processor.")
            if not (has_safe_redact and any(p.startswith(("redaction", "attributes", "transform")) for p in plist)):
                _add(findings, "OTELM004", file_path, find_line(lines, pipe_name, "processors"), f"Pipeline '{pipe_name}' lacks active PII redaction/scrubbing processor.")

        # OTELM007: High-cardinality dimensions in connectors/processors
        for section in (connectors, processors, exporters):
            for c_name, c_cfg in section.items():
                if not isinstance(c_cfg, dict):
                    continue
                dims = c_cfg.get("dimensions") or c_cfg.get("metric_labels")
                if isinstance(dims, list):
                    bad = [
                        str(d.get("name", "") if isinstance(d, dict) else d).lower()
                        for d in dims
                        if str(d.get("name", "") if isinstance(d, dict) else d).lower() in HIGH_CARDINALITY_KEYS
                    ]
                    if bad:
                        _add(findings, "OTELM007", file_path, find_line(lines, bad[0], c_name), f"Component '{c_name}' uses high-cardinality dimensions: {', '.join(bad)}.")

    # 2. Telemetry Span/Log/Metric JSON sample checks (OTELM005 & OTELM007)
    if any(k in data for k in ("resourceSpans", "spans", "logRecords", "resourceLogs", "resourceMetrics")):
        pii_hits: List[str] = []
        hc_hits: List[str] = []
        for path, val in _walk_kv(data):
            leaf = path.split(".")[-1].lower()
            is_metric = "metric" in path.lower() or "datapoint" in path.lower()
            if leaf == "attributes" and isinstance(val, dict):
                for ak, av in val.items():
                    if is_metric and str(ak).lower() in HIGH_CARDINALITY_KEYS:
                        hc_hits.append(str(ak).lower())
                    if isinstance(av, str):
                        hit = _detect_pii(av)
                        if hit:
                            pii_hits.append(f"{ak} ({hit})")
            elif leaf == "attributes" and isinstance(val, list):
                for item in val:
                    if not isinstance(item, dict):
                        continue
                    ak = str(item.get("key", ""))
                    if is_metric and ak.lower() in HIGH_CARDINALITY_KEYS:
                        hc_hits.append(ak.lower())
                    vo = item.get("value")
                    sval = str(vo.get("stringValue", "")) if isinstance(vo, dict) else (str(vo) if isinstance(vo, str) else "")
                    if sval:
                        hit = _detect_pii(sval)
                        if hit:
                            pii_hits.append(f"{ak} ({hit})")
            elif leaf in ("body", "message") and isinstance(val, str):
                hit = _detect_pii(val)
                if hit:
                    pii_hits.append(f"{leaf} ({hit})")
        if pii_hits:
            uniq = sorted(set(pii_hits))
            _add(findings, "OTELM005", file_path, find_line(lines, uniq[0].split(" ")[0]), f"Plaintext PII/secret found in telemetry sample: {', '.join(uniq[:5])}.")
        if hc_hits:
            uniq_hc = sorted(set(hc_hits))
            _add(findings, "OTELM007", file_path, find_line(lines, uniq_hc[0]), f"Metric sample contains high-cardinality labels: {', '.join(uniq_hc)}.")

    # Deduplicate & sort
    seen = set()
    uniq_findings: List[Finding] = []
    for f in findings:
        sig = (f.rule_id, f.file_path, f.line, f.evidence)
        if sig not in seen:
            seen.add(sig)
            uniq_findings.append(f)
    uniq_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    return uniq_findings


def collect_files(paths: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for p in paths:
        if os.path.isfile(p):
            n = os.path.normpath(p)
            if n not in seen:
                seen.add(n)
                out.append(n)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                for fn in sorted(files):
                    if os.path.splitext(fn)[1].lower() in (".yaml", ".yml", ".json"):
                        n = os.path.normpath(os.path.join(root, fn))
                        if n not in seen:
                            seen.add(n)
                            out.append(n)
    return out


def compute_score(findings: List[Finding]) -> Tuple[int, str, Dict[str, int]]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    pen = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        pen += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - min(100, pen))
    grade = "A+" if score >= 95 else "A" if score >= 88 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return score, grade, counts


def evaluate_gate(findings: List[Finding], fail_on: str) -> str:
    if fail_on.upper() == "NONE":
        return "PASS"
    th = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    return "FAIL" if any(SEVERITY_ORDER.get(f.severity, 0) >= th for f in findings) else "PASS"


def run_scan(paths: List[str], fail_on: str = "HIGH") -> Dict[str, Any]:
    files = collect_files(paths)
    all_findings: List[Finding] = []
    for fp in files:
        data, lines, err = parse_yaml_or_json(fp)
        if not err:
            all_findings.extend(scan_data(data, fp, lines))
    all_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    score, grade, counts = compute_score(all_findings)
    gate = evaluate_gate(all_findings, fail_on)
    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "release_gate": gate,
        "fail_on": fail_on.upper(),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
    }


def render_report(report: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if fmt == "sarif":
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": f"{PRODUCT_NAME} ({SKU})",
                            "version": __version__,
                            "informationUri": WEBSITE,
                            "rules": [
                                {
                                    "id": r.rule_id,
                                    "shortDescription": {"text": r.title},
                                    "defaultConfiguration": {"level": SARIF_LEVEL.get(r.severity, "warning")},
                                    "properties": {"severity": r.severity, "cwe": r.cwe},
                                }
                                for r in RULES
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": f["rule_id"],
                            "level": SARIF_LEVEL.get(f["severity"], "warning"),
                            "message": {"text": f"{f['title']} | {f['evidence']}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": f["file_path"].replace("\\", "/")},
                                        "region": {"startLine": max(1, int(f["line"]))},
                                    }
                                }
                            ],
                        }
                        for f in report["findings"]
                    ],
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        lines = [
            f"# {PRODUCT_NAME} ({SKU}) — Scan Report",
            "",
            f"- **Release Gate**: `{report['release_gate']}` (`fail-on={report['fail_on']}`)",
            f"- **Score**: `{report['score']}/100` (Grade **{report['grade']}**)",
            f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
            "",
        ]
        if not report["findings"]:
            lines.append("> **PASS** — Zero core OpenTelemetry PII or secret violations detected.")
        else:
            lines.append("| # | Rule | Severity | Location | Evidence | Remediation |")
            lines.append("| :-: | :--- | :---: | :--- | :--- | :--- |")
            for i, f in enumerate(report["findings"], 1):
                lines.append(
                    f"| {i} | `{f['rule_id']}` | **{f['severity']}** | `{f['file_path']}:{f['line']}` | {f['evidence'].replace('|', '\\|')} | {f['remediation'].replace('|', '\\|')} |"
                )
        lines.append("")
        lines.append(f"*Free MIT Edition by {VENDOR} — Need all 28 rules, K8s CRD audits & HTML reports? Upgrade to LS-139 at {WEBSITE}*")
        return "\n".join(lines) + "\n"

    # Default text
    lines = [
        "=" * 88,
        f"{PRODUCT_NAME} ({SKU}) v{__version__}",
        f"{VENDOR} | {WEBSITE}",
        "=" * 88,
        f"Release Gate : {report['release_gate']} (fail-on={report['fail_on']})",
        f"Score        : {report['score']}/100 (Grade {report['grade']}) | Files: {report['files_scanned']} | Rules: {report['rules_evaluated']}",
        "-" * 88,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core OpenTelemetry PII/secret issues found.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] {f['rule_id']} [{f['severity']}] {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']} ({f['cwe']})")
    lines.append("=" * 88)
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="otel_pii_mini.py", description=f"{PRODUCT_NAME} v{__version__}")
    p.add_argument("paths", nargs="*", help="OpenTelemetry Collector YAML or Span/Log JSON files/dirs")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    p.add_argument("-o", "--output", help="Write report to file")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity:8s}] — {r.title} [{r.cwe}]")
        return 0
    if not args.paths:
        parser.print_help(sys.stderr)
        return 1
    report = run_scan(args.paths, args.fail_on)
    rendered = render_report(report, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered)
    else:
        sys.stdout.write(rendered)
    return 2 if report["release_gate"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
