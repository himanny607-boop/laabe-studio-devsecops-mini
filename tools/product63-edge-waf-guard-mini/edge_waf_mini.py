#!/usr/bin/env python3
"""Product 63 — EdgeWAFGuard Mini: Free Zero-Dependency Cloudflare Workers, R2 & Edge WAF Scanner (MIT).

8 Core Rules (EDGEM001-EDGEM008) | Text / JSON / Markdown / SARIF 2.1.0 | Pure Python 3.11+ Stdlib Only.
Companion Lead Magnet to LS-142 (Cloudflare Workers, R2 & Edge WAF Security Guard Pro, $99, 28 Rules)
and LS-143 (Autonomous Kubernetes GPU Cluster & NVIDIA MIG Security Guard Pro, $129 Dark-Gold Flagship).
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
SKU = "Product63"
PRODUCT_NAME = "EdgeWAFGuard Mini: Free Zero-Dependency Cloudflare Workers, R2 & Edge WAF Scanner"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_WEIGHTS: Dict[str, int] = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL: Dict[str, str] = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
SUPPORTED_EXTENSIONS = (".toml", ".json", ".yaml", ".yml", ".ts", ".js", ".mjs", ".tf")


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
        "EDGEM001",
        "Hardcoded Plaintext Secret or API Token in Wrangler Vars or Worker Source",
        "CRITICAL",
        "CWE-798",
        "Store secrets via `wrangler secret put` instead of plaintext `[vars]` or hardcoded JS/TS tokens.",
    ),
    RuleMeta(
        "EDGEM002",
        "R2 Bucket Public Access (r2.dev / public_access) Exposed Without Custom Domain WAF",
        "CRITICAL",
        "CWE-284",
        "Disable `r2.dev` / `public_access` and serve R2 objects through a Custom Domain protected by Edge WAF.",
    ),
    RuleMeta(
        "EDGEM003",
        "Unparameterized D1 SQL Query String Interpolation Creating SQL Injection Risk",
        "CRITICAL",
        "CWE-89",
        "Use parameterized `env.DB.prepare('SELECT ... WHERE id = ?').bind(id)` instead of template interpolation.",
    ),
    RuleMeta(
        "EDGEM004",
        "Cloudflare Zero-Trust Access Policy Allows 'everyone' Without IdP or MFA",
        "CRITICAL",
        "CWE-306",
        "Replace `everyone` Access include rules with IdP group, email domain, or mTLS service-token policies.",
    ),
    RuleMeta(
        "EDGEM005",
        "Zone SSL/TLS Encryption Mode Set to 'off' or 'flexible' Instead of Full Strict",
        "CRITICAL",
        "CWE-319",
        "Enforce `ssl: strict` (Full Strict) with valid origin certificates and Authenticated Origin Pulls.",
    ),
    RuleMeta(
        "EDGEM006",
        "Edge WAF Custom Rule Broadly Skips Managed Rulesets or Managed/OWASP WAF Set to Log-Only",
        "CRITICAL",
        "CWE-693",
        "Remove broad `action: skip` WAF bypasses and enforce Cloudflare Managed + OWASP rulesets in `block` mode.",
    ),
    RuleMeta(
        "EDGEM007",
        "Permissive Wildcard CORS With Credentials or Unvalidated fetch() SSRF in Worker",
        "HIGH",
        "CWE-918",
        "Restrict CORS to explicit trusted origins and validate user-controlled fetch() URLs against a strict host allowlist.",
    ),
    RuleMeta(
        "EDGEM008",
        "Missing Edge Rate Limiting on Auth/Token/GraphQL Routes or Weakened HTTP DDoS Protection",
        "HIGH",
        "CWE-770",
        "Configure blocking Edge Rate Limiting rules on `/login`, `/auth`, `/token`, `/graphql` and set HTTP DDoS sensitivity to `high`.",
    ),
]

RULE_MAP: Dict[str, RuleMeta] = {r.rule_id: r for r in RULES}

_SECRET_PREFIXES = (
    "sk" + "_live_",
    "gh" + "p_",
    "AK" + "IA",
    "xox" + "b-",
    "cf" + "at_",
)

_SECRET_KEY_RE = re.compile(
    r"(?:API_KEY|API_TOKEN|SECRET|JWT_SECRET|PRIVATE_KEY|PASSWORD|CLOUDFLARE_API_TOKEN|STRIPE_KEY|ACCESS_KEY)\s*[:=]\s*['\"]([^'\"]{6,})['\"]",
    re.IGNORECASE,
)


def find_line(lines: List[str], needle: str, default: int = 1) -> int:
    low = needle.lower()
    for idx, ln in enumerate(lines, 1):
        if low in ln.lower():
            return idx
    return default


def parse_simple_toml(raw_text: str) -> Dict[str, Any]:
    """轻量零依赖 TOML 解析器，支持 wrangler.toml 节区、键值与数组表。"""
    root: Dict[str, Any] = {}
    cur: Dict[str, Any] = root
    for raw in raw_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            sec = line[2:-2].strip()
            lst = root.setdefault(sec, [])
            if isinstance(lst, list):
                item: Dict[str, Any] = {}
                lst.append(item)
                cur = item
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            target = root
            for part in sec.split("."):
                part = part.strip()
                nxt = target.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    target[part] = nxt
                target = nxt
            cur = target
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            k = k.strip().strip('"').strip("'")
            v = v.split(" #")[0].strip()
            if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                cur[k] = v[1:-1]
            elif v.lower() == "true":
                cur[k] = True
            elif v.lower() == "false":
                cur[k] = False
            elif re.fullmatch(r"-?\d+", v):
                cur[k] = int(v)
            else:
                cur[k] = v
    return root


def _emit(
    findings: List[Finding],
    seen: Set[Tuple[str, str, int]],
    file_path: str,
    rule_id: str,
    line: int,
    evidence: str,
) -> None:
    key = (rule_id, file_path, line)
    if key in seen:
        return
    seen.add(key)
    meta = RULE_MAP[rule_id]
    findings.append(
        Finding(
            rule_id=meta.rule_id,
            title=meta.title,
            severity=meta.severity,
            file_path=file_path,
            line=max(1, line),
            evidence=evidence[:220],
            remediation=meta.remediation,
            cwe=meta.cwe,
        )
    )


def _scan_toml(file_path: str, raw_text: str, lines: List[str], findings: List[Finding], seen: Set[Tuple[str, str, int]]) -> None:
    data = parse_simple_toml(raw_text)
    vars_block = data.get("vars") if isinstance(data.get("vars"), dict) else {}
    for k, v in vars_block.items():
        sv = str(v)
        if any(sv.startswith(p) for p in _SECRET_PREFIXES) or (
            any(tok in k.upper() for tok in ("SECRET", "TOKEN", "KEY", "PASSWORD"))
            and len(sv) >= 6
            and not sv.startswith(("${", "PLACEHOLDER", "REDACTED"))
            and "placeholder" not in sv.lower()
        ):
            _emit(findings, seen, file_path, "EDGEM001", find_line(lines, k), f"Plaintext secret in wrangler [vars] key '{k}'")

    for bucket in (data.get("r2_buckets") or []):
        if isinstance(bucket, dict):
            if bucket.get("public_access") is True or "r2.dev" in str(bucket.get("public_url", "")).lower():
                _emit(findings, seen, file_path, "EDGEM002", find_line(lines, str(bucket.get("bucket_name", "r2_buckets"))), f"R2 bucket '{bucket.get('bucket_name', 'unnamed')}' exposes public_access/r2.dev")


def _scan_js_ts(file_path: str, raw_text: str, lines: List[str], findings: List[Finding], seen: Set[Tuple[str, str, int]]) -> None:
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if any(p in line for p in _SECRET_PREFIXES):
            _emit(findings, seen, file_path, "EDGEM001", idx, "Hardcoded secret token literal detected in Worker source")
        else:
            m = _SECRET_KEY_RE.search(line)
            if m and not m.group(1).startswith(("${", "env.", "PLACEHOLDER")) and "placeholder" not in m.group(1).lower():
                _emit(findings, seen, file_path, "EDGEM001", idx, f"Hardcoded secret assignment in Worker source: {stripped[:100]}")

        if re.search(r"\.prepare\s*\(\s*`[^`]*\$\{", line) or re.search(r"\.prepare\s*\([^)]*\+", line):
            _emit(findings, seen, file_path, "EDGEM003", idx, f"Unparameterized D1 SQL interpolation: {stripped[:110]}")

        if re.search(r"fetch\s*\(\s*(?:url|target|targetUrl|reqUrl|params\.get\(|searchParams\.get\()", line, re.IGNORECASE):
            if "allowlist" not in raw_text.lower() and "allowed_hosts" not in raw_text.lower():
                _emit(findings, seen, file_path, "EDGEM007", idx, f"Unvalidated user-controlled fetch() SSRF risk: {stripped[:110]}")

    low = raw_text.lower()
    if "access-control-allow-origin" in low and '"*"' in raw_text or "'*'" in raw_text:
        if "access-control-allow-origin" in low and "access-control-allow-credentials" in low and "true" in low:
            _emit(findings, seen, file_path, "EDGEM007", find_line(lines, "access-control-allow-origin"), "Wildcard CORS Access-Control-Allow-Origin: * combined with Allow-Credentials: true")


def _scan_json_config(file_path: str, data: Any, lines: List[str], findings: List[Finding], seen: Set[Tuple[str, str, int]]) -> None:
    if not isinstance(data, dict):
        return

    # EDGEM001: Plaintext secrets in top-level vars / secrets
    for section in ("vars", "env", "secrets"):
        blk = data.get(section)
        if isinstance(blk, dict):
            for k, v in blk.items():
                sv = str(v)
                if any(sv.startswith(p) for p in _SECRET_PREFIXES) or (
                    any(tok in k.upper() for tok in ("SECRET", "TOKEN", "API_KEY", "PASSWORD"))
                    and len(sv) >= 6
                    and not sv.startswith("${")
                    and "placeholder" not in sv.lower()
                ):
                    _emit(findings, seen, file_path, "EDGEM001", find_line(lines, k), f"Plaintext secret in '{section}.{k}'")

    # EDGEM002: R2 public_access / r2.dev
    for b in (data.get("r2_buckets") or data.get("buckets") or []):
        if isinstance(b, dict):
            if b.get("public_access") is True or b.get("r2_dev_enabled") is True or "r2.dev" in str(b.get("public_url", "")).lower():
                _emit(findings, seen, file_path, "EDGEM002", find_line(lines, str(b.get("name", "r2_buckets"))), f"R2 bucket '{b.get('name', 'unnamed')}' enables public_access or r2.dev")

    # EDGEM004: Zero-Trust Access everyone bypass
    for pol in (data.get("access_policies") or data.get("zero_trust_policies") or []):
        if isinstance(pol, dict):
            includes = pol.get("include") or []
            if any((isinstance(i, dict) and "everyone" in i) or str(i).lower() == "everyone" for i in includes):
                _emit(findings, seen, file_path, "EDGEM004", find_line(lines, "everyone"), f"Zero-Trust Access policy '{pol.get('name', 'unnamed')}' allows 'everyone'")

    # EDGEM005: Zone SSL/TLS mode off/flexible
    zone = data.get("zone_settings") if isinstance(data.get("zone_settings"), dict) else data
    ssl_mode = str(zone.get("ssl", zone.get("ssl_mode", ""))).lower()
    if ssl_mode in ("off", "flexible"):
        _emit(findings, seen, file_path, "EDGEM005", find_line(lines, ssl_mode), f"Zone SSL/TLS encryption mode set to '{ssl_mode}' instead of 'strict'")

    # EDGEM006: Edge WAF skip or managed ruleset log-only/disabled
    waf = data.get("waf") if isinstance(data.get("waf"), dict) else data
    for rule in (waf.get("custom_rules") or []):
        if isinstance(rule, dict):
            act = str(rule.get("action", "")).lower()
            expr = str(rule.get("expression", "")).lower()
            if act == "skip" and (not expr or "/api" in expr or "true" == expr.strip() or "*" in expr or "http.request.uri" in expr):
                _emit(findings, seen, file_path, "EDGEM006", find_line(lines, str(rule.get("description", "skip"))), f"Edge WAF custom rule skips managed rulesets on broad expression: {expr or 'all'}")
    managed = waf.get("managed_rulesets")
    if isinstance(managed, list):
        if not managed:
            _emit(findings, seen, file_path, "EDGEM006", find_line(lines, "managed_rulesets"), "Managed WAF rulesets list is empty")
        for mr in managed:
            if isinstance(mr, dict) and (mr.get("enabled") is False or str(mr.get("action", "")).lower() in ("log", "disabled")):
                _emit(findings, seen, file_path, "EDGEM006", find_line(lines, str(mr.get("name", "managed_rulesets"))), f"Managed WAF ruleset '{mr.get('name', 'managed')}' disabled or set to log-only")

    # EDGEM007: Wildcard CORS in JSON
    cors = data.get("cors") if isinstance(data.get("cors"), dict) else {}
    origins = cors.get("allowed_origins") or []
    if "*" in origins and (cors.get("allow_credentials") is True or any(m in ("PUT", "DELETE", "POST") for m in (cors.get("allowed_methods") or []))):
        _emit(findings, seen, file_path, "EDGEM007", find_line(lines, "allowed_origins"), "Wildcard '*' CORS combined with credentials or write methods")

    # EDGEM008: Missing Edge Rate Limiting or weakened HTTP DDoS override
    if "waf" in data or "rate_limiting" in data or "ddos_protection" in data:
        rl = waf.get("rate_limiting") if isinstance(waf.get("rate_limiting"), list) else data.get("rate_limiting")
        if isinstance(rl, list):
            has_auth_rl = any(
                isinstance(r, dict)
                and any(ep in str(r.get("expression", "")).lower() for ep in ("/login", "/auth", "/token", "/graphql"))
                and str(r.get("action", "block")).lower() != "log"
                for r in rl
            )
            if not has_auth_rl:
                _emit(findings, seen, file_path, "EDGEM008", find_line(lines, "rate_limiting", 1), "Missing blocking Edge Rate Limiting rule for auth/token/GraphQL endpoints")
        ddos = waf.get("ddos_protection") if isinstance(waf.get("ddos_protection"), dict) else data.get("ddos_protection")
        if isinstance(ddos, dict):
            sens = str(ddos.get("sensitivity", "")).lower()
            act = str(ddos.get("action", "")).lower()
            if sens in ("essentially_off", "low", "off") or act == "log":
                _emit(findings, seen, file_path, "EDGEM008", find_line(lines, "ddos_protection"), f"HTTP DDoS protection weakened (sensitivity={sens}, action={act})")


def _scan_terraform(file_path: str, raw_text: str, lines: List[str], findings: List[Finding], seen: Set[Tuple[str, str, int]]) -> None:
    if re.search(r'ssl\s*=\s*"(?:off|flexible)"', raw_text):
        _emit(findings, seen, file_path, "EDGEM005", find_line(lines, "ssl"), "Terraform cloudflare_zone_settings_override sets ssl to off/flexible")
    if re.search(r"everyone\s*=\s*true", raw_text):
        _emit(findings, seen, file_path, "EDGEM004", find_line(lines, "everyone"), "Terraform cloudflare_access_policy allows everyone = true")
    if re.search(r'action\s*=\s*"skip"', raw_text) and "cloudflare_ruleset" in raw_text:
        _emit(findings, seen, file_path, "EDGEM006", find_line(lines, "skip"), "Terraform cloudflare_ruleset defines broad WAF skip action")


def collect_target_files(paths: List[str]) -> List[str]:
    collected: List[str] = []
    for p in paths:
        if os.path.isfile(p):
            collected.append(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                for fn in sorted(files):
                    if fn.lower().endswith(SUPPORTED_EXTENSIONS):
                        collected.append(os.path.join(root, fn))
    return collected


def scan_paths(paths: List[str], fail_on: str = "HIGH") -> Dict[str, Any]:
    target_files = collect_target_files(paths)
    findings: List[Finding] = []
    seen: Set[Tuple[str, str, int]] = set()

    for fp in target_files:
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
        lines = raw_text.splitlines()
        ext = os.path.splitext(fp.lower())[1]
        if ext == ".toml":
            _scan_toml(fp, raw_text, lines, findings, seen)
        elif ext in (".ts", ".js", ".mjs"):
            _scan_js_ts(fp, raw_text, lines, findings, seen)
        elif ext == ".tf":
            _scan_terraform(fp, raw_text, lines, findings, seen)
        elif ext == ".json":
            try:
                loaded = json.loads(raw_text)
                _scan_json_config(fp, loaded, lines, findings, seen)
            except Exception:
                pass

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 6)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 and sev_counts["CRITICAL"] == 0 else "A" if score >= 85 and sev_counts["CRITICAL"] == 0 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    fo = fail_on.upper()
    gate = "PASS"
    if fo != "NONE":
        rank = SEVERITY_ORDER.get(fo, 3)
        if any(SEVERITY_ORDER.get(f.severity, 0) >= rank for f in findings):
            gate = "FAIL"

    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "website": WEBSITE,
        "files_scanned": len(target_files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "release_gate": gate,
        "fail_on": fo,
        "severity_counts": sev_counts,
        "findings": [f.to_dict() for f in findings],
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 92,
        f"{report['product_name']} ({report['sku']}) v{report['version']}",
        f"{VENDOR} | {WEBSITE}",
        "=" * 92,
        f"Score        : {report['score']}/100 (Grade {report['grade']})",
        f"Release Gate : {report['release_gate']} (fail-on={report['fail_on']})",
        f"Files Scanned: {report['files_scanned']} | Rules: {report['rules_evaluated']} | Findings: {len(report['findings'])}",
        "-" * 92,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero critical Cloudflare Workers, R2, or Edge WAF issues detected.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] {f['rule_id']} [{f['severity']}] {f['title']} ({f['cwe']})")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.append("=" * 92)
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# {report['product_name']} (`{report['sku']}`)",
        "",
        f"- **Score**: `{report['score']}/100` (Grade **`{report['grade']}`**)",
        f"- **Release Gate**: **`{report['release_gate']}`** (`--fail-on {report['fail_on']}`)",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("> PASS — Zero critical Edge WAF / Workers / R2 violations found.")
        return "\n".join(lines) + "\n"
    lines.append("| Rule | Severity | Location | CWE | Evidence |")
    lines.append("| :--- | :---: | :--- | :---: | :--- |")
    for f in report["findings"]:
        ev = f["evidence"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{f['rule_id']}` | **{f['severity']}** | `{f['file_path']}:{f['line']}` | `{f['cwe']}` | {ev} |")
    return "\n".join(lines) + "\n"


def render_sarif(report: Dict[str, Any]) -> str:
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PRODUCT_NAME,
                        "version": __version__,
                        "informationUri": WEBSITE,
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.rule_id,
                                "shortDescription": {"text": r.title},
                                "help": {"text": r.remediation},
                                "properties": {"tags": [r.cwe, SKU]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": SARIF_LEVEL.get(f["severity"], "warning"),
                        "message": {"text": f"{f['title']}: {f['evidence']}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["file_path"]},
                                    "region": {"startLine": f["line"]},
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="edge_waf_mini.py", description=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    p.add_argument("paths", nargs="*", help="Wrangler TOML, Worker TS/JS, R2/Access/WAF JSON, or Terraform files/dirs")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    p.add_argument("-o", "--output", help="Write report to output file")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules and exit")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity:8s}] {r.title} [{r.cwe}]")
        return 0
    if not args.paths:
        parser.print_help(sys.stderr)
        return 1

    report = scan_paths(args.paths, fail_on=args.fail_on)
    if args.format == "json":
        out = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out = render_markdown(report)
    elif args.format == "sarif":
        out = render_sarif(report)
    else:
        out = render_text(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)

    return 2 if report["release_gate"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
