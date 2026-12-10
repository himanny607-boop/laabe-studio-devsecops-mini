#!/usr/bin/env python3
"""CloudflareWAF Mini (Product53) — Free Zero-Dependency Cloudflare WAF, Access & Tunnel Scanner ($0+ MIT).

Single-file pure Python 3.11+ standard-library scanner checking 8 critical Cloudflare edge & Zero Trust
misconfigurations (CFZM001-CFZM008) offline across Terraform (.tf), WAF/Access JSON (.json),
Cloudflared Tunnel YAML (.yml/.yaml), and wrangler.toml (.toml).

Vendor : QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/
Upgrade:
  - Solo Pro (LS-112, $99): 30 Full Rules (CFZ001-CFZ030) + --policy + Executive HTML + SARIF 2.1.0
  - Enterprise 200-Seat Crown Suite (LS-100, $699 = $3.50/seat): Full Multi-Domain DevSecOps Suite
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

__version__ = "1.0.0"
SKU = "Product53"
PRODUCT_NAME = "CloudflareWAF Mini"
WEBSITE = "https://laabe-studio.pages.dev/"
UPGRADE_PRO_TEXT = "LS-112 CloudflareZeroTrustAndWAFGuard Pro ($99 one-time): 30 rules (CFZ001-CFZ030), --policy, Executive HTML & SARIF 2.1.0"
UPGRADE_ENT_TEXT = "LS-100 100th Centennial 800-SKU Enterprise 200-Seat Crown Suite ($699 = $3.50/seat): Full Multi-Domain DevSecOps Suite"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY = {"CRITICAL": 20.0, "HIGH": 12.0, "MEDIUM": 6.0, "LOW": 2.0, "INFO": 0.0}
SUPPORTED_EXTS = {".tf", ".json", ".yml", ".yaml", ".toml"}


@dataclass(frozen=True)
class RuleDef:
    rule_id: str
    title: str
    severity: str
    domain: str
    description: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    domain: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


RULES: List[RuleDef] = [
    RuleDef("CFZM001", "WAF Broad Skip Rule Bypasses Edge Protection", "CRITICAL", "WAF Rules",
            "Detects action='skip' with broad expression (true / current ruleset) bypassing WAF controls.",
            "Scope WAF skip expressions tightly to verified source IPs or mTLS client certificates."),
    RuleDef("CFZM002", "WAF Unconditional Allow Rule", "HIGH", "WAF Rules",
            "Detects action='allow' permitting all requests unconditionally (true or root path wildcard).",
            "Restrict allow rules to specific trusted CIDRs, ASNs, or authenticated routes."),
    RuleDef("CFZM003", "Zero Trust Access Allows Everyone", "CRITICAL", "Zero Trust Access",
            "Detects Cloudflare Access policy granting decision='allow'/'bypass' to 'everyone'.",
            "Replace 'everyone' with corporate IdP groups, verified corporate email domains, and MFA."),
    RuleDef("CFZM004", "Cloudflared Tunnel Disables TLS Verification (noTLSVerify)", "CRITICAL", "Cloudflared Tunnel",
            "Detects Cloudflared originRequest setting noTLSVerify=true, enabling MITM attacks.",
            "Set noTLSVerify: false and configure trusted origin CA certificates."),
    RuleDef("CFZM005", "Zone SSL Mode Set to Off or Flexible", "CRITICAL", "SSL/TLS",
            "Detects Cloudflare zone SSL encryption set to 'off' or 'flexible' instead of 'strict'.",
            "Switch zone SSL/TLS mode to 'strict' (Full Strict)."),
    RuleDef("CFZM006", "Weak TLS (<1.2) or Always Use HTTPS Disabled", "HIGH", "SSL/TLS",
            "Detects min_tls_version below 1.2 (1.0/1.1) or always_use_https='off'.",
            "Set min_tls_version='1.2' (or '1.3') and always_use_https='on'."),
    RuleDef("CFZM007", "DNSSEC Disabled or Sensitive DNS Record Unproxied", "HIGH", "DNS & Origin",
            "Detects DNSSEC disabled or sensitive web/API A/AAAA/CNAME record with proxied=false.",
            "Enable DNSSEC (status='active') and set proxied=true on public web/API records."),
    RuleDef("CFZM008", "Cloudflare Worker Plaintext Secret in Vars / plain_text_binding", "CRITICAL", "Workers Secrets",
            "Detects hardcoded secrets, API keys, or tokens stored in plaintext Worker vars/bindings.",
            "Migrate secrets to encrypted secret_text_binding or `wrangler secret put`."),
]
RULE_MAP: Dict[str, RuleDef] = {r.rule_id: r for r in RULES}

_BROAD_EXPR = re.compile(r'^\s*(true|1\s*==\s*1|\(true\)|starts_with\(http\.request\.uri\.path,\s*"/"\))\s*$', re.I)
_SENSITIVE_HOSTS = ("api", "admin", "app", "www", "origin", "auth", "login", "@")
_SECRET_KEY_RE = re.compile(r"(secret|token|password|passwd|api[_-]?key|private[_-]?key|jwt|stripe|signing)", re.I)
_SECRET_VAL_RE = re.compile(r"(sk_live_[A-Za-z0-9]+|sk_test_[A-Za-z0-9]+|ghp_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY-----)")


def discover_files(targets: Iterable[str]) -> List[Path]:
    found: List[Path] = []
    seen: set[Path] = set()
    for t in targets:
        p = Path(t)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                for fn in sorted(files):
                    fp = Path(root) / fn
                    if fp.suffix.lower() in SUPPORTED_EXTS:
                        rp = fp.resolve()
                        if rp not in seen:
                            seen.add(rp)
                            found.append(fp)
    return found


def _emit(findings: List[Finding], rule_id: str, fpath: str, line: int, resource: str, message: str) -> None:
    r = RULE_MAP[rule_id]
    findings.append(
        Finding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            domain=r.domain,
            file_path=fpath,
            line=line,
            resource=resource,
            message=message,
            remediation=r.remediation,
        )
    )


def _extract_brace_block(text: str, open_idx: int) -> Tuple[str, int]:
    depth = 0
    in_str = False
    esc = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


def _extract_blocks(body: str, name: str) -> List[Tuple[str, int]]:
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*\{{")
    out: List[Tuple[str, int]] = []
    pos = 0
    while True:
        m = pat.search(body, pos)
        if not m:
            break
        inner, end_idx = _extract_brace_block(body, m.end() - 1)
        out.append((inner, body[: m.start()].count("\n")))
        pos = end_idx
    return out


def _kv(block: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {}
    for ln in block.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", s)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip().rstrip(",")
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            res[k] = v[1:-1].replace('\\"', '"')
        elif v.lower() in ("true", "false"):
            res[k] = v.lower() == "true"
        else:
            res[k] = v
    return res


def scan_terraform(path: Path, findings: List[Finding]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    fpath = str(path)
    pat = re.compile(r'resource\s+"(cloudflare_[a-zA-Z0-9_]+)"\s+"([^"]+)"\s*\{')
    pos = 0
    while True:
        m = pat.search(text, pos)
        if not m:
            break
        rtype, rname = m.group(1), m.group(2)
        base_line = text[: m.start()].count("\n") + 1
        body, end_idx = _extract_brace_block(text, m.end() - 1)
        pos = end_idx
        kv = _kv(body)
        ref = f"{rtype}.{rname}"

        if rtype == "cloudflare_ruleset":
            for rb, rrel in _extract_blocks(body, "rules"):
                rkv = _kv(rb)
                act = str(rkv.get("action", "")).lower()
                expr = str(rkv.get("expression", "")).strip()
                if act == "skip" and (_BROAD_EXPR.match(expr) or ("ruleset = \"current\"" in rb and "ip.src" not in expr.lower())):
                    _emit(findings, "CFZM001", fpath, base_line + rrel, ref, f"WAF skip rule has broad expression '{expr}'.")
                if act == "allow" and _BROAD_EXPR.match(expr):
                    _emit(findings, "CFZM002", fpath, base_line + rrel, ref, f"WAF allow rule unconditionally permits '{expr}'.")

        elif rtype in ("cloudflare_access_policy", "cloudflare_zero_trust_access_policy"):
            dec = str(kv.get("decision", "allow")).lower()
            for ib, irel in _extract_blocks(body, "include"):
                if re.search(r"\beveryone\s*=\s*true\b|\beveryone\s*\{", ib) and dec in ("allow", "bypass", ""):
                    _emit(findings, "CFZM003", fpath, base_line + irel, ref, f"Access policy '{kv.get('name', rname)}' allows 'everyone'.")

        elif rtype in ("cloudflare_tunnel_config", "cloudflare_zero_trust_tunnel_cloudflared_config"):
            if re.search(r"\bno_tls_verify\s*=\s*true\b|\bnoTLSVerify\s*=\s*true\b", body):
                _emit(findings, "CFZM004", fpath, base_line, ref, "Cloudflared tunnel disables TLS verification (no_tls_verify=true).")

        elif rtype == "cloudflare_zone_settings_override":
            sblocks = _extract_blocks(body, "settings")
            skv = _kv(sblocks[0][0]) if sblocks else kv
            ssl_val = str(skv.get("ssl", "")).lower()
            if ssl_val in ("off", "flexible"):
                _emit(findings, "CFZM005", fpath, base_line, ref, f"Zone SSL mode is '{ssl_val}' instead of 'strict'.")
            min_tls = str(skv.get("min_tls_version", "")).strip()
            always_https = str(skv.get("always_use_https", "")).lower()
            if min_tls in ("1.0", "1.1") or always_https in ("off", "false"):
                _emit(findings, "CFZM006", fpath, base_line, ref, f"Weak transport setting (min_tls_version='{min_tls}', always_use_https='{always_https}').")

        elif rtype == "cloudflare_zone_dnssec":
            if str(kv.get("status", "")).lower() in ("disabled", "off", "false"):
                _emit(findings, "CFZM007", fpath, base_line, ref, "Zone DNSSEC is disabled.")

        elif rtype in ("cloudflare_record", "cloudflare_dns_record"):
            rec_type = str(kv.get("type", "")).upper()
            rec_name = str(kv.get("name", "")).lower()
            if rec_type in ("A", "AAAA", "CNAME") and kv.get("proxied") is False:
                prefix = rec_name.split(".")[0] if rec_name else ""
                if prefix in _SENSITIVE_HOSTS or rec_name in _SENSITIVE_HOSTS:
                    _emit(findings, "CFZM007", fpath, base_line, ref, f"Sensitive DNS record '{rec_name}' has proxied=false (origin IP exposed).")

        elif rtype in ("cloudflare_worker_script", "cloudflare_workers_script"):
            for pb, prel in _extract_blocks(body, "plain_text_binding"):
                pkv = _kv(pb)
                bname = str(pkv.get("name", ""))
                bval = str(pkv.get("text", ""))
                if _SECRET_KEY_RE.search(bname) or _SECRET_VAL_RE.search(bval):
                    _emit(findings, "CFZM008", fpath, base_line + prel, ref, f"Worker stores secret '{bname}' in plain_text_binding.")


def scan_yaml(path: Path, findings: List[Finding]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    fpath = str(path)
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if re.match(r"^(noTLSVerify|no_tls_verify)\s*:\s*true\b", s, re.I):
            _emit(findings, "CFZM004", fpath, lineno, f"cloudflared:{path.name}", "Cloudflared tunnel config sets noTLSVerify: true.")


def scan_toml(path: Path, findings: List[Finding]) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    fpath = str(path)
    wname = str(data.get("name", path.stem))
    for k, v in (data.get("vars") or {}).items():
        if _SECRET_KEY_RE.search(str(k)) or _SECRET_VAL_RE.search(str(v)):
            _emit(findings, "CFZM008", fpath, 1, f"wrangler:{wname}", f"wrangler.toml [vars] exposes secret '{k}' in plaintext.")


def scan_json(path: Path, findings: List[Finding]) -> None:
    raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    fpath = str(path)
    if not isinstance(raw, dict):
        return
    data = raw["result"] if isinstance(raw.get("result"), dict) else raw

    rules = list(data.get("waf_rules", []))
    if isinstance(data.get("rules"), list):
        rules.extend(data["rules"])
    for rs in data.get("waf_rulesets", []):
        if isinstance(rs, dict) and isinstance(rs.get("rules"), list):
            rules.extend(rs["rules"])
    for idx, r in enumerate(rules, 1):
        if not isinstance(r, dict):
            continue
        act = str(r.get("action", "")).lower()
        expr = str(r.get("expression", "")).strip()
        if act == "skip" and _BROAD_EXPR.match(expr):
            _emit(findings, "CFZM001", fpath, idx, f"waf_rule:{idx}", f"WAF skip rule has broad expression '{expr}'.")
        if act == "allow" and _BROAD_EXPR.match(expr):
            _emit(findings, "CFZM002", fpath, idx, f"waf_rule:{idx}", f"WAF allow rule unconditionally permits '{expr}'.")

    policies = list(data.get("access_policies", []))
    if "decision" in data and "include" in data:
        policies.append(data)
    for idx, pol in enumerate(policies, 1):
        if not isinstance(pol, dict):
            continue
        dec = str(pol.get("decision", "allow")).lower()
        inc = pol.get("include") or []
        if any(isinstance(i, dict) and "everyone" in i for i in inc) and dec in ("allow", "bypass", ""):
            _emit(findings, "CFZM003", fpath, idx, f"access_policy:{pol.get('name', idx)}", "Zero Trust Access policy allows 'everyone'.")

    for idx, tun in enumerate(data.get("tunnels", []), 1):
        if not isinstance(tun, dict):
            continue
        gor = tun.get("originRequest") or {}
        if isinstance(gor, dict) and (gor.get("noTLSVerify") is True or gor.get("no_tls_verify") is True):
            _emit(findings, "CFZM004", fpath, idx, f"tunnel:{tun.get('name', idx)}", "Tunnel sets noTLSVerify=true.")

    zs = data.get("zone_settings")
    if isinstance(zs, dict):
        if str(zs.get("ssl", "")).lower() in ("off", "flexible"):
            _emit(findings, "CFZM005", fpath, 1, "zone_settings", f"Zone SSL mode is '{zs.get('ssl')}'.")
        if str(zs.get("min_tls_version", "")) in ("1.0", "1.1") or str(zs.get("always_use_https", "")).lower() in ("off", "false"):
            _emit(findings, "CFZM006", fpath, 1, "zone_settings", "Weak min_tls_version (<1.2) or always_use_https disabled.")

    ds = data.get("dnssec")
    if isinstance(ds, dict) and str(ds.get("status", "")).lower() in ("disabled", "off", "false"):
        _emit(findings, "CFZM007", fpath, 1, "dnssec", "DNSSEC is disabled.")
    for rec in data.get("dns_records", []):
        if isinstance(rec, dict) and str(rec.get("type", "")).upper() in ("A", "AAAA", "CNAME") and rec.get("proxied") is False:
            rn = str(rec.get("name", "")).lower()
            if rn.split(".")[0] in _SENSITIVE_HOSTS or rn in _SENSITIVE_HOSTS:
                _emit(findings, "CFZM007", fpath, 1, f"dns:{rn}", f"Sensitive DNS record '{rn}' is unproxied.")

    for w in data.get("workers", []):
        if not isinstance(w, dict):
            continue
        for b in w.get("plain_text_bindings", []):
            if isinstance(b, dict) and (_SECRET_KEY_RE.search(str(b.get("name", ""))) or _SECRET_VAL_RE.search(str(b.get("text", "")))):
                _emit(findings, "CFZM008", fpath, 1, f"worker:{w.get('name', 'worker')}", f"Worker plaintext secret binding '{b.get('name')}'.")


def scan_targets(targets: Iterable[str]) -> Dict[str, Any]:
    files = discover_files(targets)
    findings: List[Finding] = []
    for fp in files:
        ext = fp.suffix.lower()
        if ext == ".tf":
            scan_terraform(fp, findings)
        elif ext in (".yml", ".yaml"):
            scan_yaml(fp, findings)
        elif ext == ".toml":
            scan_toml(fp, findings)
        elif ext == ".json":
            scan_json(fp, findings)
    findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0.0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0.0)
    score = max(0.0, 100.0 - penalty)
    status = "PASS" if not findings else "FAIL"
    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": round(score, 2),
        "status": status,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
        "upgrade_paths": {
            "pro_solo": {"sku": "LS-112", "price_usd": 99, "summary": UPGRADE_PRO_TEXT, "url": WEBSITE},
            "enterprise_200_seat": {"sku": "LS-100", "price_usd": 699, "summary": UPGRADE_ENT_TEXT, "url": WEBSITE},
        },
    }


def render_text(result: Dict[str, Any]) -> str:
    lines = [
        "=" * 80,
        f"{PRODUCT_NAME} ({SKU}) v{__version__} — Free Offline Cloudflare WAF & Zero Trust Scanner",
        "=" * 80,
        f"Status: {result['status']} | Score: {result['score']:.1f}/100 | Files: {result['files_scanned']} | Rules: {result['rules_evaluated']} (CFZM001-CFZM008)",
        f"Findings: {len(result['findings'])} (CRITICAL={result['severity_counts']['CRITICAL']}, HIGH={result['severity_counts']['HIGH']})",
        "-" * 80,
    ]
    if not result["findings"]:
        lines.append("PASS — Zero critical Cloudflare WAF, Zero Trust Access, Tunnel, TLS, or Worker issues found.")
    else:
        for i, f in enumerate(result["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['resource']} | {f['file_path']}:{f['line']}) — {f['title']}")
            lines.append(f"     Detail: {f['message']}")
            lines.append(f"     Fix   : {f['remediation']}")
    lines.extend([
        "-" * 80,
        f"UPGRADE (Solo Pro)      : {UPGRADE_PRO_TEXT}",
        f"UPGRADE (200-Seat Org)  : {UPGRADE_ENT_TEXT}",
        f"Laabe Studio Catalog    : {WEBSITE}",
        "=" * 80,
    ])
    return "\n".join(lines) + "\n"


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {PRODUCT_NAME} (`{SKU}`) — Free Cloudflare WAF & Zero Trust Scan",
        "",
        f"- **Status**: `{result['status']}` | **Score**: **{result['score']:.1f}/100** | **Findings**: `{len(result['findings'])}`",
        "",
    ]
    if not result["findings"]:
        lines.append("All 8 core Cloudflare WAF & Zero Trust checks (`CFZM001`–`CFZM008`) passed.")
    else:
        lines.extend(["| # | Severity | Rule | Resource | Detail |", "| :---: | :---: | :--- | :--- | :--- |"])
        for i, f in enumerate(result["findings"], 1):
            lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['resource']}` | {f['message']} |")
    lines.extend([
        "",
        "---",
        f"- **Need all 30 Cloudflare rules (`CFZ001`–`CFZ030`), `--policy`, Executive HTML & SARIF 2.1.0?** Upgrade to **{UPGRADE_PRO_TEXT}** -> {WEBSITE}",
        f"- **Equipping an entire engineering org (200 seats)?** Upgrade to **{UPGRADE_ENT_TEXT}** -> {WEBSITE}",
    ])
    return "\n".join(lines) + "\n"


def should_fail(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    if fail_on.upper() == "NONE":
        return False
    thresh = SEVERITY_ORDER.get(fail_on.upper(), 3)
    return any(SEVERITY_ORDER.get(str(f["severity"]).upper(), 0) >= thresh for f in findings)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudflare_waf_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dependency Cloudflare WAF, Access & Tunnel Scanner (MIT)",
    )
    p.add_argument("targets", nargs="*", help="Files or directories to scan (.tf, .json, .yml, .yaml, .toml)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report to file instead of stdout")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 CFZM001-CFZM008 core rules")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.domain}) {r.title}")
        return 0
    if not args.targets:
        parser.error("At least one target file or directory is required (or use --list-rules).")
    res = scan_targets(args.targets)
    if args.format == "json":
        out = json.dumps(res, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out = render_markdown(res)
    else:
        out = render_text(res)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        print(out, end="")
    return 1 if should_fail(res["findings"], args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
