#!/usr/bin/env python3
"""OAuthGate Mini (Product #31) — 单文件零依赖离线 OAuth 2.1 / PKCE / OIDC 快速安全扫描器。

版权所有 (c) 2026 QuanTong Master Inc (Brand: Laabe Studio) — MIT License
官网与专业版升级目录: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

VERSION = "1.0.0"

# 8 条高危核心规则目录（OGM001-OGM008）
RULES: list[dict[str, str]] = [
    {
        "id": "OGM001",
        "severity": "CRITICAL",
        "title": "PKCE S256 Missing or 'plain' Downgrade Allowed",
        "ref": "OAuth 2.1 §4.1.1 / RFC 9700",
        "remediation": "Enforce pkce_required=true with S256 exclusively and remove 'plain'.",
    },
    {
        "id": "OGM002",
        "severity": "CRITICAL",
        "title": "Deprecated Implicit or ROPC (Password) Grant Enabled",
        "ref": "OAuth 2.1 §10.1 / RFC 9700",
        "remediation": "Disable 'implicit', token-bearing response_types, and 'password' grants.",
    },
    {
        "id": "OGM003",
        "severity": "CRITICAL",
        "title": "Non-HTTPS Issuer or SSRF/Insecure OIDC Discovery Endpoint",
        "ref": "OIDC Discovery 1.0 / RFC 8414",
        "remediation": "Serve issuer and all OIDC endpoints over HTTPS on non-internal authorized hosts.",
    },
    {
        "id": "OGM004",
        "severity": "CRITICAL",
        "title": "Wildcard, Non-HTTPS, or Open-Redirect Redirect URI",
        "ref": "OAuth 2.1 §2.3.1 / RFC 9700 §4.1",
        "remediation": "Use exact HTTPS redirect URIs without '*', fragments '#', '..' traversal, or redirect query keys.",
    },
    {
        "id": "OGM005",
        "severity": "HIGH",
        "title": "Public Client Exposes Static Secret",
        "ref": "OAuth 2.1 §2.1 / RFC 8252",
        "remediation": "Configure SPA/native clients with token_endpoint_auth_method='none' and remove embedded secrets.",
    },
    {
        "id": "OGM006",
        "severity": "HIGH",
        "title": "Excessive Access Token TTL or Missing Refresh Token Rotation",
        "ref": "OAuth 2.1 §4.3 / RFC 9700 §4.14",
        "remediation": "Cap access_token_ttl_seconds <= 3600 and enable refresh_token_rotation + reuse detection.",
    },
    {
        "id": "OGM007",
        "severity": "HIGH",
        "title": "Wildcard Scopes or Missing Token Audience Binding",
        "ref": "OAuth 2.1 §3.3 / RFC 8707",
        "remediation": "Replace wildcard scopes ('*', 'admin:*') with least-privilege scopes and set explicit API audiences.",
    },
    {
        "id": "OGM008",
        "severity": "CRITICAL",
        "title": "Private JWK Material Leak or Unsafe 'none'/HS256 Signing Algorithm",
        "ref": "RFC 7517 / RFC 8725",
        "remediation": "Strip private JWK fields (d/p/q/k), forbid alg='none' and symmetric HS* in public OIDC metadata/tokens.",
    },
]

RULE_INDEX = {r["id"]: r for r in RULES}
SEVERITY_WEIGHT = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 6.0, "LOW": 2.0}
OPEN_REDIRECT_KEYS = {"next", "redirect", "redirect_uri", "redirect_url", "return", "return_to", "url", "target", "goto"}
PRIVATE_JWK_FIELDS = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}


@dataclass
class MiniFinding:
    """单条轻量扫描发现。"""

    rule_id: str
    severity: str
    title: str
    location: str
    message: str
    remediation: str
    standard_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "location": self.location,
            "message": self.message,
            "remediation": self.remediation,
            "standard_ref": self.standard_ref,
        }


@dataclass
class MiniReport:
    """轻量扫描报告汇总。"""

    source: str
    score: float
    grade: str
    passed: bool
    findings: list[MiniFinding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "OAuthGate Mini",
            "product": "Product #31 (Free Lead Magnet)",
            "version": VERSION,
            "source": self.source,
            "score": round(self.score, 2),
            "grade": self.grade,
            "passed": self.passed,
            "summary": self.summary,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "upgrade_pro": "https://laabe-studio.pages.dev/",
        }


def _emit(rule_id: str, location: str, message: str) -> MiniFinding:
    r = RULE_INDEX[rule_id]
    return MiniFinding(
        rule_id=r["id"],
        severity=r["severity"],
        title=r["title"],
        location=location,
        message=message,
        remediation=r["remediation"],
        standard_ref=r["ref"],
    )


def _is_internal_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]")
    if host in {"localhost", "metadata.google.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return host.endswith(".internal") or host.endswith(".local")


def _decode_jwt_header(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {}
    try:
        pad = "=" * ((4 - len(parts[0]) % 4) % 4)
        return json.loads(base64.urlsafe_b64decode(parts[0] + pad).decode("utf-8"))
    except Exception:
        return {}


def audit_payload(data: dict[str, Any], source: str = "<memory>", expected_issuer: str | None = None, strict: bool = False) -> MiniReport:
    """对 OAuth/OIDC JSON 配置执行 8 条核心安全检查。"""
    findings: list[MiniFinding] = []

    # 定位 Discovery 文档
    disc = None
    for k in ("oidc_discovery", "discovery", "openid_configuration"):
        if isinstance(data.get(k), dict):
            disc = data[k]
            break
    if disc is None and any(k in data for k in ("issuer", "authorization_endpoint", "token_endpoint")):
        disc = data

    if isinstance(disc, dict):
        # OGM001: Discovery PKCE
        pkce = disc.get("code_challenge_methods_supported")
        if not isinstance(pkce, list) or "S256" not in pkce:
            findings.append(_emit("OGM001", "discovery.code_challenge_methods_supported", "Discovery does not advertise PKCE 'S256'."))
        if isinstance(pkce, list) and any(str(m).lower() == "plain" for m in pkce):
            findings.append(_emit("OGM001", "discovery.code_challenge_methods_supported", "Discovery allows insecure PKCE 'plain' downgrade."))

        # OGM002: Discovery Implicit / ROPC
        grants = [str(g).lower() for g in (disc.get("grant_types_supported") or []) if isinstance(g, str)]
        rtypes = [str(r).lower() for r in (disc.get("response_types_supported") or []) if isinstance(r, str)]
        if "implicit" in grants or any("token" in r.split() for r in rtypes):
            findings.append(_emit("OGM002", "discovery.grant_types_supported", "Discovery enables deprecated Implicit grant / token response_type."))
        if "password" in grants:
            findings.append(_emit("OGM002", "discovery.grant_types_supported", "Discovery enables deprecated ROPC ('password') grant."))

        # OGM003: Issuer & Endpoints HTTPS / SSRF
        issuer = disc.get("issuer")
        if not isinstance(issuer, str) or urlparse(issuer).scheme.lower() != "https" or urlparse(issuer).query or urlparse(issuer).fragment:
            findings.append(_emit("OGM003", "discovery.issuer", f"Issuer '{issuer}' must be a canonical https:// URL without query/fragment."))
        elif expected_issuer and issuer.rstrip("/") != expected_issuer.rstrip("/"):
            findings.append(_emit("OGM003", "discovery.issuer", f"Issuer '{issuer}' does not match expected '{expected_issuer}'."))

        for ep in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
            val = disc.get(ep)
            if isinstance(val, str) and val.strip():
                p = urlparse(val)
                if p.scheme.lower() != "https" or not p.hostname:
                    findings.append(_emit("OGM003", f"discovery.{ep}", f"Endpoint '{ep}' ({val}) must use HTTPS."))
                elif _is_internal_host(p.hostname):
                    findings.append(_emit("OGM003", f"discovery.{ep}", f"Endpoint '{ep}' targets internal/SSRF host '{p.hostname}'."))

        # OGM008: Discovery signing algs
        algs = disc.get("id_token_signing_alg_values_supported")
        if isinstance(algs, list):
            bad = [a for a in algs if isinstance(a, str) and a.lower() in {"none", "rs1", "hs256", "hs384", "hs512"}]
            if bad:
                findings.append(_emit("OGM008", "discovery.id_token_signing_alg_values_supported", f"Unsafe signing algorithm(s) advertised: {', '.join(bad)}."))

    # 定位客户端配置
    clients: list[dict[str, Any]] = []
    for k in ("clients", "oauth_clients"):
        if isinstance(data.get(k), list):
            clients.extend(c for c in data[k] if isinstance(c, dict))
    if not clients and disc is not data and "client_id" in data:
        clients.append(data)

    for idx, c in enumerate(clients):
        cid = str(c.get("client_id") or f"client[{idx}]")
        loc = f"client:{cid}"
        ctype = str(c.get("client_type") or "confidential").lower()
        is_public = ctype in {"public", "spa", "native", "mobile", "browser"}
        is_native = ctype in {"native", "mobile", "desktop"}
        grants = [str(g).lower() for g in (c.get("grant_types") or []) if isinstance(g, str)]
        rtypes = [str(r).lower() for r in (c.get("response_types") or []) if isinstance(r, str)]

        # OGM001: Client PKCE
        if c.get("pkce_required") is not True:
            findings.append(_emit("OGM001", f"{loc}.pkce_required", f"Client '{cid}' does not enforce pkce_required=true."))
        pm = c.get("pkce_methods")
        if isinstance(pm, list) and (any(str(m).lower() == "plain" for m in pm) or "S256" not in pm):
            findings.append(_emit("OGM001", f"{loc}.pkce_methods", f"Client '{cid}' pkce_methods={pm} must allow 'S256' only."))

        # OGM002: Implicit / ROPC
        if "implicit" in grants or any("token" in r.split() for r in rtypes):
            findings.append(_emit("OGM002", f"{loc}.grant_types", f"Client '{cid}' enables deprecated Implicit flow."))
        if "password" in grants:
            findings.append(_emit("OGM002", f"{loc}.grant_types", f"Client '{cid}' enables deprecated ROPC ('password') grant."))

        # OGM004: Redirect URIs
        for r_idx, uri in enumerate(c.get("redirect_uris") or []):
            if not isinstance(uri, str) or not uri.strip():
                continue
            p = urlparse(uri.strip())
            reasons: list[str] = []
            if "*" in uri:
                reasons.append("wildcard '*'")
            if "#" in uri or p.fragment:
                reasons.append("fragment '#'")
            if ".." in p.path:
                reasons.append("path traversal '..'")
            if p.query and OPEN_REDIRECT_KEYS.intersection({k.lower() for k in parse_qs(p.query).keys()}):
                reasons.append("open-redirect query param")
            if p.scheme.lower() == "http" and not (is_native and (p.hostname or "") in {"127.0.0.1", "::1"}):
                reasons.append("plaintext http://")
            if p.scheme.lower() in {"javascript", "data", "file"}:
                reasons.append(f"dangerous scheme '{p.scheme}:'")
            if reasons:
                findings.append(_emit("OGM004", f"{loc}.redirect_uris[{r_idx}]", f"Unsafe redirect URI '{uri}': {', '.join(reasons)}."))

        # OGM005: Public client static secret
        auth_m = str(c.get("token_endpoint_auth_method") or ("none" if is_public else "private_key_jwt")).lower()
        if is_public and (c.get("client_secret") or auth_m in {"client_secret_basic", "client_secret_post"}):
            findings.append(_emit("OGM005", f"{loc}.token_endpoint_auth_method", f"Public client '{cid}' holds a static client_secret or secret-based auth '{auth_m}'."))

        # OGM006: Access Token TTL & Refresh Token rotation
        at_ttl = c.get("access_token_ttl_seconds")
        if isinstance(at_ttl, (int, float)) and (at_ttl <= 0 or at_ttl > 3600):
            findings.append(_emit("OGM006", f"{loc}.access_token_ttl_seconds", f"Client '{cid}' access_token_ttl_seconds={at_ttl}s exceeds 3600s."))
        if "refresh_token" in grants and (c.get("refresh_token_rotation") is not True or c.get("refresh_token_reuse_detection") is not True):
            findings.append(_emit("OGM006", f"{loc}.refresh_token", f"Client '{cid}' refresh tokens must enable rotation and reuse detection."))

        # OGM007: Wildcard scopes & audience
        raw_scopes = c.get("scopes") or []
        scopes = raw_scopes.split() if isinstance(raw_scopes, str) else [str(s) for s in raw_scopes]
        bad_scopes = [s for s in scopes if "*" in s or s.lower() in {"all", "root", "superuser"}]
        if bad_scopes:
            findings.append(_emit("OGM007", f"{loc}.scopes", f"Client '{cid}' uses overly broad scope(s): {', '.join(bad_scopes)}."))
        auds = c.get("audiences") or c.get("audience")
        aud_list = [auds] if isinstance(auds, str) and auds.strip() else ([str(a) for a in auds] if isinstance(auds, list) else [])
        if not aud_list or any(a == "*" for a in aud_list):
            findings.append(_emit("OGM007", f"{loc}.audiences", f"Client '{cid}' lacks explicit API audience binding."))

    # OGM008: JWKS 私钥泄露与样本 JWT alg='none'
    jwks_keys = []
    if isinstance(data.get("jwks"), dict) and isinstance(data["jwks"].get("keys"), list):
        jwks_keys.extend(data["jwks"]["keys"])
    if isinstance(data.get("keys"), list):
        jwks_keys.extend(data["keys"])

    for idx, jwk in enumerate(jwks_keys):
        if not isinstance(jwk, dict):
            continue
        leaked = sorted(PRIVATE_JWK_FIELDS.intersection(jwk.keys()))
        if leaked or str(jwk.get("kty", "")).lower() == "oct":
            findings.append(_emit("OGM008", f"jwks.keys[{idx}]", f"Public JWKS leaks private/symmetric key field(s): {', '.join(leaked or ['kty=oct'])}."))
        alg = str(jwk.get("alg", "")).lower()
        if alg in {"none", "rs1", "hs256", "hs384", "hs512"}:
            findings.append(_emit("OGM008", f"jwks.keys[{idx}].alg", f"JWK uses unsafe algorithm '{jwk.get('alg')}'."))

    for idx, tok in enumerate(data.get("tokens") or []):
        hdr = _decode_jwt_header(tok) if isinstance(tok, str) else (tok.get("header", {}) if isinstance(tok, dict) else {})
        if str(hdr.get("alg", "")).lower() in {"none", "rs1"}:
            findings.append(_emit("OGM008", f"tokens[{idx}].header.alg", f"JWT uses unsafe algorithm '{hdr.get('alg')}'."))

    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0.0
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHT.get(f.severity, 5.0)
    score = max(0.0, round(100.0 - penalty, 2))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    passed = (len(findings) == 0) if strict else (summary["CRITICAL"] == 0 and summary["HIGH"] == 0)
    return MiniReport(source=source, score=score, grade=grade, passed=passed, findings=findings, summary=summary)


def render_report(report: MiniReport, fmt: str) -> str:
    """渲染 Text / JSON / Markdown 报告。"""
    key = fmt.lower()
    if key == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if key in ("md", "markdown"):
        lines = [
            "# OAuthGate Mini Audit Report (Free — Product #31)",
            "",
            f"- **Source:** `{report.source}`",
            f"- **Score:** `{report.score:.2f} / 100` (Grade **{report.grade}**)",
            f"- **CI Gate:** **{'PASS' if report.passed else 'FAIL'}**",
            "",
        ]
        if not report.findings:
            lines.append("All 8 core OAuth 2.1 / PKCE / OIDC checks passed.")
        else:
            lines.extend(["| # | Severity | Rule | Location | Message |", "| ---: | --- | --- | --- | --- |"])
            for i, f in enumerate(report.findings, 1):
                lines.append(f"| {i} | **{f.severity}** | `{f.rule_id}` | `{f.location}` | {f.message} |")
        lines.extend(
            [
                "",
                "---",
                "Need **26 OAuth 2.1/OIDC rules + SARIF 2.1.0 + RSA/EC key-strength checks**? Upgrade to **OAuthGate Pro (LS-49, $89)** or pair with **ReDoSGuard Pro (LS-50, $99)** at https://laabe-studio.pages.dev/",
            ]
        )
        return "\n".join(lines) + "\n"

    lines = [
        f"OAuthGate Mini v{VERSION} (Free Product #31) — OAuth 2.1 / PKCE / OIDC Fast Scanner",
        "=" * 76,
        f"Source  : {report.source}",
        f"Score   : {report.score:.2f} / 100 (Grade {report.grade}) | CI Gate: {'PASS' if report.passed else 'FAIL'}",
        f"Summary : CRITICAL={report.summary.get('CRITICAL', 0)}  HIGH={report.summary.get('HIGH', 0)}",
        "-" * 76,
    ]
    if not report.findings:
        lines.append("All 8 core OAuth 2.1 / PKCE / OIDC checks passed.")
    else:
        for i, f in enumerate(report.findings, 1):
            lines.append(f"[{i:02d}] [{f.severity}] {f.rule_id} — {f.title}")
            lines.append(f"     Location : {f.location}")
            lines.append(f"     Detail   : {f.message}")
            lines.append(f"     Fix      : {f.remediation}")
    lines.append("-" * 76)
    lines.append("Upgrade to OAuthGate Pro (LS-49, $89) & ReDoSGuard Pro (LS-50, $99): https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oauthgate_mini",
        description="OAuthGate Mini (Free) — Zero-Dependency Offline OAuth 2.1 / PKCE / OIDC Fast Scanner",
    )
    parser.add_argument("target", nargs="?", help="Path to OAuth/OIDC JSON config file")
    parser.add_argument("--expected-issuer", help="Expected canonical HTTPS OIDC issuer URL")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--out", help="Write report to output file")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on any finding")
    parser.add_argument("--rules", action="store_true", help="List all 8 built-in rules and exit")
    args = parser.parse_args(argv)

    if args.rules:
        print(f"OAuthGate Mini Built-In Rules ({len(RULES)} core checks):")
        for r in RULES:
            print(f"  {r['id']} [{r['severity']:8s}] {r['title']} ({r['ref']})")
        return 0

    if not args.target:
        parser.print_help()
        return 0

    path = Path(args.target)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Error reading JSON file '{path}': {exc}", file=sys.stderr)
        return 2

    if not isinstance(data, dict):
        print("Input JSON root must be an object.", file=sys.stderr)
        return 2

    report = audit_payload(data, source=str(path), expected_issuer=args.expected_issuer, strict=args.strict)
    rendered = render_report(report, args.format)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
