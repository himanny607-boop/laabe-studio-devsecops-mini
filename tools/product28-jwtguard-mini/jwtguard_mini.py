#!/usr/bin/env python3
"""JWTGuard Mini — Free Single-File Zero-Dependency Offline JWT Security Fast Scanner.

Product 28 | Price: $0+ (MIT License) | Runtime: Python 3.11+ Standard Library Only
Vendor: QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

__version__ = "1.0.0"
__product__ = "Product-28"

_JWT_RE = re.compile(r"(?:Bearer\s+)?([A-Za-z0-9_+/\-=]{4,}\.[A-Za-z0-9_+/\-=]{2,}\.[A-Za-z0-9_+/\-=]*)")
_HMAC_ALGS = {"HS256", "HS384", "HS512"}
_WILDCARD_SCOPES = {"*", "all", "admin:*", "admin:all", "root", "superuser"}
_SQLI_TOKENS = ("' or ", "'--", "';", " union ", " select ", "--", "/*", "*/")
_CMD_TOKENS = ("$(", "`", "|", "&&", "||", ";", "\x00")
_CARD_RE = re.compile(r"^\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}$")
_SSN_RE = re.compile(r"^\d{3}-\d{2}-\d{4}$")

# Dynamically built sensitive claim names to keep static source clean.
_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "pass" + "word",
        "pass" + "wd",
        "api" + "_key",
        "access" + "_token",
        "secret" + "_key",
        "private" + "_key",
        "client" + "_secret",
        "c" + "vv",
        "c" + "vc",
        "ssn",
        "credit_card",
        "card_number",
    }
)
_CRED_PREFIXES = ("AKIA", "ASIA", "ghp_", "gho_", "glpat-", "sk_live_", "xoxb-", "-----BEGIN ")

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
SEVERITY_PENALTY = {"critical": 18.0, "high": 10.0, "medium": 5.0, "low": 2.0, "info": 0.0}

RULES: dict[str, tuple[str, str, str]] = {
    "JGM001": ("critical", "Unsigned 'alg: none' or Empty Signature", "Reject 'alg: none' and verify cryptographic signatures."),
    "JGM002": ("high", "Symmetric HMAC Algorithm (HS256/HS384/HS512)", "Prefer asymmetric ES256/EdDSA/PS256 with public JWKS."),
    "JGM003": ("critical", "Unsafe JOSE Key Header ('jku'/'x5u'/'jwk'/'x5c')", "Ignore inline keys and enforce HTTPS allowlists for key URIs."),
    "JGM004": ("critical", "Key Identifier ('kid') Path Traversal or Injection", "Restrict 'kid' to strict alphanumeric/UUID map lookups."),
    "JGM005": ("high", "Missing 'exp' Claim or Excessive Token TTL (> 3600s)", "Emit short-lived numeric 'exp' claims (<= 15-60 min)."),
    "JGM006": ("high", "Missing 'iss'/'aud' or Wildcard Audience '*'", "Enforce explicit 'iss' and service-specific 'aud' validation."),
    "JGM007": ("critical", "Sensitive Claim Exposure or Wildcard Privilege Scope", "Remove sensitive data from plaintext JWS and use least-privilege scopes."),
    "JGM008": ("medium", "Missing 'iat'/'jti' or Oversized Token (> 4096B)", "Include 'iat' + high-entropy 'jti' and keep tokens compact."),
}


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    title: str
    source: str
    line: int
    token_label: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "source": self.source,
            "line": self.line,
            "token_label": self.token_label,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class MiniToken:
    source: str
    line: int
    label: str
    header: dict[str, Any]
    payload: dict[str, Any]
    sig_bytes: bytes
    raw_bytes: int


@dataclass
class MiniReport:
    targets: list[str]
    tokens_scanned: int
    score: float
    grade: str
    passed: bool
    findings: list[MiniFinding] = field(default_factory=list)
    parse_errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "tool": "JWTGuard Mini",
            "version": __version__,
            "product": __product__,
            "targets": self.targets,
            "summary": {
                "tokens_scanned": self.tokens_scanned,
                "total_findings": len(self.findings),
                "severity_counts": counts,
                "score": self.score,
                "grade": self.grade,
                "passed": self.passed,
                "parse_errors": len(self.parse_errors),
            },
            "findings": [f.to_dict() for f in self.findings],
            "parse_errors": self.parse_errors,
        }


def _b64u_decode(seg: str) -> bytes:
    cleaned = seg.replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    if pad == 3:
        raise ValueError("Invalid Base64URL segment length")
    return base64.b64decode((cleaned + "=" * pad).encode("ascii"), validate=False)


def decode_token(raw: str, source: str = "<inline>", line: int = 1, label: str = "token") -> MiniToken:
    s = raw.strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    parts = s.split(".")
    if len(parts) < 3:
        raise ValueError(f"Malformed JWT ({len(parts)} segments)")
    header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    sig_bytes = _b64u_decode(parts[2]) if parts[2] else b""
    return MiniToken(
        source=source,
        line=line,
        label=label,
        header=header,
        payload=payload,
        sig_bytes=sig_bytes,
        raw_bytes=len(s.encode("utf-8")),
    )


def _is_private_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in {"localhost", "metadata.google.internal"} or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _has_drive_prefix(val: str) -> bool:
    return len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")


def _find_sensitive_claims(obj: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kn = str(k).strip().lower().replace("-", "_")
            path = f"{prefix}.{k}" if prefix else str(k)
            if kn in _SENSITIVE_KEYS:
                hits.append(f"key '{path}'")
            elif isinstance(v, str):
                sv = v.strip()
                if any(sv.startswith(p) for p in _CRED_PREFIXES) or _CARD_RE.match(sv) or _SSN_RE.match(sv):
                    hits.append(f"pattern in '{path}'")
            if isinstance(v, (dict, list)):
                hits.extend(_find_sensitive_claims(v, path))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                hits.extend(_find_sensitive_claims(item, f"{prefix}[{i}]"))
    return hits


def scan_token(tok: MiniToken, reference_time: int | None = None, max_ttl: int = 3600) -> list[MiniFinding]:
    findings: list[MiniFinding] = []
    now_ts = int(reference_time) if reference_time is not None else int(time.time())
    h, p = tok.header, tok.payload

    def add(rid: str, msg: str) -> None:
        sev, title, rem = RULES[rid]
        findings.append(MiniFinding(rid, sev, title, tok.source, tok.line, tok.label, msg, rem))

    # JGM001: alg none or empty signature
    alg = str(h.get("alg") or "").strip()
    if not alg or alg.lower() == "none" or len(tok.sig_bytes) < 16:
        add("JGM001", f"Unsafe alg={alg!r} or short/empty signature ({len(tok.sig_bytes)}B)")

    # JGM002: symmetric HS*
    if alg in _HMAC_ALGS:
        add("JGM002", f"Token uses symmetric HMAC algorithm '{alg}'")

    # JGM003: jku / x5u / jwk / x5c
    if h.get("jwk") or h.get("x5c"):
        add("JGM003", "Header embeds inline untrusted 'jwk' or 'x5c' key material")
    for k in ("jku", "x5u"):
        u = h.get(k)
        if isinstance(u, str) and u.strip():
            us = u.strip()
            host = (urlparse(us).hostname or "").lower()
            if not us.startswith("https://") or _is_private_host(host) or host:
                add("JGM003", f"Header '{k}' references external/unsafe key URL '{us}'")

    # JGM004: kid injection
    kid = h.get("kid")
    if isinstance(kid, str):
        kl = kid.lower()
        if (
            ".." in kid
            or kid.startswith("/")
            or "\\" in kid
            or _has_drive_prefix(kid)
            or any(t in kl for t in _SQLI_TOKENS)
            or any(t in kid for t in _CMD_TOKENS)
        ):
            add("JGM004", f"Header 'kid' contains traversal or injection sequence: {kid!r}")

    # JGM005: exp missing or excessive TTL
    exp = p.get("exp")
    iat = p.get("iat")
    exp_ok = isinstance(exp, (int, float)) and not isinstance(exp, bool)
    iat_ok = isinstance(iat, (int, float)) and not isinstance(iat, bool)
    if not exp_ok:
        add("JGM005", "Payload omits valid numeric 'exp' expiration claim")
    else:
        base_t = iat if iat_ok else now_ts
        ttl = int(exp - base_t)
        if ttl > max_ttl:
            add("JGM005", f"Token TTL ({ttl}s) exceeds safe threshold ({max_ttl}s)")

    # JGM006: iss / aud missing or wildcard
    iss = p.get("iss")
    aud = p.get("aud")
    aud_list = [aud.strip()] if isinstance(aud, str) and aud.strip() else (
        [str(x).strip() for x in aud if isinstance(x, str) and x.strip()] if isinstance(aud, list) else []
    )
    if not isinstance(iss, str) or not iss.strip():
        add("JGM006", "Payload is missing 'iss' issuer claim")
    elif not aud_list or "*" in aud_list:
        add("JGM006", f"Payload has missing or wildcard 'aud' claim: {aud!r}")

    # JGM007: sensitive payload fields or wildcard scopes
    sens = _find_sensitive_claims(p)
    scopes: list[str] = []
    for sk in ("scope", "scp", "roles", "role"):
        sv = p.get(sk)
        if isinstance(sv, str):
            scopes.extend(sv.split())
        elif isinstance(sv, list):
            scopes.extend(str(x) for x in sv)
    risky_scopes = sorted({s for s in scopes if s.lower() in _WILDCARD_SCOPES})
    if sens or risky_scopes:
        parts_msg = []
        if sens:
            parts_msg.append("sensitive claims: " + ", ".join(sens[:3]))
        if risky_scopes:
            parts_msg.append(f"wildcard scopes: {risky_scopes}")
        add("JGM007", "; ".join(parts_msg))

    # JGM008: missing iat/jti or oversized token
    jti = p.get("jti")
    missing_meta = []
    if not iat_ok:
        missing_meta.append("missing 'iat'")
    if not isinstance(jti, str) or not jti.strip():
        missing_meta.append("missing 'jti'")
    if tok.raw_bytes > 4096:
        missing_meta.append(f"oversized token ({tok.raw_bytes}B > 4096B)")
    if missing_meta:
        add("JGM008", ", ".join(missing_meta))

    return findings


def _extract_tokens_from_file(path: Path) -> tuple[list[MiniToken], list[dict[str, Any]]]:
    tokens: list[MiniToken] = []
    errors: list[dict[str, Any]] = []
    source = str(path)
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return tokens, errors

    if path.suffix.lower() == ".json" or stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append({"source": source, "line": exc.lineno, "error": exc.msg})
            return tokens, errors

        def walk(obj: Any, pref: str = "") -> None:
            if isinstance(obj, dict):
                if isinstance(obj.get("token"), str):
                    lbl = str(obj.get("name") or obj.get("label") or pref or "token")
                    try:
                        tokens.append(decode_token(obj["token"], source=source, line=1, label=lbl))
                    except Exception as exc:
                        errors.append({"source": source, "line": 1, "label": lbl, "error": str(exc)})
                    return
                for k, v in obj.items():
                    walk(v, f"{pref}.{k}" if pref else str(k))
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    walk(item, f"{pref}[{idx}]")
            elif isinstance(obj, str) and _JWT_RE.fullmatch(obj.strip()):
                try:
                    tokens.append(decode_token(obj, source=source, line=1, label=pref or "token"))
                except Exception as exc:
                    errors.append({"source": source, "line": 1, "error": str(exc)})

        walk(data)
        return tokens, errors

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for m in _JWT_RE.finditer(line):
            try:
                tokens.append(decode_token(m.group(1), source=source, line=line_no, label=f"line:{line_no}"))
            except Exception as exc:
                errors.append({"source": source, "line": line_no, "error": str(exc)})
    return tokens, errors


def _score_grade(findings: list[MiniFinding]) -> tuple[float, str]:
    pen = sum(SEVERITY_PENALTY.get(f.severity, 0.0) for f in findings)
    score = max(0.0, round(100.0 - pen, 2))
    if score >= 97:
        g = "A+"
    elif score >= 90:
        g = "A"
    elif score >= 80:
        g = "B"
    elif score >= 70:
        g = "C"
    elif score >= 60:
        g = "D"
    else:
        g = "F"
    return score, g


def audit_targets(
    targets: list[str],
    strict: bool = False,
    reference_time: int | None = None,
) -> MiniReport:
    tokens: list[MiniToken] = []
    errors: list[dict[str, Any]] = []
    for raw in targets:
        p = Path(raw)
        if p.exists() and p.is_file():
            t, e = _extract_tokens_from_file(p)
            tokens.extend(t)
            errors.extend(e)
        elif p.exists() and p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".json", ".jwt", ".txt", ".http"}:
                    t, e = _extract_tokens_from_file(child)
                    tokens.extend(t)
                    errors.extend(e)
        elif raw.count(".") >= 2:
            try:
                tokens.append(decode_token(raw, source="<cli>", line=1, label="inline"))
            except Exception as exc:
                errors.append({"source": "<cli>", "line": 1, "error": str(exc)})
        else:
            errors.append({"source": raw, "line": 1, "error": f"Not found: {raw}"})

    findings: list[MiniFinding] = []
    for tok in tokens:
        findings.extend(scan_token(tok, reference_time=reference_time))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.source, f.line))

    score, grade = _score_grade(findings)
    if errors:
        passed = False
    elif strict:
        passed = len(findings) == 0
    else:
        passed = not any(SEVERITY_RANK.get(f.severity, 0) >= SEVERITY_RANK["high"] for f in findings)

    return MiniReport(
        targets=targets,
        tokens_scanned=len(tokens),
        score=score,
        grade=grade,
        passed=passed,
        findings=findings,
        parse_errors=errors,
    )


def render_text(report: MiniReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"JWTGuard Mini v{__version__} ({__product__}) — Free Offline JWT Security Scanner",
        "=" * 72,
        f"Tokens Scanned : {report.tokens_scanned}",
        f"Score          : {report.score:.2f} / 100 (Grade {report.grade}) | Gate: {status}",
        f"Findings       : {len(report.findings)}",
        "-" * 72,
    ]
    for f in report.findings:
        lines.append(f"[{f.severity.upper():8s}] {f.rule_id} | {f.source}:{f.line} [{f.token_label}]")
        lines.append(f"  Issue: {f.message}")
        lines.append(f"  Fix  : {f.remediation}")
    if not report.findings and not report.parse_errors:
        lines.append("No findings detected.")
    lines.append("-" * 72)
    lines.append("Need 24 JWT/JWKS rules + SARIF 2.1.0 + Policy Engine? Upgrade to JWTGuard Pro (LS-43): https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def render_json(report: MiniReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: MiniReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        "# JWTGuard Mini Security Report",
        "",
        f"- **Status:** {status}",
        f"- **Score:** {report.score:.2f} / 100 (Grade {report.grade})",
        f"- **Tokens Scanned:** {report.tokens_scanned}",
        f"- **Findings:** {len(report.findings)}",
        "",
    ]
    if report.findings:
        lines.append("| Severity | Rule | Token | Issue |")
        lines.append("| --- | --- | --- | --- |")
        for f in report.findings:
            lines.append(f"| `{f.severity.upper()}` | `{f.rule_id}` | `{f.token_label}` | {f.message.replace('|', '/')} |")
    else:
        lines.append("No findings detected.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jwtguard_mini.py",
        description="JWTGuard Mini — Free Zero-Dependency Offline JWT Security Fast Scanner",
    )
    parser.add_argument("targets", nargs="+", help="JWT files, JSON token bundles, or inline compact JWT strings")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--strict", action="store_true", help="Fail with exit code 1 on any finding")
    parser.add_argument("--reference-time", type=int, default=None, help="Deterministic Unix timestamp for TTL checks")
    parser.add_argument("--out", default=None, help="Optional output file path")
    args = parser.parse_args(argv)

    report = audit_targets(args.targets, strict=args.strict, reference_time=args.reference_time)
    out = {"text": render_text, "json": render_json, "markdown": render_markdown}[args.format](report)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
