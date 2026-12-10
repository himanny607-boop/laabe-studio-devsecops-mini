#!/usr/bin/env python3
"""Product 58 — PostQuantumCBOM Mini: Free Zero-Dependency Post-Quantum Crypto & TLS 1.3 CBOM Scanner (MIT).

8 Core Rules (PQCM001-PQCM008) with built-in HNDL Quantum Exposure Preview.
Upgrade Path:
  - LS-128 ($129 Dark-Gold Flagship): Post-Quantum Crypto & TLS 1.3 Migration Guard Pro
    (32 rules PQC001-PQC032, full CycloneDX 1.6 CBOM & NIST FIPS 203/204/205 generator cbom_engine.py & --cbom,
     Luxury Dark-Gold Executive HTML, --policy, SARIF 2.1.0 across 8 stacks)
  - LS-115 ($799 = $2.66/seat): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
Website: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

__version__ = "1.0.0"
SKU = "Product58"
PRODUCT_NAME = "PostQuantumCBOM Mini"
VENDOR = "QuanTong Master Inc (Brand: Laabe Studio)"
WEBSITE = "https://laabe-studio.pages.dev/"
UPSELL_LS128 = (
    "Upgrade to LS-128 ($129 — Dark-Gold Flagship) — "
    "Post-Quantum Crypto & TLS 1.3 Migration Guard Pro "
    "(32 rules PQC001-PQC032, CycloneDX 1.6 CBOM & NIST FIPS 203/204/205 generator cbom_engine.py --cbom, "
    "Dark-Gold Executive HTML, --policy, SARIF 2.1.0 across Nginx/Envoy/HAProxy/OpenSSL/Terraform/Java/Python/Go)"
)
UPSELL_LS115 = (
    "Or equip 300 engineers with LS-115 ($799 = $2.66/seat) — "
    "900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite"
)

SUPPORTED_EXTENSIONS = {".conf", ".cnf", ".cfg", ".yaml", ".yml", ".json", ".tf", ".py", ".go", ".java", ".security", ".properties"}
EXCLUDED_DIRS = {".git", "__pycache__", ".terraform", "node_modules", ".venv", "venv"}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
SEVERITY_PENALTY = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 2}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    domain: str
    title: str
    remediation: str
    nist_target: str
    hndl_weight: int


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    domain: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    nist_target: str
    hndl_weight: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "nist_target": self.nist_target,
            "hndl_weight": self.hndl_weight,
        }


RULES: List[MiniRule] = [
    MiniRule(
        "PQCM001", "CRITICAL", "TLS Protocol",
        "Deprecated TLS 1.0 / TLS 1.1 / SSLv3 Protocol Enabled",
        "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLSv1.3 with hybrid PQC key exchange.",
        "TLS 1.3 + NIST FIPS 203 (ML-KEM)",
        25,
    ),
    MiniRule(
        "PQCM002", "HIGH", "Hybrid PQC KEM",
        "Missing Post-Quantum Hybrid Key Exchange (X25519MLKEM768 / SecP256r1MLKEM768)",
        "Configure hybrid post-quantum TLS groups: X25519MLKEM768:SecP256r1MLKEM768.",
        "NIST FIPS 203 (ML-KEM-768)",
        20,
    ),
    MiniRule(
        "PQCM003", "CRITICAL", "Asymmetric RSA",
        "Weak RSA-1024 Key Size or Static RSA Key Exchange (TLS_RSA_*)",
        "Eliminate RSA-1024 and static RSA ciphers; migrate to TLS 1.3 + ML-KEM-768 / ML-DSA-65.",
        "NIST FIPS 203 / FIPS 204",
        25,
    ),
    MiniRule(
        "PQCM004", "HIGH", "HNDL Exposure",
        "Quantum-Vulnerable RSA-2048 or Standalone ECC P-256 HNDL Exposure",
        "Inventory RSA-2048/ECC P-256 in a CycloneDX 1.6 CBOM and migrate to FIPS 203/204.",
        "NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)",
        20,
    ),
    MiniRule(
        "PQCM005", "CRITICAL", "Hash Integrity",
        "Broken Hash Algorithm (MD5 or SHA-1) Detected",
        "Replace MD5 and SHA-1 with CNSA 2.0 compliant SHA-384, SHA-512, or SHA3-384.",
        "NSA CNSA 2.0 (SHA-384 / SHA-512)",
        15,
    ),
    MiniRule(
        "PQCM006", "CRITICAL", "Symmetric Crypto",
        "Broken Symmetric Cipher (RC4 / 3DES / DES / AES-ECB) Detected",
        "Migrate symmetric encryption to AES-256-GCM or ChaCha20-Poly1305.",
        "NSA CNSA 2.0 (AES-256-GCM)",
        20,
    ),
    MiniRule(
        "PQCM007", "CRITICAL", "Key Exposure",
        "Hardcoded Private Key PEM Block or Static Encryption/JWT Secret",
        "Revoke hardcoded keys immediately and load key material from KMS/HSM or Vault.",
        "NIST SC-12 / KMS Envelope",
        25,
    ),
    MiniRule(
        "PQCM008", "HIGH", "Cert Validation",
        "TLS Certificate Verification Bypassed (InsecureSkipVerify / verify=False / CERT_NONE)",
        "Remove InsecureSkipVerify: true, verify=False, and CERT_NONE; enforce strict CA pinning.",
        "NIST SP 800-52r2",
        15,
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def discover_files(targets: List[str]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for target in targets:
        p = Path(target)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in EXCLUDED_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(child)
    return found


def _active_lines(text: str) -> List[tuple[int, str]]:
    out: List[tuple[int, str]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        low = s.lower()
        if any(t in low for t in ("no-sslv3", "no-tlsv10", "no-tlsv11", "disabledalgorithms", "!rc4", "!3des", "!md5", "!sha1")):
            continue
        out.append((idx, line))
    return out


def _first_match_line(lines: List[tuple[int, str]], pattern: str) -> Optional[int]:
    rx = re.compile(pattern, re.IGNORECASE)
    for ln, line in lines:
        if rx.search(line):
            return ln
    return None


def _emit(findings: List[MiniFinding], rule_id: str, file_path: str, line: int, evidence: str) -> None:
    r = RULE_MAP[rule_id]
    findings.append(
        MiniFinding(
            rule_id=r.rule_id,
            severity=r.severity,
            domain=r.domain,
            title=r.title,
            file_path=file_path,
            line=line,
            evidence=evidence,
            remediation=r.remediation,
            nist_target=r.nist_target,
            hndl_weight=r.hndl_weight,
        )
    )


def scan_targets(targets: List[str]) -> Dict[str, Any]:
    files = discover_files(targets)
    findings: List[MiniFinding] = []
    hybrid_detected = False

    for fp in files:
        raw = fp.read_text(encoding="utf-8", errors="replace")
        fp_str = str(fp)
        lines = _active_lines(raw)
        joined = "\n".join(line for _, line in lines)

        if re.search(r"(X25519MLKEM768|SecP256r1MLKEM768|ML-KEM|ML-DSA|SLH-DSA)", joined, re.IGNORECASE):
            hybrid_detected = True

        # PQCM001: TLS 1.0 / 1.1 / SSLv3
        ln = _first_match_line(lines, r"\b(TLSv1(?:\.0)?(?!\.\d)|TLSv1\.1|TLSv1_0|TLSv1_1|VersionTLS10|VersionTLS11|PROTOCOL_TLSv1(?!_2|_3)|PROTOCOL_SSLv23|SSLv3|SSLv2)\b")
        if ln is not None:
            _emit(findings, "PQCM001", fp_str, ln, "Deprecated TLS 1.0 / TLS 1.1 / SSLv3 protocol enabled")

        # PQCM002: Missing Hybrid PQC KEM on TLS server/proxy configs
        is_tls_cfg = bool(re.search(r"(ssl_protocols|ssl_ecdh_curve|common_tls_context|ssl-default-bind|tls_params)", joined, re.IGNORECASE))
        if is_tls_cfg and not re.search(r"(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768|ML-KEM)", joined, re.IGNORECASE):
            ln2 = _first_match_line(lines, r"(ssl_ecdh_curve|ssl_protocols|ecdh_curves|tls_params)") or 1
            _emit(findings, "PQCM002", fp_str, ln2, "TLS gateway config omits X25519MLKEM768 / SecP256r1MLKEM768 hybrid KEM")

        # PQCM003: Weak RSA-1024 or Static RSA key exchange
        ln = _first_match_line(lines, r"(?:\bRSA[-_ ]?(?:512|1024)\b|\bRSA_1024\b|key_size\s*=\s*(?:512|1024)|\bTLS_RSA_WITH_[A-Z0-9_]+|\bkRSA\b)")
        if ln is not None:
            _emit(findings, "PQCM003", fp_str, ln, "Weak RSA-512/1024 or static RSA key exchange (TLS_RSA_*) detected")

        # PQCM004: Quantum-vulnerable RSA-2048/4096 or standalone ECC P-256
        ln = _first_match_line(lines, r"\b(RSA[-_ ]?(?:2048|3072|4096)|RSA_2048|key_size\s*=\s*2048|prime256v1|secp256r1|P-256|ECC_NIST_P256)\b")
        if ln is not None and not re.search(r"(X25519MLKEM768|SecP256r1MLKEM768|ML-KEM|ML-DSA)", joined, re.IGNORECASE):
            _emit(findings, "PQCM004", fp_str, ln, "Quantum-vulnerable RSA-2048 or standalone ECC P-256 exposed to HNDL attacks")

        # PQCM005: Broken hash MD5 / SHA-1
        ln = _first_match_line(lines, r"(?:\bhashlib\.md5\b|\bhashlib\.sha1\b|crypto/md5|crypto/sha1|MessageDigest\.getInstance\(['\"](?:MD5|SHA-?1)['\"]\)|\bSHA1withRSA\b|\bMD5withRSA\b|default_md\s*=\s*(?:md5|sha1)\b)")
        if ln is not None:
            _emit(findings, "PQCM005", fp_str, ln, "Broken cryptographic hash (MD5 or SHA-1) detected")

        # PQCM006: Broken symmetric cipher RC4 / 3DES / DES / AES-ECB
        ln = _first_match_line(lines, r"\b(RC4|3DES|DES-CBC3|DESede|AES/ECB|MODE_ECB|ECB_MODE|Blowfish)\b")
        if ln is not None:
            _emit(findings, "PQCM006", fp_str, ln, "Broken symmetric cipher (RC4 / 3DES / DES / AES-ECB) detected")

        # PQCM007: Hardcoded Private Key PEM or static secret
        if re.search(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", raw):
            pem_ln = _first_match_line(lines, r"BEGIN .*PRIVATE KEY") or 1
            _emit(findings, "PQCM007", fp_str, pem_ln, "Hardcoded Private Key PEM block detected")
        else:
            ln = _first_match_line(lines, r"\b(AES_KEY|ENCRYPTION_KEY|JWT_SECRET|HMAC_KEY|MASTER_KEY)\s*[:=]\s*b?['\"][A-Za-z0-9_\-/+=!@#$%^&*]{12,}['\"]")
            if ln is not None:
                _emit(findings, "PQCM007", fp_str, ln, "Hardcoded symmetric encryption key or JWT secret detected")

        # PQCM008: TLS verification bypass
        ln = _first_match_line(lines, r"(InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|allow_insecure\s*:\s*true)")
        if ln is not None:
            _emit(findings, "PQCM008", fp_str, ln, "TLS certificate or hostname verification disabled")

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_rank.get(x.severity, 9), x.rule_id, x.file_path, x.line))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    hndl_preview = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 2)
        hndl_preview += f.hndl_weight
    score = max(0, 100 - penalty)
    hndl_preview = min(100, hndl_preview)
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F"))))
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "FAIL"

    return {
        "sku": SKU,
        "product_name": PRODUCT_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "website": WEBSITE,
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": score,
        "grade": grade,
        "status": status,
        "hybrid_pqc_detected": hybrid_detected,
        "hndl_exposure_preview": hndl_preview,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
        "upgrade_paths": {
            "flagship_pro": {
                "sku": "LS-128",
                "price_usd": 129,
                "edition": "Dark-Gold Flagship PQC & CycloneDX 1.6 CBOM Guard Pro",
                "summary": UPSELL_LS128,
                "url": WEBSITE,
            },
            "enterprise_suite": {
                "sku": "LS-115",
                "price_usd": 799,
                "seats": 300,
                "summary": UPSELL_LS115,
                "url": WEBSITE,
            },
        },
    }


def render_text(result: Dict[str, Any]) -> str:
    c = result["severity_counts"]
    lines = [
        "=" * 86,
        f"{PRODUCT_NAME} ({SKU}) v{__version__} — Free MIT Zero-Dependency PQC & CBOM Scanner",
        f"{VENDOR} | {WEBSITE}",
        "=" * 86,
        f"Status        : {result['status']}  |  PQC Score: {result['score']}/100 (Grade {result['grade']})",
        f"Files Scanned : {result['files_scanned']}  |  Core Rules: {result['rules_evaluated']}  |  HNDL Exposure Preview: {result['hndl_exposure_preview']}/100",
        f"Findings      : CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} MEDIUM={c['MEDIUM']} LOW={c['LOW']} (Total={len(result['findings'])})",
        "-" * 86,
    ]
    if not result["findings"]:
        lines.append("PASS — Zero core Post-Quantum Cryptography or TLS 1.3 violations detected.")
    else:
        for idx, f in enumerate(result["findings"], 1):
            lines.append(f"[{idx:02d}] {f['rule_id']} [{f['severity']}] ({f['domain']}) {f['title']}")
            lines.append(f"     Location    : {f['file_path']}:{f['line']}")
            lines.append(f"     Evidence    : {f['evidence']}")
            lines.append(f"     NIST Target : {f['nist_target']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.extend([
        "-" * 86,
        f"[DARK-GOLD PRO] {UPSELL_LS128}",
        f"[ENTERPRISE]    {UPSELL_LS115}",
        f"Explore       : {WEBSITE}",
        "=" * 86,
    ])
    return "\n".join(lines) + "\n"


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {PRODUCT_NAME} ({SKU}) — Free Post-Quantum Crypto & CBOM Scan Report",
        "",
        f"- **Status**: `{result['status']}` | **Score**: `{result['score']}/100` (Grade `{result['grade']}`)",
        f"- **HNDL Exposure Preview**: `{result['hndl_exposure_preview']}/100` | **Files Scanned**: `{result['files_scanned']}`",
        "",
    ]
    if not result["findings"]:
        lines.append("> **PASS** — All 8 core Post-Quantum Cryptography & TLS 1.3 checks passed.")
    else:
        lines.append("| # | Rule | Severity | Domain | Location | NIST Target | Finding |")
        lines.append("| :-: | :--- | :---: | :--- | :--- | :--- | :--- |")
        for idx, f in enumerate(result["findings"], 1):
            lines.append(
                f"| {idx} | `{f['rule_id']}` | **{f['severity']}** | {f['domain']} | "
                f"`{f['file_path']}:{f['line']}` | {f['nist_target']} | {f['title']} |"
            )
    lines.extend([
        "",
        "---",
        "> 🚀 **Need full 32-rule coverage (`PQC001`–`PQC032`), full CycloneDX 1.6 CBOM & NIST FIPS 203/204/205 Generator (`cbom_engine.py` & `--cbom`), Dark-Gold Executive HTML & SARIF 2.1.0?**",
        f"> - **{UPSELL_LS128}**",
        f"> - **{UPSELL_LS115}**",
        f"> - Website: {WEBSITE}",
        "",
    ])
    return "\n".join(lines)


def render_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n"


def should_fail(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    if threshold >= 99:
        return False
    return any(SEVERITY_ORDER.get(f["severity"].upper(), 0) >= threshold for f in findings)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pqc_cbom_mini.py",
        description=f"{PRODUCT_NAME} ({SKU}) — Free Zero-Dependency Post-Quantum Crypto & CBOM Scanner (MIT)",
    )
    p.add_argument("targets", nargs="*", help="Files or directories to scan (Nginx/Envoy/OpenSSL/Terraform/Python/Go/Java)")
    p.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write output report to file")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core PQCM001-PQCM008 rules and exit")
    p.add_argument("--version", action="version", version=f"{PRODUCT_NAME} ({SKU}) v{__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.domain:<16s}) {r.title}")
        return 0
    if not args.targets:
        parser.error("At least one target file or directory is required (or use --list-rules).")
    result = scan_targets(args.targets)
    if args.format == "json":
        rendered = render_json(result)
    elif args.format == "markdown":
        rendered = render_markdown(result)
    else:
        rendered = render_text(result)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 1 if should_fail(result["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
