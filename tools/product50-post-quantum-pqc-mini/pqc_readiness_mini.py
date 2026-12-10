#!/usr/bin/env python3
"""PostQuantumPQC Mini (Product50 — 50th Milestone Edition Free MIT) — 单文件零依赖后量子密码与 CBOM 离线扫描器。

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/
Licensed under the MIT License.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
__edition__ = "50th Milestone Edition"

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 22, "HIGH": 14, "MEDIUM": 7, "LOW": 3, "INFO": 0}

SUPPORTED_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".conf", ".cnf", ".cfg", ".yaml", ".yml", ".security", ".txt"}
SUPPORTED_BASENAMES = {"sshd_config", "ssh_config", "openssl.cnf", "java.security", "nginx.conf", "envoy.yaml"}

OID_MAP: Dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.5.4.3": "CN",
}

PQC_TLS_GROUPS = ("x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem768", "mlkem1024", "x25519kyber768draft00")
PQC_SSH_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


@dataclass(frozen=True)
class RuleDef:
    rule_id: str
    severity: str
    title: str
    remediation: str
    nist_ref: str


RULES: List[RuleDef] = [
    RuleDef("PQCM001", "CRITICAL", "Legacy TLS 1.0 / 1.1 / SSLv3 Protocol Enabled",
            "Disable SSLv2/SSLv3/TLSv1/TLSv1.1 and enforce TLSv1.3.", "RFC 8996 / NIST SP 800-52r2"),
    RuleDef("PQCM002", "HIGH", "TLS Configuration Missing Post-Quantum Hybrid KEX (X25519MLKEM768)",
            "Configure TLSv1.3 with X25519MLKEM768:SecP256r1MLKEM768:X25519.", "NIST FIPS 203 (ML-KEM)"),
    RuleDef("PQCM003", "CRITICAL", "X.509 Certificate Uses Weak RSA Key (< 3072-bit, incl. RSA-1024/2048)",
            "Upgrade transitional certificates to RSA >=3072 / ECDSA P-384 and plan ML-DSA-65 (FIPS 204).", "NIST IR 8547 / FIPS 204"),
    RuleDef("PQCM004", "CRITICAL", "Broken MD5 or SHA-1 Signature / Hash Algorithm Detected",
            "Replace MD5/SHA-1 with SHA-384/SHA-512 or NIST FIPS 204/205 PQC signatures.", "NIST SP 800-131A"),
    RuleDef("PQCM005", "HIGH", "Weak Cipher Suite Enabled (RC4 / 3DES / CBC / Static RSA)",
            "Enforce AEAD TLS 1.3 suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).", "RFC 8446 / CNSA 2.0"),
    RuleDef("PQCM006", "HIGH", "OpenSSH Missing PQC Hybrid KEX or Allowing ssh-rsa / ssh-dss",
            "Set KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com and drop ssh-rsa.", "OpenSSH 9.9+ / FIPS 203"),
    RuleDef("PQCM007", "MEDIUM", "AES-128 Prioritized Without 256-Bit AEAD Quantum Margin",
            "Prefer AES-256-GCM or ChaCha20-Poly1305 to keep >=128-bit security under Grover's algorithm.", "CNSA 2.0"),
    RuleDef("PQCM008", "HIGH", "Classical Certificate Validity Crosses 2030 Q-Day Transition Cutoff",
            "Shorten classical certificate lifetimes and schedule automated PQC certificate rotation.", "NIST IR 8547 / HNDL"),
]

RULE_MAP: Dict[str, RuleDef] = {r.rule_id: r for r in RULES}


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    lb = data[offset]
    offset += 1
    if lb < 0x80:
        length = lb
    else:
        n = lb & 0x7F
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    return tag, data[offset : offset + length], offset + length


def _walk_der(data: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, val, pos = _read_tlv(data, pos)
        out.append((tag, val))
    return out


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def parse_pem_cert_info(der: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {"subject": "UNKNOWN", "sig_alg": "UNKNOWN", "pub_alg": "UNKNOWN", "key_bits": 0, "not_after_year": 0, "is_pqc": False}
    try:
        tag, val, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return info
        top = _walk_der(val)
        tbs = _walk_der(top[0][1])
        sig_items = _walk_der(top[1][1])
        if sig_items and sig_items[0][0] == 0x06:
            info["sig_alg"] = OID_MAP.get(_decode_oid(sig_items[0][1]), _decode_oid(sig_items[0][1]))
        idx = 1 if (tbs and tbs[0][0] == 0xA0) else 0
        if len(tbs) > idx + 5:
            val_items = _walk_der(tbs[idx + 3][1])
            if len(val_items) >= 2:
                t_tag, t_bytes = val_items[1]
                t_str = t_bytes.decode("ascii", errors="ignore")
                if t_tag == 0x17 and len(t_str) >= 6:
                    yy = int(t_str[:2])
                    info["not_after_year"] = 2000 + yy if yy < 50 else 1900 + yy
                elif t_tag == 0x18 and len(t_str) >= 8:
                    info["not_after_year"] = int(t_str[:4])
            # Extract CN
            for _, rdn in _walk_der(tbs[idx + 4][1]):
                for _, atv in _walk_der(rdn):
                    its = _walk_der(atv)
                    if len(its) >= 2 and its[0][0] == 0x06 and _decode_oid(its[0][1]) == "2.5.4.3":
                        info["subject"] = its[1][1].decode("utf-8", errors="ignore")
            # Extract SPKI
            spki = _walk_der(tbs[idx + 5][1])
            alg_seq = _walk_der(spki[0][1])
            if alg_seq and alg_seq[0][0] == 0x06:
                oid = _decode_oid(alg_seq[0][1])
                info["pub_alg"] = OID_MAP.get(oid, oid)
            raw_key = spki[1][1][1:] if len(spki) >= 2 and len(spki[1][1]) > 1 else b""
            if info["pub_alg"] == "RSA" and raw_key:
                _, rsa_seq, _ = _read_tlv(raw_key, 0)
                rparts = _walk_der(rsa_seq)
                if rparts and rparts[0][0] == 0x02:
                    info["key_bits"] = len(rparts[0][1].lstrip(b"\x00")) * 8
            elif info["pub_alg"].startswith(("ML-DSA", "SLH-DSA")):
                info["is_pqc"] = True
                info["key_bits"] = len(raw_key) * 8
            if info["sig_alg"].startswith(("ML-DSA", "SLH-DSA")):
                info["is_pqc"] = True
    except Exception:
        pass
    return info


def _find_line(lines: List[str], pattern: str) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, 1):
        if line.strip().startswith("#"):
            continue
        if rx.search(line):
            return idx
    return 1


def _collect_files(targets: List[Path]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for t in targets:
        if t.is_file():
            r = t.resolve()
            if r not in seen:
                seen.add(r)
                found.append(t)
        elif t.is_dir():
            for p in sorted(t.rglob("*")):
                if not p.is_file() or any(part.startswith(".") or part == "__pycache__" for part in p.parts):
                    continue
                if p.suffix.lower() in SUPPORTED_EXTENSIONS or any(b in p.name.lower() for b in SUPPORTED_BASENAMES):
                    r = p.resolve()
                    if r not in seen:
                        seen.add(r)
                        found.append(p)
    return found


def scan_paths(targets: List[Path], fail_on: str = "HIGH") -> Dict[str, Any]:
    files = _collect_files(targets)
    findings: List[Dict[str, Any]] = []
    cbom_assets: List[Dict[str, Any]] = []

    def add(rule_id: str, file_path: str, line: int, message: str) -> None:
        r = RULE_MAP[rule_id]
        findings.append({
            "rule_id": r.rule_id,
            "severity": r.severity,
            "title": r.title,
            "file_path": file_path,
            "line": max(1, line),
            "message": message,
            "remediation": r.remediation,
            "nist_ref": r.nist_ref,
        })

    for path in files:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        lines = raw.splitlines()
        active = "\n".join(l for l in lines if not l.strip().startswith("#"))
        low = active.lower()
        fpath = str(path)

        # 1. PEM/X.509 certificate checks
        cert_rx = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----", re.MULTILINE)
        has_cert = False
        for m in cert_rx.finditer(raw):
            has_cert = True
            ln = raw[: m.start()].count("\n") + 1
            try:
                der = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
                ci = parse_pem_cert_info(der)
            except Exception:
                ci = {"subject": "UNKNOWN", "sig_alg": "UNKNOWN", "pub_alg": "UNKNOWN", "key_bits": 0, "not_after_year": 0, "is_pqc": False}

            cbom_assets.append({
                "asset_type": "certificate",
                "name": ci["subject"],
                "algorithm": f"{ci['pub_alg']}-{ci['key_bits']}" if ci["key_bits"] else ci["pub_alg"],
                "quantum_safe": ci["is_pqc"],
                "file_path": fpath,
                "line": ln,
            })

            if ci["pub_alg"] == "RSA" and 0 < ci["key_bits"] < 3072:
                add("PQCM003", fpath, ln, f"Certificate CN={ci['subject']} uses RSA-{ci['key_bits']} (<3072-bit PQC floor).")
            if "md5" in ci["sig_alg"].lower() or "sha1" in ci["sig_alg"].lower():
                add("PQCM004", fpath, ln, f"Certificate CN={ci['subject']} signed with broken hash `{ci['sig_alg']}`.")
            if not ci["is_pqc"] and ci["not_after_year"] >= 2030:
                add("PQCM008", fpath, ln, f"Classical certificate CN={ci['subject']} expires in {ci['not_after_year']} (>=2030 Q-Day cutoff).")

        if has_cert:
            continue

        # 2. SSH config checks
        is_ssh = "sshd_config" in path.name.lower() or "ssh_config" in path.name.lower() or bool(re.search(r"(?im)^\s*KexAlgorithms\b", active))
        if is_ssh:
            has_ssh_pqc = any(k in low for k in PQC_SSH_KEX)
            cbom_assets.append({
                "asset_type": "ssh_kex",
                "name": path.name,
                "algorithm": "mlkem768x25519-sha256" if has_ssh_pqc else "Classical-SSH-KEX",
                "quantum_safe": has_ssh_pqc,
                "file_path": fpath,
                "line": _find_line(lines, r"KexAlgorithms"),
            })
            if not has_ssh_pqc or re.search(r"\b(ssh-rsa|ssh-dss)\b", low):
                add("PQCM006", fpath, _find_line(lines, r"KexAlgorithms|HostKeyAlgorithms|ssh-rsa|ssh-dss"),
                    "OpenSSH lacks hybrid PQC KEX (`mlkem768x25519-sha256` / `sntrup761x25519-sha512`) or allows `ssh-rsa`/`ssh-dss`.")
            if re.search(r"\b(hmac-sha1|hmac-md5|diffie-hellman-group\d+-sha1)\b", low):
                add("PQCM004", fpath, _find_line(lines, r"sha1|md5"), "OpenSSH references legacy SHA-1 or MD5 algorithm.")
            continue

        # 3. TLS / Nginx / Envoy / OpenSSL config checks
        if re.search(r"\b(sslv2|sslv3|tlsv1(?:\.0|\.1)?(?![.\d])|tlsv1_0|tlsv1_1)\b", active, re.IGNORECASE) and "disabledalgorithms" not in low:
            add("PQCM001", fpath, _find_line(lines, r"sslv2|sslv3|tlsv1(?:\.0|\.1)?(?![.\d])|tlsv1_0|tlsv1_1"),
                "Legacy SSLv3 / TLS 1.0 / TLS 1.1 protocol enabled.")

        is_tls_cfg = bool(re.search(r"\b(ssl_protocols|tls_minimum_protocol_version|minprotocol|ssl_ecdh_curve|ecdh_curves)\b", low))
        if is_tls_cfg:
            has_pqc_group = any(g in low for g in PQC_TLS_GROUPS)
            cbom_assets.append({
                "asset_type": "tls_config",
                "name": path.name,
                "algorithm": "TLSv1.3+X25519MLKEM768" if has_pqc_group else "Classical-TLS",
                "quantum_safe": has_pqc_group,
                "file_path": fpath,
                "line": _find_line(lines, r"ssl_protocols|tls_minimum_protocol_version|minprotocol"),
            })
            if not has_pqc_group:
                add("PQCM002", fpath, _find_line(lines, r"ssl_ecdh_curve|ecdh_curves|groups|ssl_protocols|minprotocol"),
                    "TLS configuration omits NIST FIPS 203 hybrid PQC key exchange (`X25519MLKEM768`).")

        cleaned = re.sub(r"![A-Za-z0-9_+-]+", "", active)
        if re.search(r"\b(rc4|3des|des-cbc3|tls_rsa_with_[a-z0-9_]+|krsa|aes\d+-cbc)\b", cleaned, re.IGNORECASE) and "disabledalgorithms" not in low:
            add("PQCM005", fpath, _find_line(lines, r"rc4|3des|des-cbc3|tls_rsa_with_|krsa|cbc"),
                "Weak cipher suite (RC4 / 3DES / CBC / Static RSA) enabled.")

        if re.search(r"(?:hash|digest|mac|signature|alg)\s*[:=]\s*[\"']?(md5|sha1|sha-1)\b", cleaned, re.IGNORECASE):
            add("PQCM004", fpath, _find_line(lines, r"md5|sha1|sha-1"), "Broken MD5 or SHA-1 hash referenced in crypto config.")

        has_128 = bool(re.search(r"(?<![a-z0-9])(aes128|aes-128|aes_128)(?![a-z0-9])", cleaned, re.IGNORECASE))
        has_256 = bool(re.search(r"(?<![a-z0-9])(aes256|aes-256|aes_256|chacha20)(?![a-z0-9])", cleaned, re.IGNORECASE))
        if has_128 and not has_256:
            add("PQCM007", fpath, _find_line(lines, r"aes128|aes-128|aes_128"),
                "AES-128 configured without AES-256-GCM / ChaCha20-Poly1305 quantum security margin.")

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["file_path"], f["line"], f["rule_id"]))
    counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    penalty = 0
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        penalty += SEVERITY_PENALTY.get(f["severity"], 0)

    score = max(0.0, 100.0 - min(100.0, float(penalty)))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    status = "FAIL" if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in findings) else "PASS"
    safe_assets = sum(1 for a in cbom_assets if a["quantum_safe"])
    pqc_pct = round((safe_assets / len(cbom_assets)) * 100.0, 1) if cbom_assets else round(score, 1)

    return {
        "sku": "Product50",
        "edition": __edition__,
        "version": __version__,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": round(score, 1),
        "grade": grade,
        "status": status,
        "pqc_readiness_percent": pqc_pct,
        "severity_counts": counts,
        "cbom_preview": {
            "total_assets": len(cbom_assets),
            "quantum_safe_assets": safe_assets,
            "assets": cbom_assets,
        },
        "findings": findings,
    }


def render_text(report: Dict[str, Any], show_cbom: bool = False) -> str:
    lines = [
        "=" * 76,
        f"PostQuantumPQC Mini (Product50 — {report['edition']}, Free MIT)",
        "=" * 76,
        f"Status: {report['status']} | Score: {report['score']}/100 (Grade {report['grade']}) | PQC Readiness: {report['pqc_readiness_percent']}%",
        f"Files: {report['files_scanned']} | CBOM Assets: {report['cbom_preview']['total_assets']} (Quantum-Safe: {report['cbom_preview']['quantum_safe_assets']})",
        f"Findings: {len(report['findings'])} (CRITICAL={report['severity_counts']['CRITICAL']}, HIGH={report['severity_counts']['HIGH']}, MEDIUM={report['severity_counts']['MEDIUM']})",
        "-" * 76,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core Post-Quantum Cryptography readiness violations found.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line']}) — {f['message']}")
            lines.append(f"     Fix: {f['remediation']} [{f['nist_ref']}]")
    if show_cbom and report["cbom_preview"]["assets"]:
        lines.append("-" * 76)
        lines.append("CBOM Inventory Preview:")
        for a in report["cbom_preview"]["assets"]:
            tag = "PQC-SAFE" if a["quantum_safe"] else "VULNERABLE"
            lines.append(f"  * [{tag}] {a['asset_type']} | {a['name']} | {a['algorithm']} ({a['file_path']}:{a['line']})")
    lines.append("-" * 76)
    lines.append("Upgrade for all 30 PQC rules, CycloneDX 1.6 --cbom-out, --policy & SARIF 2.1.0 -> LS-103 ($89) or LS-100 200-Seat Crown Suite ($699): https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# PostQuantumPQC Mini (`Product50` — {report['edition']})",
        "",
        f"- **Status**: `{report['status']}` | **Score**: **{report['score']}/100** (`Grade {report['grade']}`) | **PQC Readiness**: **{report['pqc_readiness_percent']}%**",
        f"- **Files Scanned**: `{report['files_scanned']}` | **CBOM Assets**: `{report['cbom_preview']['total_assets']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("All 8 core NIST FIPS 203/204/205 Post-Quantum Cryptography checks passed.")
    else:
        lines.extend(["| # | Severity | Rule | Location | Message |", "| :---: | :---: | :--- | :--- | :--- |"])
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc_readiness_mini.py",
        description="PostQuantumPQC Mini (50th Milestone Edition) — Free Zero-Dependency PQC & CBOM Scanner",
    )
    parser.add_argument("targets", nargs="*", help="PEM/X.509 certificates or TLS/SSH/OpenSSL config files or directories.")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    parser.add_argument("--cbom-summary", action="store_true", help="Include CBOM inventory preview in text output.")
    parser.add_argument("--output", help="Write report to output file.")
    parser.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (PQCM001..PQCM008).")
    parser.add_argument("--version", action="store_true", help="Print version.")
    args = parser.parse_args(argv)

    if args.version:
        sys.stdout.write(f"PostQuantumPQC Mini (Product50 — {__edition__}) v{__version__}\n")
        return 0
    if args.list_rules:
        if args.format == "json":
            sys.stdout.write(json.dumps([r.__dict__ for r in RULES], indent=2) + "\n")
        else:
            for r in RULES:
                sys.stdout.write(f"{r.rule_id} [{r.severity:<8}] {r.title} [{r.nist_ref}]\n")
        return 0
    if not args.targets:
        parser.error("Provide at least one target file or directory.")

    report = scan_paths([Path(t) for t in args.targets], fail_on=args.fail_on)
    if args.format == "json":
        out_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out_txt = render_markdown(report)
    else:
        out_txt = render_text(report, show_cbom=args.cbom_summary)

    if args.output:
        Path(args.output).write_text(out_txt, encoding="utf-8")
    else:
        sys.stdout.write(out_txt)
    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
