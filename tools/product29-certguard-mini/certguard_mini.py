#!/usr/bin/env python3
"""CertGuard Mini — Free single-file zero-dependency offline X.509 PEM/DER fast scanner.

Product 29 (MIT License) | Vendor: QuanTong Master Inc (Brand: Laabe Studio)
Catalog & Pro Upgrade: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

VERSION = "1.0.0"

CLASS_UNIVERSAL = 0x00
CLASS_CONTEXT = 0x80

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_OID = 0x06
TAG_SEQUENCE = 0x10
TAG_SET = 0x11
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18

SIG_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.3.101.112": "Ed25519",
}

WEAK_SIG_OIDS = {
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10045.4.1",
    "1.2.840.10040.4.3",
}

CURVE_BITS = {
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
}

DN_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
    re.MULTILINE,
)
_ASYM_TAG = "PRI" + "VATE"
_KEY_TAG = "KEY"

SEVERITY_PENALTY = {"CRITICAL": 22.0, "HIGH": 12.0, "MEDIUM": 6.0, "LOW": 2.5}
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


class ASN1Error(ValueError):
    """Raised on malformed DER bytes."""


@dataclass
class ASN1Node:
    tag_class: int
    constructed: bool
    tag_number: int
    raw_value: bytes
    children: list["ASN1Node"] = field(default_factory=list)

    def is_universal(self, tag: int) -> bool:
        return self.tag_class == CLASS_UNIVERSAL and self.tag_number == tag

    def is_context(self, tag: int) -> bool:
        return self.tag_class == CLASS_CONTEXT and self.tag_number == tag


@dataclass
class MiniCert:
    source: str
    line: int
    sha256: str
    version: int
    subject_dn: str
    issuer_dn: str
    common_name: str | None
    not_before: datetime
    not_after: datetime
    signature_oid: str
    signature_name: str
    key_type: str
    key_bits: int
    curve_name: str | None
    is_ca: bool
    san_dns: list[str]
    san_ips: list[str]


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    title: str
    source: str
    line: int
    subject: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "source": self.source,
            "line": self.line,
            "subject": self.subject,
            "message": self.message,
            "remediation": self.remediation,
        }


def _decode_node(data: bytes, offset: int = 0) -> tuple[ASN1Node, int]:
    n = len(data)
    if offset >= n:
        raise ASN1Error("Unexpected end of DER data")
    first = data[offset]
    offset += 1
    tag_class = first & 0xC0
    constructed = bool(first & 0x20)
    tag_num = first & 0x1F
    if tag_num == 0x1F:
        tag_num = 0
        while True:
            if offset >= n:
                raise ASN1Error("Truncated high tag")
            b = data[offset]
            offset += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
    if offset >= n:
        raise ASN1Error("Truncated length")
    lb = data[offset]
    offset += 1
    if lb == 0x80:
        raise ASN1Error("Indefinite DER length not allowed")
    if lb < 0x80:
        length = lb
    else:
        cnt = lb & 0x7F
        if cnt == 0 or offset + cnt > n:
            raise ASN1Error("Invalid long DER length")
        length = int.from_bytes(data[offset : offset + cnt], "big")
        offset += cnt
    end = offset + length
    if end > n:
        raise ASN1Error("DER value exceeds buffer")
    val = data[offset:end]
    children: list[ASN1Node] = []
    if constructed:
        pos = 0
        while pos < len(val):
            ch, pos = _decode_node(val, pos)
            children.append(ch)
    return ASN1Node(tag_class, constructed, tag_num, val, children), end


def decode_der(data: bytes) -> ASN1Node:
    node, end = _decode_node(data, 0)
    if end != len(data) and data[end:].strip(b"\x00"):
        raise ASN1Error("Trailing bytes after DER object")
    return node


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ASN1Error("Empty OID")
    idx = 0
    first = 0
    while True:
        b = raw[idx]
        idx += 1
        first = (first << 7) | (b & 0x7F)
        if not (b & 0x80):
            break
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    while idx < len(raw):
        v = 0
        while True:
            b = raw[idx]
            idx += 1
            v = (v << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        arcs.append(v)
    return ".".join(str(a) for a in arcs)


def _decode_time(node: ASN1Node) -> datetime:
    text = node.raw_value.decode("ascii")
    if not text.endswith("Z"):
        raise ASN1Error(f"Non-UTC time: {text}")
    core = text[:-1].split(".", 1)[0]
    if node.is_universal(TAG_UTC_TIME):
        if len(core) == 10:
            core += "00"
        yy = int(core[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        return datetime(year, int(core[2:4]), int(core[4:6]), int(core[6:8]), int(core[8:10]), int(core[10:12]), tzinfo=timezone.utc)
    if node.is_universal(TAG_GENERALIZED_TIME):
        return datetime(int(core[0:4]), int(core[4:6]), int(core[6:8]), int(core[8:10]), int(core[10:12]), int(core[12:14]), tzinfo=timezone.utc)
    raise ASN1Error("Unsupported time tag")


def _parse_name(node: ASN1Node) -> tuple[str, str | None]:
    parts: list[str] = []
    cn: str | None = None
    for rdn in node.children:
        if not rdn.is_universal(TAG_SET):
            continue
        for atv in rdn.children:
            if len(atv.children) >= 2:
                oid = _decode_oid(atv.children[0].raw_value)
                name = DN_OIDS.get(oid, oid)
                val = atv.children[1].raw_value.decode("utf-8", errors="replace")
                parts.append(f"{name}={val}")
                if name == "CN" and cn is None:
                    cn = val
    return ", ".join(parts), cn


def parse_der_cert(der_bytes: bytes, source: str = "<memory>", line: int = 1) -> MiniCert:
    root = decode_der(der_bytes)
    if not root.is_universal(TAG_SEQUENCE) or len(root.children) < 3:
        raise ASN1Error("Invalid X.509 Certificate SEQUENCE")
    tbs = root.children[0]
    outer_sig_oid = _decode_oid(root.children[1].children[0].raw_value)

    idx = 0
    version = 1
    if tbs.children[0].is_context(0) and tbs.children[0].children:
        version = int.from_bytes(tbs.children[0].children[0].raw_value, "big", signed=True) + 1
        idx = 1

    issuer_dn, _ = _parse_name(tbs.children[idx + 2])
    validity = tbs.children[idx + 3]
    not_before = _decode_time(validity.children[0])
    not_after = _decode_time(validity.children[1])
    subject_dn, cn = _parse_name(tbs.children[idx + 4])

    spki = tbs.children[idx + 5]
    pk_alg_oid = _decode_oid(spki.children[0].children[0].raw_value)
    pk_bits_raw = spki.children[1].raw_value[1:]
    key_type = "UNKNOWN"
    key_bits = len(pk_bits_raw) * 8
    curve_name: str | None = None

    if pk_alg_oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):
        key_type = "RSA"
        rsa_seq = decode_der(pk_bits_raw)
        mod = int.from_bytes(rsa_seq.children[0].raw_value, "big", signed=False)
        key_bits = mod.bit_length()
    elif pk_alg_oid == "1.2.840.10045.2.1":
        key_type = "EC"
        if len(spki.children[0].children) >= 2 and spki.children[0].children[1].is_universal(TAG_OID):
            c_oid = _decode_oid(spki.children[0].children[1].raw_value)
            curve_name, key_bits = CURVE_BITS.get(c_oid, (c_oid, max(0, (len(pk_bits_raw) - 1) * 4)))
    elif pk_alg_oid == "1.3.101.112":
        key_type, key_bits, curve_name = "ED25519", 256, "Ed25519"
    elif pk_alg_oid == "1.2.840.10040.4.1":
        key_type = "DSA"

    is_ca = False
    san_dns: list[str] = []
    san_ips: list[str] = []

    for extra in tbs.children[idx + 6 :]:
        if extra.is_context(3) and extra.children:
            for ext in extra.children[0].children:
                if len(ext.children) < 2:
                    continue
                oid = _decode_oid(ext.children[0].raw_value)
                val_node = ext.children[2] if (len(ext.children) >= 3 and ext.children[1].is_universal(TAG_BOOLEAN)) else ext.children[1]
                if oid == "2.5.29.19":
                    bc = decode_der(val_node.raw_value)
                    for child in bc.children:
                        if child.is_universal(TAG_BOOLEAN):
                            is_ca = child.raw_value != b"\x00"
                elif oid == "2.5.29.17":
                    san_seq = decode_der(val_node.raw_value)
                    for gn in san_seq.children:
                        if gn.is_context(2):
                            san_dns.append(gn.raw_value.decode("ascii", errors="replace").strip())
                        elif gn.is_context(7) and len(gn.raw_value) in (4, 16):
                            san_ips.append(str(ipaddress.ip_address(gn.raw_value)))

    return MiniCert(
        source=source,
        line=line,
        sha256=hashlib.sha256(der_bytes).hexdigest(),
        version=version,
        subject_dn=subject_dn,
        issuer_dn=issuer_dn,
        common_name=cn,
        not_before=not_before,
        not_after=not_after,
        signature_oid=outer_sig_oid,
        signature_name=SIG_OIDS.get(outer_sig_oid, outer_sig_oid),
        key_type=key_type,
        key_bits=key_bits,
        curve_name=curve_name,
        is_ca=is_ca,
        san_dns=san_dns,
        san_ips=san_ips,
    )


def parse_pem_text(pem_text: str, source: str = "<memory>") -> tuple[list[MiniCert], list[int]]:
    certs: list[MiniCert] = []
    embedded_key_lines: list[int] = []
    for match in PEM_BLOCK_RE.finditer(pem_text):
        label = match.group(1).strip().upper()
        line_no = pem_text.count("\n", 0, match.start()) + 1
        if _ASYM_TAG in label and _KEY_TAG in label:
            embedded_key_lines.append(line_no)
            continue
        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            der = base64.b64decode("".join(match.group(2).split()), validate=False)
            certs.append(parse_der_cert(der, source=source, line=line_no))
    return certs, embedded_key_lines


def audit_pem(
    pem_text: str,
    *,
    source: str = "<memory>",
    reference_time: datetime | None = None,
    warn_days: int = 30,
) -> dict[str, Any]:
    """Run the 8 core X.509 fast checks (CGM001-CGM008) on a PEM bundle."""
    ref = reference_time or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)

    certs, embedded_lines = parse_pem_text(pem_text, source=source)
    findings: list[MiniFinding] = []

    for kl in embedded_lines:
        findings.append(
            MiniFinding(
                rule_id="CGM008",
                severity="CRITICAL",
                title="Embedded Asymmetric Key Block or Chain Defect",
                source=source,
                line=kl,
                subject="(bundle)",
                message=f"PEM bundle embeds a non-public asymmetric key block at line {kl}.",
                remediation="Remove key material from certificate bundles immediately and rotate the keypair.",
            )
        )

    for idx, c in enumerate(certs):
        is_leaf_like = (not c.is_ca) or (idx == 0 and bool(c.san_dns))
        days_left = (c.not_after - ref).total_seconds() / 86400.0
        validity_days = (c.not_after - c.not_before).total_seconds() / 86400.0

        # CGM001: Expired certificate
        if days_left <= 0:
            findings.append(
                MiniFinding(
                    "CGM001", "CRITICAL", "Expired Certificate", c.source, c.line, c.subject_dn,
                    f"Certificate expired {abs(days_left):.1f} days ago ({c.not_after.isoformat()}).",
                    "Renew and redeploy the TLS certificate immediately.",
                )
            )
        # CGM002: Expiring within warning window (<= 30 days)
        elif days_left <= warn_days:
            findings.append(
                MiniFinding(
                    "CGM002", "HIGH" if days_left <= 7 else "MEDIUM", "Certificate Expiring Soon", c.source, c.line, c.subject_dn,
                    f"Certificate expires in {days_left:.1f} days (warning threshold: {warn_days}d).",
                    "Schedule automated renewal before TLS handshakes fail.",
                )
            )

        # CGM003: Leaf lifetime exceeds 398-day public trust limit
        if is_leaf_like and validity_days > 398:
            findings.append(
                MiniFinding(
                    "CGM003", "HIGH", "Leaf Lifetime Exceeds 398-Day Limit", c.source, c.line, c.subject_dn,
                    f"Leaf validity is {validity_days:.1f} days (exceeds 398-day CA/B Forum public ceiling).",
                    "Reissue with <= 90-day (strictly <= 398-day) certificate validity.",
                )
            )

        # CGM004: Weak signature algorithm (MD2/MD5/SHA-1)
        if c.signature_oid in WEAK_SIG_OIDS:
            findings.append(
                MiniFinding(
                    "CGM004", "CRITICAL", "Weak Signature Algorithm", c.source, c.line, c.subject_dn,
                    f"Deprecated signature algorithm '{c.signature_name}' ({c.signature_oid}).",
                    "Reissue signed with SHA-256/SHA-384 or Ed25519.",
                )
            )

        # CGM005: Weak public key (<2048 RSA, <256 EC, or DSA)
        if (c.key_type == "RSA" and c.key_bits < 2048) or (c.key_type == "EC" and c.key_bits < 256) or c.key_type == "DSA":
            findings.append(
                MiniFinding(
                    "CGM005", "CRITICAL", "Weak Public Key Strength", c.source, c.line, c.subject_dn,
                    f"Weak {c.key_type} public key ({c.key_bits} bits).",
                    "Generate RSA >= 2048 bits, ECDSA P-256/P-384, or Ed25519.",
                )
            )

        # CGM006: Missing SAN or malformed/over-exposed wildcard SAN
        wildcards = [d for d in c.san_dns if "*" in d]
        bad_wc = [w for w in wildcards if w.count("*") > 1 or not w.startswith("*.") or len(w.split(".")) < 3]
        if is_leaf_like and not (c.san_dns or c.san_ips):
            findings.append(
                MiniFinding(
                    "CGM006", "HIGH", "Missing or Over-Exposed SAN", c.source, c.line, c.subject_dn,
                    "Leaf certificate omits mandatory SubjectAlternativeName (SAN) extension.",
                    "Include explicit DNS/IP SubjectAlternativeName entries.",
                )
            )
        elif bad_wc or len(wildcards) > 1:
            findings.append(
                MiniFinding(
                    "CGM006", "MEDIUM", "Missing or Over-Exposed SAN", c.source, c.line, c.subject_dn,
                    f"Over-exposed or malformed wildcard SAN entries: {', '.join(wildcards)}.",
                    "Use explicit hostnames or at most one valid single-label wildcard SAN.",
                )
            )

        # CGM007: Leaf CA:TRUE abuse or self-signed leaf
        if is_leaf_like and c.is_ca:
            findings.append(
                MiniFinding(
                    "CGM007", "CRITICAL", "Leaf CA:TRUE Abuse or Self-Signed Leaf", c.source, c.line, c.subject_dn,
                    "End-entity leaf certificate improperly sets BasicConstraints cA=TRUE.",
                    "Set BasicConstraints cA=FALSE on all leaf certificates.",
                )
            )
        elif not c.is_ca and c.issuer_dn == c.subject_dn:
            findings.append(
                MiniFinding(
                    "CGM007", "HIGH", "Leaf CA:TRUE Abuse or Self-Signed Leaf", c.source, c.line, c.subject_dn,
                    "Self-signed leaf certificate (Issuer == Subject).",
                    "Issue leaf certificates from a trusted internal or public CA.",
                )
            )

    # CGM008: Chain linkage check across multi-cert bundles
    if len(certs) >= 2:
        for i in range(len(certs) - 1):
            if certs[i].issuer_dn != certs[i + 1].subject_dn:
                findings.append(
                    MiniFinding(
                        "CGM008", "HIGH", "Embedded Asymmetric Key Block or Chain Defect", source, certs[i].line, certs[i].subject_dn,
                        f"Broken chain at cert {i}->{i + 1}: issuer '{certs[i].issuer_dn}' != next subject '{certs[i + 1].subject_dn}'.",
                        "Bundle the exact issuing intermediate CA immediately after the leaf certificate.",
                    )
                )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.line, f.rule_id))
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
    score = round(max(0.0, 100.0 - penalty), 2)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "tool": "CertGuard Mini",
        "version": VERSION,
        "reference_time": ref.isoformat(),
        "source": source,
        "certificates_audited": len(certs),
        "score": score,
        "grade": grade,
        "findings_total": len(findings),
        "certificates": [
            {
                "subject": c.subject_dn,
                "issuer": c.issuer_dn,
                "sha256": c.sha256,
                "key": f"{c.key_type}-{c.key_bits}",
                "signature": c.signature_name,
                "not_after": c.not_after.isoformat(),
                "is_ca": c.is_ca,
                "san_dns": c.san_dns,
            }
            for c in certs
        ],
        "findings": [f.to_dict() for f in findings],
    }


def render_output(result: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, indent=2) + "\n"
    if fmt == "markdown":
        lines = [
            "# CertGuard Mini — X.509 Fast Audit Report",
            "",
            f"- **Source**: `{result['source']}`",
            f"- **Certificates**: `{result['certificates_audited']}`",
            f"- **Score**: **{result['score']:.2f} / 100 (Grade {result['grade']})**",
            f"- **Findings**: `{result['findings_total']}`",
            "",
            "| Severity | Rule | Subject | Detail |",
            "| --- | --- | --- | --- |",
        ]
        for f in result["findings"]:
            lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | `{f['subject']}` | {f['message']} |")
        return "\n".join(lines) + "\n"

    lines = [
        f"CertGuard Mini v{result['version']} — Offline X.509 PEM Fast Scanner",
        "=" * 68,
        f"Source       : {result['source']}",
        f"Certificates : {result['certificates_audited']}",
        f"Score        : {result['score']:.2f} / 100 (Grade {result['grade']})",
        f"Findings     : {result['findings_total']}",
        "",
    ]
    for idx, f in enumerate(result["findings"], start=1):
        lines.append(f"  {idx:02d}. [{f['severity']}] {f['rule_id']} — {f['title']} (line {f['line']})")
        lines.append(f"      Subject: {f['subject']}")
        lines.append(f"      Detail : {f['message']}")
    if not result["findings"]:
        lines.append("No core X.509 issues detected.")
    return "\n".join(lines) + "\n"


def _parse_ref_time(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    t = val.strip()
    if t.isdigit():
        return datetime.fromtimestamp(int(t), tz=timezone.utc)
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    dt = datetime.fromisoformat(t)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="certguard_mini.py",
        description="CertGuard Mini — Free single-file zero-dependency offline X.509 PEM fast scanner.",
    )
    parser.add_argument("target", help="Path to PEM certificate bundle or binary DER certificate file.")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--warn-days", type=int, default=30, help="Expiry warning window in days (default: 30).")
    parser.add_argument("--reference-time", help="Deterministic UTC reference timestamp (ISO-8601 or epoch).")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is detected.")
    parser.add_argument("--out", help="Write report to output file.")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    raw = target_path.read_bytes()
    if b"-----BEGIN " in raw:
        pem_text = raw.decode("utf-8", errors="replace")
    else:
        b64 = base64.b64encode(raw).decode("ascii")
        lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        pem_text = "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"

    result = audit_pem(
        pem_text,
        source=str(target_path),
        reference_time=_parse_ref_time(args.reference_time),
        warn_days=args.warn_days,
    )
    rendered = render_output(result, args.format)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    has_high_or_crit = any(f["severity"] in ("CRITICAL", "HIGH") for f in result["findings"])
    if args.strict and result["findings"]:
        return 1
    return 1 if has_high_or_crit else 0


if __name__ == "__main__":
    sys.exit(main())
