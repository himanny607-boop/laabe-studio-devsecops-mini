#!/usr/bin/env python3
"""PasskeyGuard Mini v1.0.0 — Free Zero-Dependency Offline WebAuthn & CBOR Fast Scanner.

Single-file Python 3.11+ CLI with a built-in pure-Python RFC 8949 CBOR decoder
that audits WebAuthn / FIDO2 / Passkey ceremonies 100% offline with 8 core rules
(PGM001-PGM008) and Text / JSON / Markdown output + --strict CI exit codes.

Vendor: QuanTong Master Inc (Brand: Laabe Studio)
Catalog: https://laabe-studio.pages.dev/
License: MIT
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import struct
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlparse

__version__ = "1.0.0"

COSE_ALG_NAMES: dict[int, str] = {
    -7: "ES256",
    -8: "EdDSA",
    -35: "ES384",
    -36: "ES512",
    -37: "PS256",
    -257: "RS256",
    -258: "RS384",
    -259: "RS512",
    -65535: "RS1 (DEPRECATED SHA-1)",
}

RULE_DEFINITIONS: tuple[tuple[str, str, str], ...] = (
    ("PGM001", "CRITICAL", "rpIdHash does not match SHA-256(expectedRpId)"),
    ("PGM002", "CRITICAL", "Non-HTTPS origin or origin hostname outside Relying Party domain"),
    ("PGM003", "CRITICAL", "Challenge missing, shorter than 128 bits, low-entropy, or replayed"),
    ("PGM004", "CRITICAL", "UP flag unset or illegal WebAuthn L3 backup flags (BS=1 while BE=0)"),
    ("PGM005", "HIGH", "UV (User Verified) flag unset during passkey ceremony"),
    ("PGM006", "CRITICAL", "signCount clone/rollback detected against previousSignCount"),
    ("PGM007", "CRITICAL", "Weak COSE algorithm (RS1 SHA-1) or weak RSA public key (< 2048 bits)"),
    ("PGM008", "HIGH", "Deprecated attestation format, crossOrigin abuse, or AT flag mismatch"),
)

SEVERITY_PENALTY: dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 12.0,
    "MEDIUM": 5.0,
    "LOW": 2.0,
}


# ---------------------------------------------------------------------------
# Minimal Pure-Python RFC 8949 CBOR Encoder & Decoder
# ---------------------------------------------------------------------------

class CBORDecodeError(ValueError):
    """Raised when CBOR bytes are truncated or malformed."""


class _CBORCursor:
    def __init__(self, data: bytes, max_depth: int = 48) -> None:
        self._data = data
        self._len = len(data)
        self._pos = 0
        self._max_depth = max_depth

    @property
    def pos(self) -> int:
        return self._pos

    def _read(self, n: int) -> bytes:
        if n < 0 or self._pos + n > self._len:
            raise CBORDecodeError(f"Unexpected EOF at byte {self._pos}")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def _read_arg(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            return self._read(1)[0]
        if ai == 25:
            return struct.unpack(">H", self._read(2))[0]
        if ai == 26:
            return struct.unpack(">I", self._read(4))[0]
        if ai == 27:
            return struct.unpack(">Q", self._read(8))[0]
        raise CBORDecodeError(f"Unsupported CBOR additional info {ai}")

    def decode(self, depth: int = 0) -> Any:
        if depth > self._max_depth:
            raise CBORDecodeError("CBOR nesting depth exceeded")
        if self._pos >= self._len:
            raise CBORDecodeError("Unexpected EOF")
        initial = self._data[self._pos]
        self._pos += 1
        major = initial >> 5
        ai = initial & 0x1F

        if major == 0:
            return self._read_arg(ai)
        if major == 1:
            return -1 - self._read_arg(ai)
        if major == 2:
            return self._read(self._read_arg(ai))
        if major == 3:
            return self._read(self._read_arg(ai)).decode("utf-8")
        if major == 4:
            return [self.decode(depth + 1) for _ in range(self._read_arg(ai))]
        if major == 5:
            out: dict[Any, Any] = {}
            for _ in range(self._read_arg(ai)):
                k = self.decode(depth + 1)
                v = self.decode(depth + 1)
                out[k] = v
            return out
        if major == 6:
            _ = self._read_arg(ai)
            return self.decode(depth + 1)
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22 or ai == 23:
                return None
            if ai == 24:
                return self._read(1)[0]
            if ai == 26:
                return struct.unpack(">f", self._read(4))[0]
            if ai == 27:
                return struct.unpack(">d", self._read(8))[0]
            return ai
        raise CBORDecodeError(f"Unsupported CBOR major type {major}")


def cbor_decode_prefix(data: bytes) -> tuple[Any, int]:
    """Decode one CBOR item and return (value, bytes_consumed)."""
    if not data:
        raise CBORDecodeError("Empty CBOR buffer")
    cursor = _CBORCursor(data)
    val = cursor.decode(0)
    return val, cursor.pos


def _encode_head(major: int, n: int) -> bytes:
    p = major << 5
    if n < 24:
        return bytes([p | n])
    if n < 0x100:
        return bytes([p | 24, n])
    if n < 0x10000:
        return struct.pack(">BH", p | 25, n)
    if n < 0x100000000:
        return struct.pack(">BI", p | 26, n)
    return struct.pack(">BQ", p | 27, n)


def cbor_encode(value: Any) -> bytes:
    """Deterministically encode a Python value to canonical CBOR bytes."""
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _encode_head(0, value) if value >= 0 else _encode_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _encode_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _encode_head(4, len(value)) + b"".join(cbor_encode(x) for x in value)
    if isinstance(value, dict):
        pairs = sorted(((cbor_encode(k), cbor_encode(v)) for k, v in value.items()), key=lambda t: (len(t[0]), t[0]))
        return _encode_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise TypeError(f"Unsupported CBOR type: {type(value).__name__}")


# ---------------------------------------------------------------------------
# WebAuthn Parsing & 8 Core Rules (PGM001-PGM008)
# ---------------------------------------------------------------------------

def decode_b64url(text: str) -> bytes:
    s = text.strip().replace("-", "+").replace("_", "/")
    if not s:
        return b""
    s += "=" * ((-len(s)) % 4)
    return base64.b64decode(s, validate=True)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    record_id: str
    title: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "record_id": self.record_id,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass
class MiniReport:
    source: str
    records_scanned: int
    findings: list[MiniFinding] = field(default_factory=list)
    score: float = 100.0
    grade: str = "A"
    passed: bool = True

    def to_dict(self) -> dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "tool": "PasskeyGuard Mini",
            "version": __version__,
            "source": self.source,
            "records_scanned": self.records_scanned,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "severity_counts": counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_auth_data(raw: bytes) -> dict[str, Any]:
    """Decode binary authenticatorData including optional AAGUID and COSE_Key."""
    if len(raw) < 37:
        raise ValueError(f"authenticatorData too short ({len(raw)} bytes; minimum 37)")
    flags = raw[32]
    info: dict[str, Any] = {
        "rp_id_hash": raw[0:32].hex(),
        "flags": flags,
        "UP": bool(flags & 0x01),
        "UV": bool(flags & 0x04),
        "BE": bool(flags & 0x08),
        "BS": bool(flags & 0x10),
        "AT": bool(flags & 0x40),
        "ED": bool(flags & 0x80),
        "sign_count": struct.unpack(">I", raw[33:37])[0],
        "aaguid": None,
        "cose_alg": None,
        "cose_kty": None,
        "rsa_bits": None,
        "rsa_exp": None,
    }
    offset = 37
    if info["AT"]:
        if len(raw) < offset + 18:
            raise ValueError("AT flag set but attestedCredentialData is truncated")
        info["aaguid"] = str(uuid.UUID(bytes=raw[offset : offset + 16]))
        offset += 16
        cred_len = struct.unpack(">H", raw[offset : offset + 2])[0]
        offset += 2 + cred_len
        if offset > len(raw):
            raise ValueError("credentialId truncated in authenticatorData")
        cose_map, _ = cbor_decode_prefix(raw[offset:])
        if isinstance(cose_map, dict):
            info["cose_kty"] = cose_map.get(1)
            info["cose_alg"] = cose_map.get(3)
            if cose_map.get(1) == 3:
                n_bytes = cose_map.get(-1)
                e_bytes = cose_map.get(-2)
                if isinstance(n_bytes, bytes) and n_bytes:
                    info["rsa_bits"] = int.from_bytes(n_bytes, "big").bit_length()
                if isinstance(e_bytes, bytes) and e_bytes:
                    info["rsa_exp"] = int.from_bytes(e_bytes, "big")
    return info


def scan_payload(
    data: Any,
    source_label: str = "input.json",
    override_rp_id: str | None = None,
    strict: bool = False,
) -> MiniReport:
    """Audit a decoded JSON WebAuthn payload with all 8 core PGM rules."""
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        default_rp = data.get("expectedRpId") or data.get("rpId")
        items = data["records"]
    elif isinstance(data, list):
        default_rp = None
        items = data
    elif isinstance(data, dict):
        default_rp = data.get("expectedRpId") or data.get("rpId")
        items = [data]
    else:
        raise ValueError("Unsupported JSON payload structure")

    findings: list[MiniFinding] = []
    seen_challenges: dict[bytes, str] = {}

    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict):
            continue
        rec_id = str(item.get("id") or f"record-{idx}")
        expected_rp = override_rp_id or item.get("expectedRpId") or item.get("rpId") or default_rp
        ceremony = str(item.get("ceremony") or "").lower().strip()
        prev_sc = item.get("previousSignCount")
        resp = item.get("response") if isinstance(item.get("response"), dict) else item

        # 1. Decode clientDataJSON
        cd: dict[str, Any] | None = None
        cd_raw = resp.get("clientDataJSON")
        if isinstance(cd_raw, dict):
            cd = cd_raw
        elif isinstance(cd_raw, str):
            raw_cd = cd_raw.encode("utf-8") if cd_raw.strip().startswith("{") else decode_b64url(cd_raw)
            cd = json.loads(raw_cd.decode("utf-8"))

        # 2. Decode attestationObject or authenticatorData
        att_fmt: str | None = None
        ad: dict[str, Any] | None = None
        if "attestationObject" in resp and resp["attestationObject"]:
            ao_bytes = decode_b64url(str(resp["attestationObject"]))
            ao_val, _ = cbor_decode_prefix(ao_bytes)
            if not isinstance(ao_val, dict) or not isinstance(ao_val.get("authData"), bytes):
                findings.append(MiniFinding("PGM008", "HIGH", rec_id, "Malformed attestationObject", "CBOR attestationObject lacks valid authData bytes.", "Reject malformed CBOR attestation payloads."))
            else:
                att_fmt = str(ao_val.get("fmt", ""))
                ad = parse_auth_data(ao_val["authData"])
        elif "authenticatorData" in resp and resp["authenticatorData"]:
            ad = parse_auth_data(decode_b64url(str(resp["authenticatorData"])))

        # PGM001: rpIdHash match
        if ad and expected_rp:
            want_hash = hashlib.sha256(str(expected_rp).encode("utf-8")).hexdigest()
            if ad["rp_id_hash"] != want_hash:
                findings.append(MiniFinding(
                    "PGM001", "CRITICAL", rec_id, "rpIdHash Mismatch",
                    f"rpIdHash {ad['rp_id_hash'][:16]}... does not match SHA-256('{expected_rp}').",
                    "Verify authenticatorData.rpIdHash equals SHA-256(expectedRpId) on every ceremony.",
                ))

        # ClientData checks: PGM002, PGM003, PGM008 (crossOrigin)
        if isinstance(cd, dict):
            origin = str(cd.get("origin", "") or "").strip()
            if not origin.startswith("https://"):
                findings.append(MiniFinding(
                    "PGM002", "CRITICAL", rec_id, "Non-HTTPS Origin",
                    f"Origin '{origin}' does not start with https://.",
                    "Serve all WebAuthn ceremonies over HTTPS only.",
                ))
            elif expected_rp:
                host = (urlparse(origin).hostname or "").lower()
                rp_l = str(expected_rp).lower()
                if host != rp_l and not host.endswith("." + rp_l):
                    findings.append(MiniFinding(
                        "PGM002", "CRITICAL", rec_id, "Origin Outside RP Domain",
                        f"Origin hostname '{host}' does not belong to RP domain '{expected_rp}'.",
                        "Restrict accepted origins to your Relying Party domain.",
                    ))

            ch_str = str(cd.get("challenge", "") or "")
            try:
                ch_bytes = decode_b64url(ch_str) if ch_str else b""
            except Exception:
                ch_bytes = ch_str.encode("utf-8")
            if len(ch_bytes) < 16:
                findings.append(MiniFinding(
                    "PGM003", "CRITICAL", rec_id, "Weak Challenge Length (< 128 bits)",
                    f"Challenge is only {len(ch_bytes) * 8} bits (minimum 128 bits required).",
                    "Generate at least 16 random bytes (32 bytes recommended) from a CSPRNG.",
                ))
            elif len(set(ch_bytes)) <= 2 or _shannon_entropy(ch_bytes) < 2.5:
                findings.append(MiniFinding(
                    "PGM003", "CRITICAL", rec_id, "Low-Entropy Predictable Challenge",
                    f"Challenge has only {len(set(ch_bytes))} distinct byte value(s).",
                    "Never use static or zero-filled challenges; draw from os.urandom(32).",
                ))
            if ch_bytes:
                if ch_bytes in seen_challenges:
                    findings.append(MiniFinding(
                        "PGM003", "CRITICAL", rec_id, "Challenge Replay Detected",
                        f"Challenge reused across '{seen_challenges[ch_bytes]}' and '{rec_id}'.",
                        "Invalidate every WebAuthn challenge immediately after single use.",
                    ))
                else:
                    seen_challenges[ch_bytes] = rec_id

            if cd.get("crossOrigin") is True:
                findings.append(MiniFinding(
                    "PGM008", "HIGH", rec_id, "Unauthorized Cross-Origin Ceremony",
                    "clientDataJSON.crossOrigin is true without explicit topOrigin policy.",
                    "Reject cross-origin iframe ceremonies unless strictly allowlisted.",
                ))

        # AuthenticatorData checks: PGM004, PGM005, PGM006, PGM007, PGM008
        if ad:
            if not ad["UP"]:
                findings.append(MiniFinding(
                    "PGM004", "CRITICAL", rec_id, "User Present (UP) Flag Unset",
                    "authenticatorData UP bit (0x01) is 0.",
                    "Require UP=1 on all WebAuthn ceremonies.",
                ))
            if ad["BS"] and not ad["BE"]:
                findings.append(MiniFinding(
                    "PGM004", "CRITICAL", rec_id, "Illegal Backup Flags (BS=1, BE=0)",
                    "Backup State (BS) is set while Backup Eligibility (BE) is unset.",
                    "Reject malformed authenticatorData violating WebAuthn L3 flag invariants.",
                ))
            if not ad["UV"]:
                findings.append(MiniFinding(
                    "PGM005", "HIGH", rec_id, "User Verified (UV) Flag Unset",
                    "authenticatorData UV bit (0x04) is 0.",
                    "Require userVerification='required' and check UV=1 server-side for passkeys.",
                ))
            if isinstance(prev_sc, int):
                curr_sc = ad["sign_count"]
                if (prev_sc > 0 or curr_sc > 0) and curr_sc <= prev_sc:
                    findings.append(MiniFinding(
                        "PGM006", "CRITICAL", rec_id, "signCount Clone / Rollback Detected",
                        f"signCount={curr_sc} did not exceed previousSignCount={prev_sc}.",
                        "Suspend credential immediately and investigate possible authenticator cloning.",
                    ))
            if ad["cose_alg"] == -65535:
                findings.append(MiniFinding(
                    "PGM007", "CRITICAL", rec_id, "Deprecated COSE Algorithm RS1 (SHA-1)",
                    "COSE public key uses deprecated RS1 (-65535).",
                    "Allow only modern COSE algorithms such as ES256 (-7), EdDSA (-8), or RS256 (-257).",
                ))
            if ad["cose_kty"] == 3:
                if ad["rsa_bits"] is None or ad["rsa_bits"] < 2048 or (ad["rsa_exp"] or 0) < 65537:
                    findings.append(MiniFinding(
                        "PGM007", "CRITICAL", rec_id, "Weak COSE RSA Public Key",
                        f"RSA key has {ad['rsa_bits']} bits, exponent e={ad['rsa_exp']}.",
                        "Require RSA >= 2048 bits with e >= 65537, or prefer ES256/EdDSA.",
                    ))

            is_reg = ceremony == "registration" or (isinstance(cd, dict) and cd.get("type") == "webauthn.create")
            is_auth = ceremony == "assertion" or (isinstance(cd, dict) and cd.get("type") == "webauthn.get")
            if (is_reg and not ad["AT"]) or (is_auth and ad["AT"]):
                findings.append(MiniFinding(
                    "PGM008", "HIGH", rec_id, "AT Flag Ceremony Conflict",
                    f"AT={ad['AT']} conflicts with ceremony='{ceremony or (cd.get('type') if cd else '')}'.",
                    "Require AT=1 on registration and AT=0 on authentication assertions.",
                ))

        if att_fmt in {"fido-u2f", "android-safetynet"}:
            findings.append(MiniFinding(
                "PGM008", "HIGH", rec_id, "Deprecated Attestation Format",
                f"Attestation format '{att_fmt}' is deprecated.",
                "Use modern attestation formats (packed, tpm, apple, android-key, or none).",
            ))

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0.0) for f in findings)
    score = round(max(0.0, 100.0 - penalty), 2)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    if strict:
        passed = len(findings) == 0
    else:
        passed = not any(f.severity in {"CRITICAL", "HIGH"} for f in findings)

    return MiniReport(
        source=source_label,
        records_scanned=len(items),
        findings=findings,
        score=score,
        grade=grade,
        passed=passed,
    )


def scan_file(path: str | Path, override_rp_id: str | None = None, strict: bool = False) -> MiniReport:
    target = Path(path)
    data = json.loads(target.read_text(encoding="utf-8"))
    return scan_payload(data, source_label=target.name, override_rp_id=override_rp_id, strict=strict)


def render_text(report: MiniReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"PasskeyGuard Mini v{__version__} — Free Offline WebAuthn & CBOR Fast Scanner",
        "=" * 72,
        f"Source   : {report.source}",
        f"Scanned  : {report.records_scanned} ceremony record(s)",
        f"Score    : {report.score:.2f} / 100.00 (Grade {report.grade}) | CI {status}",
        f"Findings : {len(report.findings)}",
        "-" * 72,
    ]
    if not report.findings:
        lines.append("All 8 core WebAuthn / Passkey / CBOR checks passed.")
    else:
        for i, f in enumerate(report.findings, 1):
            lines.append(f"[{i:02d}] [{f.severity:<8}] {f.rule_id} {f.title} (record={f.record_id})")
            lines.append(f"     Detail: {f.detail}")
            lines.append(f"     Fix   : {f.remediation}")
    lines.append("-" * 72)
    lines.append("Upgrade to PasskeyGuard Pro (LS-47, 26 rules + SARIF 2.1.0): https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def render_markdown(report: MiniReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# PasskeyGuard Mini Report (v{__version__})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Source | `{report.source}` |",
        f"| Records Scanned | `{report.records_scanned}` |",
        f"| Score | `{report.score:.2f} / 100.00` (Grade **{report.grade}**) |",
        f"| CI Status | **{status}** |",
        "",
    ]
    if not report.findings:
        lines.append("All 8 core WebAuthn / Passkey / CBOR checks passed.")
    else:
        lines.append("| Severity | Rule | Record | Title | Detail |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report.findings:
            lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.record_id}` | {f.title} | {f.detail} |")
    lines.append("")
    lines.append("> Need 26 WebAuthn/CBOR rules, AAGUID allowlists, policy files & SARIF 2.1.0? Explore **PasskeyGuard Pro (`LS-47`)** at https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="passkeyguard_mini.py",
        description="PasskeyGuard Mini — Free Zero-Dependency Offline WebAuthn / Passkey & CBOR Fast Scanner",
    )
    parser.add_argument("target", nargs="?", help="Path to WebAuthn JSON ceremony bundle")
    parser.add_argument("--rp-id", help="Override expected Relying Party ID (e.g., auth.example.com)")
    parser.add_argument("--format", default="text", choices=["text", "json", "markdown"], help="Output format")
    parser.add_argument("--out", help="Write report to file path")
    parser.add_argument("--strict", action="store_true", help="Fail CI on any finding")
    parser.add_argument("--rules", action="store_true", help="List the 8 built-in core rules and exit")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"PasskeyGuard Mini {__version__}")
        return 0
    if args.rules:
        for rid, sev, desc in RULE_DEFINITIONS:
            print(f"{rid} [{sev:<8}] {desc}")
        return 0
    if not args.target:
        parser.error("target JSON path is required (or pass --rules / --version)")

    report = scan_file(args.target, override_rp_id=args.rp_id, strict=args.strict)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
