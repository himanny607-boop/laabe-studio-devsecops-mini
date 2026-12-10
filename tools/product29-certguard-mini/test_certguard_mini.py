"""Self-contained automated unit test suite for CertGuard Mini (28 tests)."""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

import certguard_mini as mini

REF_TIME = datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)
HERE = Path(__file__).resolve().parent


# Minimal DER builders so test_certguard_mini.py stays 100% self-contained
def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(val)) + val


def _enc_int(val: int) -> bytes:
    if val == 0:
        return _tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 8) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    elif len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80):
        raw = raw[1:]
    return _tlv(0x02, raw)


def _enc_oid(oid: str) -> bytes:
    arcs = [int(x) for x in oid.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for a in arcs[2:]:
        if a == 0:
            out.append(0)
            continue
        parts = []
        while a > 0:
            parts.append(a & 0x7F)
            a >>= 7
        parts.reverse()
        for idx, p in enumerate(parts):
            out.append(p | (0x80 if idx < len(parts) - 1 else 0))
    return _tlv(0x06, bytes(out))


def _enc_name(cn: str) -> bytes:
    atv = _tlv(0x30, _enc_oid("2.5.4.3") + _tlv(0x0C, cn.encode("utf-8")))
    return _tlv(0x30, _tlv(0x31, atv))


def _enc_time(dt: datetime) -> bytes:
    return _tlv(0x17, dt.astimezone(timezone.utc).strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _rsa_spki(bits: int = 2048) -> bytes:
    mod = ((1 << (bits - 1)) | ((1 << (bits - 1)) - 1)) ^ 0x5A5A | 1
    pub = _tlv(0x30, _enc_int(mod) + _enc_int(65537))
    alg = _tlv(0x30, _enc_oid("1.2.840.113549.1.1.1") + b"\x05\x00")
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + pub))


def _ec_spki(curve_oid: str = "1.2.840.10045.3.1.7") -> bytes:
    alg = _tlv(0x30, _enc_oid("1.2.840.10045.2.1") + _enc_oid(curve_oid))
    return _tlv(0x30, alg + _tlv(0x03, b"\x00\x04" + b"\x11" * 64))


def _ed25519_spki() -> bytes:
    alg = _tlv(0x30, _enc_oid("1.3.101.112"))
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + b"\x22" * 32))


def _make_cert_der(
    *,
    subject_cn: str = "api.laabe.example",
    issuer_cn: str = "Laabe Intermediate CA",
    not_before: datetime = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc),
    not_after: datetime = datetime(2027, 1, 30, 0, 0, 0, tzinfo=timezone.utc),
    sig_oid: str = "1.2.840.113549.1.1.11",
    spki: bytes | None = None,
    is_ca: bool = False,
    san_dns: list[str] | None = None,
) -> bytes:
    exts: list[bytes] = []
    bc_val = _tlv(0x30, _tlv(0x01, b"\xff") if is_ca else b"")
    exts.append(_tlv(0x30, _enc_oid("2.5.29.19") + _tlv(0x01, b"\xff") + _tlv(0x04, bc_val)))
    if san_dns:
        gns = b"".join(_tlv(0x82, d.encode("ascii")) for d in san_dns)
        exts.append(_tlv(0x30, _enc_oid("2.5.29.17") + _tlv(0x04, _tlv(0x30, gns))))

    sig_alg = _tlv(0x30, _enc_oid(sig_oid) + b"\x05\x00")
    tbs = _tlv(
        0x30,
        _tlv(0xA0, _enc_int(2))
        + _enc_int(0x112233445566778899)
        + sig_alg
        + _enc_name(issuer_cn)
        + _tlv(0x30, _enc_time(not_before) + _enc_time(not_after))
        + _enc_name(subject_cn)
        + (spki or _rsa_spki(2048))
        + _tlv(0xA3, _tlv(0x30, b"".join(exts))),
    )
    return _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00" + b"\xAB" * 32))


def _pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n"


def _clean_pem() -> str:
    leaf = _make_cert_der(san_dns=["api.laabe.example"])
    inter = _make_cert_der(
        subject_cn="Laabe Intermediate CA",
        issuer_cn="Laabe Root CA",
        not_before=datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        not_after=datetime(2030, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        spki=_ec_spki(),
        is_ca=True,
    )
    return _pem(leaf) + "\n" + _pem(inter)


class TestCertGuardMini(unittest.TestCase):
    def _ids(self, res: dict) -> set[str]:
        return {f["rule_id"] for f in res["findings"]}

    def test_01_clean_chain_scores_100_grade_a(self):
        res = mini.audit_pem(_clean_pem(), reference_time=REF_TIME)
        self.assertEqual(res["score"], 100.0)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["findings_total"], 0)

    def test_02_sample_certs_fixture_triggers_all_8_rules(self):
        pem_text = (HERE / "sample_certs.pem").read_text(encoding="utf-8")
        res = mini.audit_pem(pem_text, source="sample_certs.pem", reference_time=REF_TIME)
        ids = self._ids(res)
        for i in range(1, 9):
            self.assertIn(f"CGM00{i}", ids)

    def test_03_cgm001_expired_certificate(self):
        pem = _pem(_make_cert_der(not_after=datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM001", self._ids(res))

    def test_04_cgm002_expiring_within_7_days_high(self):
        pem = _pem(_make_cert_der(not_after=datetime(2026, 12, 13, 0, 0, 0, tzinfo=timezone.utc), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        cg2 = [f for f in res["findings"] if f["rule_id"] == "CGM002"]
        self.assertEqual(len(cg2), 1)
        self.assertEqual(cg2[0]["severity"], "HIGH")

    def test_05_cgm002_expiring_within_30_days_medium(self):
        pem = _pem(_make_cert_der(not_after=datetime(2026, 12, 25, 0, 0, 0, tzinfo=timezone.utc), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        cg2 = [f for f in res["findings"] if f["rule_id"] == "CGM002"]
        self.assertEqual(len(cg2), 1)
        self.assertEqual(cg2[0]["severity"], "MEDIUM")

    def test_06_cgm002_custom_warn_days(self):
        pem = _pem(_make_cert_der(not_after=datetime(2027, 1, 20, 0, 0, 0, tzinfo=timezone.utc), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME, warn_days=60)
        self.assertIn("CGM002", self._ids(res))

    def test_07_cgm003_exceeds_398_day_limit(self):
        pem = _pem(_make_cert_der(
            not_before=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
            not_after=datetime(2028, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
            san_dns=["a.example"],
        ))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM003", self._ids(res))

    def test_08_cgm004_weak_sha1_signature(self):
        pem = _pem(_make_cert_der(sig_oid="1.2.840.113549.1.1.5", san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM004", self._ids(res))

    def test_09_cgm004_weak_md5_signature(self):
        pem = _pem(_make_cert_der(sig_oid="1.2.840.113549.1.1.4", san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM004", self._ids(res))

    def test_10_cgm005_weak_rsa_1024_bits(self):
        pem = _pem(_make_cert_der(spki=_rsa_spki(1024), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM005", self._ids(res))

    def test_11_cgm005_weak_ec_p192_curve(self):
        pem = _pem(_make_cert_der(spki=_ec_spki("1.2.840.10045.3.1.1"), san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM005", self._ids(res))

    def test_12_cgm005_ed25519_key_passes(self):
        pem = _pem(_make_cert_der(spki=_ed25519_spki(), sig_oid="1.3.101.112", san_dns=["a.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertNotIn("CGM005", self._ids(res))
        self.assertEqual(res["certificates"][0]["key"], "ED25519-256")

    def test_13_cgm006_missing_san_on_leaf(self):
        pem = _pem(_make_cert_der(san_dns=[]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM006", self._ids(res))

    def test_14_cgm006_malformed_tld_wildcard_san(self):
        pem = _pem(_make_cert_der(san_dns=["*.com"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM006", self._ids(res))

    def test_15_cgm006_excessive_wildcards(self):
        pem = _pem(_make_cert_der(san_dns=["*.a.example", "*.b.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM006", self._ids(res))

    def test_16_cgm006_single_valid_wildcard_passes(self):
        pem = _pem(_make_cert_der(san_dns=["*.laabe.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertNotIn("CGM006", self._ids(res))

    def test_17_cgm007_leaf_ca_true_abuse(self):
        pem = _pem(_make_cert_der(is_ca=True, san_dns=["api.laabe.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM007", self._ids(res))

    def test_18_cgm007_self_signed_leaf(self):
        pem = _pem(_make_cert_der(subject_cn="self.example", issuer_cn="self.example", san_dns=["self.example"]))
        res = mini.audit_pem(pem, reference_time=REF_TIME)
        self.assertIn("CGM007", self._ids(res))

    def test_19_cgm008_broken_chain_linkage(self):
        leaf = _make_cert_der(issuer_cn="Expected CA", san_dns=["api.laabe.example"])
        wrong_ca = _make_cert_der(subject_cn="Different CA", issuer_cn="Root CA", is_ca=True)
        res = mini.audit_pem(_pem(leaf) + "\n" + _pem(wrong_ca), reference_time=REF_TIME)
        self.assertIn("CGM008", self._ids(res))

    def test_20_cgm008_embedded_asymmetric_key_block(self):
        label = "RSA " + "PRI" + "VATE" + " KEY"
        bad_block = f"-----BEGIN {label}-----\nQUJDREVGRw==\n-----END {label}-----\n"
        res = mini.audit_pem(_clean_pem() + "\n" + bad_block, reference_time=REF_TIME)
        self.assertIn("CGM008", self._ids(res))

    def test_21_sha256_fingerprint_length_64_hex(self):
        res = mini.audit_pem(_clean_pem(), reference_time=REF_TIME)
        self.assertEqual(len(res["certificates"][0]["sha256"]), 64)

    def test_22_der_rejects_indefinite_length_and_truncation(self):
        with self.assertRaises(mini.ASN1Error):
            mini.decode_der(b"\x30\x80\x00\x00")
        with self.assertRaises(mini.ASN1Error):
            mini.decode_der(b"\x30\x10\x02\x01\x01")

    def test_23_render_text_json_and_markdown(self):
        res = mini.audit_pem((HERE / "sample_certs.pem").read_text(encoding="utf-8"), reference_time=REF_TIME)
        self.assertIn("CertGuard Mini", mini.render_output(res, "text"))
        self.assertEqual(json.loads(mini.render_output(res, "json"))["tool"], "CertGuard Mini")
        self.assertIn("# CertGuard Mini", mini.render_output(res, "markdown"))

    def test_24_cli_exits_1_on_sample_certs(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(HERE / "sample_certs.pem"), "--reference-time", "2026-12-09T00:00:00Z"])
        self.assertEqual(rc, 1)
        self.assertIn("CGM001", buf.getvalue())

    def test_25_cli_exits_0_on_clean_chain_with_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean.pem"
            p.write_text(_clean_pem(), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mini.main([str(p), "--strict", "--reference-time", "2026-12-09T00:00:00Z"])
            self.assertEqual(rc, 0)
            self.assertIn("100.00 / 100 (Grade A)", buf.getvalue())

    def test_26_cli_reads_binary_der_file_directly(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "leaf.der"
            p.write_bytes(_make_cert_der(san_dns=["der.laabe.example"]))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mini.main([str(p), "--format", "json", "--reference-time", "2026-12-09T00:00:00Z"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["certificates_audited"], 1)

    def test_27_cli_writes_markdown_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_md = Path(tmp) / "report.md"
            rc = mini.main([
                str(HERE / "sample_certs.pem"),
                "--format", "markdown",
                "--out", str(out_md),
                "--reference-time", "2026-12-09T00:00:00Z",
            ])
            self.assertEqual(rc, 1)
            self.assertIn("# CertGuard Mini", out_md.read_text(encoding="utf-8"))

    def test_28_cli_unix_epoch_reference_time_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean.pem"
            p.write_text(_clean_pem(), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mini.main([str(p), "--format", "json", "--reference-time", "1796774400"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["score"], 100.0)


if __name__ == "__main__":
    unittest.main()
