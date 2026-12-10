"""Product50 — PostQuantumPQC Mini (50th Milestone Edition) 54 条自动化单元测试套件。"""

from __future__ import annotations

import base64
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Set

import pqc_readiness_mini as mini

ROOT = Path(__file__).resolve().parent


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _enc_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for v in parts[2:]:
        stack = [v & 0x7F]
        v >>= 7
        while v:
            stack.append(0x80 | (v & 0x7F))
            v >>= 7
        out.extend(reversed(stack))
    return _tlv(0x06, bytes(out))


def _make_cert(cn: str, sig_oid: str, spki: bytes, not_after: str = "20280101000000Z") -> str:
    ver = _tlv(0xA0, _tlv(0x02, b"\x02"))
    serial = _tlv(0x02, b"\x01\x02")
    sig_alg = _tlv(0x30, _enc_oid(sig_oid) + _tlv(0x05, b""))
    atv = _tlv(0x30, _enc_oid("2.5.4.3") + _tlv(0x0C, cn.encode("utf-8")))
    name = _tlv(0x30, _tlv(0x31, atv))
    val = _tlv(0x30, _tlv(0x18, b"20260101000000Z") + _tlv(0x18, not_after.encode("ascii")))
    tbs = _tlv(0x30, ver + serial + sig_alg + name + val + name + spki)
    cert = _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00\x01\x02"))
    return f"-----BEGIN CERTIFICATE-----\n{base64.b64encode(cert).decode('ascii')}\n-----END CERTIFICATE-----\n"


def _rsa_spki(bits: int) -> bytes:
    alg = _tlv(0x30, _enc_oid("1.2.840.113549.1.1.1") + _tlv(0x05, b""))
    pub = _tlv(0x30, _tlv(0x02, b"\x00" + b"\xaa" * (bits // 8)) + _tlv(0x02, b"\x01\x00\x01"))
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + pub))


def _pqc_spki(oid_str: str) -> bytes:
    alg = _tlv(0x30, _enc_oid(oid_str))
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + b"\x33" * 64))


class TestProduct50Mini(unittest.TestCase):
    def _scan(self, filename: str, content: str, fail_on: str = "HIGH") -> dict:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / filename
            p.write_text(content, encoding="utf-8")
            return mini.scan_paths([p], fail_on=fail_on)

    def _ids(self, filename: str, content: str) -> Set[str]:
        return {f["rule_id"] for f in self._scan(filename, content)["findings"]}

    def test_01_eight_core_rules(self):
        self.assertEqual(len(mini.RULES), 8)

    def test_02_rule_ids_pqcm001_to_pqcm008(self):
        self.assertEqual([r.rule_id for r in mini.RULES], [f"PQCM{i:03d}" for i in range(1, 9)])

    def test_03_edition_metadata(self):
        self.assertIn("50th", mini.__edition__)
        self.assertEqual(mini.__version__, "1.0.0")

    def test_04_sample_vulnerable_tls_fails(self):
        rep = mini.scan_paths([ROOT / "sample_vulnerable_tls.conf"])
        self.assertEqual(rep["status"], "FAIL")
        ids = {f["rule_id"] for f in rep["findings"]}
        for rid in ("PQCM001", "PQCM002", "PQCM004", "PQCM005", "PQCM007"):
            self.assertIn(rid, ids)

    def test_05_sample_hardened_tls_passes(self):
        rep = mini.scan_paths([ROOT / "sample_hardened_tls.conf"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["grade"], "A+")

    def test_06_sample_vulnerable_cert_fails(self):
        rep = mini.scan_paths([ROOT / "sample_vulnerable_cert.pem"])
        ids = {f["rule_id"] for f in rep["findings"]}
        for rid in ("PQCM003", "PQCM004", "PQCM008"):
            self.assertIn(rid, ids)

    def test_07_sample_hardened_cert_passes(self):
        rep = mini.scan_paths([ROOT / "sample_hardened_cert.pem"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["pqc_readiness_percent"], 100.0)

    def test_08_pqcm001_sslv3_detected(self):
        self.assertIn("PQCM001", self._ids("nginx.conf", "ssl_protocols SSLv3 TLSv1.3;\n"))

    def test_09_pqcm001_tls10_detected(self):
        self.assertIn("PQCM001", self._ids("nginx.conf", "ssl_protocols TLSv1 TLSv1.3;\n"))

    def test_10_pqcm001_tls11_detected(self):
        self.assertIn("PQCM001", self._ids("nginx.conf", "ssl_protocols TLSv1.1;\n"))

    def test_11_pqcm001_envoy_tlsv1_0_detected(self):
        self.assertIn("PQCM001", self._ids("envoy.yaml", "tls_minimum_protocol_version: TLSv1_0\n"))

    def test_12_pqcm001_tls13_clean(self):
        self.assertNotIn("PQCM001", self._ids("nginx.conf", "ssl_protocols TLSv1.3;\n"))

    def test_13_pqcm002_missing_mlkem_detected(self):
        self.assertIn("PQCM002", self._ids("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"))

    def test_14_pqcm002_x25519mlkem768_clean(self):
        self.assertNotIn("PQCM002", self._ids("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"))

    def test_15_pqcm002_secp256r1mlkem768_clean(self):
        self.assertNotIn("PQCM002", self._ids("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve SecP256r1MLKEM768;\n"))

    def test_16_pqcm002_envoy_missing_pqc_detected(self):
        self.assertIn("PQCM002", self._ids("envoy.yaml", "tls_minimum_protocol_version: TLSv1_3\necdh_curves: [P-256]\n"))

    def test_17_pqcm003_rsa1024_detected(self):
        pem = _make_cert("r1024.test", "1.2.840.113549.1.1.11", _rsa_spki(1024))
        self.assertIn("PQCM003", self._ids("c.pem", pem))

    def test_18_pqcm003_rsa2048_detected(self):
        pem = _make_cert("r2048.test", "1.2.840.113549.1.1.11", _rsa_spki(2048))
        self.assertIn("PQCM003", self._ids("c.pem", pem))

    def test_19_pqcm003_rsa3072_clean(self):
        pem = _make_cert("r3072.test", "1.2.840.113549.1.1.12", _rsa_spki(3072))
        self.assertNotIn("PQCM003", self._ids("c.pem", pem))

    def test_20_pqcm003_mldsa65_clean(self):
        pem = _make_cert("ml.test", "2.16.840.1.101.3.4.3.18", _pqc_spki("2.16.840.1.101.3.4.3.18"))
        self.assertNotIn("PQCM003", self._ids("c.pem", pem))

    def test_21_pqcm004_cert_md5_detected(self):
        pem = _make_cert("md5.test", "1.2.840.113549.1.1.4", _rsa_spki(3072))
        self.assertIn("PQCM004", self._ids("c.pem", pem))

    def test_22_pqcm004_cert_sha1_detected(self):
        pem = _make_cert("sha1.test", "1.2.840.113549.1.1.5", _rsa_spki(3072))
        self.assertIn("PQCM004", self._ids("c.pem", pem))

    def test_23_pqcm004_config_md5_detected(self):
        self.assertIn("PQCM004", self._ids("app.conf", "hash = md5\n"))

    def test_24_pqcm004_ssh_sha1_detected(self):
        self.assertIn("PQCM004", self._ids("sshd_config", "KexAlgorithms mlkem768x25519-sha256\nMACs hmac-sha1\n"))

    def test_25_pqcm004_sha384_clean(self):
        self.assertNotIn("PQCM004", self._ids("app.conf", "hash = sha384\n"))

    def test_26_pqcm005_rc4_detected(self):
        self.assertIn("PQCM005", self._ids("nginx.conf", "ssl_ciphers RC4-SHA;\n"))

    def test_27_pqcm005_3des_detected(self):
        self.assertIn("PQCM005", self._ids("nginx.conf", "ssl_ciphers 3DES;\n"))

    def test_28_pqcm005_cbc_detected(self):
        self.assertIn("PQCM005", self._ids("nginx.conf", "ssl_ciphers AES256-CBC;\n"))

    def test_29_pqcm005_static_rsa_detected(self):
        self.assertIn("PQCM005", self._ids("nginx.conf", "ssl_ciphers TLS_RSA_WITH_AES_256_GCM_SHA384;\n"))

    def test_30_pqcm005_negated_ciphers_clean(self):
        self.assertNotIn("PQCM005", self._ids("nginx.conf", "ssl_ciphers HIGH:!RC4:!3DES:!kRSA;\n"))

    def test_31_pqcm006_ssh_missing_pqc_kex_detected(self):
        self.assertIn("PQCM006", self._ids("sshd_config", "KexAlgorithms curve25519-sha256\n"))

    def test_32_pqcm006_ssh_rsa_hostkey_detected(self):
        self.assertIn("PQCM006", self._ids("sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\n"))

    def test_33_pqcm006_ssh_mlkem_ed25519_clean(self):
        self.assertNotIn("PQCM006", self._ids("sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-ed25519\n"))

    def test_34_pqcm006_ssh_sntrup_clean(self):
        self.assertNotIn("PQCM006", self._ids("sshd_config", "KexAlgorithms sntrup761x25519-sha512@openssh.com\n"))

    def test_35_pqcm007_aes128_only_detected(self):
        self.assertIn("PQCM007", self._ids("nginx.conf", "ssl_ciphers TLS_AES_128_GCM_SHA256;\n"))

    def test_36_pqcm007_aes256_present_clean(self):
        self.assertNotIn("PQCM007", self._ids("nginx.conf", "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;\n"))

    def test_37_pqcm008_classical_cert_2034_detected(self):
        pem = _make_cert("long.test", "1.2.840.113549.1.1.12", _rsa_spki(3072), not_after="20340101000000Z")
        self.assertIn("PQCM008", self._ids("c.pem", pem))

    def test_38_pqcm008_classical_cert_2028_clean(self):
        pem = _make_cert("short.test", "1.2.840.113549.1.1.12", _rsa_spki(3072), not_after="20280101000000Z")
        self.assertNotIn("PQCM008", self._ids("c.pem", pem))

    def test_39_pqcm008_pqc_cert_2040_clean(self):
        pem = _make_cert("pqc.test", "2.16.840.1.101.3.4.3.20", _pqc_spki("2.16.840.1.101.3.4.3.20"), not_after="20400101000000Z")
        self.assertNotIn("PQCM008", self._ids("c.pem", pem))

    def test_40_cbom_preview_tracks_assets(self):
        rep = mini.scan_paths([ROOT / "sample_vulnerable_cert.pem", ROOT / "sample_hardened_cert.pem"])
        self.assertEqual(rep["cbom_preview"]["total_assets"], 2)
        self.assertEqual(rep["cbom_preview"]["quantum_safe_assets"], 1)
        self.assertEqual(rep["pqc_readiness_percent"], 50.0)

    def test_41_render_text_with_cbom_summary(self):
        rep = mini.scan_paths([ROOT / "sample_vulnerable_tls.conf", ROOT / "sample_vulnerable_cert.pem"])
        txt = mini.render_text(rep, show_cbom=True)
        self.assertIn("CBOM Inventory Preview:", txt)
        self.assertIn("LS-103", txt)
        self.assertIn("LS-100", txt)

    def test_42_render_markdown_valid(self):
        rep = mini.scan_paths([ROOT / "sample_vulnerable_tls.conf"])
        md = mini.render_markdown(rep)
        self.assertIn("# PostQuantumPQC Mini", md)
        self.assertIn("`PQCM001`", md)

    def test_43_render_markdown_pass(self):
        rep = mini.scan_paths([ROOT / "sample_hardened_tls.conf"])
        md = mini.render_markdown(rep)
        self.assertIn("All 8 core NIST FIPS 203/204/205", md)

    def test_44_cli_version(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("50th Milestone Edition", buf.getvalue())

    def test_45_cli_list_rules_text(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("PQCM008", buf.getvalue())

    def test_46_cli_list_rules_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        arr = json.loads(buf.getvalue())
        self.assertEqual(len(arr), 8)

    def test_47_cli_json_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "report.json"
            rc = mini.main([str(ROOT / "sample_vulnerable_tls.conf"), "--format", "json", "--output", str(out_p)])
            self.assertEqual(rc, 1)
            data = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertEqual(data["sku"], "Product50")
            self.assertEqual(data["status"], "FAIL")

    def test_48_cli_markdown_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_tls.conf"), "--format", "markdown"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", buf.getvalue())

    def test_49_cli_cbom_summary_flag(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_cert.pem"), "--cbom-summary"])
        self.assertEqual(rc, 0)
        self.assertIn("PQC-SAFE", buf.getvalue())

    def test_50_cli_fail_on_medium_vs_high(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.conf"
            p.write_text("ssl_ciphers TLS_AES_128_GCM_SHA256;\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_high = mini.main([str(p), "--fail-on", "HIGH"])
                rc_med = mini.main([str(p), "--fail-on", "MEDIUM"])
            self.assertEqual(rc_high, 0)
            self.assertEqual(rc_med, 1)

    def test_51_directory_scan(self):
        rep = mini.scan_paths([ROOT])
        self.assertGreaterEqual(rep["files_scanned"], 4)

    def test_52_malformed_der_safe(self):
        info = mini.parse_pem_cert_info(b"\x01\x02\x03")
        self.assertEqual(info["subject"], "UNKNOWN")

    def test_53_comments_ignored(self):
        ids = self._ids("nginx.conf", "# ssl_protocols SSLv3;\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n")
        self.assertEqual(ids, set())

    def test_54_upsell_dual_track_links_present(self):
        rep = mini.scan_paths([ROOT / "sample_hardened_tls.conf"])
        txt = mini.render_text(rep)
        self.assertIn("LS-103 ($89)", txt)
        self.assertIn("LS-100", txt)
        self.assertIn("$699", txt)


if __name__ == "__main__":
    unittest.main()
