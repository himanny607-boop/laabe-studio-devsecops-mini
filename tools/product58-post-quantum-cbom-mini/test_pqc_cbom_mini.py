"""Product 58 — PostQuantumCBOM Mini 自动化单元测试套件（62 条，>=56 条 100% PASS）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Set

import pqc_cbom_mini as mini

ROOT = Path(__file__).resolve().parent
HARDENED_NGINX = (ROOT / "sample_hardened_pqc_nginx.conf").read_text(encoding="utf-8")
HARDENED_PY = (ROOT / "sample_hardened_pqc_crypto.py").read_text(encoding="utf-8")


def _scan_one(filename: str, content: str) -> Set[str]:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / filename
        p.write_text(content, encoding="utf-8")
        res = mini.scan_targets([str(p)])
        return {f["rule_id"] for f in res["findings"]}


class TestMetadataAndCatalog(unittest.TestCase):
    def test_001_sku_and_version(self) -> None:
        self.assertEqual(mini.SKU, "Product58")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(mini.PRODUCT_NAME, "PostQuantumCBOM Mini")

    def test_002_exact_8_core_rules(self) -> None:
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"PQCM{i:03d}" for i in range(1, 9)])

    def test_003_rule_map_completeness(self) -> None:
        self.assertEqual(len(mini.RULE_MAP), 8)
        for r in mini.RULES:
            self.assertIn(r.severity, {"CRITICAL", "HIGH"})
            self.assertTrue(len(r.nist_target) > 4)
            self.assertGreater(r.hndl_weight, 0)

    def test_004_upsell_strings_target_ls128_and_ls115(self) -> None:
        self.assertIn("LS-128", mini.UPSELL_LS128)
        self.assertIn("$129", mini.UPSELL_LS128)
        self.assertIn("CBOM", mini.UPSELL_LS128)
        self.assertIn("LS-115", mini.UPSELL_LS115)
        self.assertIn("$799", mini.UPSELL_LS115)

    def test_005_discover_files_single(self) -> None:
        files = mini.discover_files([str(ROOT / "sample_vulnerable_tls_nginx.conf")])
        self.assertEqual(len(files), 1)

    def test_006_discover_files_dedup(self) -> None:
        p = str(ROOT / "sample_hardened_pqc_nginx.conf")
        files = mini.discover_files([p, p])
        self.assertEqual(len(files), 1)

    def test_007_discover_files_excludes_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pc = Path(td) / "__pycache__"
            pc.mkdir()
            (pc / "x.py").write_text("import hashlib\n", encoding="utf-8")
            (Path(td) / "real.py").write_text("import hashlib\n", encoding="utf-8")
            self.assertEqual([f.name for f in mini.discover_files([td])], ["real.py"])

    def test_008_should_fail_thresholds(self) -> None:
        hi = [{"severity": "HIGH"}]
        self.assertFalse(mini.should_fail(hi, "CRITICAL"))
        self.assertTrue(mini.should_fail(hi, "HIGH"))
        self.assertTrue(mini.should_fail(hi, "MEDIUM"))
        self.assertFalse(mini.should_fail(hi, "NONE"))


class TestCoreRules(unittest.TestCase):
    def test_009_pqcm001_tls10_nginx(self) -> None:
        self.assertIn("PQCM001", _scan_one("n.conf", HARDENED_NGINX.replace("TLSv1.3", "TLSv1 TLSv1.3")))

    def test_010_pqcm001_tls11_nginx(self) -> None:
        self.assertIn("PQCM001", _scan_one("n.conf", HARDENED_NGINX.replace("TLSv1.3", "TLSv1.1 TLSv1.3")))

    def test_011_pqcm001_sslv3_nginx(self) -> None:
        self.assertIn("PQCM001", _scan_one("n.conf", HARDENED_NGINX.replace("TLSv1.3", "SSLv3 TLSv1.3")))

    def test_012_pqcm001_go_version_tls10(self) -> None:
        self.assertIn("PQCM001", _scan_one("a.go", "package main\nvar v = tls.VersionTLS10\n"))

    def test_013_pqcm001_python_protocol_tlsv1(self) -> None:
        self.assertIn("PQCM001", _scan_one("a.py", "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"))

    def test_014_pqcm001_haproxy_no_sslv3_exempt(self) -> None:
        h = "ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11 ssl-min-ver TLSv1.3\nssl-default-bind-curves X25519MLKEM768\n"
        self.assertEqual(_scan_one("h.cfg", h), set())

    def test_015_pqcm002_missing_hybrid_kem_nginx(self) -> None:
        self.assertIn("PQCM002", _scan_one("n.conf", HARDENED_NGINX.replace("X25519MLKEM768:SecP256r1MLKEM768", "X25519")))

    def test_016_pqcm002_missing_hybrid_kem_envoy(self) -> None:
        e = "common_tls_context:\n  tls_params:\n    ecdh_curves:\n      - X25519\n"
        self.assertIn("PQCM002", _scan_one("envoy.yaml", e))

    def test_017_pqcm002_secp256r1mlkem768_passes(self) -> None:
        self.assertNotIn("PQCM002", _scan_one("n.conf", HARDENED_NGINX.replace("X25519MLKEM768:SecP256r1MLKEM768", "SecP256r1MLKEM768")))

    def test_018_pqcm002_x25519kyber768_passes(self) -> None:
        self.assertNotIn("PQCM002", _scan_one("n.conf", HARDENED_NGINX.replace("X25519MLKEM768:SecP256r1MLKEM768", "X25519Kyber768Draft00")))

    def test_019_pqcm003_rsa_1024(self) -> None:
        self.assertIn("PQCM003", _scan_one("a.py", "KEY = 'RSA-1024'\n"))

    def test_020_pqcm003_rsa_512(self) -> None:
        self.assertIn("PQCM003", _scan_one("a.py", "key_size = 512\n"))

    def test_021_pqcm003_static_rsa_cipher(self) -> None:
        self.assertIn("PQCM003", _scan_one("n.conf", HARDENED_NGINX + "\nssl_ciphers TLS_RSA_WITH_AES_256_GCM_SHA384;\n"))

    def test_022_pqcm003_krsa_cipher(self) -> None:
        self.assertIn("PQCM003", _scan_one("n.conf", HARDENED_NGINX + "\nssl_ciphers kRSA+AESGCM;\n"))

    def test_023_pqcm004_rsa_2048_hndl(self) -> None:
        self.assertIn("PQCM004", _scan_one("a.py", "KEY = 'RSA_2048'\n"))

    def test_024_pqcm004_rsa_4096_hndl(self) -> None:
        self.assertIn("PQCM004", _scan_one("a.py", "KEY = 'RSA-4096'\n"))

    def test_025_pqcm004_ecc_p256_standalone(self) -> None:
        self.assertIn("PQCM004", _scan_one("n.conf", HARDENED_NGINX.replace("X25519MLKEM768:SecP256r1MLKEM768", "prime256v1")))

    def test_026_pqcm004_secp256r1_standalone(self) -> None:
        self.assertIn("PQCM004", _scan_one("a.py", "CURVE = 'secp256r1'\n"))

    def test_027_pqcm004_hybrid_exempt(self) -> None:
        self.assertNotIn("PQCM004", _scan_one("a.py", "CURVE = 'secp256r1'\nKEM = 'ML-KEM-768'\n"))

    def test_028_pqcm005_md5_python(self) -> None:
        self.assertIn("PQCM005", _scan_one("a.py", "import hashlib\nh = hashlib.md5(b'a')\n"))

    def test_029_pqcm005_sha1_python(self) -> None:
        self.assertIn("PQCM005", _scan_one("a.py", "import hashlib\nh = hashlib.sha1(b'a')\n"))

    def test_030_pqcm005_sha1_java(self) -> None:
        self.assertIn("PQCM005", _scan_one("A.java", 'MessageDigest.getInstance("SHA-1");\n'))

    def test_031_pqcm005_md5_go(self) -> None:
        self.assertIn("PQCM005", _scan_one("a.go", 'import "crypto/md5"\n'))

    def test_032_pqcm006_rc4_nginx(self) -> None:
        self.assertIn("PQCM006", _scan_one("n.conf", HARDENED_NGINX + "\nssl_ciphers RC4-SHA;\n"))

    def test_033_pqcm006_3des(self) -> None:
        self.assertIn("PQCM006", _scan_one("n.conf", HARDENED_NGINX + "\nssl_ciphers DES-CBC3-SHA;\n"))

    def test_034_pqcm006_aes_ecb(self) -> None:
        self.assertIn("PQCM006", _scan_one("A.java", 'Cipher.getInstance("AES/ECB/PKCS5Padding");\n'))

    def test_035_pqcm006_negated_rc4_exempt(self) -> None:
        self.assertNotIn("PQCM006", _scan_one("n.conf", HARDENED_NGINX + "\nssl_ciphers HIGH:!RC4:!3DES;\n"))

    def test_036_pqcm007_private_key_pem(self) -> None:
        self.assertIn("PQCM007", _scan_one("k.py", 'K = "-----BEGIN RSA PRIVATE KEY-----\\nDEMO\\n-----END RSA PRIVATE KEY-----"\n'))

    def test_037_pqcm007_hardcoded_jwt_secret(self) -> None:
        self.assertIn("PQCM007", _scan_one("k.py", 'JWT_SECRET = "DEMO_STATIC_SECRET_123456"\n'))

    def test_038_pqcm007_hardcoded_aes_key(self) -> None:
        self.assertIn("PQCM007", _scan_one("k.py", 'AES_KEY = "DEMO_STATIC_AES_KEY_12345"\n'))

    def test_039_pqcm008_go_insecure_skip_verify(self) -> None:
        self.assertIn("PQCM008", _scan_one("a.go", "c := tls.Config{InsecureSkipVerify: true}\n"))

    def test_040_pqcm008_python_verify_false(self) -> None:
        self.assertIn("PQCM008", _scan_one("a.py", "r = dict(verify=False)\n"))

    def test_041_pqcm008_python_cert_none(self) -> None:
        self.assertIn("PQCM008", _scan_one("a.py", "ctx.verify_mode = ssl.CERT_NONE\n"))

    def test_042_pqcm008_envoy_allow_insecure(self) -> None:
        self.assertIn("PQCM008", _scan_one("e.yaml", "allow_insecure: true\n"))

    def test_043_comments_ignored(self) -> None:
        self.assertEqual(_scan_one("n.conf", HARDENED_NGINX + "\n# Do not use TLSv1, RC4, RSA-1024, MD5\n"), set())

    def test_044_hardened_nginx_zero_findings(self) -> None:
        self.assertEqual(_scan_one("n.conf", HARDENED_NGINX), set())

    def test_045_hardened_python_zero_findings(self) -> None:
        self.assertEqual(_scan_one("a.py", HARDENED_PY), set())


class TestEndToEndReportsAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.vuln_res = mini.scan_targets([
            str(ROOT / "sample_vulnerable_tls_nginx.conf"),
            str(ROOT / "sample_vulnerable_crypto.py"),
        ])
        self.clean_res = mini.scan_targets([
            str(ROOT / "sample_hardened_pqc_nginx.conf"),
            str(ROOT / "sample_hardened_pqc_crypto.py"),
        ])

    def test_046_vulnerable_samples_hit_all_8_rules(self) -> None:
        hits = {f["rule_id"] for f in self.vuln_res["findings"]}
        self.assertEqual(hits, {f"PQCM{i:03d}" for i in range(1, 9)})
        self.assertEqual(self.vuln_res["status"], "FAIL")
        self.assertGreater(self.vuln_res["hndl_exposure_preview"], 50)

    def test_047_hardened_samples_100_pass(self) -> None:
        self.assertEqual(len(self.clean_res["findings"]), 0)
        self.assertEqual(self.clean_res["score"], 100)
        self.assertEqual(self.clean_res["grade"], "A+")
        self.assertEqual(self.clean_res["status"], "PASS")
        self.assertTrue(self.clean_res["hybrid_pqc_detected"])
        self.assertEqual(self.clean_res["hndl_exposure_preview"], 0)

    def test_048_upgrade_paths_json_dual_track(self) -> None:
        up = self.vuln_res["upgrade_paths"]
        self.assertEqual(up["flagship_pro"]["sku"], "LS-128")
        self.assertEqual(up["flagship_pro"]["price_usd"], 129)
        self.assertEqual(up["enterprise_suite"]["sku"], "LS-115")
        self.assertEqual(up["enterprise_suite"]["price_usd"], 799)
        self.assertEqual(up["enterprise_suite"]["seats"], 300)

    def test_049_render_text_includes_upsell_and_findings(self) -> None:
        txt = mini.render_text(self.vuln_res)
        self.assertIn("PostQuantumCBOM Mini", txt)
        self.assertIn("LS-128", txt)
        self.assertIn("LS-115", txt)
        self.assertIn("PQCM001", txt)
        self.assertIn("HNDL Exposure Preview", txt)

    def test_050_render_text_clean(self) -> None:
        txt = mini.render_text(self.clean_res)
        self.assertIn("PASS", txt)
        self.assertIn("100/100", txt)

    def test_051_render_markdown_includes_upsell_and_table(self) -> None:
        md = mini.render_markdown(self.vuln_res)
        self.assertIn("| # | Rule | Severity |", md)
        self.assertIn("LS-128", md)
        self.assertIn("LS-115", md)
        self.assertIn("`PQCM002`", md)

    def test_052_render_markdown_clean(self) -> None:
        md = mini.render_markdown(self.clean_res)
        self.assertIn("All 8 core Post-Quantum", md)

    def test_053_render_json_valid(self) -> None:
        parsed = json.loads(mini.render_json(self.vuln_res))
        self.assertEqual(parsed["sku"], "Product58")
        self.assertEqual(parsed["rules_evaluated"], 8)

    def test_054_cli_list_rules_8(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 8)

    def test_055_cli_fail_on_high_exits_1(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_tls_nginx.conf"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 1)

    def test_056_cli_fail_on_none_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_tls_nginx.conf"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_057_cli_hardened_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_pqc_nginx.conf"), str(ROOT / "sample_hardened_pqc_crypto.py")])
        self.assertEqual(rc, 0)

    def test_058_cli_json_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "out.json"
            rc = mini.main([str(ROOT / "sample_vulnerable_crypto.py"), "--format", "json", "-o", str(out_p), "--fail-on", "NONE"])
            self.assertEqual(rc, 0)
            data = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertEqual(data["upgrade_paths"]["flagship_pro"]["sku"], "LS-128")

    def test_059_cli_markdown_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "out.md"
            rc = mini.main([str(ROOT / "sample_vulnerable_tls_nginx.conf"), "--format", "markdown", "-o", str(out_p), "--fail-on", "NONE"])
            self.assertEqual(rc, 0)
            self.assertIn("LS-128", out_p.read_text(encoding="utf-8"))

    def test_060_cli_missing_targets_errors(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            mini.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_061_findings_sorted_by_severity(self) -> None:
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        vals = [rank[f["severity"]] for f in self.vuln_res["findings"]]
        self.assertEqual(vals, sorted(vals))

    def test_062_hndl_preview_capped_at_100(self) -> None:
        self.assertLessEqual(self.vuln_res["hndl_exposure_preview"], 100)
        self.assertGreaterEqual(self.vuln_res["hndl_exposure_preview"], 0)


if __name__ == "__main__":
    unittest.main()
