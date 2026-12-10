"""Product 56 — VaultHCL Mini 自动化离线单元测试套件（62 条单测）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import vault_hcl_mini as mini

ROOT = Path(__file__).resolve().parent


def _scan_tmp(name: str, content: str):
    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / name
        fp.write_text(content, encoding="utf-8")
        return mini.run_scan([str(fp)])


class TestMetadataAndCatalog(unittest.TestCase):
    def test_001_metadata(self):
        self.assertEqual(mini.SKU, "Product56")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertIn("VaultHCL", mini.PRODUCT_NAME)

    def test_002_exact_8_rules(self):
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"VLTM{i:03d}" for i in range(1, 9)])

    def test_003_upsell_constants_target_ls122_and_ls115(self):
        self.assertIn("LS-122", mini.UPSELL_LS122)
        self.assertIn("$129", mini.UPSELL_LS122)
        self.assertIn("LS-115", mini.UPSELL_LS115)
        self.assertIn("$799", mini.UPSELL_LS115)

    def test_004_parse_duration_hours(self):
        self.assertAlmostEqual(mini.parse_duration_hours("24h"), 24.0)
        self.assertAlmostEqual(mini.parse_duration_hours("30d"), 720.0)
        self.assertAlmostEqual(mini.parse_duration_hours("1y"), 8760.0)
        self.assertAlmostEqual(mini.parse_duration_hours(3600), 1.0)
        self.assertIsNone(mini.parse_duration_hours(None))
        self.assertIsNone(mini.parse_duration_hours("bad"))

    def test_005_extract_hcl_paths_ignores_comments(self):
        hcl = '# path "*" { capabilities = ["sudo"] }\npath "kv/data/a" { capabilities = ["read"] }'
        blocks = mini.extract_hcl_paths(hcl)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0][0], "kv/data/a")


class TestSampleFilesEndToEnd(unittest.TestCase):
    def test_006_hardened_samples_zero_findings(self):
        rep = mini.run_scan([str(ROOT / "sample_hardened_vault.hcl"), str(ROOT / "sample_hardened_pki_k8s.yml")])
        self.assertEqual(rep["files_scanned"], 2)
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["blast_radius_preview"], 0)

    def test_007_vulnerable_samples_trigger_all_8_rules(self):
        rep = mini.run_scan([str(ROOT / "sample_vulnerable_vault.hcl"), str(ROOT / "sample_vulnerable_pki_k8s.yml")])
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(ids, {f"VLTM{i:03d}" for i in range(1, 9)})
        self.assertEqual(rep["status"], "FAIL")
        self.assertEqual(rep["blast_radius_preview"], 100)

    def test_008_missing_target_raises(self):
        with self.assertRaises(FileNotFoundError):
            mini.run_scan(["/nonexistent_p56_path/vault.hcl"])


class TestIndividualRules(unittest.TestCase):
    def test_009_vltm001_tls_disable_1(self):
        r = _scan_tmp("v.hcl", 'listener "tcp" { tls_disable = 1 }\nstorage "raft" {}\nseal "awskms" {}\naudit_device "file" {}')
        self.assertIn("VLTM001", {x["rule_id"] for x in r["findings"]})

    def test_010_vltm001_tls_disable_true(self):
        r = _scan_tmp("v.hcl", 'listener "tcp" { tls_disable = true }\nstorage "raft" {}\nseal "awskms" {}\naudit_device "file" {}')
        self.assertIn("VLTM001", {x["rule_id"] for x in r["findings"]})

    def test_011_vltm001_tls_disable_0_passes(self):
        r = _scan_tmp("v.hcl", 'listener "tcp" { tls_disable = 0 }\nstorage "raft" {}\nseal "awskms" {}\naudit_device "file" {}')
        self.assertNotIn("VLTM001", {x["rule_id"] for x in r["findings"]})

    def test_012_vltm002_sudo_triggers(self):
        r = _scan_tmp("p.hcl", 'path "sys/health" { capabilities = ["read", "sudo"] }')
        self.assertIn("VLTM002", {x["rule_id"] for x in r["findings"]})

    def test_013_vltm002_no_sudo_passes(self):
        r = _scan_tmp("p.hcl", 'path "kv/data/app" { capabilities = ["read"] }')
        self.assertNotIn("VLTM002", {x["rule_id"] for x in r["findings"]})

    def test_014_vltm003_catchall_star_triggers(self):
        r = _scan_tmp("p.hcl", 'path "*" { capabilities = ["read"] }')
        self.assertIn("VLTM003", {x["rule_id"] for x in r["findings"]})

    def test_015_vltm003_catchall_slash_star_triggers(self):
        r = _scan_tmp("p.hcl", 'path "/*" { capabilities = ["list"] }')
        self.assertIn("VLTM003", {x["rule_id"] for x in r["findings"]})

    def test_016_vltm003_catchall_deny_passes(self):
        r = _scan_tmp("p.hcl", 'path "*" { capabilities = ["deny"] }')
        self.assertNotIn("VLTM003", {x["rule_id"] for x in r["findings"]})

    def test_017_vltm004_sys_policies_write_triggers(self):
        r = _scan_tmp("p.hcl", 'path "sys/policies/acl/*" { capabilities = ["create", "update"] }')
        self.assertIn("VLTM004", {x["rule_id"] for x in r["findings"]})

    def test_018_vltm004_sys_auth_write_triggers(self):
        r = _scan_tmp("p.hcl", 'path "sys/auth/*" { capabilities = ["create"] }')
        self.assertIn("VLTM004", {x["rule_id"] for x in r["findings"]})

    def test_019_vltm004_token_create_triggers(self):
        r = _scan_tmp("p.hcl", 'path "auth/token/create" { capabilities = ["update"] }')
        self.assertIn("VLTM004", {x["rule_id"] for x in r["findings"]})

    def test_020_vltm004_sys_policies_readonly_passes(self):
        r = _scan_tmp("p.hcl", 'path "sys/policies/acl/*" { capabilities = ["read", "list"] }')
        self.assertNotIn("VLTM004", {x["rule_id"] for x in r["findings"]})

    def test_021_vltm005_pki_json_allow_any_name_triggers(self):
        r = _scan_tmp("pki.json", json.dumps({"allow_any_name": True, "max_ttl": "24h"}))
        self.assertIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_022_vltm005_pki_json_long_ttl_triggers(self):
        r = _scan_tmp("pki.json", json.dumps({"allow_any_name": False, "max_ttl": "8760h"}))
        self.assertIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_023_vltm005_pki_json_hardened_passes(self):
        r = _scan_tmp("pki.json", json.dumps({"allow_any_name": False, "max_ttl": "168h"}))
        self.assertNotIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_024_vltm005_pki_yaml_allow_any_name_triggers(self):
        r = _scan_tmp("pki.yml", "allow_any_name: true\nmax_ttl: 24h\n")
        self.assertIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_025_vltm005_pki_yaml_long_ttl_triggers(self):
        r = _scan_tmp("pki.yml", "allow_any_name: false\nmax_ttl: 4380h\n")
        self.assertIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_026_vltm006_k8s_tls_skip_verify_triggers(self):
        r = _scan_tmp("k8s.yml", 'annotations:\n  vault.hashicorp.com/tls-skip-verify: "true"\n')
        self.assertIn("VLTM006", {x["rule_id"] for x in r["findings"]})

    def test_027_vltm006_k8s_vault_token_multiline_triggers(self):
        r = _scan_tmp("k8s.yml", 'env:\n  - name: VAULT_TOKEN\n    value: "static-token-placeholder-123"\n')
        self.assertIn("VLTM006", {x["rule_id"] for x in r["findings"]})

    def test_028_vltm006_k8s_hvs_token_triggers(self):
        tok = "hv" + "s." + "UnitTestTokenSample99999"
        r = _scan_tmp("k8s.yml", f'token: "{tok}"\n')
        self.assertIn("VLTM006", {x["rule_id"] for x in r["findings"]})

    def test_029_vltm006_k8s_env_ref_and_tls_verify_passes(self):
        r = _scan_tmp("k8s.yml", 'annotations:\n  vault.hashicorp.com/tls-skip-verify: "false"\n')
        self.assertNotIn("VLTM006", {x["rule_id"] for x in r["findings"]})

    def test_030_vltm007_storage_file_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "file" { path = "/d" }\nseal "awskms" {}\naudit_device "file" {}')
        self.assertIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_031_vltm007_missing_seal_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "raft" { path = "/d" }\naudit_device "file" {}')
        self.assertIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_032_vltm007_raft_with_gcpckms_passes(self):
        r = _scan_tmp("v.hcl", 'storage "raft" { path = "/d" }\nseal "gcpckms" {}\naudit_device "file" {}')
        self.assertNotIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_033_vltm008_log_raw_true_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "awskms" {}\naudit_device "file" { log_raw = true }')
        self.assertIn("VLTM008", {x["rule_id"] for x in r["findings"]})

    def test_034_vltm008_excessive_max_lease_ttl_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "awskms" {}\naudit_device "file" {}\nmax_lease_ttl = "8760h"')
        self.assertIn("VLTM008", {x["rule_id"] for x in r["findings"]})

    def test_035_vltm008_missing_audit_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "awskms" {}\nmax_lease_ttl = "168h"')
        self.assertIn("VLTM008", {x["rule_id"] for x in r["findings"]})

    def test_036_vltm008_audit_and_short_ttl_passes(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "awskms" {}\naudit_device "file" { log_raw = false }\nmax_lease_ttl = "168h"')
        self.assertNotIn("VLTM008", {x["rule_id"] for x in r["findings"]})


class TestReportsCLIAndUpsell(unittest.TestCase):
    def test_037_render_text_contains_dual_upsell(self):
        rep = mini.run_scan([str(ROOT / "sample_vulnerable_vault.hcl")])
        txt = mini.render_text(rep)
        self.assertIn("LS-122", txt)
        self.assertIn("LS-115", txt)
        self.assertIn("https://laabe-studio.pages.dev/", txt)

    def test_038_render_text_pass_message(self):
        rep = mini.run_scan([str(ROOT / "sample_hardened_vault.hcl")])
        txt = mini.render_text(rep)
        self.assertIn("PASS — Zero critical Vault HCL", txt)

    def test_039_render_markdown_contains_dual_upsell(self):
        rep = mini.run_scan([str(ROOT / "sample_vulnerable_vault.hcl")])
        md = mini.render_markdown(rep)
        self.assertIn("| # | Rule | Severity |", md)
        self.assertIn("LS-122", md)
        self.assertIn("LS-115", md)

    def test_040_render_markdown_pass_message(self):
        rep = mini.run_scan([str(ROOT / "sample_hardened_vault.hcl")])
        md = mini.render_markdown(rep)
        self.assertIn("> **PASS**", md)

    def test_041_json_report_contains_upgrade_paths(self):
        rep = mini.run_scan([str(ROOT / "sample_vulnerable_vault.hcl")])
        self.assertEqual(rep["upgrade_paths"]["dark_gold_flagship"]["sku"], "LS-122")
        self.assertEqual(rep["upgrade_paths"]["dark_gold_flagship"]["price_usd"], 129)
        self.assertEqual(rep["upgrade_paths"]["enterprise_300_seat"]["sku"], "LS-115")
        self.assertEqual(rep["upgrade_paths"]["enterprise_300_seat"]["price_usd"], 799)

    def test_042_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 8)

    def test_043_cli_fail_on_high_vulnerable_exits_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_vault.hcl"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 1)

    def test_044_cli_fail_on_none_vulnerable_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_vault.hcl"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_045_cli_hardened_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_vault.hcl"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_046_cli_json_format_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_vault.hcl"), "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["sku"], "Product56")

    def test_047_cli_markdown_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.md"
            rc = mini.main([str(ROOT / "sample_vulnerable_vault.hcl"), "--format", "markdown", "-o", str(out), "--fail-on", "NONE"])
            self.assertEqual(rc, 0)
            self.assertIn("VLTM001", out.read_text(encoding="utf-8"))

    def test_048_directory_scan_finds_samples(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.hcl").write_text('path "*" { capabilities = ["sudo"] }', encoding="utf-8")
            (Path(td) / "b.json").write_text('{"allow_any_name": true}', encoding="utf-8")
            rep = mini.run_scan([td])
            self.assertEqual(rep["files_scanned"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {"VLTM002", "VLTM003", "VLTM005"})

    def test_049_duplicate_targets_deduplicated(self):
        p = str(ROOT / "sample_hardened_vault.hcl")
        rep = mini.run_scan([p, p])
        self.assertEqual(rep["files_scanned"], 1)

    def test_050_malformed_json_does_not_crash(self):
        r = _scan_tmp("bad.json", "{not valid json")
        self.assertEqual(r["findings"], [])

    def test_051_should_fail_thresholds(self):
        hi = [{"severity": "HIGH"}]
        self.assertFalse(mini.should_fail(hi, "CRITICAL"))
        self.assertTrue(mini.should_fail(hi, "HIGH"))
        self.assertTrue(mini.should_fail(hi, "MEDIUM"))
        self.assertFalse(mini.should_fail(hi, "NONE"))

    def test_052_compute_score_grades(self):
        f_med = mini.MiniFinding("VLTM007", "MEDIUM", "D", "T", "f", 1, "e", "r", 8)
        f_hi = mini.MiniFinding("VLTM007", "HIGH", "D", "T", "f", 1, "e", "r", 15)
        f_cr = mini.MiniFinding("VLTM001", "CRITICAL", "D", "T", "f", 1, "e", "r", 25)
        self.assertEqual(mini.compute_score([])[1], "A+")
        self.assertEqual(mini.compute_score([f_hi, f_med])[1], "A")
        self.assertEqual(mini.compute_score([f_hi] * 3)[1], "B")
        self.assertEqual(mini.compute_score([f_hi] * 5)[1], "C")
        self.assertEqual(mini.compute_score([f_hi] * 7)[1], "D")
        self.assertEqual(mini.compute_score([f_cr] * 5)[1], "F")

    def test_053_vltm007_storage_inmem_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "inmem" {}\nseal "awskms" {}\naudit_device "file" {}')
        self.assertIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_054_vltm007_azurekeyvault_seal_passes(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "azurekeyvault" {}\naudit_device "file" {}')
        self.assertNotIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_055_vltm007_pkcs11_seal_passes(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "pkcs11" {}\naudit_device "file" {}')
        self.assertNotIn("VLTM007", {x["rule_id"] for x in r["findings"]})

    def test_056_vltm005_pki_json_ttl_days_triggers(self):
        r = _scan_tmp("pki.json", json.dumps({"allow_any_name": False, "ttl": "60d"}))
        self.assertIn("VLTM005", {x["rule_id"] for x in r["findings"]})

    def test_057_vltm008_max_lease_ttl_days_triggers(self):
        r = _scan_tmp("v.hcl", 'storage "raft" {}\nseal "awskms" {}\naudit_device "file" {}\nmax_lease_ttl = "60d"')
        self.assertIn("VLTM008", {x["rule_id"] for x in r["findings"]})

    def test_058_empty_policy_block_ignored(self):
        r = _scan_tmp("p.hcl", 'path "kv/data/x" { capabilities = [] }')
        self.assertEqual(r["findings"], [])

    def test_059_nested_braces_in_hcl_policy(self):
        hcl = 'path "sys/policies/acl/*" {\n  capabilities = ["update"]\n  allowed_parameters = {\n    "a" = ["b"]\n  }\n}'
        r = _scan_tmp("p.hcl", hcl)
        self.assertIn("VLTM004", {x["rule_id"] for x in r["findings"]})

    def test_060_deterministic_finding_order(self):
        r1 = mini.run_scan([str(ROOT / "sample_vulnerable_vault.hcl"), str(ROOT / "sample_vulnerable_pki_k8s.yml")])
        r2 = mini.run_scan([str(ROOT / "sample_vulnerable_pki_k8s.yml"), str(ROOT / "sample_vulnerable_vault.hcl")])
        self.assertEqual([(f["severity"], f["rule_id"], f["line"]) for f in r1["findings"]], [(f["severity"], f["rule_id"], f["line"]) for f in r2["findings"]])

    def test_061_excluded_dirs_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            sub = Path(td) / "__pycache__"
            sub.mkdir()
            (sub / "bad.hcl").write_text('path "*" { capabilities = ["sudo"] }', encoding="utf-8")
            rep = mini.run_scan([td])
            self.assertEqual(rep["files_scanned"], 0)

    def test_062_finding_to_dict_fields(self):
        f = mini.MiniFinding("VLTM001", "CRITICAL", "Vault TLS", "Title", "a.hcl", 5, "ev", "rem", 25)
        d = f.to_dict()
        self.assertEqual(d["rule_id"], "VLTM001")
        self.assertEqual(d["line"], 5)
        self.assertEqual(d["risk_weight"], 25)


if __name__ == "__main__":
    unittest.main()
