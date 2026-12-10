"""Comprehensive offline unit tests (54 tests) for SovereignGDPR Mini (Product48)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import sovereign_gdpr_mini as mini

ROOT = Path(__file__).resolve().parent


class TestSovereignGDPRMini(unittest.TestCase):
    def _rids(self, tf_text: str):
        return {f.rule_id for f in mini.scan_terraform_text(tf_text, "test.tf")}

    def test_01_sku_and_version(self):
        self.assertEqual(mini.__sku__, "Product48")
        self.assertEqual(mini.__version__, "1.0.0")

    def test_02_rule_count_8(self):
        self.assertEqual(len(mini.RULES), 8)

    def test_03_rule_ids_contiguous(self):
        self.assertEqual(sorted(mini.RULES.keys()), [f"SCGM00{i}" for i in range(1, 9)])

    def test_04_is_eu_region_aws_true(self):
        self.assertTrue(mini.is_eu_region("eu-central-1"))
        self.assertTrue(mini.is_eu_region("eusc-de-east-1"))

    def test_05_is_eu_region_aws_false(self):
        self.assertFalse(mini.is_eu_region("us-east-1"))
        self.assertFalse(mini.is_eu_region("ap-southeast-1"))

    def test_06_is_eu_region_gcp_true(self):
        self.assertTrue(mini.is_eu_region("europe-west3"))
        self.assertTrue(mini.is_eu_region("europe-west3-a"))
        self.assertTrue(mini.is_eu_region("eur4"))

    def test_07_is_eu_region_gcp_false(self):
        self.assertFalse(mini.is_eu_region("us-central1"))
        self.assertFalse(mini.is_eu_region("US"))

    def test_08_is_eu_region_azure_true(self):
        self.assertTrue(mini.is_eu_region("westeurope"))
        self.assertTrue(mini.is_eu_region("Germany West Central"))

    def test_09_is_eu_region_azure_false(self):
        self.assertFalse(mini.is_eu_region("eastus"))
        self.assertFalse(mini.is_eu_region("westus2"))

    def test_10_parse_terraform_blocks(self):
        blocks = mini.parse_terraform_blocks('provider "aws" { region = "eu-west-1" }\nresource "aws_kms_key" "k" { enable_key_rotation = true }\n')
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[1]["resource_id"], "resource.aws_kms_key.k")

    # SCGM001
    def test_11_scgm001_aws_provider_us_fail(self):
        self.assertIn("SCGM001", self._rids('provider "aws" {\n  region = "us-east-1"\n}\n'))

    def test_12_scgm001_aws_provider_eu_pass(self):
        self.assertNotIn("SCGM001", self._rids('provider "aws" {\n  region = "eu-central-1"\n}\n'))

    def test_13_scgm001_aws_resource_ap_fail(self):
        self.assertIn("SCGM001", self._rids('resource "aws_sqs_queue" "q" {\n  region = "ap-northeast-1"\n}\n'))

    # SCGM002
    def test_14_scgm002_gcp_provider_us_fail(self):
        self.assertIn("SCGM002", self._rids('provider "google" {\n  region = "us-central1"\n}\n'))

    def test_15_scgm002_gcp_provider_eu_pass(self):
        self.assertNotIn("SCGM002", self._rids('provider "google" {\n  region = "europe-west4"\n}\n'))

    def test_16_scgm002_azure_rg_us_fail(self):
        self.assertIn("SCGM002", self._rids('resource "azurerm_resource_group" "r" {\n  location = "eastus"\n}\n'))

    def test_17_scgm002_azure_rg_eu_pass(self):
        self.assertNotIn("SCGM002", self._rids('resource "azurerm_resource_group" "r" {\n  location = "swedencentral"\n}\n'))

    # SCGM003
    def test_18_scgm003_s3_replication_us_fail(self):
        self.assertIn("SCGM003", self._rids('resource "aws_s3_bucket_replication_configuration" "r" {\n  destination_region = "us-west-2"\n}\n'))

    def test_19_scgm003_s3_replication_eu_pass(self):
        self.assertNotIn("SCGM003", self._rids('resource "aws_s3_bucket_replication_configuration" "r" {\n  destination_region = "eu-west-1"\n}\n'))

    def test_20_scgm003_db_replica_us_fail(self):
        self.assertIn("SCGM003", self._rids('resource "aws_db_instance" "d" {\n  storage_encrypted = true\n  kms_key_id = "k"\n  replica_region = "us-east-2"\n}\n'))

    def test_21_scgm003_db_replica_eu_pass(self):
        self.assertNotIn("SCGM003", self._rids('resource "aws_db_instance" "d" {\n  storage_encrypted = true\n  kms_key_id = "k"\n  replica_region = "eu-north-1"\n}\n'))

    # SCGM004
    def test_22_scgm004_s3_no_cmk_fail(self):
        self.assertIn("SCGM004", self._rids('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'))

    def test_23_scgm004_s3_aes256_fail(self):
        self.assertIn("SCGM004", self._rids('resource "aws_s3_bucket_server_side_encryption_configuration" "s" {\n  sse_algorithm = "AES256"\n}\n'))

    def test_24_scgm004_s3_cmk_pass(self):
        tf = 'resource "aws_s3_bucket" "b" { bucket = "x" }\nresource "aws_s3_bucket_server_side_encryption_configuration" "s" { bucket = aws_s3_bucket.b.id\n sse_algorithm = "aws:kms"\n kms_master_key_id = "arn:kms" }\n'
        self.assertNotIn("SCGM004", self._rids(tf))

    def test_25_scgm004_rds_unencrypted_fail(self):
        self.assertIn("SCGM004", self._rids('resource "aws_db_instance" "d" {\n  storage_encrypted = false\n}\n'))

    def test_26_scgm004_gcs_no_cmek_fail(self):
        self.assertIn("SCGM004", self._rids('resource "google_storage_bucket" "g" {\n  location = "europe-west3"\n}\n'))

    # SCGM005
    def test_27_scgm005_s3_public_acl_fail(self):
        self.assertIn("SCGM005", self._rids('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'))

    def test_28_scgm005_s3_incomplete_pab_fail(self):
        tf = 'resource "aws_s3_bucket_public_access_block" "p" {\n  block_public_acls = true\n  block_public_policy = false\n}\n'
        self.assertIn("SCGM005", self._rids(tf))

    def test_29_scgm005_gcs_ubla_false_fail(self):
        self.assertIn("SCGM005", self._rids('resource "google_storage_bucket" "g" {\n  location = "europe-west3"\n  uniform_bucket_level_access = false\n}\n'))

    # SCGM006
    def test_30_scgm006_kms_rotation_false_fail(self):
        self.assertIn("SCGM006", self._rids('resource "aws_kms_key" "k" {\n  enable_key_rotation = false\n}\n'))

    def test_31_scgm006_kms_wildcard_policy_fail(self):
        self.assertIn("SCGM006", self._rids('resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  policy = "{\\"Principal\\":\\"*\\"}"\n}\n'))

    def test_32_scgm006_kms_hardened_pass(self):
        self.assertNotIn("SCGM006", self._rids('resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  policy = "{\\"Principal\\":{\\"AWS\\":\\"arn:aws:iam::123:role/eu\\"}}"\n}\n'))

    # SCGM007
    def test_33_scgm007_legacy_tls_fail(self):
        self.assertIn("SCGM007", self._rids('locals { tls = "TLSv1.0" }\n'))

    def test_34_scgm007_tls12_pass(self):
        self.assertNotIn("SCGM007", self._rids('locals { tls = "TLSv1.2" }\n'))

    def test_35_scgm007_tls13_pass(self):
        self.assertNotIn("SCGM007", self._rids('locals { tls = "TLSv1.3" }\n'))

    def test_36_scgm007_http_url_fail(self):
        self.assertIn("SCGM007", self._rids('locals { url = "http://api.external.invalid/v1" }\n'))

    def test_37_scgm007_non_eu_telemetry_fail(self):
        self.assertIn("SCGM007", self._rids('locals { url = "https://api.segment.io/v1/t" }\n'))

    def test_38_scgm007_comment_ignored(self):
        self.assertNotIn("SCGM007", self._rids('# http://ignored.example.com TLSv1.0\n'))

    # SCGM008
    def test_39_scgm008_cloudwatch_long_retention_fail(self):
        self.assertIn("SCGM008", self._rids('resource "aws_cloudwatch_log_group" "l" {\n  retention_in_days = 730\n}\n'))

    def test_40_scgm008_cloudwatch_ok_pass(self):
        self.assertNotIn("SCGM008", self._rids('resource "aws_cloudwatch_log_group" "l" {\n  retention_in_days = 180\n}\n'))

    def test_41_scgm008_s3_lifecycle_over_365_fail(self):
        self.assertIn("SCGM008", self._rids('resource "aws_s3_bucket_lifecycle_configuration" "l" {\n  days = 500\n}\n'))

    # Samples & End-to-End
    def test_42_vulnerable_samples_trigger_all_8_rules(self):
        rep = mini.audit_paths([
            str(ROOT / "sample_vulnerable_aws_eu.tf"),
            str(ROOT / "sample_vulnerable_multicloud_eu.tf"),
        ])
        rids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(len(rids), 8, sorted(set(mini.RULES.keys()) - rids))
        self.assertEqual(rep["grade"], "F")

    def test_43_hardened_aws_sample_zero_findings(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_aws_eu.tf")])
        self.assertEqual(rep["total_findings"], 0, rep["findings"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")

    def test_44_hardened_multicloud_sample_zero_findings(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_multicloud_eu.tf")])
        self.assertEqual(rep["total_findings"], 0, rep["findings"])
        self.assertEqual(rep["score"], 100)

    def test_45_render_text_contains_upgrade_links(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_aws_eu.tf")])
        txt = mini.render_text(rep)
        self.assertIn("LS-97", txt)
        self.assertIn("LS-87", txt)

    def test_46_render_markdown_table(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_aws_eu.tf")])
        md = mini.render_markdown(rep)
        self.assertIn("| Severity | Rule |", md)

    def test_47_render_markdown_pass_message(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_aws_eu.tf")])
        md = mini.render_markdown(rep)
        self.assertIn("PASS:", md)

    def test_48_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("SCGM001", buf.getvalue())
        self.assertIn("SCGM008", buf.getvalue())

    def test_49_cli_fail_on_exit_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_aws_eu.tf"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 2)

    def test_50_cli_hardened_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_aws_eu.tf"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_51_cli_json_out_file(self):
        with tempfile.TemporaryDirectory() as td:
            outp = Path(td) / "report.json"
            rc = mini.main([str(ROOT / "sample_vulnerable_aws_eu.tf"), "--format", "json", "--out", str(outp)])
            self.assertEqual(rc, 0)
            parsed = json.loads(outp.read_text(encoding="utf-8"))
            self.assertEqual(parsed["sku"], "Product48")
            self.assertGreater(parsed["total_findings"], 0)

    def test_52_cli_markdown_out_file(self):
        with tempfile.TemporaryDirectory() as td:
            outp = Path(td) / "report.md"
            rc = mini.main([str(ROOT / "sample_hardened_multicloud_eu.tf"), "--format", "markdown", "--out", str(outp)])
            self.assertEqual(rc, 0)
            self.assertIn("100/100", outp.read_text(encoding="utf-8"))

    def test_53_discover_directory_scans_tf_only(self):
        files = mini.discover_tf_files([str(ROOT)])
        self.assertEqual(len(files), 4)
        self.assertTrue(all(f.suffix == ".tf" for f in files))

    def test_54_nonexistent_path_returns_empty_report(self):
        rep = mini.audit_paths(["/does_not_exist_999.tf"])
        self.assertEqual(rep["scanned_files"], [])
        self.assertEqual(rep["score"], 100)


if __name__ == "__main__":
    unittest.main()
