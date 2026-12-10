"""Automated unit test suite (28 tests) for TerraformGuard Mini."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import terraformguard_mini as mini

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_TF = os.path.join(BASE_DIR, "sample_infra.tf")


class TestTerraformGuardMini(unittest.TestCase):
    def _ids(self, code: str) -> set[str]:
        return {f.rule_id for f in mini.scan_hcl_text(code)}

    def test_01_strip_comments_preserves_lines(self) -> None:
        raw = "# line1\n// line2\n/* block */\nresource \"aws_ebs_volume\" \"v\" {\n  encrypted = false\n}\n"
        blocks = mini.parse_top_blocks(raw)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0].line, 4)

    def test_02_tgm001_public_ssh_detected(self) -> None:
        tf = 'resource "aws_security_group" "sg" {\n  ingress { from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"] }\n}\n'
        self.assertIn("TGM001", self._ids(tf))

    def test_03_tgm001_public_postgres_detected(self) -> None:
        tf = 'resource "aws_security_group" "sg" {\n  ingress { from_port = 5432\n to_port = 5432\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"] }\n}\n'
        self.assertIn("TGM001", self._ids(tf))

    def test_04_tgm001_private_cidr_passes(self) -> None:
        tf = 'resource "aws_security_group" "sg" {\n  ingress { from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["10.0.0.0/8"] }\n}\n'
        self.assertNotIn("TGM001", self._ids(tf))

    def test_05_tgm001_gcp_firewall_public_rdp(self) -> None:
        tf = 'resource "google_compute_firewall" "fw" {\n  source_ranges = ["0.0.0.0/0"]\n  allow { protocol = "tcp"\n ports = ["3389"] }\n}\n'
        self.assertIn("TGM001", self._ids(tf))

    def test_06_tgm001_egress_rule_ignored(self) -> None:
        tf = 'resource "aws_security_group_rule" "e" {\n  type = "egress"\n  protocol = "-1"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
        self.assertNotIn("TGM001", self._ids(tf))

    def test_07_tgm002_s3_public_acl_detected(self) -> None:
        tf = 'resource "aws_s3_bucket" "b" { bucket = "pub"\n acl = "public-read"\n tags = { Owner = "a" } }\n'
        self.assertIn("TGM002", self._ids(tf))

    def test_08_tgm002_s3_private_acl_passes(self) -> None:
        tf = 'resource "aws_s3_bucket" "b" { bucket = "priv"\n acl = "private"\n tags = { Owner = "a" } }\n'
        self.assertNotIn("TGM002", self._ids(tf))

    def test_09_tgm002_gcs_allusers_detected(self) -> None:
        tf = 'resource "google_storage_bucket_iam_member" "m" { member = "allUsers" }\n'
        self.assertIn("TGM002", self._ids(tf))

    def test_10_tgm003_unencrypted_ebs_detected(self) -> None:
        tf = 'resource "aws_ebs_volume" "v" { size = 20\n encrypted = false\n tags = { Owner = "a" } }\n'
        self.assertIn("TGM003", self._ids(tf))

    def test_11_tgm003_encrypted_ebs_passes(self) -> None:
        tf = 'resource "aws_ebs_volume" "v" { size = 20\n encrypted = true\n tags = { Owner = "a" } }\n'
        self.assertNotIn("TGM003", self._ids(tf))

    def test_12_tgm003_unencrypted_rds_detected(self) -> None:
        tf = 'resource "aws_db_instance" "db" { storage_encrypted = false\n tags = { Owner = "a" } }\n'
        self.assertIn("TGM003", self._ids(tf))

    def test_13_tgm004_public_rds_detected(self) -> None:
        tf = 'resource "aws_db_instance" "db" { publicly_accessible = true\n storage_encrypted = true\n tags = { Owner = "a" } }\n'
        self.assertIn("TGM004", self._ids(tf))

    def test_14_tgm004_private_rds_passes(self) -> None:
        tf = 'resource "aws_db_instance" "db" { publicly_accessible = false\n storage_encrypted = true\n tags = { Owner = "a" } }\n'
        self.assertNotIn("TGM004", self._ids(tf))

    def test_15_tgm005_iam_wildcard_allow_detected(self) -> None:
        tf = 'resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }\n'
        self.assertIn("TGM005", self._ids(tf))

    def test_16_tgm005_iam_scoped_passes(self) -> None:
        tf = 'resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::b/*"] }] }) }\n'
        self.assertNotIn("TGM005", self._ids(tf))

    def test_17_tgm006_ec2_missing_imdsv2_detected(self) -> None:
        tf = 'resource "aws_instance" "i" { ami = "ami-1"\n tags = { Owner = "a" } }\n'
        self.assertIn("TGM006", self._ids(tf))

    def test_18_tgm006_ec2_imdsv2_required_passes(self) -> None:
        tf = 'resource "aws_instance" "i" { ami = "ami-1"\n metadata_options { http_tokens = "required" }\n tags = { Owner = "a" } }\n'
        self.assertNotIn("TGM006", self._ids(tf))

    def test_19_tgm007_hardcoded_dynamic_credential_detected(self) -> None:
        dyn = "".join(("db_", "pass", "word"))
        tf = f'resource "aws_db_instance" "db" {{\n  {dyn} = "StaticLiteral99!"\n  storage_encrypted = true\n  tags = {{ Owner = "a" }}\n}}\n'
        self.assertIn("TGM007", self._ids(tf))

    def test_20_tgm007_akia_token_detected(self) -> None:
        tf = 'locals {\n  key = "AKIAIOSFODNN7EXAMPLE"\n}\n'
        self.assertIn("TGM007", self._ids(tf))

    def test_21_tgm008_missing_required_version(self) -> None:
        tf = 'terraform { required_providers { aws = { source = "hashicorp/aws" } } }\n'
        self.assertIn("TGM008", self._ids(tf))

    def test_22_tgm008_missing_tags_detected(self) -> None:
        tf = 'resource "aws_ebs_volume" "v" { encrypted = true }\n'
        self.assertIn("TGM008", self._ids(tf))

    def test_23_sample_infra_triggers_all_8_rules(self) -> None:
        files, findings = mini.scan_paths([SAMPLE_TF])
        self.assertEqual(len(files), 1)
        ids = {f.rule_id for f in findings}
        for rule in ("TGM001", "TGM002", "TGM003", "TGM004", "TGM005", "TGM006", "TGM007", "TGM008"):
            self.assertIn(rule, ids)

    def test_24_clean_hcl_returns_zero_findings(self) -> None:
        clean = (
            'terraform { required_version = ">= 1.7.0" }\n'
            'resource "aws_ebs_volume" "v" { encrypted = true\n tags = { Environment = "prod" } }\n'
        )
        self.assertEqual(len(mini.scan_hcl_text(clean)), 0)

    def test_25_render_text_json_markdown(self) -> None:
        files, findings = mini.scan_paths([SAMPLE_TF])
        self.assertIn("TerraformGuard Mini", mini.render_text(files, findings))
        self.assertIn("# TerraformGuard Mini Report", mini.render_markdown(files, findings))
        parsed = json.loads(mini.render_json(files, findings))
        self.assertFalse(parsed["passed"])
        self.assertGreaterEqual(parsed["finding_count"], 8)

    def test_26_cli_strict_exits_1_on_findings(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([SAMPLE_TF, "--strict"])
        self.assertEqual(rc, 1)
        self.assertIn("[FAIL]", buf.getvalue())

    def test_27_cli_out_file_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_p = os.path.join(td, "mini.json")
            rc = mini.main([SAMPLE_TF, "--format", "json", "--out", out_p])
            self.assertEqual(rc, 0)
            with open(out_p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertGreaterEqual(data["finding_count"], 8)

    def test_28_directory_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "clean.tf")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write('terraform { required_version = ">= 1.7.0" }\n')
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mini.main([td, "--strict"])
            self.assertEqual(rc, 0)
            self.assertIn("[PASS]", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
