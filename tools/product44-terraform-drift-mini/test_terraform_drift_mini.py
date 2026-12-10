"""48-test offline unit suite for TerraformDrift Mini (Product 44)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import terraform_drift_mini as mini


ROOT = Path(__file__).resolve().parent


def _rids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestMiniCatalogAndHelpers(unittest.TestCase):
    def test_01_has_exact_8_core_rules(self):
        self.assertEqual(len(mini.MINI_RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"TFDM{i:03d}", mini.MINI_RULES)

    def test_02_every_rule_has_remediation_and_title(self):
        for rid, r in mini.MINI_RULES.items():
            self.assertEqual(r.rule_id, rid)
            self.assertTrue(r.title and r.remediation)

    def test_03_nonempty_literal_filters_tf_refs(self):
        self.assertTrue(mini._nonempty_literal("DUMMY_SECRET"))
        self.assertFalse(mini._nonempty_literal("var.db_password"))
        self.assertFalse(mini._nonempty_literal("local.token"))
        self.assertFalse(mini._nonempty_literal("${aws_secret.x}"))
        self.assertFalse(mini._nonempty_literal(""))
        self.assertFalse(mini._nonempty_literal(None))

    def test_04_mit_license_present(self):
        lic = (ROOT / "LICENSE.txt").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)


class TestMiniRulesPositiveAndNegative(unittest.TestCase):
    def test_05_tfdm001_secret_key_in_state(self):
        st = {"resources": [{"type": "aws_iam_access_key", "name": "k", "instances": [{"attributes": {"secret_key": "DUMMY_KEY"}}]}]}
        self.assertIn("TFDM001", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_06_tfdm001_pem_private_key_in_state(self):
        st = {"resources": [{"type": "tls_private_key", "name": "k", "instances": [{"attributes": {"pem": "-----BEGIN RSA PRIVATE KEY-----\nX\n-----END RSA PRIVATE KEY-----"}}]}]}
        self.assertIn("TFDM001", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_07_tfdm001_output_key_in_state(self):
        st = {"outputs": {"api_key": {"value": "DUMMY_KEY", "sensitive": True}}, "resources": []}
        self.assertIn("TFDM001", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_08_tfdm001_clean_state_negative(self):
        st = {"outputs": {"vpc_id": {"value": "vpc-123", "sensitive": False}}, "resources": []}
        self.assertNotIn("TFDM001", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_09_tfdm002_db_password_in_state(self):
        st = {"resources": [{"type": "aws_db_instance", "name": "db", "instances": [{"attributes": {"password": "DUMMY_PW"}}]}]}
        self.assertIn("TFDM002", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_10_tfdm002_password_in_plan_after(self):
        pl = {"resource_changes": [{"address": "aws_db_instance.db", "type": "aws_db_instance", "change": {"actions": ["create"], "after": {"master_password": "DUMMY_PW"}}}]}
        self.assertIn("TFDM002", _rids(mini.audit_plan_data(pl, "plan.json")))

    def test_11_tfdm002_output_password_in_state(self):
        st = {"outputs": {"db_password": {"value": "DUMMY_PW", "sensitive": True}}, "resources": []}
        self.assertIn("TFDM002", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_12_tfdm002_managed_password_negative(self):
        st = {"resources": [{"type": "aws_db_instance", "name": "db", "instances": [{"attributes": {"manage_master_user_password": True}}]}]}
        self.assertNotIn("TFDM002", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_13_tfdm003_state_output_not_sensitive(self):
        st = {"outputs": {"jwt_secret": {"value": "", "sensitive": False}}, "resources": []}
        self.assertIn("TFDM003", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_14_tfdm003_hcl_output_not_sensitive(self):
        hcl = 'output "auth_token" {\n  value = "x"\n}\n'
        self.assertIn("TFDM003", _rids(mini.audit_hcl_text(hcl, "out.tf")))

    def test_15_tfdm003_hcl_output_marked_sensitive_passes(self):
        hcl = 'output "auth_token" {\n  value = "x"\n  sensitive = true\n}\n'
        self.assertNotIn("TFDM003", _rids(mini.audit_hcl_text(hcl, "out.tf")))

    def test_16_tfdm004_local_backend_flagged(self):
        hcl = 'terraform {\n  backend "local" { path = "terraform.tfstate" }\n}\n'
        self.assertIn("TFDM004", _rids(mini.audit_hcl_text(hcl, "b.tf")))

    def test_17_tfdm004_s3_missing_encrypt_flagged(self):
        hcl = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    dynamodb_table = "t"\n  }\n}\n'
        self.assertIn("TFDM004", _rids(mini.audit_hcl_text(hcl, "b.tf")))

    def test_18_tfdm004_s3_missing_lock_flagged(self):
        hcl = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    encrypt = true\n  }\n}\n'
        self.assertIn("TFDM004", _rids(mini.audit_hcl_text(hcl, "b.tf")))

    def test_19_tfdm004_s3_with_encrypt_and_use_lockfile_passes(self):
        hcl = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    encrypt = true\n    use_lockfile = true\n  }\n}\n'
        self.assertNotIn("TFDM004", _rids(mini.audit_hcl_text(hcl, "b.tf")))

    def test_20_tfdm004_s3_with_encrypt_and_dynamodb_passes(self):
        hcl = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    encrypt = true\n    dynamodb_table = "locks"\n  }\n}\n'
        self.assertNotIn("TFDM004", _rids(mini.audit_hcl_text(hcl, "b.tf")))

    def test_21_tfdm005_db_replace_in_plan(self):
        pl = {"resource_changes": [{"address": "aws_db_instance.pg", "type": "aws_db_instance", "change": {"actions": ["delete", "create"]}}]}
        self.assertIn("TFDM005", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_22_tfdm005_kms_delete_in_plan(self):
        pl = {"resource_changes": [{"address": "aws_kms_key.k", "type": "aws_kms_key", "change": {"actions": ["delete"]}}]}
        self.assertIn("TFDM005", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_23_tfdm005_azure_key_vault_replace(self):
        pl = {"resource_changes": [{"address": "azurerm_key_vault.kv", "type": "azurerm_key_vault", "change": {"actions": ["create", "delete"]}}]}
        self.assertIn("TFDM005", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_24_tfdm005_db_update_in_place_passes(self):
        pl = {"resource_changes": [{"address": "aws_db_instance.pg", "type": "aws_db_instance", "change": {"actions": ["update"]}}]}
        self.assertNotIn("TFDM005", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_25_tfdm006_s3_delete_in_plan(self):
        pl = {"resource_changes": [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "change": {"actions": ["delete"]}}]}
        self.assertIn("TFDM006", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_26_tfdm006_gcs_bucket_replace_in_plan(self):
        pl = {"resource_changes": [{"address": "google_storage_bucket.b", "type": "google_storage_bucket", "change": {"actions": ["delete", "create"]}}]}
        self.assertIn("TFDM006", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_27_tfdm006_s3_update_passes(self):
        pl = {"resource_changes": [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "change": {"actions": ["update"]}}]}
        self.assertNotIn("TFDM006", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_28_tfdm007_resource_drift_in_plan(self):
        pl = {"resource_drift": [{"address": "aws_security_group.sg", "type": "aws_security_group", "change": {"actions": ["update"]}}]}
        self.assertIn("TFDM007", _rids(mini.audit_plan_data(pl, "p.json")))

    def test_29_tfdm007_missing_prevent_destroy_hcl(self):
        hcl = 'resource "aws_db_instance" "db" {\n  identifier = "prod"\n}\n'
        self.assertIn("TFDM007", _rids(mini.audit_hcl_text(hcl, "db.tf")))

    def test_30_tfdm007_present_prevent_destroy_hcl_passes(self):
        hcl = 'resource "aws_db_instance" "db" {\n  identifier = "prod"\n  lifecycle { prevent_destroy = true }\n}\n'
        self.assertNotIn("TFDM007", _rids(mini.audit_hcl_text(hcl, "db.tf")))

    def test_31_tfdm008_admin_policy_in_state(self):
        st = {"resources": [{"type": "aws_iam_role_policy_attachment", "name": "a", "instances": [{"attributes": {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}}]}]}
        self.assertIn("TFDM008", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_32_tfdm008_wildcard_iam_json_in_state(self):
        st = {"resources": [{"type": "aws_iam_policy", "name": "p", "instances": [{"attributes": {"policy": '{"Statement":[{"Action":"*","Resource":"*"}]}'}}]}]}
        self.assertIn("TFDM008", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_33_tfdm008_ssh_0000_in_state(self):
        st = {"resources": [{"type": "aws_security_group", "name": "sg", "instances": [{"attributes": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}]}]}
        self.assertIn("TFDM008", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_34_tfdm008_https_443_open_not_flagged(self):
        st = {"resources": [{"type": "aws_security_group", "name": "sg", "instances": [{"attributes": {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}]}]}
        self.assertNotIn("TFDM008", _rids(mini.audit_tfstate_data(st, "a.tfstate")))

    def test_35_tfdm008_admin_in_hcl(self):
        hcl = 'resource "aws_iam_role_policy_attachment" "a" {\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
        self.assertIn("TFDM008", _rids(mini.audit_hcl_text(hcl, "iam.tf")))

    def test_36_tfdm008_ssh_0000_in_hcl(self):
        hcl = 'resource "aws_security_group" "sg" {\n  ingress {\n    from_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        self.assertIn("TFDM008", _rids(mini.audit_hcl_text(hcl, "sg.tf")))


class TestMiniSamplesReportersAndCLI(unittest.TestCase):
    def test_37_all_three_hardened_samples_pass_100(self):
        scanned, findings, score, grade = mini.scan_files([
            str(ROOT / "sample_hardened.tfstate"),
            str(ROOT / "sample_hardened_plan.json"),
            str(ROOT / "sample_hardened.tf"),
        ])
        self.assertEqual(len(scanned), 3)
        self.assertEqual(findings, [])
        self.assertEqual((score, grade), (100, "A+"))

    def test_38_all_three_vulnerable_samples_trigger_all_8_rules(self):
        scanned, findings, score, grade = mini.scan_files([
            str(ROOT / "sample_vulnerable.tfstate"),
            str(ROOT / "sample_vulnerable_plan.json"),
            str(ROOT / "sample_vulnerable.tf"),
        ])
        self.assertEqual(len(scanned), 3)
        self.assertEqual(_rids(findings), {f"TFDM{i:03d}" for i in range(1, 9)})
        self.assertEqual(grade, "F")

    def test_39_text_output_contains_dual_upgrade_funnel(self):
        scanned, findings, score, grade = mini.scan_files([str(ROOT / "sample_vulnerable.tfstate")])
        out = mini.format_output(scanned, findings, score, grade, "text")
        self.assertIn("LS-85", out)
        self.assertIn("LS-87", out)

    def test_40_json_output_valid_schema(self):
        scanned, findings, score, grade = mini.scan_files([str(ROOT / "sample_vulnerable_plan.json")])
        doc = json.loads(mini.format_output(scanned, findings, score, grade, "json"))
        self.assertEqual(doc["sku"], "Product44")
        self.assertGreaterEqual(doc["total_findings"], 3)

    def test_41_markdown_output_contains_table_and_upgrade(self):
        scanned, findings, score, grade = mini.scan_files([str(ROOT / "sample_vulnerable.tf")])
        md = mini.format_output(scanned, findings, score, grade, "markdown")
        self.assertIn("| Severity | Rule |", md)
        self.assertIn("LS-85", md)
        self.assertIn("LS-87", md)

    def test_42_cli_list_rules_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("TFDM001", buf.getvalue())
        self.assertIn("TFDM008", buf.getvalue())

    def test_43_cli_hardened_returns_0(self):
        with redirect_stdout(io.StringIO()):
            rc = mini.main([str(ROOT / "sample_hardened.tfstate")])
        self.assertEqual(rc, 0)

    def test_44_cli_vulnerable_returns_2(self):
        with redirect_stdout(io.StringIO()):
            rc = mini.main([str(ROOT / "sample_vulnerable.tfstate"), "--fail-on", "critical"])
        self.assertEqual(rc, 2)

    def test_45_cli_fail_on_none_returns_0(self):
        with redirect_stdout(io.StringIO()):
            rc = mini.main([str(ROOT / "sample_vulnerable.tfstate"), "--fail-on", "none"])
        self.assertEqual(rc, 0)

    def test_46_cli_output_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_p = Path(tmp) / "rep.json"
            rc = mini.main([str(ROOT / "sample_hardened.tf"), "--format", "json", "--output", str(out_p)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_p.read_text(encoding="utf-8"))["score"], 100)

    def test_47_cli_no_args_returns_1(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(mini.main([]), 1)

    def test_48_scan_directory_ignores_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "broken.json").write_text("{bad", encoding="utf-8")
            (Path(tmp) / "ok.tf").write_text('resource "aws_vpc" "v" {}\n', encoding="utf-8")
            scanned, findings, score, _ = mini.scan_files([tmp])
            self.assertEqual(len(scanned), 1)
            self.assertEqual(score, 100)


if __name__ == "__main__":
    unittest.main()
