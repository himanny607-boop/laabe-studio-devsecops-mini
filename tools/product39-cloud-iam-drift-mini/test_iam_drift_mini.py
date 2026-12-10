"""Unit tests for CloudIAMDrift Mini (Product39, MIT Lead Magnet)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import iam_drift_mini as mini

ROOT = Path(__file__).resolve().parent


class TestCloudIAMDriftMini(unittest.TestCase):
    def test_01_version_and_eight_rules(self) -> None:
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(len(mini.RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"IAMM{i:03d}", mini.RULES)

    def test_02_iamm001_aws_wildcard_admin(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        self.assertIn("IAMM001", [f.rule_id for f in mini.scan_object(obj)])

    def test_03_iamm001_ignores_deny(self) -> None:
        obj = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        self.assertEqual(mini.scan_object(obj), [])

    def test_04_iamm001_allows_scoped_action(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}
        self.assertEqual(mini.scan_object(obj), [])

    def test_05_iamm002_aws_passrole_on_star(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}
        self.assertIn("IAMM002", [f.rule_id for f in mini.scan_object(obj)])

    def test_06_iamm002_aws_create_policy_version(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}]}
        self.assertIn("IAMM002", [f.rule_id for f in mini.scan_object(obj)])

    def test_07_iamm002_aws_attach_role_policy(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "arn:aws:iam::111122223333:role/R"}]}
        self.assertIn("IAMM002", [f.rule_id for f in mini.scan_object(obj)])

    def test_08_iamm002_allows_passrole_with_arn_and_condition(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/App", "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}}]}
        self.assertEqual(mini.scan_object(obj), [])

    def test_09_iamm003_aws_public_trust_principal(self) -> None:
        obj = {"RoleName": "R1", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}}
        self.assertIn("IAMM003", [f.rule_id for f in mini.scan_object(obj)])

    def test_10_iamm003_aws_public_dict_principal(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}
        self.assertIn("IAMM003", [f.rule_id for f in mini.scan_object(obj)])

    def test_11_iamm004_cross_account_missing_external_id(self) -> None:
        obj = {"RoleName": "R1", "AccountId": "111122223333", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]}}
        self.assertIn("IAMM004", [f.rule_id for f in mini.scan_object(obj)])

    def test_12_iamm004_cross_account_with_external_id_passes(self) -> None:
        obj = {"RoleName": "R1", "AccountId": "111122223333", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:role/CI"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}}]}}
        self.assertEqual(mini.scan_object(obj), [])

    def test_13_iamm004_same_account_trust_passes(self) -> None:
        obj = {"RoleName": "R1", "AccountId": "111122223333", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"}]}}
        self.assertEqual(mini.scan_object(obj), [])

    def test_14_iamm005_kms_decrypt_on_star(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}]}
        self.assertIn("IAMM005", [f.rule_id for f in mini.scan_object(obj)])

    def test_15_iamm005_secretsmanager_getsecretvalue_on_star(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
        self.assertIn("IAMM005", [f.rule_id for f in mini.scan_object(obj)])

    def test_16_iamm005_scoped_kms_key_passes(self) -> None:
        obj = {"Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "arn:aws:kms:us-east-1:111122223333:key/123"}]}
        self.assertEqual(mini.scan_object(obj), [])

    def test_17_iamm006_gcp_allUsers(self) -> None:
        obj = {"project": "p1", "bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
        self.assertIn("IAMM006", [f.rule_id for f in mini.scan_object(obj)])

    def test_18_iamm006_gcp_allAuthenticatedUsers(self) -> None:
        obj = {"project": "p1", "bindings": [{"role": "roles/viewer", "members": ["allAuthenticatedUsers"]}]}
        self.assertIn("IAMM006", [f.rule_id for f in mini.scan_object(obj)])

    def test_19_iamm007_gcp_primitive_owner(self) -> None:
        obj = {"project": "p1", "bindings": [{"role": "roles/owner", "members": ["user:a@example.com"]}]}
        self.assertIn("IAMM007", [f.rule_id for f in mini.scan_object(obj)])

    def test_20_iamm007_gcp_primitive_editor(self) -> None:
        obj = {"project": "p1", "bindings": [{"role": "roles/editor", "members": ["user:a@example.com"]}]}
        self.assertIn("IAMM007", [f.rule_id for f in mini.scan_object(obj)])

    def test_21_iamm007_gcp_granular_role_passes(self) -> None:
        obj = {"project": "p1", "bindings": [{"role": "roles/logging.viewer", "members": ["user:a@example.com"]}]}
        self.assertEqual(mini.scan_object(obj), [])

    def test_22_iamm008_azure_wildcard_actions(self) -> None:
        obj = {"Name": "WildcardRole", "Actions": ["*"]}
        self.assertIn("IAMM008", [f.rule_id for f in mini.scan_object(obj)])

    def test_23_iamm008_azure_wildcard_data_actions(self) -> None:
        obj = {"Name": "WildcardDataRole", "Actions": [], "DataActions": ["*"]}
        self.assertIn("IAMM008", [f.rule_id for f in mini.scan_object(obj)])

    def test_24_iamm008_azure_permanent_sub_owner(self) -> None:
        obj = {"roleDefinitionName": "Owner", "scope": "/subscriptions/sub-1", "principalName": "u@corp.com"}
        self.assertIn("IAMM008", [f.rule_id for f in mini.scan_object(obj)])

    def test_25_iamm008_azure_pim_owner_passes(self) -> None:
        obj = {"roleDefinitionName": "Owner", "scope": "/subscriptions/sub-1", "principalName": "u@corp.com", "pimEligible": True}
        self.assertEqual(mini.scan_object(obj), [])

    def test_26_iamm008_azure_rg_reader_passes(self) -> None:
        obj = {"roleDefinitionName": "Reader", "scope": "/subscriptions/sub-1/resourceGroups/rg-1", "principalName": "u@corp.com"}
        self.assertEqual(mini.scan_object(obj), [])

    def test_27_sample_vulnerable_triggers_all_8_rules(self) -> None:
        findings, _ = mini.scan_paths([str(ROOT / "sample_vulnerable_iam.json")])
        rids = {f.rule_id for f in findings}
        for i in range(1, 9):
            self.assertIn(f"IAMM{i:03d}", rids)

    def test_28_sample_hardened_scores_100(self) -> None:
        findings, _ = mini.scan_paths([str(ROOT / "sample_hardened_iam.json")])
        self.assertEqual(findings, [])
        self.assertEqual(mini.compute_score(findings), (100, "A+"))

    def test_29_single_dict_statement_supported(self) -> None:
        obj = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
        self.assertIn("IAMM001", [f.rule_id for f in mini.scan_object(obj)])

    def test_30_list_top_level_supported(self) -> None:
        obj = [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, {"project": "p", "bindings": [{"role": "roles/owner", "members": ["user:a@b.com"]}]}]
        rids = {f.rule_id for f in mini.scan_object(obj)}
        self.assertEqual(rids, {"IAMM001", "IAMM007"})

    def test_31_invalid_json_file_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{broken", encoding="utf-8")
            findings, scanned = mini.scan_paths([str(bad)])
            self.assertEqual(findings, [])
            self.assertEqual(len(scanned), 1)

    def test_32_render_json_contains_upgrade_paths(self) -> None:
        findings, scanned = mini.scan_paths([str(ROOT / "sample_vulnerable_iam.json")])
        data = json.loads(mini.render_output(findings, scanned, "json"))
        self.assertIn("LS-71", data["upgrade"]["pro_cli"])
        self.assertIn("LS-72", data["upgrade"]["enterprise_vault"])

    def test_33_render_markdown_contains_table_and_upgrade(self) -> None:
        findings, scanned = mini.scan_paths([str(ROOT / "sample_vulnerable_iam.json")])
        md = mini.render_output(findings, scanned, "markdown")
        self.assertIn("| Severity | Provider |", md)
        self.assertIn("LS-71", md)
        self.assertIn("LS-72", md)

    def test_34_render_text_clean_message(self) -> None:
        txt = mini.render_output([], ["clean.json"], "text")
        self.assertIn("PASS:", txt)

    def test_35_cli_list_rules_returns_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("IAMM001", buf.getvalue())
        self.assertIn("IAMM008", buf.getvalue())

    def test_36_cli_fail_on_critical_exits_2(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_iam.json"), "--fail-on", "critical"])
        self.assertEqual(rc, 2)

    def test_37_cli_hardened_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_iam.json"), "--fail-on", "medium"])
        self.assertEqual(rc, 0)

    def test_38_cli_json_format_stdout(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_iam.json"), "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertGreaterEqual(data["findings_count"], 8)


if __name__ == "__main__":
    unittest.main()
