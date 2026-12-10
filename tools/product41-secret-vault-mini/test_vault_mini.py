"""40 Offline Unit Tests for SecretVault Mini (Product41, MIT)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import vault_mini as vm

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _scan_inline(name: str, content: str):
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, name)
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(content)
        return vm.scan_files([fp])


class TestSecretVaultMini(unittest.TestCase):
    def test_01_rules_count_is_8(self):
        self.assertEqual(len(vm.RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"VLTM00{i}", vm.RULES)

    def test_02_tool_metadata(self):
        self.assertEqual(vm.TOOL_NAME, "SecretVault Mini")
        self.assertEqual(vm.__version__, "1.0.0")

    def test_03_strip_hcl_comments_preserves_quotes(self):
        s = '# comment\npath "a/#b" {\n  // line\n  /* multi */\n  capabilities = ["read"]\n}\n'
        c = vm.strip_hcl_comments(s)
        self.assertIn('"a/#b"', c)
        self.assertNotIn("comment", c)

    def test_04_parse_vault_hcl_multiple_blocks(self):
        hcl = 'path "a" { capabilities = ["read"] }\npath "b" { policy = "write" }\n'
        blocks = vm.parse_vault_hcl(hcl)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["capabilities"], ["read"])
        self.assertEqual(blocks[1]["policy"], "write")

    def test_05_vltm001_wildcard_star_triggered(self):
        rep = _scan_inline("p.hcl", 'path "*" { capabilities = ["create", "read"] }')
        self.assertIn("VLTM001", {f.rule_id for f in rep.findings})

    def test_06_vltm001_wildcard_slash_star_triggered(self):
        rep = _scan_inline("p.hcl", 'path "/*" { capabilities = ["update"] }')
        self.assertIn("VLTM001", {f.rule_id for f in rep.findings})

    def test_07_vltm001_scoped_path_clean(self):
        rep = _scan_inline("p.hcl", 'path "secret/data/app/cfg" { capabilities = ["read"] }')
        self.assertNotIn("VLTM001", {f.rule_id for f in rep.findings})

    def test_08_vltm002_sudo_on_sys_triggered(self):
        rep = _scan_inline("p.hcl", 'path "sys/mounts/*" { capabilities = ["sudo"] }')
        self.assertIn("VLTM002", {f.rule_id for f in rep.findings})

    def test_09_vltm002_sudo_on_auth_triggered(self):
        rep = _scan_inline("p.hcl", 'path "auth/token/*" { capabilities = ["sudo", "read"] }')
        self.assertIn("VLTM002", {f.rule_id for f in rep.findings})

    def test_10_vltm002_no_sudo_clean(self):
        rep = _scan_inline("p.hcl", 'path "sys/health" { capabilities = ["read"] }')
        self.assertNotIn("VLTM002", {f.rule_id for f in rep.findings})

    def test_11_vltm003_sys_raw_triggered(self):
        rep = _scan_inline("p.hcl", 'path "sys/raw/*" { capabilities = ["read"] }')
        self.assertIn("VLTM003", {f.rule_id for f in rep.findings})

    def test_12_vltm003_sys_raw_deny_clean(self):
        rep = _scan_inline("p.hcl", 'path "sys/raw/*" { capabilities = ["deny"] }')
        self.assertNotIn("VLTM003", {f.rule_id for f in rep.findings})

    def test_13_vltm003_sys_policies_write_triggered(self):
        rep = _scan_inline("p.hcl", 'path "sys/policies/acl/*" { capabilities = ["create", "update"] }')
        self.assertIn("VLTM003", {f.rule_id for f in rep.findings})

    def test_14_vltm003_sys_policies_readonly_clean(self):
        rep = _scan_inline("p.hcl", 'path "sys/policies/acl/*" { capabilities = ["read", "list"] }')
        self.assertNotIn("VLTM003", {f.rule_id for f in rep.findings})

    def test_15_vltm004_broad_secret_mount_triggered(self):
        rep = _scan_inline("p.hcl", 'path "secret/*" { capabilities = ["read", "list", "delete"] }')
        self.assertIn("VLTM004", {f.rule_id for f in rep.findings})

    def test_16_vltm004_broad_kv_data_mount_triggered(self):
        rep = _scan_inline("p.hcl", 'path "kv/data/*" { capabilities = ["read", "list", "update"] }')
        self.assertIn("VLTM004", {f.rule_id for f in rep.findings})

    def test_17_vltm004_readonly_secret_mount_clean(self):
        rep = _scan_inline("p.hcl", 'path "secret/*" { capabilities = ["read"] }')
        self.assertNotIn("VLTM004", {f.rule_id for f in rep.findings})

    def test_18_vltm005_kms_wildcard_principal_triggered(self):
        doc = {"Statement": [{"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "kms:DescribeKey", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM005", {f.rule_id for f in rep.findings})

    def test_19_vltm005_kms_wildcard_principal_with_org_guard_clean(self):
        doc = {"Statement": [{"Sid": "Org", "Effect": "Allow", "Principal": "*", "Action": "kms:DescribeKey", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}}}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertNotIn("VLTM005", {f.rule_id for f in rep.findings})

    def test_20_vltm006_kms_wildcard_action_non_root_triggered(self):
        doc = {"Statement": [{"Sid": "W", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"}, "Action": "kms:*", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM006", {f.rule_id for f in rep.findings})

    def test_21_vltm006_kms_wildcard_action_root_clean(self):
        doc = {"Statement": [{"Sid": "R", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "kms:*", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertNotIn("VLTM006", {f.rule_id for f in rep.findings})

    def test_22_vltm007_kms_putkeypolicy_on_app_role_triggered(self):
        doc = {"Statement": [{"Sid": "A", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/worker"}, "Action": ["kms:PutKeyPolicy"], "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM007", {f.rule_id for f in rep.findings})

    def test_23_vltm007_kms_schedule_deletion_on_user_triggered(self):
        doc = {"Statement": [{"Sid": "D", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:user/bob"}, "Action": ["kms:ScheduleKeyDeletion"], "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM007", {f.rule_id for f in rep.findings})

    def test_24_vltm007_dedicated_admin_role_clean(self):
        doc = {"Statement": [{"Sid": "Adm", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/kms-admin"}, "Action": ["kms:PutKeyPolicy"], "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertNotIn("VLTM007", {f.rule_id for f in rep.findings})

    def test_25_vltm008_decrypt_without_viaservice_triggered(self):
        doc = {"Statement": [{"Sid": "Dec", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"}, "Action": "kms:Decrypt", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM008", {f.rule_id for f in rep.findings})

    def test_26_vltm008_reencrypt_without_context_triggered(self):
        doc = {"Statement": [{"Sid": "Re", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"}, "Action": "kms:ReEncryptFrom", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM008", {f.rule_id for f in rep.findings})

    def test_27_vltm008_decrypt_with_viaservice_clean(self):
        doc = {"Statement": [{"Sid": "DecOk", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"}, "Action": "kms:Decrypt", "Resource": "*", "Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertNotIn("VLTM008", {f.rule_id for f in rep.findings})

    def test_28_deny_statement_ignored(self):
        doc = {"Statement": [{"Sid": "DenyAll", "Effect": "Deny", "Principal": "*", "Action": "kms:*", "Resource": "*"}]}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertEqual(len(rep.findings), 0)

    def test_29_nested_keypolicy_wrapper_supported(self):
        doc = {"KeyPolicy": {"Statement": [{"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"}]}}
        rep = _scan_inline("k.json", json.dumps(doc))
        self.assertIn("VLTM005", {f.rule_id for f in rep.findings})

    def test_30_sample_vulnerable_files_trigger_all_8_rules(self):
        rep = vm.scan_files([
            os.path.join(BASE_DIR, "sample_vulnerable_vault.hcl"),
            os.path.join(BASE_DIR, "sample_vulnerable_kms.json"),
        ])
        ids = {f.rule_id for f in rep.findings}
        for i in range(1, 9):
            self.assertIn(f"VLTM00{i}", ids)

    def test_31_sample_hardened_files_zero_findings(self):
        rep = vm.scan_files([
            os.path.join(BASE_DIR, "sample_hardened_vault.hcl"),
            os.path.join(BASE_DIR, "sample_hardened_kms.json"),
        ])
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")

    def test_32_render_text_contains_upgrade_pointer(self):
        rep = vm.scan_files([os.path.join(BASE_DIR, "sample_vulnerable_vault.hcl")])
        tx = vm.render_report(rep, "text")
        self.assertIn("LS-76", tx)
        self.assertIn("LS-72", tx)

    def test_33_render_json_valid(self):
        rep = vm.scan_files([os.path.join(BASE_DIR, "sample_vulnerable_kms.json")])
        data = json.loads(vm.render_report(rep, "json"))
        self.assertEqual(data["tool"], "SecretVault Mini")
        self.assertGreater(data["total_findings"], 0)

    def test_34_render_markdown_table_and_upgrade(self):
        rep = vm.scan_files([os.path.join(BASE_DIR, "sample_vulnerable_vault.hcl")])
        md = vm.render_report(rep, "markdown")
        self.assertIn("| # | Severity | Rule |", md)
        self.assertIn("LS-76", md)

    def test_35_cli_list_rules_outputs_8(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len([l for l in buf.getvalue().splitlines() if l.startswith("VLTM")]), 8)

    def test_36_cli_fail_on_high_returns_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main([os.path.join(BASE_DIR, "sample_vulnerable_vault.hcl"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 1)

    def test_37_cli_hardened_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main([os.path.join(BASE_DIR, "sample_hardened_kms.json"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_38_cli_fail_on_none_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main([os.path.join(BASE_DIR, "sample_vulnerable_kms.json"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_39_cli_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out.json")
            rc = vm.main([os.path.join(BASE_DIR, "sample_hardened_vault.hcl"), "--format", "json", "-o", out])
            self.assertEqual(rc, 0)
            with open(out, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["score"], 100)

    def test_40_cli_missing_file_returns_2(self):
        rc = vm.main(["/nonexistent/file.hcl"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
