"""Product49 TerraformRegistry Mini 全量单元测试（54 条离线单测）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import terraform_registry_mini as mini

ROOT = Path(__file__).resolve().parent


def _scan_one(fname: str, content: str):
    return mini.scan_text(fname, content)


class TestTerraformRegistryMini(unittest.TestCase):
    """覆盖全部 8 条核心规则正反例、边界情况、报告输出与 CLI。"""

    def test_01_exact_8_rules_defined(self) -> None:
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"TMRM00{i}" for i in range(1, 9)])

    def test_02_hardened_sample_zero_findings(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_hardened_registry.tf", ROOT / "sample_hardened.terraform.lock.hcl"])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["grade"], "A+")

    def test_03_vulnerable_sample_triggers_all_8_rules(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_vulnerable_registry.tf", ROOT / "sample_vulnerable.terraform.lock.hcl"])
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(ids, {f"TMRM00{i}" for i in range(1, 9)})
        self.assertEqual(rep["status"], "FAIL")

    def test_04_tmrm001_unpinned_registry_module(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM001"])

    def test_05_tmrm001_clean_exact_version(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "= 5.13.0"\n}\n')
        self.assertEqual(f, [])

    def test_06_tmrm001_clean_patch_tilde(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "~> 5.13.0"\n}\n')
        self.assertEqual(f, [])

    def test_07_tmrm001_private_registry_4_segments_unpinned(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "app.terraform.io/org/vpc/aws"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM001"])

    def test_08_tmrm001_local_module_not_flagged(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "./modules/vpc"\n}\n')
        self.assertEqual(f, [])

    def test_09_tmrm002_ge_unbounded(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = ">= 5.0.0"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM002"])

    def test_10_tmrm002_wildcard_star(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "*"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM002"])

    def test_11_tmrm002_major_only_tilde(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "~> 5"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM002"])

    def test_12_tmrm002_bounded_range_passes(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = ">= 5.10.0, < 6.0.0"\n}\n')
        self.assertEqual(f, [])

    def test_13_tmrm003_git_branch_main_flagged(self) -> None:
        f = _scan_one("a.tf", 'module "g" {\n  source = "git::https://github.com/org/r.git?ref=main"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM003"])

    def test_14_tmrm003_git_short_sha_flagged(self) -> None:
        f = _scan_one("a.tf", 'module "g" {\n  source = "git::https://github.com/org/r.git?ref=abcdef1"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM003"])

    def test_15_tmrm003_git_40char_sha_passes(self) -> None:
        f = _scan_one("a.tf", 'module "g" {\n  source = "git::https://github.com/org/r.git?ref=0123456789abcdef0123456789abcdef01234567"\n}\n')
        self.assertEqual(f, [])

    def test_16_tmrm003_github_shorthand_unpinned(self) -> None:
        f = _scan_one("a.tf", 'module "g" {\n  source = "github.com/org/repo"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM003"])

    def test_17_tmrm003_gitlab_shorthand_pinned_passes(self) -> None:
        f = _scan_one("a.tf", 'module "g" {\n  source = "gitlab.com/org/repo?ref=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n}\n')
        self.assertEqual(f, [])

    def test_18_tmrm004_http_archive_flagged(self) -> None:
        f = _scan_one("a.tf", 'module "h" {\n  source = "http://cdn.example.com/mod.zip"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM004"])

    def test_19_tmrm004_git_http_triggers_003_and_004(self) -> None:
        f = _scan_one("a.tf", 'module "h" {\n  source = "git::http://git.example.com/mod.git?ref=main"\n}\n')
        self.assertEqual({x.rule_id for x in f}, {"TMRM003", "TMRM004"})

    def test_20_tmrm004_git_plaintext_protocol(self) -> None:
        f = _scan_one("a.tf", 'module "h" {\n  source = "git://git.example.com/mod.git?ref=0123456789abcdef0123456789abcdef01234567"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM004"])

    def test_21_tmrm004_https_archive_passes(self) -> None:
        f = _scan_one("a.tf", 'module "h" {\n  source = "https://cdn.example.com/mod-1.0.zip"\n}\n')
        self.assertEqual(f, [])

    def test_22_tmrm005_provider_missing_version(self) -> None:
        f = _scan_one("v.tf", 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n    }\n  }\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM005"])

    def test_23_tmrm005_provider_loose_version(self) -> None:
        f = _scan_one("v.tf", 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n      version = ">= 5.0"\n    }\n  }\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM005"])

    def test_24_tmrm005_provider_pinned_passes(self) -> None:
        f = _scan_one("v.tf", 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n      version = "~> 5.62.0"\n    }\n  }\n}\n')
        self.assertEqual(f, [])

    def test_25_tmrm005_multiple_providers_one_bad(self) -> None:
        tf = 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n      version = "= 5.62.0"\n    }\n    null = {\n      source = "hashicorp/null"\n    }\n  }\n}\n'
        f = _scan_one("v.tf", tf)
        self.assertEqual([x.rule_id for x in f], ["TMRM005"])

    def test_26_tmrm006_empty_lockfile_hashes(self) -> None:
        f = _scan_one(".terraform.lock.hcl", 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.62.0"\n  hashes = []\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM006"])

    def test_27_tmrm006_missing_zh_hash_only_h1(self) -> None:
        f = _scan_one(".terraform.lock.hcl", 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.62.0"\n  hashes = ["h1:abc="]\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM006"])

    def test_28_tmrm006_valid_h1_and_zh_passes(self) -> None:
        f = _scan_one(".terraform.lock.hcl", 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.62.0"\n  hashes = ["h1:abc=", "zh:def"]\n}\n')
        self.assertEqual(f, [])

    def test_29_tmrm007_s3_missing_encrypt(self) -> None:
        f = _scan_one("b.tf", 'terraform {\n  backend "s3" {\n    bucket = "my-bkt"\n  }\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM007"])

    def test_30_tmrm007_s3_encrypt_false(self) -> None:
        f = _scan_one("b.tf", 'terraform {\n  backend "s3" {\n    bucket = "my-bkt"\n    encrypt = false\n  }\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM007"])

    def test_31_tmrm007_s3_encrypt_true_passes(self) -> None:
        f = _scan_one("b.tf", 'terraform {\n  backend "s3" {\n    bucket = "my-bkt"\n    encrypt = true\n  }\n}\n')
        self.assertEqual(f, [])

    def test_32_tmrm008_hardcoded_akia_key(self) -> None:
        f = _scan_one("s.tfvars", 'access_key = "AKIA1234567890ABCDEF"\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM008"])

    def test_33_tmrm008_hardcoded_api_token(self) -> None:
        f = _scan_one("s.tfvars", 'api_token = "secret_token_value_123456"\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM008"])

    def test_34_tmrm008_hardcoded_generic_token(self) -> None:
        f = _scan_one("s.tf", 'token = "abcdef1234567890abcd"\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM008"])

    def test_35_tmrm008_commented_key_ignored(self) -> None:
        f = _scan_one("s.tf", '# access_key = "AKIA1234567890ABCDEF"\n')
        self.assertEqual(f, [])

    def test_36_tmrm008_slash_comment_ignored(self) -> None:
        f = _scan_one("s.tf", '// access_key = "AKIA1234567890ABCDEF"\n')
        self.assertEqual(f, [])

    def test_37_tmrm008_interpolation_var_not_flagged(self) -> None:
        f = _scan_one("s.tf", 'aws_secret_access_key = "${var.secret}"\n')
        self.assertEqual(f, [])

    def test_38_render_text_contains_upgrade_paths(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_hardened_registry.tf"])
        txt = mini.render_text(rep)
        self.assertIn("LS-101", txt)
        self.assertIn("LS-100", txt)

    def test_39_render_markdown_vulnerable_table(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_vulnerable_registry.tf"])
        md = mini.render_markdown(rep)
        self.assertIn("TMRM001", md)
        self.assertIn("| # | Severity |", md)

    def test_40_render_markdown_clean_message(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_hardened_registry.tf"])
        md = mini.render_markdown(rep)
        self.assertIn("All 8 core", md)

    def test_41_report_upgrade_metadata_present(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_hardened_registry.tf"])
        self.assertIn("LS-101", rep["upgrade"]["pro_cli"])
        self.assertIn("LS-100", rep["upgrade"]["enterprise_flagship"])

    def test_42_cli_version(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("TerraformRegistry Mini", buf.getvalue())

    def test_43_cli_list_rules_text(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("TMRM008", buf.getvalue())

    def test_44_cli_list_rules_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_45_cli_hardened_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main([str(ROOT / "sample_hardened_registry.tf"), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "PASS")

    def test_46_cli_vulnerable_exits_1(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main([str(ROOT / "sample_vulnerable_registry.tf"), "--format", "json"])
        self.assertEqual(code, 1)

    def test_47_cli_output_file_written(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rep.md"
            code = mini.main([str(ROOT / "sample_hardened_registry.tf"), "--format", "markdown", "--output", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue(out.exists())

    def test_48_cli_fail_on_critical_allows_high_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "m.tf"
            p.write_text('module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = mini.main([str(p), "--fail-on", "CRITICAL", "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(buf.getvalue())["status"], "PASS")

    def test_49_directory_scan_discovers_all_samples(self) -> None:
        rep = mini.scan_paths([ROOT])
        self.assertEqual(rep["files_scanned"], 4)

    def test_50_empty_file_zero_findings(self) -> None:
        self.assertEqual(_scan_one("empty.tf", ""), [])

    def test_51_finding_to_dict_keys(self) -> None:
        f = _scan_one("a.tf", 'module "v" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n')[0]
        d = f.to_dict()
        self.assertEqual(set(d.keys()), {"rule_id", "title", "severity", "message", "file_path", "line", "remediation"})

    def test_52_score_floors_at_zero(self) -> None:
        rep = mini.scan_paths([ROOT / "sample_vulnerable_registry.tf", ROOT / "sample_vulnerable.terraform.lock.hcl"])
        self.assertEqual(rep["score"], 0.0)
        self.assertEqual(rep["grade"], "F")

    def test_53_module_subdirectory_registry_source_pinned_passes(self) -> None:
        f = _scan_one("a.tf", 'module "sub" {\n  source = "terraform-aws-modules/vpc/aws//modules/vpc-endpoints"\n  version = "= 5.13.0"\n}\n')
        self.assertEqual(f, [])

    def test_54_module_subdirectory_registry_source_unpinned_flagged(self) -> None:
        f = _scan_one("a.tf", 'module "sub" {\n  source = "terraform-aws-modules/vpc/aws//modules/vpc-endpoints"\n}\n')
        self.assertEqual([x.rule_id for x in f], ["TMRM001"])


if __name__ == "__main__":
    unittest.main()
