"""Unit test suite for SOC2Evidence Mini (Product40) — 40 offline tests."""

from __future__ import annotations

import copy
import datetime
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import soc2_mini

ROOT = os.path.dirname(os.path.abspath(__file__))
VULN = os.path.join(ROOT, "sample_vulnerable_soc2.json")
HARD = os.path.join(ROOT, "sample_hardened_soc2.json")
SARIF = os.path.join(ROOT, "sample_scan.sarif.json")
AS_OF = datetime.date(2026, 6, 1)

with open(HARD, encoding="utf-8") as _fh:
    HARD_DATA = json.load(_fh)


def _mut(fn, repo_dir=None, sarif_path=None):
    d = copy.deepcopy(HARD_DATA)
    fn(d)
    return soc2_mini.audit_soc2_mini(d, "test.json", sarif_path=sarif_path, repo_dir=repo_dir, as_of=AS_OF)


def _rids(res) -> set[str]:
    return {f["rule_id"] for f in res["findings"]}


class TestSOC2MiniRules(unittest.TestCase):
    def test_01_catalog_has_8_rules(self):
        self.assertEqual(len(soc2_mini.RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"SOCM00{i}", soc2_mini.RULES)

    def test_02_hardened_sample_scores_100_a_plus(self):
        res = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), "hard.json", as_of=AS_OF)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")

    def test_03_vulnerable_sample_plus_sarif_hits_all_8_rules(self):
        with open(VULN, encoding="utf-8") as fh:
            vd = json.load(fh)
        res = soc2_mini.audit_soc2_mini(vd, "vuln.json", sarif_path=SARIF, as_of=AS_OF)
        self.assertEqual(_rids(res), set(soc2_mini.RULES.keys()))
        self.assertEqual(res["grade"], "F")

    def test_04_socm001_expired_access_review(self):
        res = _mut(lambda d: d["access_control"].update({"last_access_review_date": "2026-01-01"}))
        self.assertIn("SOCM001", _rids(res))

    def test_05_socm001_unapproved_access_review(self):
        res = _mut(lambda d: d["access_control"].update({"access_review_approved": False}))
        self.assertIn("SOCM001", _rids(res))

    def test_06_socm001_missing_access_review_date(self):
        res = _mut(lambda d: d["access_control"].pop("last_access_review_date"))
        self.assertIn("SOCM001", _rids(res))

    def test_07_socm001_exactly_90_days_passes(self):
        d90 = (AS_OF - datetime.timedelta(days=90)).isoformat()
        res = _mut(lambda d: d["access_control"].update({"last_access_review_date": d90}))
        self.assertNotIn("SOCM001", _rids(res))

    def test_08_socm002_mfa_99_fails(self):
        res = _mut(lambda d: d["access_control"].update({"mfa_coverage_percent": 99}))
        self.assertIn("SOCM002", _rids(res))

    def test_09_socm002_sso_false_fails(self):
        res = _mut(lambda d: d["access_control"].update({"sso_enforced": False}))
        self.assertIn("SOCM002", _rids(res))

    def test_10_socm003_branch_protection_false(self):
        res = _mut(lambda d: d["change_management"].update({"branch_protection_enabled": False}))
        self.assertIn("SOCM003", _rids(res))

    def test_11_socm003_allow_force_push_true(self):
        res = _mut(lambda d: d["change_management"].update({"allow_force_push": True}))
        self.assertIn("SOCM003", _rids(res))

    def test_12_socm003_peer_review_false(self):
        res = _mut(lambda d: d["change_management"].update({"peer_review_required": False}))
        self.assertIn("SOCM003", _rids(res))

    def test_13_socm003_self_merged_prs_positive(self):
        res = _mut(lambda d: d["change_management"].update({"self_merged_prs_count": 1}))
        self.assertIn("SOCM003", _rids(res))

    def test_14_socm004_encryption_at_rest_false(self):
        res = _mut(lambda d: d["data_protection"].update({"encryption_at_rest": False}))
        self.assertIn("SOCM004", _rids(res))

    def test_15_socm004_tls_1_1_fails(self):
        res = _mut(lambda d: d["data_protection"].update({"min_tls_version": "1.1"}))
        self.assertIn("SOCM004", _rids(res))

    def test_16_socm004_tls_1_2_passes(self):
        res = _mut(lambda d: d["data_protection"].update({"min_tls_version": "1.2"}))
        self.assertNotIn("SOCM004", _rids(res))

    def test_17_socm005_log_retention_under_365(self):
        res = _mut(lambda d: d["logging_monitoring"].update({"audit_log_retention_days": 364}))
        self.assertIn("SOCM005", _rids(res))

    def test_18_socm005_mutable_logs_fail(self):
        res = _mut(lambda d: d["logging_monitoring"].update({"immutable_log_storage": False}))
        self.assertIn("SOCM005", _rids(res))

    def test_19_socm006_unencrypted_backups_fail(self):
        res = _mut(lambda d: d["availability_governance"].update({"automated_backups_encrypted": False}))
        self.assertIn("SOCM006", _rids(res))

    def test_20_socm006_dr_drill_over_180_days_fails(self):
        res = _mut(lambda d: d["availability_governance"].update({"last_dr_restore_drill_date": "2025-11-01"}))
        self.assertIn("SOCM006", _rids(res))

    def test_21_socm007_missing_security_md(self):
        res = _mut(lambda d: d["logging_monitoring"].update({"security_md_present": False}))
        self.assertIn("SOCM007", _rids(res))

    def test_22_socm007_security_md_rescued_by_repo_dir(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SECURITY.md"), "w", encoding="utf-8") as fh:
                fh.write("# Security Policy\n")
            res = _mut(lambda d: d["logging_monitoring"].update({"security_md_present": False}), repo_dir=td)
            self.assertNotIn("SOCM007", _rids(res))

    def test_23_socm007_missing_irp(self):
        res = _mut(lambda d: d["logging_monitoring"].update({"irp_documented": False}))
        self.assertIn("SOCM007", _rids(res))

    def test_24_socm007_expired_vendor_review(self):
        res = _mut(lambda d: d["availability_governance"].update({"last_vendor_risk_review_date": "2025-01-01"}))
        self.assertIn("SOCM007", _rids(res))

    def test_25_socm008_sarif_error_detected(self):
        res = _mut(lambda d: None, sarif_path=SARIF)
        self.assertIn("SOCM008", _rids(res))

    def test_26_socm008_clean_sarif_passes(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "clean.sarif")
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "X"}}, "results": []}]}, fh)
            res = _mut(lambda d: None, sarif_path=sp)
            self.assertNotIn("SOCM008", _rids(res))

    def test_27_socm008_warning_only_sarif_passes(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "warn.sarif")
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "X"}}, "results": [{"ruleId": "W1", "level": "warning", "message": {"text": "minor"}}]}]}, fh)
            res = _mut(lambda d: None, sarif_path=sp)
            self.assertNotIn("SOCM008", _rids(res))

    def test_28_evidence_sha256_present_and_deterministic(self):
        r1 = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), as_of=AS_OF)
        r2 = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), as_of=AS_OF)
        self.assertEqual(len(r1["evidence_sha256"]), 64)
        self.assertEqual(r1["evidence_sha256"], r2["evidence_sha256"])

    def test_29_render_text_pass_banner(self):
        res = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), as_of=AS_OF)
        self.assertIn("PASS:", soc2_mini.render_output(res, "text"))

    def test_30_render_markdown_contains_ls75_upsell(self):
        res = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), as_of=AS_OF)
        md = soc2_mini.render_output(res, "markdown")
        self.assertIn("LS-75", md)
        self.assertIn("SOC2EvidenceGuard Pro", md)

    def test_31_render_json_valid(self):
        res = soc2_mini.audit_soc2_mini(copy.deepcopy(HARD_DATA), as_of=AS_OF)
        parsed = json.loads(soc2_mini.render_output(res, "json"))
        self.assertEqual(parsed["score"], 100)

    def test_32_cli_list_rules_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = soc2_mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("SOCM001", buf.getvalue())
        self.assertIn("SOCM008", buf.getvalue())

    def test_33_cli_hardened_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = soc2_mini.main([HARD, "--as-of", "2026-06-01", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["score"], 100)

    def test_34_cli_vulnerable_exits_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = soc2_mini.main([VULN, "--sarif", SARIF, "--as-of", "2026-06-01"])
        self.assertEqual(rc, 1)

    def test_35_cli_fail_on_none_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = soc2_mini.main([VULN, "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_36_cli_output_file_written(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "mini.md")
            rc = soc2_mini.main([HARD, "--format", "markdown", "-o", out])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(out))

    def test_37_cli_sarif_only_mode(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = soc2_mini.main(["--sarif", SARIF, "--fail-on", "CRITICAL"])
        self.assertEqual(rc, 1)
        self.assertIn("SOCM008", buf.getvalue())

    def test_38_cli_invalid_date_exits_2(self):
        rc = soc2_mini.main([HARD, "--as-of", "bad-date"])
        self.assertEqual(rc, 2)

    def test_39_cli_missing_file_exits_2(self):
        rc = soc2_mini.main(["/nonexistent_mini_file.json"])
        self.assertEqual(rc, 2)

    def test_40_scorer_grades(self):
        self.assertEqual(soc2_mini.compute_score([]), (100, "A+"))


if __name__ == "__main__":
    unittest.main()
