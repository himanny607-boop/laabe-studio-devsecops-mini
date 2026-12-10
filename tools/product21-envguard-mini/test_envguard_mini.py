"""Unit test suite for EnvGuard Mini (Product 21).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_envguard_mini.py -v
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import envguard_mini as mini


class TestEnvGuardMini(unittest.TestCase):
    """20 focused tests for parsing, two-file diff, required checks, and CLI."""

    def _run_cli(self, argv: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = mini.main(argv)
        return code, buf.getvalue()

    def test_01_parse_basic_key_values_and_comments(self) -> None:
        data, warn = mini.parse_dotenv_text("# Header\nAPP_ENV=dev\nPORT=8080 # inline\n")
        self.assertEqual(data, {"APP_ENV": "dev", "PORT": "8080"})
        self.assertEqual(warn, [])

    def test_02_parse_export_prefix_and_bom(self) -> None:
        data, warn = mini.parse_dotenv_text("\ufeffexport SERVICE_NAME=edge\nexport\tWORKERS=4\n")
        self.assertEqual(data["SERVICE_NAME"], "edge")
        self.assertEqual(data["WORKERS"], "4")
        self.assertEqual(warn, [])

    def test_03_parse_quoted_values(self) -> None:
        data, _ = mini.parse_dotenv_text('TITLE="Hello # World"\nTAG=\'v1.0.0\'\n')
        self.assertEqual(data["TITLE"], "Hello # World")
        self.assertEqual(data["TAG"], "v1.0.0")

    def test_04_parse_empty_value_preserved(self) -> None:
        data, _ = mini.parse_dotenv_text("EMPTY_VAR=\n")
        self.assertIn("EMPTY_VAR", data)
        self.assertEqual(data["EMPTY_VAR"], "")

    def test_05_parse_reports_missing_equals(self) -> None:
        _, warn = mini.parse_dotenv_text("NOT_AN_ASSIGNMENT\nOK=1\n")
        self.assertEqual(len(warn), 1)
        self.assertIn("missing '='", warn[0])

    def test_06_parse_reports_invalid_identifier(self) -> None:
        _, warn = mini.parse_dotenv_text("9INVALID=abc\nVALID_1=ok\n")
        self.assertEqual(len(warn), 1)
        self.assertIn("invalid key", warn[0])

    def test_07_parse_reports_duplicate_key(self) -> None:
        data, warn = mini.parse_dotenv_text("PORT=80\nPORT=443\n")
        self.assertEqual(data["PORT"], "443")
        self.assertEqual(len(warn), 1)
        self.assertIn("duplicate key", warn[0])

    def test_08_diff_identical_files_100_parity(self) -> None:
        res = mini.diff_dotenv({"A": "1", "B": "2"}, {"A": "1", "B": "2"})
        self.assertEqual(res["parity_pct"], 100.0)
        self.assertEqual(res["identical"], 2)
        self.assertEqual(res["changed"], 0)
        self.assertEqual(res["missing_in_target"], 0)
        self.assertEqual(res["only_in_target"], 0)

    def test_09_diff_detects_missing_added_changed(self) -> None:
        res = mini.diff_dotenv(
            {"SAME": "1", "MOD": "old", "MISS": "x"},
            {"SAME": "1", "MOD": "new", "EXTRA": "y"},
        )
        self.assertEqual(res["identical"], 1)
        self.assertEqual(res["changed"], 1)
        self.assertEqual(res["missing_in_target"], 1)
        self.assertEqual(res["only_in_target"], 1)
        self.assertEqual(res["parity_pct"], 50.0)

    def test_10_diff_masks_sensitive_keys_by_default(self) -> None:
        res = mini.diff_dotenv(
            {"WEBHOOK_TOKEN": "whk_dev_111"},
            {"WEBHOOK_TOKEN": "whk_prod_222"},
        )
        row_dict = res["rows"][0].to_dict(mask=True)
        self.assertEqual(row_dict["base_value"], "***MASKED***")
        self.assertEqual(row_dict["target_value"], "***MASKED***")

    def test_11_diff_no_mask_shows_raw_values(self) -> None:
        res = mini.diff_dotenv(
            {"SIGNING_SALT": "salt_a"},
            {"SIGNING_SALT": "salt_b"},
        )
        row_dict = res["rows"][0].to_dict(mask=False)
        self.assertEqual(row_dict["base_value"], "salt_a")
        self.assertEqual(row_dict["target_value"], "salt_b")

    def test_12_check_required_keys_pass(self) -> None:
        rep = mini.check_required_keys({"A": "1", "B": "2"}, ["A", "B"])
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["missing"], [])
        self.assertEqual(rep["empty"], [])

    def test_13_check_required_keys_detects_missing_and_empty(self) -> None:
        rep = mini.check_required_keys({"A": "1", "B": ""}, ["A", "B", "C"])
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["missing"], ["C"])
        self.assertEqual(rep["empty"], ["B"])

    def test_14_check_required_keys_allow_empty(self) -> None:
        rep = mini.check_required_keys({"A": ""}, ["A"], allow_empty=True)
        self.assertTrue(rep["passed"])

    def test_15_cli_version(self) -> None:
        code, out = self._run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn("EnvGuard Mini", out)

    def test_16_cli_diff_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "dev.env"
            f2 = Path(tmp) / "prod.env"
            f1.write_text("PORT=8080\nENDPOINT_URI=http://dev.test\n", encoding="utf-8")
            f2.write_text("PORT=443\n", encoding="utf-8")
            code, out = self._run_cli(["diff", str(f1), str(f2), "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["missing_in_target"], 1)

    def test_17_cli_diff_fail_on_missing_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.env"
            f2 = Path(tmp) / "b.env"
            f1.write_text("A=1\nB=2\n", encoding="utf-8")
            f2.write_text("A=1\n", encoding="utf-8")
            code, _ = self._run_cli(["diff", str(f1), str(f2), "--fail-on-missing"])
            self.assertEqual(code, 1)

    def test_18_cli_diff_markdown_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.env"
            f2 = Path(tmp) / "b.env"
            f1.write_text("A=1\n", encoding="utf-8")
            f2.write_text("A=2\n", encoding="utf-8")
            code, out = self._run_cli(["diff", str(f1), str(f2), "--format", "md"])
            self.assertEqual(code, 0)
            self.assertIn("# EnvGuard Mini", out)
            self.assertIn("| `A` | `changed` |", out)

    def test_19_cli_check_against_required_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "app.env"
            f1.write_text("APP_ENV=prod\nSERVICE_PORT=443\n", encoding="utf-8")
            c_ok, out_ok = self._run_cli(
                ["check", str(f1), "--required", "APP_ENV,SERVICE_PORT", "--format", "json"]
            )
            self.assertEqual(c_ok, 0)
            self.assertTrue(json.loads(out_ok)["passed"])

            c_fail, out_fail = self._run_cli(
                ["check", str(f1), "--required", "APP_ENV,MISSING_KEY", "--format", "json"]
            )
            self.assertEqual(c_fail, 1)
            self.assertEqual(json.loads(out_fail)["missing"], ["MISSING_KEY"])

    def test_20_cli_check_against_example_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ex = Path(tmp) / ".env.example"
            env = Path(tmp) / ".env"
            ex.write_text("APP_ENV=dev\nSERVICE_PORT=8080\n", encoding="utf-8")
            env.write_text("APP_ENV=prod\nSERVICE_PORT=443\n", encoding="utf-8")
            code, out = self._run_cli(["check", str(env), "--example", str(ex)])
            self.assertEqual(code, 0)
            self.assertIn("PASS", out)


if __name__ == "__main__":
    unittest.main()
