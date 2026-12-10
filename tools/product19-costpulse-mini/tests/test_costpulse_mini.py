#!/usr/bin/env python3
"""Comprehensive unit tests for CostPulse Mini (Product 19)."""

from __future__ import annotations

import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import costpulse_mini as cm


def _run_cli(argv):
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        code = cm.main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


class TestCostPulseMini(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_exact_decimal_cost_and_cache_savings(self):
        actual, uncached, saved = cm.compute_row_cost("claude-3.7-sonnet", 1_000_000, 500_000, 100_000)
        # uncached = 3.00 + 1.50 = 4.50; actual = 1.50 + 0.15 + 1.50 = 3.15; saved = 1.35
        self.assertEqual(uncached, Decimal("4.500000"))
        self.assertEqual(actual, Decimal("3.150000"))
        self.assertEqual(saved, Decimal("1.350000"))

    def test_02_local_ollama_zero_token_cost(self):
        actual, uncached, saved = cm.compute_row_cost("ollama/qwen2.5-32b", 500_000, 0, 100_000)
        self.assertEqual(actual, Decimal("0.000000"))
        self.assertEqual(uncached, Decimal("0.000000"))
        self.assertEqual(saved, Decimal("0.000000"))

    def test_03_prefix_model_resolution(self):
        rates = cm.resolve_rates("gpt-4o-2025-08-01")
        self.assertEqual(rates["input"], "2.50")

    def test_04_cached_tokens_clamped_to_input(self):
        actual, _, _ = cm.compute_row_cost("gpt-4o", 200_000, 999_999, 0)
        self.assertEqual(actual, Decimal("0.250000"))

    def test_05_explicit_cost_override(self):
        actual, _, _ = cm.compute_row_cost("gpt-4o", 1000, 0, 1000, explicit_cost_usd="2.50")
        self.assertEqual(actual, Decimal("2.500000"))

    def test_06_negative_cost_raises(self):
        with self.assertRaises(ValueError):
            cm.compute_row_cost("gpt-4o", 1000, 0, 1000, explicit_cost_usd="-0.10")

    def test_07_load_jsonl_records(self):
        f = self.tmp_path / "u.jsonl"
        f.write_text(
            '{"day":"2026-03-01","model":"gpt-4o","input_tokens":100000,"cached_tokens":50000,"output_tokens":20000}\n'
            '{"day":"2026-03-02","model":"gpt-4o-mini","input_tokens":500000,"output_tokens":100000}\n',
            encoding="utf-8",
        )
        recs = cm.load_usage_records(str(f))
        self.assertEqual(len(recs), 2)

    def test_08_load_csv_records_with_aliases(self):
        f = self.tmp_path / "u.csv"
        f.write_text(
            "date,model_name,prompt_tokens,cache_read_tokens,completion_tokens\n"
            "2026-03-01,gemini-2.5-flash,1000000,500000,200000\n",
            encoding="utf-8",
        )
        recs = cm.load_usage_records(str(f))
        res = cm.analyze_records(recs)
        self.assertEqual(res["summary"]["requests"], 1)
        self.assertGreater(Decimal(res["summary"]["actual_cost_usd"]), Decimal("0"))

    def test_09_load_json_array_records(self):
        f = self.tmp_path / "u.json"
        f.write_text(json.dumps([
            {"timestamp": "2026-03-01T10:00:00Z", "model": "deepseek-chat", "input_tokens": 1_000_000, "output_tokens": 200_000}
        ]), encoding="utf-8")
        recs = cm.load_usage_records(str(f))
        self.assertEqual(len(recs), 1)

    def test_10_missing_input_file_returns_code_1(self):
        code, _, err = _run_cli(["--input", str(self.tmp_path / "missing.jsonl")])
        self.assertEqual(code, 1)
        self.assertIn("not found", err)

    def test_11_payback_profitable_case(self):
        pb = cm.estimate_ollama_payback(
            monthly_cloud_usd=Decimal("1000.00"),
            hardware_usd=Decimal("3000.00"),
            offload_pct=Decimal("75"),
            power_watts=Decimal("135"),
            kwh_usd=Decimal("0.18"),
        )
        self.assertIsNotNone(pb["payback_months"])
        self.assertLess(Decimal(pb["payback_months"]), Decimal("5.0"))
        self.assertEqual(pb["verdict"], "PAYS_BACK_WITHIN_36M")

    def test_12_payback_unprofitable_low_spend(self):
        pb = cm.estimate_ollama_payback(
            monthly_cloud_usd=Decimal("20.00"),
            hardware_usd=Decimal("4000.00"),
            offload_pct=Decimal("75"),
            power_watts=Decimal("400"),
            kwh_usd=Decimal("0.20"),
        )
        self.assertIsNone(pb["payback_months"])
        self.assertEqual(pb["verdict"], "STAY_CLOUD_OR_REDUCE_CAPEX")

    def test_13_payback_invalid_offload_raises(self):
        with self.assertRaises(ValueError):
            cm.estimate_ollama_payback(Decimal("500"), offload_pct=Decimal("120"))

    def test_14_demo_cli_json_output(self):
        code, out, _ = _run_cli(["--demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["tool"], "CostPulse Mini")
        self.assertEqual(data["summary"]["requests"], 6)
        self.assertGreater(Decimal(data["summary"]["cache_savings_usd"]), Decimal("0"))
        self.assertIn("https://laabe-studio.pages.dev/", data["upgrade"]["storefront"])

    def test_15_demo_cli_markdown_output(self):
        code, out, _ = _run_cli(["--demo", "--markdown"])
        self.assertEqual(code, 0)
        self.assertIn("## Model Cost Breakdown", out)
        self.assertIn("## Cloud API vs Local Ollama Hardware Payback", out)
        self.assertIn("https://laabe-studio.pages.dev/tools/", out)

    def test_16_cli_output_to_file(self):
        out_file = self.tmp_path / "mini_report.md"
        code, _, _ = _run_cli(["--demo", "--markdown", "--output", str(out_file)])
        self.assertEqual(code, 0)
        self.assertTrue(out_file.is_file())
        self.assertIn("CostPulse Mini", out_file.read_text(encoding="utf-8"))

    def test_17_cli_standalone_payback_with_monthly_override(self):
        code, out, _ = _run_cli([
            "--monthly-cloud-usd", "850", "--hardware-usd", "2200", "--offload-pct", "80", "--json"
        ])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["ollama_payback"]["monthly_cloud_usd"], "850.00")
        self.assertIsNotNone(data["ollama_payback"]["payback_months"])

    def test_18_missing_model_field_returns_error_1(self):
        f = self.tmp_path / "bad.jsonl"
        f.write_text('{"input_tokens": 1000}\n', encoding="utf-8")
        code, _, err = _run_cli(["--input", str(f)])
        self.assertEqual(code, 1)
        self.assertIn("model", err)

    def test_19_negative_tokens_returns_error_1(self):
        f = self.tmp_path / "neg.jsonl"
        f.write_text('{"model": "gpt-4o", "input_tokens": -10}\n', encoding="utf-8")
        code, _, err = _run_cli(["--input", str(f)])
        self.assertEqual(code, 1)
        self.assertIn("Negative", err)

    def test_20_plain_text_cli_output(self):
        code, out, _ = _run_cli(["--demo"])
        self.assertEqual(code, 0)
        self.assertIn("CostPulse Mini |", out)
        self.assertIn("Ollama Payback |", out)


if __name__ == "__main__":
    unittest.main()
