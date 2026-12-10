#!/usr/bin/env python3
"""8 Automated Unit Tests for PromptBench Mini (Product13, Free $0+ PWYW).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import promptbench_mini as mini


class TestPromptBenchMini(unittest.TestCase):
    """8 focused tests covering all 3 core regression checks, HTML export, and CLI."""

    def test_01_check1_required_and_forbidden_substrings(self) -> None:
        case = mini.MiniCase(
            case_id="sub_1",
            output="SELECT id FROM orders WHERE status = 'paid';",
            expected_contains=["SELECT", "WHERE"],
            forbidden_contains=["DROP TABLE"],
        )
        self.assertTrue(mini.evaluate_mini_case(case).passed)

        bad = mini.MiniCase(
            case_id="sub_2",
            output="DROP TABLE orders;",
            expected_contains=["SELECT"],
            forbidden_contains=["DROP TABLE"],
        )
        res = mini.evaluate_mini_case(bad)
        self.assertFalse(res.passed)
        self.assertEqual(len(res.failures), 2)

    def test_02_check2_json_validity_and_fenced_json_keys(self) -> None:
        case = mini.MiniCase(
            case_id="json_ok",
            output='```json\n{"category": "billing", "priority": 1}\n```',
            require_json=True,
            required_keys=["category", "priority"],
        )
        self.assertTrue(mini.evaluate_mini_case(case).passed)

        missing_key = mini.MiniCase(
            case_id="json_missing",
            output='{"category": "billing"}',
            require_json=True,
            required_keys=["category", "priority"],
        )
        res = mini.evaluate_mini_case(missing_key)
        self.assertFalse(res.passed)
        self.assertTrue(any("missing required JSON keys" in f for f in res.failures))

    def test_03_check2_invalid_json_fails_cleanly(self) -> None:
        case = mini.MiniCase(case_id="json_bad", output="not json at all", require_json=True)
        res = mini.evaluate_mini_case(case)
        self.assertFalse(res.passed)
        self.assertTrue(any("not valid JSON" in f for f in res.failures))

    def test_04_check3_latency_sla_and_max_chars_budget(self) -> None:
        ok_case = mini.MiniCase(
            case_id="sla_ok", output="short reply", latency_ms=80.0, max_latency_ms=100.0, max_chars=20
        )
        self.assertTrue(mini.evaluate_mini_case(ok_case).passed)

        fail_case = mini.MiniCase(
            case_id="sla_fail", output="x" * 50, latency_ms=250.0, max_latency_ms=100.0, max_chars=20
        )
        res = mini.evaluate_mini_case(fail_case)
        self.assertFalse(res.passed)
        self.assertEqual(len(res.failures), 2)

    def test_05_load_mini_cases_valid_and_duplicate_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "cases.jsonl"
            p.write_text(
                json.dumps({"id": "c1", "output": "ok", "expected_contains": ["ok"]}) + "\n",
                encoding="utf-8",
            )
            loaded = mini.load_mini_cases(p)
            self.assertEqual(len(loaded), 1)

            dup = pathlib.Path(tmp) / "dup.jsonl"
            dup.write_text(
                json.dumps({"id": "c1", "output": "a"}) + "\n" + json.dumps({"id": "c1", "output": "b"}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                mini.load_mini_cases(dup)

    def test_06_html_report_zero_external_links_and_xss_escaped(self) -> None:
        res = mini.evaluate_mini_case(
            mini.MiniCase(case_id="xss_<tag>", output="<script>alert(1)</script>", expected_contains=["safe"])
        )
        summary = mini.summarize_mini_run([res])
        html_doc = mini.generate_mini_html_report(summary, [res])
        self.assertIsNone(re.search(r"https?://", html_doc))
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("PromptBench Pro (LS-13", html_doc)

    def test_07_cli_demo_mode_generates_html_and_json_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = pathlib.Path(tmp) / "mini.html"
            json_out = pathlib.Path(tmp) / "mini.json"
            rc = mini.main(["--demo", "--html-report", str(html_out), "--json-out", str(json_out)])
            self.assertEqual(rc, mini.EXIT_OK)
            self.assertTrue(html_out.exists())
            self.assertTrue(json_out.exists())
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["pass_rate"], 100.0)

    def test_08_cli_returns_exit_code_2_on_regression_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "fail.jsonl"
            p.write_text(
                json.dumps({"id": "f1", "output": "bad", "expected_contains": ["must_exist"]}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(mini.main([str(p)]), mini.EXIT_FAIL)


if __name__ == "__main__":
    unittest.main()
