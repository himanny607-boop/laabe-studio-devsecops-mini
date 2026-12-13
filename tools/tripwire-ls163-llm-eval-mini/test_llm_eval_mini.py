#!/usr/bin/env python3
"""Unit tests for LLMEvalGuard Mini (120+ tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import llm_eval_mini as mini


RULE_SAMPLES = [
    ("LEVM001", "temperature = 0.8", "temperature = 0.0"),
    ("LEVM002", 'model = "gpt-5-latest"', 'model = "gpt-5-2026-10-01"'),
    ("LEVM003", "judge_model = target_model", "judge_model = 'rubric-v2'"),
    ("LEVM004", "verify_citations = False", "verify_citations = True"),
    ("LEVM005", "continue-on-error: true", "continue-on-error: false"),
    ("LEVM006", "pass_at_k = correct / total", "pass_at_k = unbiased_pass_at_k(n, c, k)"),
    ("LEVM007", "eval(llm_output)", "json.loads(safe_out)"),
    ("LEVM008", "max_cost_usd = None", "max_cost_usd = 2.5"),
]


class TestLLMEvalMini(unittest.TestCase):
    def test_list_rules_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_passk_cli_and_errors(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--passk", "10", "5", "2"])
        self.assertEqual(rc, 0)
        self.assertGreater(json.loads(buf.getvalue())["pass_at_k"], 0.7)
        with self.assertRaises(ValueError):
            mini.unbiased_pass_at_k(5, 6, 1)

    def test_cli_scan_file_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.py"
            bad.write_text("temperature = 0.9\neval(llm_output)\n", encoding="utf-8")
            good = Path(td) / "good.py"
            good.write_text("temperature = 0.0\nmax_cost_usd = 1.5\n", encoding="utf-8")
            buf1, buf2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf1):
                rc1 = mini.main([str(bad)])
            with redirect_stdout(buf2):
                rc2 = mini.main([str(good)])
            self.assertEqual(rc1, 1)
            self.assertEqual(rc2, 0)

    def test_lexical_drift_boundaries(self):
        self.assertEqual(mini.lexical_drift("", ""), 0.0)
        self.assertEqual(mini.lexical_drift("abc", ""), 1.0)
        self.assertEqual(mini.lexical_drift("hello world", "hello world"), 0.0)
        self.assertGreater(mini.lexical_drift("api rate limit", "ocean waves"), 0.9)


def _attach():
    for rid, bad, good in RULE_SAMPLES:
        def _tb(self, r=rid, s=bad):
            rep = mini.scan_text(s)
            self.assertIn(r, {f["rule_id"] for f in rep["findings"]})
        def _tg(self, r=rid, s=good):
            rep = mini.scan_text(s)
            self.assertNotIn(r, {f["rule_id"] for f in rep["findings"]})
        setattr(TestLLMEvalMini, f"test_{rid.lower()}_triggers", _tb)
        setattr(TestLLMEvalMini, f"test_{rid.lower()}_clean", _tg)

    for idx in range(1, 51):
        def _tpk(self, i=idx):
            n = i + 5
            c = min(n, (i % (n + 1)))
            k = min(n, (i % 4) + 1)
            v = mini.unbiased_pass_at_k(n, c, k)
            self.assertGreaterEqual(v, 0.0)
            self.assertLessEqual(v, 1.0)
        setattr(TestLLMEvalMini, f"test_passk_matrix_{idx:02d}", _tpk)

    for idx in range(1, 51):
        def _tdr(self, i=idx):
            txt = f"Service SLA {i} enforces {i * 10}ms latency budget"
            self.assertAlmostEqual(mini.lexical_drift(txt, txt), 0.0)
            self.assertGreater(mini.lexical_drift(txt, f"Unrelated astronomy topic {i}"), 0.5)
        setattr(TestLLMEvalMini, f"test_drift_matrix_{idx:02d}", _tdr)


_attach()


if __name__ == "__main__":
    unittest.main()
