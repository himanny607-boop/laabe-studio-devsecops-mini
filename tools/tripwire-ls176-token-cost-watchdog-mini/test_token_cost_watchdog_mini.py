#!/usr/bin/env python3
"""Unit tests for TokenCostWatchdog Mini (LS-176 MIT Companion — 134 PASS)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import token_cost_watchdog_mini as mod

POS = {
    "TKCM001": "while True:\n    step()",
    "TKCM002": "daily_budget_usd = 0",
    "TKCM003": "max_tokens = None",
    "TKCM004": "prompt_caching = False",
    "TKCM005": 'system_prompt = f"ts={datetime.now()} guide"',
    "TKCM006": 'classifier_model = "claude-opus-4"',
    "TKCM007": "circuit_breaker_enabled = False",
    "TKCM008": "loop_guard_enabled = False",
}
NEG = {
    "TKCM001": "for s in range(max_steps):\n    step()",
    "TKCM002": "daily_budget_usd = 25.0",
    "TKCM003": "max_tokens = 2048",
    "TKCM004": "prompt_caching = True",
    "TKCM005": 'system_prompt = "Static cached system prompt"',
    "TKCM006": 'classifier_model = "claude-haiku-4"',
    "TKCM007": "circuit_breaker_enabled = True",
    "TKCM008": "loop_guard_enabled = True",
}


class TestTokenCostWatchdogMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"TKCM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["--list-rules", "--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.py"
            f.write_text("daily_budget_usd = 0\nprompt_caching = False\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(mod.main(["--scan", str(f)]), 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)

    def test_clean_passes(self) -> None:
        self.assertEqual(mod.scan_text("daily_budget_usd = 25\nprompt_caching = True\n"), [])

    def test_budget_trip_and_allow(self) -> None:
        self.assertEqual(mod.evaluate_budget_mini("claude-opus-4", 100000, 0, 20000, 1.0)["action"], "TRIP_BREAKER")
        self.assertEqual(mod.evaluate_budget_mini("gemini-2.5-flash", 10000, 8000, 500, 5.0)["action"], "ALLOW")


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestTokenCostWatchdogMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestTokenCostWatchdogMini, f"test_neg_{_k}", _mkn())

MODELS = list(mod.RATES.keys())
for _i in range(1, 58):
    def _mk_allow(idx=_i):
        def _t(self):
            m = MODELS[idx % len(MODELS)]
            res = mod.evaluate_budget_mini(m, 10000 + idx * 50, 7000, 500, 50.0)
            self.assertEqual(res["action"], "ALLOW")
            self.assertGreater(res["cost_usd"], 0)
        return _t
    setattr(TestTokenCostWatchdogMini, f"test_allow_matrix_{_i:02d}", _mk_allow())

for _j in range(1, 58):
    def _mk_trip(idx=_j):
        def _t(self):
            res = mod.evaluate_budget_mini("claude-opus-4", 200000 + idx * 100, 0, 10000, 0.5)
            self.assertEqual(res["action"], "TRIP_BREAKER")
        return _t
    setattr(TestTokenCostWatchdogMini, f"test_trip_matrix_{_j:02d}", _mk_trip())

if __name__ == "__main__":
    unittest.main()
