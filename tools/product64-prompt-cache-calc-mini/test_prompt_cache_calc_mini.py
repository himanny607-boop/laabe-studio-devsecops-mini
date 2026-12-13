#!/usr/bin/env python3
"""Offline unit tests for PromptCacheCalc Mini (115 tests)."""
from __future__ import annotations

import unittest

from prompt_cache_calc_mini import MODELS, SAMPLE_PROMPTS, estimate_savings, main


class TestPromptCacheMiniCore(unittest.TestCase):
    def test_models_and_samples(self) -> None:
        self.assertEqual(len(MODELS), 3)
        self.assertEqual(len(SAMPLE_PROMPTS), 3)

    def test_validation_errors(self) -> None:
        for bad in [
            {"model": "unknown"},
            {"prefix_tokens": -5},
            {"turns": 0},
            {"sessions": 0},
            {"hit_rate": 1.2},
            {"hit_rate": -0.1},
        ]:
            with self.assertRaises(ValueError):
                estimate_savings(**bad)

    def test_cli_flags(self) -> None:
        self.assertEqual(main(["--sample-prompts"]), 0)
        self.assertEqual(main(["--model", "claude-sonnet-4", "--turns", "25"]), 0)
        self.assertEqual(main(["--model", "gpt-4.1", "--prefix-tokens", "12000"]), 0)


class TestPromptCacheMiniParametric(unittest.TestCase):
    pass


_idx = 0
for _model in sorted(MODELS.keys()):
    for _turns in (5, 10, 15, 20, 30, 50):
        for _hit in (0.5, 0.7, 0.8, 0.9, 0.95, 1.0):
            _idx += 1
            def _mk(m: str, t: int, h: float):
                def _fn(self: unittest.TestCase) -> None:
                    r = estimate_savings(model=m, turns=t, hit_rate=h)
                    self.assertGreater(r["monthly_savings_usd"], 0.0)
                    self.assertGreater(r["savings_pct"], 0.0)
                    self.assertGreaterEqual(r["break_even_turns"], 1)
                return _fn
            setattr(TestPromptCacheMiniParametric, f"test_matrix_{_idx:03d}_{_model.replace('-', '_').replace('.', '_')}", _mk(_model, _turns, _hit))

for _p in (2000, 5000, 10000, 25000):
    def _mk_pref(px: int):
        def _fn(self: unittest.TestCase) -> None:
            r1 = estimate_savings(prefix_tokens=px)
            r2 = estimate_savings(prefix_tokens=px * 2)
            self.assertGreater(r2["monthly_savings_usd"], r1["monthly_savings_usd"])
        return _fn
    setattr(TestPromptCacheMiniParametric, f"test_prefix_scale_{_p}", _mk_pref(_p))

if __name__ == "__main__":
    unittest.main()
