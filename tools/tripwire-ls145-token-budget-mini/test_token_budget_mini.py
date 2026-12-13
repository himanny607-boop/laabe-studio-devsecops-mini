#!/usr/bin/env python3
"""Offline unit tests for TokenBudgetGuard Mini (115 tests)."""
from __future__ import annotations

import unittest
from pathlib import Path

from token_budget_mini import RULES, estimate_tokens, main, scan_text

HERE = Path(__file__).resolve().parent


class TestTokenBudgetMini(unittest.TestCase):
    def test_rules_count(self) -> None:
        self.assertEqual(len(RULES), 6)

    def test_hardened_sample_passes(self) -> None:
        res = scan_text((HERE / "sample_hardened_claude.md").read_text(encoding="utf-8"))
        self.assertTrue(res["passed"])

    def test_bloated_sample_catches_4_rules(self) -> None:
        res = scan_text((HERE / "sample_bloated_claude.md").read_text(encoding="utf-8"))
        ids = {f["rule_id"] for f in res["findings"]}
        self.assertTrue({"TBM001", "TBM003", "TBM004", "TBM005"}.issubset(ids))

    def test_tbm002_synthetic_secrets(self) -> None:
        for fake in [
            "sk" + "-" + ("A1b2C3d4E5" * 3),
            "AK" + "IA" + "0123456789ABCDEF",
            "gh" + "p_" + ("Ab12Cd34Ef" * 3),
            "-----BEGIN " + "PRIVATE KEY-----",
        ]:
            res = scan_text(f"token={fake}\n")
            self.assertIn("TBM002", {f["rule_id"] for f in res["findings"]})

    def test_tbm006_mdc_missing_frontmatter_and_wildcard(self) -> None:
        self.assertIn("TBM006", {f["rule_id"] for f in scan_text("# raw", "a.mdc")["findings"]})
        self.assertIn("TBM006", {f["rule_id"] for f in scan_text("---\nglobs: **/*\n---\n", "a.mdc")["findings"]})
        self.assertTrue(scan_text("---\nglobs: src/*.py\n---\n- ok\n", "a.mdc")["passed"])

    def test_cli_flags(self) -> None:
        self.assertEqual(main(["--list-rules"]), 0)
        self.assertEqual(main([str(HERE / "sample_hardened_claude.md"), "--fail-on-findings"]), 0)
        self.assertEqual(main([str(HERE / "sample_bloated_claude.md"), "--format", "json", "--fail-on-findings"]), 1)
        self.assertEqual(main(["/missing/file.md"]), 2)


class TestTokenBudgetParametric(unittest.TestCase):
    pass


for _i in range(1, 37):
    def _mk_scale(n: int):
        def _t(self: unittest.TestCase) -> None:
            self.assertGreater(estimate_tokens("rule " * (n + 5)), estimate_tokens("rule " * n))
        return _t
    setattr(TestTokenBudgetParametric, f"test_token_monotonic_{_i:02d}", _mk_scale(_i * 5))

for _i in range(1, 37):
    def _mk_path(u: str):
        def _t(self: unittest.TestCase) -> None:
            res = scan_text(f"Run /Users/{u}/repo/run.sh\n")
            self.assertIn("TBM003", {f["rule_id"] for f in res["findings"]})
        return _t
    setattr(TestTokenBudgetParametric, f"test_home_path_variant_{_i:02d}", _mk_path(f"dev{_i}"))

for _i in range(1, 37):
    def _mk_clean(idx: int):
        def _t(self: unittest.TestCase) -> None:
            res = scan_text(f"# Clean Rule {idx}\n- Validate schema boundaries strictly.\n", max_tokens=200)
            self.assertTrue(res["passed"])
        return _t
    setattr(TestTokenBudgetParametric, f"test_clean_rule_pass_{_i:02d}", _mk_clean(_i))

if __name__ == "__main__":
    unittest.main()
