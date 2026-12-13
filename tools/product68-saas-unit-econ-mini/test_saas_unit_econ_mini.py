#!/usr/bin/env python3
"""Unit tests for SaaSUnitEcon Mini (115 tests)."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

import saas_unit_econ_mini as cli


class TestSaaSUnitEconMini(unittest.TestCase):
    def test_exact_8_rules(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_healthy_baseline_zero_findings(self):
        r = cli.evaluate_unit_economics(25000, 150, 1.0, 2.2, 82, 450, 25, 0)
        self.assertEqual(r["findings"], [])
        self.assertGreater(r["annual_nrr_pct"], 110.0)

    def test_uem001(self):
        r = cli.evaluate_unit_economics(10000, 50, 5.0, 0.0, 75, 1000, 5)
        self.assertIn("UEM001", {f["rule_id"] for f in r["findings"]})

    def test_uem002(self):
        r = cli.evaluate_unit_economics(10000, 50, 1.0, 1.0, 80, 1200, 5)
        self.assertIn("UEM002", {f["rule_id"] for f in r["findings"]})

    def test_uem003(self):
        r = cli.evaluate_unit_economics(10000, 100, 4.0, 1.0, 80, 200, 10)
        self.assertIn("UEM003", {f["rule_id"] for f in r["findings"]})

    def test_uem004(self):
        r = cli.evaluate_unit_economics(10000, 100, 2.0, 3.0, 80, 200, 10)
        self.assertIn("UEM004", {f["rule_id"] for f in r["findings"]})

    def test_uem005(self):
        r = cli.evaluate_unit_economics(10000, 100, 2.5, 0.5, 80, 200, 10)
        self.assertIn("UEM005", {f["rule_id"] for f in r["findings"]})

    def test_uem006(self):
        r = cli.evaluate_unit_economics(10000, 100, 1.0, 2.0, 55, 200, 10)
        self.assertIn("UEM006", {f["rule_id"] for f in r["findings"]})

    def test_uem007(self):
        r = cli.evaluate_unit_economics(50000, 100, 3.5, 0.2, 80, 200, 5)
        self.assertIn("UEM007", {f["rule_id"] for f in r["findings"]})

    def test_uem008(self):
        r = cli.evaluate_unit_economics(50000, 100, 2.0, 0.5, 80, 200, 5, 20000)
        self.assertIn("UEM008", {f["rule_id"] for f in r["findings"]})

    def test_invalid_raises(self):
        with self.assertRaises(ValueError):
            cli.evaluate_unit_economics(-10, 100, 1, 1, 80, 200)

    def test_cli_list_and_json(self):
        b = io.StringIO()
        with redirect_stdout(b):
            self.assertEqual(cli.main(["--list-rules"]), 0)
        self.assertEqual(len(b.getvalue().strip().splitlines()), 8)
        b2 = io.StringIO()
        with redirect_stdout(b2):
            self.assertEqual(cli.main(["--mrr", "25000", "--arpa", "150", "--churn", "1.0", "--expansion", "2.0", "--json"]), 0)
        self.assertEqual(json.loads(b2.getvalue())["findings"], [])


class TestParametrizedSaaSMini(unittest.TestCase):
    pass


for _arpa in (29, 79, 149, 299, 499):
    for _ch in (0.5, 1.0, 2.0, 3.5, 5.0):
        for _ex in (0.0, 1.0, 2.5, 4.0):
            def _mk_sim(a: int, ch: float, ex: float):
                def _t(self):
                    r = cli.evaluate_unit_economics(20000, float(a), ch, ex, 80.0, 400.0, 15.0)
                    self.assertGreater(r["ltv"], 0.0)
                    if ex > ch:
                        self.assertGreater(r["annual_nrr_pct"], 100.0)
                    elif ex < ch:
                        self.assertLess(r["annual_nrr_pct"], 100.0)
                return _t
            setattr(TestParametrizedSaaSMini, f"test_sim_a{_arpa}_c{int(_ch*10)}_e{int(_ex*10)}", _mk_sim(_arpa, _ch, _ex))

for _i, _gm in enumerate((50, 65, 75)):
    def _mk_gm(g: int):
        def _t(self):
            r = cli.evaluate_unit_economics(20000, 120, 1.0, 2.0, float(g), 400)
            has_u6 = "UEM006" in {f["rule_id"] for f in r["findings"]}
            self.assertEqual(has_u6, g < 70)
        return _t
    setattr(TestParametrizedSaaSMini, f"test_gm_threshold_{_gm}", _mk_gm(_gm))


if __name__ == "__main__":
    unittest.main()
