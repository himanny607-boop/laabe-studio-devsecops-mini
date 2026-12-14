#!/usr/bin/env python3
"""Unit tests for tripwire-ls246-scorp-tax-split-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import scorp_tax_split_mini as cli

VULN = {'form_2553_filed_timely': False, 'w2_salary_profit_ratio_pct': 6.0, 'w2_salary_cap_ratio_pct': 300.0, 'gusto_payroll_active': False, 'form_941_quarterly_filed': False, 'distributions_pro_rata': False, 'form_7203_basis_tracked': False, 'business_bank_isolated': False}
HARD = {'form_2553_filed_timely': True, 'w2_salary_profit_ratio_pct': 34.5, 'w2_salary_cap_ratio_pct': 48.75, 'gusto_payroll_active': True, 'form_941_quarterly_filed': True, 'distributions_pro_rata': True, 'form_7203_basis_tracked': True, 'business_bank_isolated': True}


class TestScorpTaxSplitMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SCRPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario('SAAS_SOLO_FOUNDER', 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "scorp_tax_split_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "scorp_tax_split_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-split", *['SAAS_SOLO_FOUNDER', "50000", "3200", "85.5"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SCRPM{i:03d}"
        setattr(TestScorpTaxSplitMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestScorpTaxSplitMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestScorpTaxSplitMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestScorpTaxSplitMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario('SAAS_SOLO_FOUNDER', t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestScorpTaxSplitMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario('SAAS_SOLO_FOUNDER', t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
