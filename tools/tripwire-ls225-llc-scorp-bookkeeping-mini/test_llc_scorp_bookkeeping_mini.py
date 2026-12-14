#!/usr/bin/env python3
"""Unit tests for LS-225 MIT Mini (186 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import llc_scorp_bookkeeping_mini as cli

VULN = {
    "entity_type": "SCORP",
    "dedicated_business_bank_only": False,
    "personal_commingling_detected": True,
    "stripe_gross_fee_split_enabled": False,
    "integer_cent_ledger_enforced": False,
    "max_reconcile_variance_cents": 250,
    "meals_deduction_pct": 100,
    "contractor_1099_nec_tracker_enabled": False,
    "scorp_reasonable_salary_pct": 10,
    "scorp_w2_payroll_active": False,
    "quarterly_tax_reserve_enabled": False,
    "safe_harbor_prior_tax_pct": 50,
    "record_retention_years": 2,
    "receipt_capture_75usd_enforced": False,
}
HARD = {
    "entity_type": "SCORP",
    "dedicated_business_bank_only": True,
    "personal_commingling_detected": False,
    "stripe_gross_fee_split_enabled": True,
    "integer_cent_ledger_enforced": True,
    "max_reconcile_variance_cents": 0,
    "meals_deduction_pct": 50,
    "contractor_1099_nec_tracker_enabled": True,
    "scorp_reasonable_salary_pct": 45,
    "scorp_w2_payroll_active": True,
    "quarterly_tax_reserve_enabled": True,
    "safe_harbor_prior_tax_pct": 110,
    "record_retention_years": 7,
    "receipt_capture_75usd_enforced": True,
}


class TestLlcScorpBookkeepingMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"BKTXM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_scorp_saves_se_tax(self) -> None:
        llc = cli.calc_quarterly_tax_cents(18000000, "LLC")
        scorp = cli.calc_quarterly_tax_cents(18000000, "SCORP")
        self.assertGreater(llc["se_or_fica_cents"], scorp["se_or_fica_cents"])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "llc_scorp_bookkeeping_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_categorize_and_qtax(self) -> None:
        p = Path(__file__).resolve().parent / "llc_scorp_bookkeeping_mini.py"
        r1 = subprocess.run([sys.executable, "-B", str(p), "--categorize", "Client lunch", "-10000"], capture_output=True, text=True)
        self.assertEqual(json.loads(r1.stdout)["deductible_cents"], 5000)
        r2 = subprocess.run([sys.executable, "-B", str(p), "--calc-quarterly-tax", "15000000", "SCORP"], capture_output=True, text=True)
        self.assertGreater(json.loads(r2.stdout)["quarterly_1040es_cents"], 0)


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"BKTXM{i:03d}"
        setattr(TestLlcScorpBookkeepingMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestLlcScorpBookkeepingMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 12 categories x 3 amount tiers = 36
    for cat, (_, pct, kws) in sorted(cli.CATEGORIES.items()):
        for m_idx, amt in enumerate((-5000, -10000, -25000), start=1):
            kw = kws[0]
            setattr(
                TestLlcScorpBookkeepingMini,
                f"test_cat_{cat.lower()}_{m_idx}",
                lambda self, k=kw, c=cat, a=amt, p=pct: self.assertEqual(cli.categorize_expense(k, a)["deductible_cents"], int(round(abs(a) * p / 100.0))),
            )
    # 64 LLC + 64 SCORP quarterly tax checks = 128 -> Total 6 + 16 + 36 + 128 = 186
    for k in range(1, 65):
        prof = k * 500000  # $5k to $320k
        setattr(TestLlcScorpBookkeepingMini, f"test_qtax_llc_{k:02d}", lambda self, pr=prof: self.assertGreater(cli.calc_quarterly_tax_cents(pr, "LLC")["se_or_fica_cents"], 0))
        setattr(TestLlcScorpBookkeepingMini, f"test_qtax_scorp_{k:02d}", lambda self, pr=prof: self.assertLess(cli.calc_quarterly_tax_cents(pr, "SCORP")["se_or_fica_cents"], cli.calc_quarterly_tax_cents(pr, "LLC")["se_or_fica_cents"]))


_gen()

if __name__ == "__main__":
    unittest.main()
