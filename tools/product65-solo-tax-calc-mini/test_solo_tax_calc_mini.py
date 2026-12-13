"""Unit tests for Solo Tax Calc Mini (112 tests)."""
from __future__ import annotations

import unittest

from solo_tax_calc_mini import RULES, check_expense_row, estimate_mini, main


class TestSoloTaxCalcMini(unittest.TestCase):
    def test_rules_and_cli(self) -> None:
        self.assertEqual(len(RULES), 4)
        self.assertEqual(main(["--list-rules"]), 0)
        self.assertEqual(main(["--gross", "120000", "--expenses", "15000"]), 0)

    def test_check_expense_rules(self) -> None:
        hits = check_expense_row({"amount_usd": 800, "has_receipt": False, "account_type": "personal_bank", "contractor_us": True, "filed_1099": False, "category": "auto", "business_use_pct": 100})
        self.assertEqual(set(hits), {"TAXM001", "TAXM002", "TAXM003", "TAXM004"})
        self.assertEqual(check_expense_row({"amount_usd": 50, "has_receipt": True, "account_type": "llc_card"}), [])


class TestSoloTaxCalcMiniMatrix(unittest.TestCase):
    pass


for _idx, _gross in enumerate(range(20_000, 570_000, 5_000), start=1):
    def _mk(g: int):
        def _t(self: unittest.TestCase) -> None:
            e = estimate_mini(g, g * 0.15, home_office_sqft=150, solo_401k=5000)
            self.assertGreater(e["net_schedule_c"], 0.0)
            self.assertGreater(e["self_employment_tax"], 0.0)
            self.assertGreaterEqual(e["quarterly_1040es"], 0.0)
        return _t
    setattr(TestSoloTaxCalcMiniMatrix, f"test_income_scenario_{_idx:03d}_{_gross}", _mk(_gross))


if __name__ == "__main__":
    unittest.main()
