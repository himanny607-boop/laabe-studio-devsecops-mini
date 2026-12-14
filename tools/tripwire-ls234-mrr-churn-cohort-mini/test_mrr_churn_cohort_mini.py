#!/usr/bin/env python3
"""Unit tests for LS-234 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import mrr_churn_cohort_mini as cli

VULN = {
    "annual_plan_amortized_monthly": False,
    "sales_tax_excluded_from_mrr": False,
    "discounts_netted_from_mrr": False,
    "past_due_grace_days_max": 45,
    "free_trials_excluded_from_mrr": False,
    "refunds_chargebacks_deducted": False,
    "cohort_nrr_grr_tracked": False,
    "mrr_pack_sha256_sealed": False,
}
HARD = {
    "annual_plan_amortized_monthly": True,
    "sales_tax_excluded_from_mrr": True,
    "discounts_netted_from_mrr": True,
    "past_due_grace_days_max": 14,
    "free_trials_excluded_from_mrr": True,
    "refunds_chargebacks_deducted": True,
    "cohort_nrr_grr_tracked": True,
    "mrr_pack_sha256_sealed": True,
}


class TestMrrChurnCohortMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"MRRCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_nrr_expansion(self) -> None:
        r = cli.analyze_cohort("STRIPE_B2B_PLG_MONTHLY", 80000, 14000, 3000)
        self.assertGreater(r["nrr_pct"], 110.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "mrr_churn_cohort_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "mrr_churn_cohort_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-cohort", "PADDLE_GLOBAL_SAAS_MOR", "100000", "15000", "4000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["ending_arr_usd"], 1200000)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"MRRCM{i:03d}"
        setattr(TestMrrChurnCohortMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMrrChurnCohortMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, st in enumerate((10000, 35000, 80000, 200000)):
            setattr(TestMrrChurnCohortMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, s=st: self.assertEqual(len(cli.analyze_cohort(p, s, s * 0.12, s * 0.04)["sha256"]), 64))
    for k in range(1, 67):
        st = 20000 + k * 2000
        setattr(TestMrrChurnCohortMini, f"test_arr_{k:02d}", lambda self, s=st: self.assertGreater(cli.analyze_cohort("LEMONSQUEEZY_DEVTOOL_MOR", s, s * 0.1, 500)["ending_arr_usd"], 0))
        setattr(TestMrrChurnCohortMini, f"test_sha_{k:02d}", lambda self, s=st: self.assertEqual(len(cli.analyze_cohort("STRIPE_B2B_ANNUAL_INVOICE", s, s * 0.15, 400)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
