#!/usr/bin/env python3
"""Unit tests for product108-cs-qbr-nrr-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cs_qbr_nrr_mini as cli

VULN = {'qbr_cadence_days': 270.0, 'renewal_runway_days': 14.0, 'multi_threaded_contacts': 1.0, 'roi_ledger_quantified': False, 'renewal_uplift_notice_tracked': False, 'red_account_48h_save_plan': False, 'seat_expansion_trigger_on': False, 'give_get_discount_guard': False}
HARD = {'qbr_cadence_days': 90.0, 'renewal_runway_days': 90.0, 'multi_threaded_contacts': 2.0, 'roi_ledger_quantified': True, 'renewal_uplift_notice_tracked': True, 'red_account_48h_save_plan': True, 'seat_expansion_trigger_on': True, 'give_get_discount_guard': True}


class TestProduct108Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CSNRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_nrr(1000000.0, 5.0, 3.0, 26.0)
        self.assertGreater(r["ending_arr_usd"], 1100000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "cs_qbr_nrr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "cs_qbr_nrr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-nrr", "1000000", "5", "3", "26"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["ending_arr_usd"], 1100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CSNRM{i:03d}"
        setattr(TestProduct108Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct108Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        arr = 400000 + k * 25000
        setattr(TestProduct108Mini, f"test_nrr_{k:02d}", lambda self, a=arr: self.assertGreater(cli.estimate_nrr(a, 5.0, 3.0, 25.0)["ending_arr_usd"], a))
        setattr(TestProduct108Mini, f"test_sha_{k:02d}", lambda self, a=arr: self.assertEqual(len(cli.estimate_nrr(a, 5.0, 3.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
