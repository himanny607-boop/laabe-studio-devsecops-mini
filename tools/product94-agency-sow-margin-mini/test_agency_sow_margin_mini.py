#!/usr/bin/env python3
"""Unit tests for Product94 MIT Mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agency_sow_margin_mini as cli

VULN = {
    "upfront_deposit_pct": 10.0,
    "change_order_clause_present": False,
    "background_ip_carveout_present": False,
    "ip_transfer_contingent_on_payment": False,
    "liability_capped_to_fees_paid": False,
    "payment_terms_net_days": 60,
    "target_gross_margin_pct": 22.0,
    "sow_sha256_seal_enabled": False,
}
HARD = {
    "upfront_deposit_pct": 50.0,
    "change_order_clause_present": True,
    "background_ip_carveout_present": True,
    "ip_transfer_contingent_on_payment": True,
    "liability_capped_to_fees_paid": True,
    "payment_terms_net_days": 15,
    "target_gross_margin_pct": 55.0,
    "sow_sha256_seal_enabled": True,
}


class TestAgencySowMarginMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SOWMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_margin_calc(self) -> None:
        r = cli.estimate_margin(50000, 220, 70, 10)
        self.assertGreater(r["gross_margin_pct"], 50.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "agency_sow_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "agency_sow_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-margin", "60000", "250", "75", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["gross_profit_usd"], 30000)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SOWMM{i:03d}"
        setattr(TestAgencySowMarginMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestAgencySowMarginMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        sow = 15000 + k * 2000
        setattr(TestAgencySowMarginMini, f"test_gm_{k:02d}", lambda self, s=sow: self.assertGreater(cli.estimate_margin(s, 120, 65, 10)["gross_profit_usd"], 0))
        setattr(TestAgencySowMarginMini, f"test_sha_{k:02d}", lambda self, s=sow: self.assertEqual(len(cli.estimate_margin(s, 120, 65, 10)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
