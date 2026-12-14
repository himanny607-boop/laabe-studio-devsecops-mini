#!/usr/bin/env python3
"""Unit tests for product101-scope-creep-margin-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import scope_creep_margin_mini as cli

VULN = {
    "upfront_deposit_pct": 10.0,
    "written_change_order_required": False,
    "included_revision_rounds_max": 99,
    "oos_rate_multiplier_min": 1.0,
    "target_gross_margin_pct_min": 22.0,
    "invoice_net_days_max": 60,
    "ip_transfer_on_full_payment": False,
    "scope_margin_sha256_sealed": False,
}
HARD = {
    "upfront_deposit_pct": 50.0,
    "written_change_order_required": True,
    "included_revision_rounds_max": 2,
    "oos_rate_multiplier_min": 1.5,
    "target_gross_margin_pct_min": 58.0,
    "invoice_net_days_max": 15,
    "ip_transfer_on_full_payment": True,
    "scope_margin_sha256_sealed": True,
}


class TestProduct101ScopeCreepMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SCRPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_margin(25000, 120, 65, 10)
        self.assertGreater(r["effective_hourly_rate_usd"], 150.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "scope_creep_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "scope_creep_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-margin", "25000", "120", "65", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["effective_hourly_rate_usd"], 150.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SCRPM{i:03d}"
        setattr(TestProduct101ScopeCreepMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct101ScopeCreepMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        fee = 10000 + k * 500
        setattr(TestProduct101ScopeCreepMini, f"test_mrg_{k:02d}", lambda self, f=fee: self.assertGreater(cli.estimate_margin(f, 100, 60, 10)["effective_hourly_rate_usd"], 0))
        setattr(TestProduct101ScopeCreepMini, f"test_sha_{k:02d}", lambda self, f=fee: self.assertEqual(len(cli.estimate_margin(f, 100, 60, 10)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
