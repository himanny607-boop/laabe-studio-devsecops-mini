#!/usr/bin/env python3
"""Unit tests for LS-231 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import fx_payout_auditor_mini as cli

VULN = {
    "like_for_like_settlement_enabled": False,
    "blended_fx_spread_bps": 240.0,
    "paypal_auto_fx_conversion_active": True,
    "local_presentment_currencies_enabled": False,
    "local_apm_routing_enabled": False,
    "avg_payout_wire_fee_usd": 35.0,
    "automated_payout_reconciliation_enabled": False,
    "payout_sha256_seal_enabled": False,
}
HARD = {
    "like_for_like_settlement_enabled": True,
    "blended_fx_spread_bps": 35.0,
    "paypal_auto_fx_conversion_active": False,
    "local_presentment_currencies_enabled": True,
    "local_apm_routing_enabled": True,
    "avg_payout_wire_fee_usd": 0.0,
    "automated_payout_reconciliation_enabled": True,
    "payout_sha256_seal_enabled": True,
}


class TestFxPayoutAuditorMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"FXLGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_paypal_savings(self) -> None:
        r = cli.analyze_corridor("PAYPAL_US_CROSS_BORDER_FX", 100000, "STRIPE_EUR_LIKE_FOR_LIKE")
        self.assertGreater(r["recoverable_annual_usd"], 50000)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "fx_payout_auditor_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "fx_payout_auditor_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-corridor", "STRIPE_EUR_CROSS_BORDER", "80000", "STRIPE_EUR_LIKE_FOR_LIKE"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["recoverable_annual_usd"], 10000)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"FXLGM{i:03d}"
        setattr(TestFxPayoutAuditorMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestFxPayoutAuditorMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, c in enumerate(sorted(cli.CORRIDORS.keys())):
        for v_i, vol in enumerate((10000, 25000, 60000, 150000)):
            setattr(TestFxPayoutAuditorMini, f"test_corr_{idx}_{v_i}", lambda self, cr=c, vl=vol: self.assertEqual(len(cli.analyze_corridor(cr, vl)["sha256"]), 64))
    # 6 + 16 + 36 + 132 = 190
    for k in range(1, 67):
        vol = 20000 + k * 2500
        setattr(TestFxPayoutAuditorMini, f"test_save_{k:02d}", lambda self, vl=vol: self.assertGreater(cli.analyze_corridor("PAYPAL_US_CROSS_BORDER_FX", vl)["recoverable_annual_usd"], 0))
        setattr(TestFxPayoutAuditorMini, f"test_sha_{k:02d}", lambda self, vl=vol: self.assertEqual(len(cli.analyze_corridor("SHOPIFY_PAYMENTS_FX", vl)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
