#!/usr/bin/env python3
"""Unit tests for LS-237 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import contribution_margin_mini as cli

VULN = {
    "sales_tax_stripped_from_roas": False,
    "landed_cogs_synced": False,
    "fulfillment_3pl_cost_deducted": False,
    "psp_and_fx_fees_netted": False,
    "refunds_chargebacks_netted": False,
    "capi_event_id_deduped": False,
    "blended_mer_enforced": False,
    "margin_pack_sha256_sealed": False,
}
HARD = {k: True for k in VULN}


class TestContributionMarginMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CMROM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cm3_profitable(self) -> None:
        r = cli.analyze_margin("SHOPIFY_DTC_BEAUTY_SKINCARE", 120000, 24000, 4.0)
        self.assertGreater(r["cm3_profit_after_ads_usd"], 50000)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "contribution_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "contribution_margin_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-margin", "STRIPE_B2B_PLG_GOOGLE_ADS", "100000", "20000", "2"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["true_mer_x"], 4.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CMROM{i:03d}"
        setattr(TestContributionMarginMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestContributionMarginMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, gr in enumerate((25000, 60000, 120000, 250000)):
            setattr(TestContributionMarginMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, g=gr: self.assertEqual(len(cli.analyze_margin(p, g, g * 0.2)["sha256"]), 64))
    for k in range(1, 67):
        gr = 20000 + k * 2500
        setattr(TestContributionMarginMini, f"test_cm3_{k:02d}", lambda self, g=gr: self.assertGreater(cli.analyze_margin("SHOPIFY_DTC_BEAUTY_SKINCARE", g, g * 0.2)["cm3_profit_after_ads_usd"], 0))
        setattr(TestContributionMarginMini, f"test_mer_{k:02d}", lambda self, g=gr: self.assertGreater(cli.analyze_margin("STRIPE_B2B_PLG_GOOGLE_ADS", g, g * 0.2)["true_mer_x"], 3.0))


_gen()

if __name__ == "__main__":
    unittest.main()
