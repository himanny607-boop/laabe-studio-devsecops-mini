#!/usr/bin/env python3
"""Unit tests for product112-b2b-partner-channel-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_partner_channel_mini as cli

VULN = {'recurring_revshare_pct': 5.0, 'attribution_window_days': 14, 'anti_self_referral_ppc_guard': False, 'payout_holdback_days': 0, 'tax_form_gate_enforced': False, 'agency_wholesale_margin_pct': 10.0, 'churn_clawback_clause_on': False, 'crm_deal_reg_synced': False}
HARD = {'recurring_revshare_pct': 25.0, 'attribution_window_days': 90, 'anti_self_referral_ppc_guard': True, 'payout_holdback_days': 30, 'tax_form_gate_enforced': True, 'agency_wholesale_margin_pct': 30.0, 'churn_clawback_clause_on': True, 'crm_deal_reg_synced': True}


class TestProduct112Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PTNRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_channel_arr(60.0, 6.0, 4800.0, 25.0)
        self.assertGreater(r["net_retained_channel_arr_usd"], 500000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_partner_channel_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_partner_channel_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-channel-arr", "60", "6", "4800", "25"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["net_retained_channel_arr_usd"], 500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PTNRM{i:03d}"
        setattr(TestProduct112Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct112Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        partners = 15 + k * 2
        setattr(TestProduct112Mini, f"test_arr_{k:02d}", lambda self, p=partners: self.assertGreater(cli.estimate_channel_arr(p, 5.0, 4000.0, 25.0)["net_retained_channel_arr_usd"], 100000.0))
        setattr(TestProduct112Mini, f"test_sha_{k:02d}", lambda self, p=partners: self.assertEqual(len(cli.estimate_channel_arr(p, 5.0, 4000.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
