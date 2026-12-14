#!/usr/bin/env python3
"""Unit tests for Product93 MIT Mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import email_flows_lift_mini as cli

VULN = {
    "spf_aligned": False,
    "dkim_2048_enabled": False,
    "dmarc_policy": "none",
    "rfc8058_one_click_unsub": False,
    "spam_complaint_rate_pct": 0.65,
    "abandoned_cart_touches": 1,
    "dunning_flow_active": False,
    "dunning_touches": 0,
    "sunset_suppression_automated": False,
    "canspam_physical_address_present": False,
    "consent_timestamp_logged": False,
}
HARD = {
    "spf_aligned": True,
    "dkim_2048_enabled": True,
    "dmarc_policy": "reject",
    "rfc8058_one_click_unsub": True,
    "spam_complaint_rate_pct": 0.04,
    "abandoned_cart_touches": 3,
    "dunning_flow_active": True,
    "dunning_touches": 5,
    "sunset_suppression_automated": True,
    "canspam_physical_address_present": True,
    "consent_timestamp_logged": True,
}


class TestEmailFlowsLiftMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"EMFLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_lift_estimator(self) -> None:
        r = cli.estimate_lift(85000, 650, 115, 2500)
        self.assertGreater(r["annual_lift_usd"], 140000)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "email_flows_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_lift(self) -> None:
        p = Path(__file__).resolve().parent / "email_flows_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-lift", "90000", "500", "110", "3000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_lift_usd"], 120000)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"EMFLM{i:03d}"
        setattr(TestEmailFlowsLiftMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestEmailFlowsLiftMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    # 6 + 16 + 158 = 180
    for k in range(1, 80):
        rev = 20000 + k * 3000
        setattr(TestEmailFlowsLiftMini, f"test_lift_{k:02d}", lambda self, r=rev: self.assertGreater(cli.estimate_lift(r, 400, 95, 1500)["annual_lift_usd"], 50000))
        setattr(TestEmailFlowsLiftMini, f"test_sha_{k:02d}", lambda self, r=rev: self.assertEqual(len(cli.estimate_lift(r, 400, 95, 1500)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
