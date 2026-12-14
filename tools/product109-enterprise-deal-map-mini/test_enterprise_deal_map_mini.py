#!/usr/bin/env python3
"""Unit tests for product109-enterprise-deal-map-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import enterprise_deal_map_mini as cli

VULN = {
    "meddpicc_metrics_quantified": False,
    "economic_buyer_engaged": False,
    "shared_map_published": False,
    "give_get_concession_enforced": False,
    "paper_process_lead_days": 10.0,
    "msa_liability_cap_guarded": False,
    "infosec_trust_packet_sent": False,
    "compelling_event_verified": False,
}
HARD = {
    "meddpicc_metrics_quantified": True,
    "economic_buyer_engaged": True,
    "shared_map_published": True,
    "give_get_concession_enforced": True,
    "paper_process_lead_days": 45.0,
    "msa_liability_cap_guarded": True,
    "infosec_trust_packet_sent": True,
    "compelling_event_verified": True,
}


class TestProduct109Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ESDMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_deal(2000000.0, 25.0, 14.0, 95.0)
        self.assertGreater(r["expected_closed_arr_usd"], 700000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "enterprise_deal_map_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "enterprise_deal_map_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-deal", "2000000", "25", "14", "95"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["expected_closed_arr_usd"], 700000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ESDMM{i:03d}"
        setattr(TestProduct109Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct109Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        pipe = 500000 + k * 50000
        setattr(TestProduct109Mini, f"test_deal_{k:02d}", lambda self, p=pipe: self.assertGreater(cli.estimate_deal(p, 22.0, 12.0, 100.0)["expected_closed_arr_usd"], p * 0.30))
        setattr(TestProduct109Mini, f"test_sha_{k:02d}", lambda self, p=pipe: self.assertEqual(len(cli.estimate_deal(p, 22.0, 12.0, 100.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
