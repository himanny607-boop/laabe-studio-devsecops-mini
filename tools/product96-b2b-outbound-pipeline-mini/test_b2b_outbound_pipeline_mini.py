#!/usr/bin/env python3
"""Unit tests for Product96 MIT Mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import b2b_outbound_pipeline_mini as cli

VULN = {
    "spf_dkim_dmarc_aligned": False,
    "custom_tracking_or_no_pixel": False,
    "daily_sends_per_inbox_max": 180,
    "hard_bounce_rate_pct_max": 6.5,
    "touch1_word_count_max": 240,
    "secondary_domain_isolated": False,
    "canspam_optout_present": False,
    "outbound_ledger_sha256_sealed": False,
}
HARD = {
    "spf_dkim_dmarc_aligned": True,
    "custom_tracking_or_no_pixel": True,
    "daily_sends_per_inbox_max": 30,
    "hard_bounce_rate_pct_max": 0.9,
    "touch1_word_count_max": 68,
    "secondary_domain_isolated": True,
    "canspam_optout_present": True,
    "outbound_ledger_sha256_sealed": True,
}


class TestB2BOutboundPipelineMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"OUTMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_pipeline_calc(self) -> None:
        r = cli.estimate_pipeline(2500, 3.5, 45.0, 22.0, 18000.0)
        self.assertGreater(r["annual_closed_won_usd"], 500000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "b2b_outbound_pipeline_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "b2b_outbound_pipeline_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-pipeline", "2500", "3.5", "45", "22"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_closed_won_usd"], 500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"OUTMM{i:03d}"
        setattr(TestB2BOutboundPipelineMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestB2BOutboundPipelineMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        pros = 1000 + k * 200
        setattr(TestB2BOutboundPipelineMini, f"test_pipe_{k:02d}", lambda self, p=pros: self.assertGreater(cli.estimate_pipeline(p, 3.2, 40.0, 20.0)["annual_closed_won_usd"], 0))
        setattr(TestB2BOutboundPipelineMini, f"test_sha_{k:02d}", lambda self, p=pros: self.assertEqual(len(cli.estimate_pipeline(p, 3.2, 40.0, 20.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
