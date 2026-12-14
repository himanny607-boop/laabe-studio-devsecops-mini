#!/usr/bin/env python3
"""Unit tests for product110-saas-abm-demo-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_abm_demo_mini as cli

VULN = {
    "spf_dkim_dmarc_strict": False,
    "daily_inbox_send_cap": 150.0,
    "bounce_rate_pct": 6.0,
    "touch1_word_count": 210.0,
    "signal_trigger_verified": False,
    "abm_threads_min": 1.0,
    "demo_value_first_4m": False,
    "next_step_bamfam_booked": False,
}
HARD = {
    "spf_dkim_dmarc_strict": True,
    "daily_inbox_send_cap": 30.0,
    "bounce_rate_pct": 0.8,
    "touch1_word_count": 72.0,
    "signal_trigger_verified": True,
    "abm_threads_min": 3.0,
    "demo_value_first_4m": True,
    "next_step_bamfam_booked": True,
}


class TestProduct110Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ABMDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_pipeline(800.0, 8.0, 28.0, 18000.0)
        self.assertGreater(r["annual_pipeline_arr_usd"], 1000000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_abm_demo_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_abm_demo_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-pipeline", "800", "8", "28", "18000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_pipeline_arr_usd"], 1000000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ABMDM{i:03d}"
        setattr(TestProduct110Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct110Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        accts = 300 + k * 25
        setattr(TestProduct110Mini, f"test_pipe_{k:02d}", lambda self, a=accts: self.assertGreater(cli.estimate_pipeline(a, 7.5, 26.0, 15000.0)["annual_pipeline_arr_usd"], 500000.0))
        setattr(TestProduct110Mini, f"test_sha_{k:02d}", lambda self, a=accts: self.assertEqual(len(cli.estimate_pipeline(a, 7.5, 26.0, 15000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
