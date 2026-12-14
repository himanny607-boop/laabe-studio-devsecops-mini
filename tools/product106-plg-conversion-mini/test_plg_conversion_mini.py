#!/usr/bin/env python3
"""Unit tests for product106-plg-conversion-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import plg_conversion_mini as cli

VULN = {"ttv_minutes_max": 90.0, "reverse_trial_armed": False, "annual_discount_pct": 5.0, "paywall_roi_preview_shown": False, "usage_soft_warning_80pct": False, "cardless_trial_enabled": False, "graceful_downgrade_safe": False, "trial_length_days": 30}
HARD = {"ttv_minutes_max": 5.0, "reverse_trial_armed": True, "annual_discount_pct": 20.0, "paywall_roi_preview_shown": True, "usage_soft_warning_80pct": True, "cardless_trial_enabled": True, "graceful_downgrade_safe": True, "trial_length_days": 14}


class TestProduct106PlgMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PLGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_plg_arr(2500, 79.0, 14.0, 38.0)
        self.assertGreater(r["annual_arr_lift_usd"], 100000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "plg_conversion_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "plg_conversion_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-plg", "2500", "79", "14", "38"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_arr_lift_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PLGM{i:03d}"
        setattr(TestProduct106PlgMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct106PlgMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        signups = 1000 + k * 250
        setattr(TestProduct106PlgMini, f"test_arr_{k:02d}", lambda self, s=signups: self.assertGreater(cli.estimate_plg_arr(s, 79.0, 14.0, 38.0)["annual_arr_lift_usd"], 50000.0))
        setattr(TestProduct106PlgMini, f"test_sha_{k:02d}", lambda self, s=signups: self.assertEqual(len(cli.estimate_plg_arr(s, 79.0, 14.0, 38.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
