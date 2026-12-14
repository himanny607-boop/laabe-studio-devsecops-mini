#!/usr/bin/env python3
"""Unit tests for product99-webinar-vsl-roas-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import webinar_vsl_roas_mini as cli

VULN = {'hook_under_15s': False, 'target_roas_min': 0.44, 'webinar_show_rate_pct_min': 7.6, 'ftc_proof_compliant': False, 'direct_checkout_cta': False, 'order_bump_configured': False, 'server_capi_deduped': False, 'honest_scarcity_enforced': False}
HARD = {'hook_under_15s': True, 'target_roas_min': 2.53, 'webinar_show_rate_pct_min': 43.7, 'ftc_proof_compliant': True, 'direct_checkout_cta': True, 'order_bump_configured': True, 'server_capi_deduped': True, 'honest_scarcity_enforced': True}


class TestWebinarVslRoasMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"VSLMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_roas(15000, 10.0, 44.0, 10.0, 690.0)
        self.assertGreater(r["roas_multiple"], 2.5)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "webinar_vsl_roas_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "webinar_vsl_roas_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-roas", "15000", "10", "44", "10", "690"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["roas_multiple"], 2.5)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"VSLMM{i:03d}"
        setattr(TestWebinarVslRoasMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestWebinarVslRoasMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        sp = 5000 + k * 500
        setattr(TestWebinarVslRoasMini, f"test_roas_{k:02d}", lambda self, s=sp: self.assertGreater(cli.estimate_roas(s, 10.0, 44.0, 10.0, 690.0)["gross_revenue_usd"], 0))
        setattr(TestWebinarVslRoasMini, f"test_sha_{k:02d}", lambda self, s=sp: self.assertEqual(len(cli.estimate_roas(s, 10.0, 44.0, 10.0, 690.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
