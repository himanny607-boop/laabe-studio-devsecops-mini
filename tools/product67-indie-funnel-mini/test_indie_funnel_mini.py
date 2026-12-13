"""Unit tests for IndieFunnel Mini (MIT companion for Product67)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import indie_funnel_mini as mini

CLEAN_PLAN = {
    "hook_price": 9.0,
    "tripwire_price": 24.0,
    "pro_price": 99.0,
    "tier_count": 4,
    "checkout_verified": True,
    "receipt_upsell": True,
    "monthly_visitors": 2000,
    "hook_cvr": 0.03,
}


class TestIndieFunnelMini(unittest.TestCase):
    def test_clean_plan_passes(self):
        self.assertEqual(mini.audit_launch_plan(copy.deepcopy(CLEAN_PLAN))["status"], "PASS")

    def test_cli_list_rules_and_simulate(self):
        cli = str(Path(__file__).parent / "indie_funnel_mini.py")
        p1 = subprocess.run([sys.executable, "-B", cli, "--list-rules"], capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(p1.stdout)), 8)
        p2 = subprocess.run([sys.executable, "-B", cli, "--visitors", "5000", "--psp", "stripe"], capture_output=True, text=True, check=True)
        self.assertGreater(json.loads(p2.stdout)["monthly_net_usd"], 0)

    def test_invalid_psp_raises(self):
        with self.assertRaises(ValueError):
            mini.simulate_mini_funnel(psp="bad")

    def test_psp_ordering(self):
        s = mini.simulate_mini_funnel(5000, psp="stripe")["monthly_net_usd"]
        l = mini.simulate_mini_funnel(5000, psp="lemonsqueezy")["monthly_net_usd"]
        g = mini.simulate_mini_funnel(5000, psp="gumroad")["monthly_net_usd"]
        self.assertGreater(s, l)
        self.assertGreater(l, g)


class TestIndieFunnelMatrix(unittest.TestCase):
    pass


def _mk_sim(vis, cvr, ta, pa, psp):
    def _t(self):
        r = mini.simulate_mini_funnel(vis, cvr, ta, pa, psp=psp)
        self.assertGreater(r["monthly_gross_usd"], r["monthly_net_usd"])
        self.assertGreater(r["monthly_net_usd"], 0)
    return _t


def _mk_plan(overrides, rid, hit):
    def _t(self):
        p = copy.deepcopy(CLEAN_PLAN)
        p.update(overrides)
        ids = {f["rule_id"] for f in mini.audit_launch_plan(p)["findings"]}
        self.assertEqual(rid in ids, hit)
    return _t


for _i, _a in enumerate([
    (1000, 0.02, 0.20, 0.10, "stripe"), (2000, 0.03, 0.25, 0.12, "stripe"),
    (5000, 0.04, 0.30, 0.15, "stripe"), (10000, 0.05, 0.35, 0.20, "stripe"),
    (1000, 0.02, 0.20, 0.10, "lemonsqueezy"), (2000, 0.03, 0.25, 0.12, "lemonsqueezy"),
    (5000, 0.04, 0.30, 0.15, "lemonsqueezy"), (10000, 0.05, 0.35, 0.20, "lemonsqueezy"),
    (1000, 0.02, 0.20, 0.10, "whop"), (2000, 0.03, 0.25, 0.12, "whop"),
    (5000, 0.04, 0.30, 0.15, "whop"), (10000, 0.05, 0.35, 0.20, "whop"),
    (1000, 0.02, 0.20, 0.10, "gumroad"), (2000, 0.03, 0.25, 0.12, "gumroad"),
    (5000, 0.04, 0.30, 0.15, "gumroad"), (10000, 0.05, 0.35, 0.20, "gumroad"),
    (500, 0.025, 0.18, 0.08, "stripe"), (750, 0.035, 0.22, 0.11, "whop"),
    (1500, 0.028, 0.26, 0.13, "lemonsqueezy"), (2500, 0.032, 0.28, 0.14, "gumroad"),
    (3500, 0.038, 0.29, 0.16, "stripe"), (4500, 0.042, 0.31, 0.17, "whop"),
    (6000, 0.022, 0.24, 0.12, "lemonsqueezy"), (7500, 0.027, 0.27, 0.15, "gumroad"),
    (9000, 0.033, 0.30, 0.18, "stripe"), (12000, 0.036, 0.32, 0.19, "whop"),
    (15000, 0.041, 0.34, 0.21, "lemonsqueezy"), (18000, 0.044, 0.36, 0.22, "gumroad"),
    (20000, 0.048, 0.38, 0.24, "stripe"), (25000, 0.050, 0.40, 0.25, "whop"),
    (300, 0.02, 0.15, 0.05, "stripe"), (400, 0.03, 0.20, 0.10, "lemonsqueezy"),
    (800, 0.04, 0.25, 0.12, "whop"), (1200, 0.05, 0.30, 0.15, "gumroad"),
    (1800, 0.025, 0.20, 0.10, "stripe"), (2200, 0.035, 0.25, 0.14, "lemonsqueezy"),
    (2800, 0.045, 0.30, 0.16, "whop"), (3200, 0.029, 0.22, 0.11, "gumroad"),
    (4200, 0.031, 0.26, 0.13, "stripe"), (5200, 0.037, 0.28, 0.15, "whop"),
    (6200, 0.039, 0.30, 0.17, "lemonsqueezy"), (7200, 0.043, 0.32, 0.19, "gumroad"),
    (8200, 0.021, 0.19, 0.09, "stripe"), (9200, 0.026, 0.23, 0.12, "whop"),
    (11000, 0.034, 0.27, 0.14, "lemonsqueezy"), (13000, 0.038, 0.29, 0.16, "gumroad"),
    (14000, 0.042, 0.31, 0.18, "stripe"), (16000, 0.046, 0.33, 0.20, "whop"),
    (19000, 0.030, 0.25, 0.12, "lemonsqueezy"), (22000, 0.035, 0.28, 0.15, "gumroad"),
], 1):
    setattr(TestIndieFunnelMatrix, f"test_sim_{_i:02d}", _mk_sim(*_a))

for _i, _a in enumerate([
    ({"hook_price": 9.0}, "IHFM001", False), ({"hook_price": 12.0}, "IHFM001", False),
    ({"hook_price": 15.0}, "IHFM001", False), ({"hook_price": 16.0}, "IHFM001", True),
    ({"hook_price": 29.0}, "IHFM001", True), ({"hook_price": 49.0}, "IHFM001", True),
    ({"hook_price": 1.0}, "IHFM002", True), ({"hook_price": 3.0}, "IHFM002", True),
    ({"hook_price": 5.0}, "IHFM002", True), ({"hook_price": 6.99}, "IHFM002", True),
    ({"hook_price": 7.0}, "IHFM002", False), ({"hook_price": 9.0}, "IHFM002", False),
    ({"tier_count": 1}, "IHFM003", True), ({"tier_count": 2}, "IHFM003", True),
    ({"tier_count": 3}, "IHFM003", False), ({"tier_count": 4}, "IHFM003", False),
    ({"tier_count": 5}, "IHFM003", False), ({"hook_price": 9.0, "tripwire_price": 18.0}, "IHFM004", False),
    ({"hook_price": 9.0, "tripwire_price": 24.0}, "IHFM004", False), ({"hook_price": 9.0, "tripwire_price": 36.0}, "IHFM004", False),
    ({"hook_price": 9.0, "tripwire_price": 15.0}, "IHFM004", True), ({"hook_price": 9.0, "tripwire_price": 45.0}, "IHFM004", True),
    ({"hook_price": 10.0, "tripwire_price": 19.0}, "IHFM004", True), ({"hook_price": 10.0, "tripwire_price": 29.0}, "IHFM004", False),
    ({"tripwire_price": 24.0, "pro_price": 72.0}, "IHFM005", False), ({"tripwire_price": 24.0, "pro_price": 99.0}, "IHFM005", False),
    ({"tripwire_price": 24.0, "pro_price": 129.0}, "IHFM005", False), ({"tripwire_price": 24.0, "pro_price": 69.0}, "IHFM005", True),
    ({"tripwire_price": 29.0, "pro_price": 79.0}, "IHFM005", True), ({"tripwire_price": 29.0, "pro_price": 99.0}, "IHFM005", False),
    ({"checkout_verified": False}, "IHFM006", True), ({"checkout_verified": True}, "IHFM006", False),
    ({"receipt_upsell": False}, "IHFM007", True), ({"receipt_upsell": True}, "IHFM007", False),
    ({"monthly_visitors": 10, "hook_cvr": 0.03}, "IHFM008", True), ({"monthly_visitors": 33, "hook_cvr": 0.03}, "IHFM008", True),
    ({"monthly_visitors": 34, "hook_cvr": 0.03}, "IHFM008", False), ({"monthly_visitors": 500, "hook_cvr": 0.02}, "IHFM008", False),
    ({"monthly_visitors": 49, "hook_cvr": 0.02}, "IHFM008", True), ({"monthly_visitors": 50, "hook_cvr": 0.02}, "IHFM008", False),
    ({"monthly_visitors": 99, "hook_cvr": 0.01}, "IHFM008", True), ({"monthly_visitors": 100, "hook_cvr": 0.01}, "IHFM008", False),
    ({"hook_price": 8.0, "tripwire_price": 24.0}, "IHFM004", False), ({"hook_price": 8.0, "tripwire_price": 32.0}, "IHFM004", False),
    ({"hook_price": 8.0, "tripwire_price": 33.0}, "IHFM004", True), ({"hook_price": 12.0, "tripwire_price": 24.0}, "IHFM004", False),
    ({"hook_price": 12.0, "tripwire_price": 48.0}, "IHFM004", False), ({"hook_price": 12.0, "tripwire_price": 50.0}, "IHFM004", True),
    ({"tripwire_price": 19.0, "pro_price": 57.0}, "IHFM005", False), ({"tripwire_price": 19.0, "pro_price": 56.0}, "IHFM005", True),
    ({"monthly_visitors": 0, "hook_cvr": 0.05}, "IHFM008", True), ({"monthly_visitors": 20, "hook_cvr": 0.05}, "IHFM008", False),
    ({"monthly_visitors": 19, "hook_cvr": 0.05}, "IHFM008", True), ({"tier_count": 0}, "IHFM003", True),
    ({"hook_price": 19.0}, "IHFM001", True), ({"hook_price": 4.0}, "IHFM002", True),
    ({"checkout_verified": True, "receipt_upsell": True}, "IHFM006", False),
    ({"checkout_verified": True, "receipt_upsell": True}, "IHFM007", False),
], 1):
    setattr(TestIndieFunnelMatrix, f"test_plan_{_i:02d}", _mk_plan(*_a))


if __name__ == "__main__":
    unittest.main()
