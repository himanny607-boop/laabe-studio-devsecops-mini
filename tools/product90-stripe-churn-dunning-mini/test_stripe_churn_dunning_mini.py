#!/usr/bin/env python3
"""Unit tests for Product90 (90th Edition) MIT Mini (172 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import stripe_churn_dunning_mini as cli

VULN = {
    "smart_retries_enabled": False,
    "max_retry_attempts_30d": 22,
    "account_updater_enabled": False,
    "sca_3ds2_recovery_enabled": False,
    "zero_login_update_link": False,
    "webhook_raw_hmac_verified": False,
    "webhook_idempotency_ledger": False,
    "cancel_flow_pause_downsell": False,
    "click_to_cancel_compliant": False,
    "grace_period_days": 0,
    "efw_auto_handler": False,
    "dispute_rate_pct": 1.2,
}
HARD = {
    "smart_retries_enabled": True,
    "max_retry_attempts_30d": 8,
    "account_updater_enabled": True,
    "sca_3ds2_recovery_enabled": True,
    "zero_login_update_link": True,
    "webhook_raw_hmac_verified": True,
    "webhook_idempotency_ledger": True,
    "cancel_flow_pause_downsell": True,
    "click_to_cancel_compliant": True,
    "grace_period_days": 14,
    "efw_auto_handler": True,
    "dispute_rate_pct": 0.2,
}


class TestStripeChurnDunningMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SDUNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "stripe_churn_dunning_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_simulate_dunning(self) -> None:
        p = Path(__file__).resolve().parent / "stripe_churn_dunning_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--simulate-dunning", "50000", "6.5"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_saved_usd"], 15000.0)

    def test_dedupe_webhooks_blocks_replays(self) -> None:
        res = cli.dedupe_webhooks([{"id": "evt_1"}, {"id": "evt_1"}, {"id": "evt_2"}])
        self.assertEqual(res, {"accepted": 2, "duplicates_blocked": 1})


def _gen() -> None:
    # 16 pos/neg
    for i in range(1, 9):
        rid = f"SDUNM{i:03d}"
        setattr(TestStripeChurnDunningMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestStripeChurnDunningMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 75 MRR recovery simulation cases + 75 webhook idempotency cases = 150 -> Total 6+16+150 = 172
    for k in range(1, 76):
        mrr = float(k * 2000)
        setattr(TestStripeChurnDunningMini, f"test_sim_case_{k:02d}", lambda self, m=mrr: self.assertGreater(cli.simulate_dunning(m, 6.0)["annual_saved_usd"], m * 0.3))
    for k in range(1, 76):
        evs = [{"id": f"evt_{k}_x"}, {"id": f"evt_{k}_x"}, {"id": f"evt_{k}_y"}]
        setattr(TestStripeChurnDunningMini, f"test_dedupe_case_{k:02d}", lambda self, e=evs: self.assertEqual(cli.dedupe_webhooks(e)["duplicates_blocked"], 1))


_gen()

if __name__ == "__main__":
    unittest.main()
