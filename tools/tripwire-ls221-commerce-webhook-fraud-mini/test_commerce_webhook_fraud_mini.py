#!/usr/bin/env python3
"""Unit tests for LS-221 MIT Mini (174 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import commerce_webhook_fraud_mini as cli

VULN = {
    "stripe_raw_hmac_verified": False,
    "shopify_hmac_constant_time": False,
    "webhook_replay_window_sec": 3600,
    "idempotency_event_ledger_enabled": False,
    "reconcile_variance_cents_max": 500,
    "avs_cvc_3ds2_enforced": False,
    "marketplace_facilitator_tax_split": False,
    "zero_pan_secrets_in_logs": False,
}
HARD = {
    "stripe_raw_hmac_verified": True,
    "shopify_hmac_constant_time": True,
    "webhook_replay_window_sec": 180,
    "idempotency_event_ledger_enabled": True,
    "reconcile_variance_cents_max": 1,
    "avs_cvc_3ds2_enforced": True,
    "marketplace_facilitator_tax_split": True,
    "zero_pan_secrets_in_logs": True,
}


class TestCommerceWebhookFraudMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ECMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "commerce_webhook_fraud_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_reconcile(self) -> None:
        p = Path(__file__).resolve().parent / "commerce_webhook_fraud_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--check-reconcile", "10600", "10600", "427"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["balanced"])

    def test_invalid_vat_rejected(self) -> None:
        self.assertFalse(cli.is_valid_eu_vat("XX123"))


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ECMM{i:03d}"
        setattr(TestCommerceWebhookFraudMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestCommerceWebhookFraudMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    for i in range(1, 52):
        amt = i * 1900
        setattr(TestCommerceWebhookFraudMini, f"test_recon_ok_{i:02d}", lambda self, a=amt: self.assertTrue(cli.check_reconcile(a, a, 100)["balanced"]))
    for i in range(1, 52):
        amt = i * 1900
        setattr(TestCommerceWebhookFraudMini, f"test_recon_drift_{i:02d}", lambda self, a=amt: self.assertFalse(cli.check_reconcile(a, a + 50, 100)["balanced"]))
    for i in range(1, 51):
        vat = f"DE{100000000 + i}"
        setattr(TestCommerceWebhookFraudMini, f"test_vat_ok_{i:02d}", lambda self, v=vat: self.assertTrue(cli.is_valid_eu_vat(v)))


_gen()

if __name__ == "__main__":
    unittest.main()
