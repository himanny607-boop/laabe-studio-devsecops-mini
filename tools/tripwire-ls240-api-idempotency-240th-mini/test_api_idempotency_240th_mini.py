#!/usr/bin/env python3
"""Unit tests for LS-240 240th MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import api_idempotency_240th_mini as cli

VULN = {
    "idempotency_key_required": False,
    "idempotency_payload_hash_verified": False,
    "atomic_inflight_lock_enabled": False,
    "webhook_hmac_constant_time_verified": False,
    "webhook_replay_window_sec_max": 3600,
    "per_tenant_token_bucket_active": False,
    "webhook_dlq_replay_enabled": False,
    "payment_receipt_sha256_sealed": False,
}
HARD = {
    "idempotency_key_required": True,
    "idempotency_payload_hash_verified": True,
    "atomic_inflight_lock_enabled": True,
    "webhook_hmac_constant_time_verified": True,
    "webhook_replay_window_sec_max": 300,
    "per_tenant_token_bucket_active": True,
    "webhook_dlq_replay_enabled": True,
    "payment_receipt_sha256_sealed": True,
}


class TestApiIdempotency240thMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"APIGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_resilience_calc(self) -> None:
        r = cli.analyze_resilience("STRIPE_CHECKOUT_IDEMPOTENCY", 18000, 1.8, 99.0)
        self.assertGreater(r["annual_protected_usd"], 300000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "api_idempotency_240th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "api_idempotency_240th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-resilience", "FINTECH_LEDGER_DOUBLE_CHARGE_GUARD", "20000", "2.0", "200"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"APIGM{i:03d}"
        setattr(TestApiIdempotency240thMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestApiIdempotency240thMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, tx in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestApiIdempotency240thMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=tx: self.assertEqual(len(cli.analyze_resilience(p, t, 1.5, 80.0)["sha256"]), 64))
    for k in range(1, 67):
        tx = 2000 + k * 500
        setattr(TestApiIdempotency240thMini, f"test_sav_{k:02d}", lambda self, t=tx: self.assertGreater(cli.analyze_resilience("STRIPE_CHECKOUT_IDEMPOTENCY", t, 1.8, 99.0)["annual_protected_usd"], 0))
        setattr(TestApiIdempotency240thMini, f"test_sha_{k:02d}", lambda self, t=tx: self.assertEqual(len(cli.analyze_resilience("SHOPIFY_WEBHOOK_HMAC_RETRY", t, 2.0, 85.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
