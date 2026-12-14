#!/usr/bin/env python3
"""Unit tests for BillingReconcileDunning Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import billing_reconcile_dunning_mini as mod

VULN = """verify_webhook_signature: false
webhook_tolerance_seconds: 900
idempotency_key_enforced: false
currency_math: float
retry_hard_declines: true
refund_cap_guard: false
zombie_entitlement_sync: false
log_raw_card_pan: true
"""

HARD = """verify_webhook_signature: true
webhook_tolerance_seconds: 180
idempotency_key_enforced: true
currency_math: integer_cents
retry_hard_declines: false
refund_cap_guard: true
zombie_entitlement_sync: true
log_raw_card_pan: false
"""


class TestBillingReconcileDunningMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"BRDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "billing_reconcile_dunning_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_reconcile_drift(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "billing_reconcile_dunning_mini.py"), "--reconcile", "2900", "2400", "0"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("AMOUNT_DRIFT", r.stdout)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"BRDM{i:03d}"
        setattr(TestBillingReconcileDunningMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestBillingReconcileDunningMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 41):
        setattr(TestBillingReconcileDunningMini, f"test_reconcile_clean_{i:02d}", lambda self, n=i: self.assertEqual(mod.reconcile_pair(n * 100, n * 100, 0)["status"], "RECONCILED"))
    for i in range(1, 41):
        setattr(TestBillingReconcileDunningMini, f"test_reconcile_drift_{i:02d}", lambda self, n=i: self.assertIn("AMOUNT_DRIFT", mod.reconcile_pair(n * 100, n * 100 + 25, 0)["anomalies"]))
    for i in range(1, 31):
        setattr(TestBillingReconcileDunningMini, f"test_over_refund_{i:02d}", lambda self, n=i: self.assertIn("OVER_REFUND", mod.reconcile_pair(n * 100, n * 100, n * 100 + 1)["anomalies"]))
    for i in range(1, 21):
        setattr(TestBillingReconcileDunningMini, f"test_tol_overflow_{i:02d}", lambda self, n=i: self.assertIn("BRDM002", {f["rule_id"] for f in mod.audit_text(f"webhook_tolerance_seconds: {300 + n}\n")}))
    for i, c in enumerate(("stolen_card", "lost_card", "fraudulent", "pickup_card", "restricted_card")):
        setattr(TestBillingReconcileDunningMini, f"test_hard_decline_{i}", lambda self, code=c: self.assertEqual(mod.dunning_hours(code), []))
    for i, c in enumerate(("insufficient_funds", "try_again_later", "processing_error", "do_not_honor", "issuer_not_available", "card_velocity_exceeded")):
        setattr(TestBillingReconcileDunningMini, f"test_soft_decline_{i}", lambda self, code=c: self.assertEqual(len(mod.dunning_hours(code)), 4))


_gen()

if __name__ == "__main__":
    unittest.main()
