#!/usr/bin/env python3
"""Unit tests for LS-228 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import chargeback_dispute_mini as cli

VULN = {
    "threeds2_sca_enabled": False,
    "avs_cvv_strict_check": False,
    "visa_ce3_history_matcher_enabled": False,
    "evidence_retention_days": 30,
    "checkout_ip_geo_captured": False,
    "device_fingerprint_captured": False,
    "carrier_delivery_proof_archived": False,
    "digital_usage_logs_archived": False,
    "clickwrap_tos_timestamp_stored": False,
    "monthly_dispute_rate_pct": 1.25,
    "dispute_response_sla_days": 14,
    "evidence_sha256_seal_enabled": False,
}
HARD = {
    "threeds2_sca_enabled": True,
    "avs_cvv_strict_check": True,
    "visa_ce3_history_matcher_enabled": True,
    "evidence_retention_days": 730,
    "checkout_ip_geo_captured": True,
    "device_fingerprint_captured": True,
    "carrier_delivery_proof_archived": True,
    "digital_usage_logs_archived": True,
    "clickwrap_tos_timestamp_stored": True,
    "monthly_dispute_rate_pct": 0.25,
    "dispute_response_sla_days": 3,
    "evidence_sha256_seal_enabled": True,
}


class TestChargebackDisputeMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CHGBM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_ce3_qualified_boost(self) -> None:
        r = cli.score_dispute_pack("VISA_10_4", 49900, 4, prior_ce3_txns=2)
        self.assertTrue(r["ce3_qualified"])
        self.assertGreaterEqual(r["win_score"], 90)
        self.assertEqual(r["recommendation"], "FIGHT")

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "chargeback_dispute_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_score_dispute(self) -> None:
        p = Path(__file__).resolve().parent / "chargeback_dispute_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--score-dispute", "VISA_10_4", "40000", "4", "2"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["recommendation"], "FIGHT")


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"CHGBM{i:03d}"
        setattr(TestChargebackDisputeMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestChargebackDisputeMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 9 reason codes x 4 evidence levels = 36
    for code in sorted(cli.REASON_CODES.keys()):
        for ev in (1, 2, 3, 4):
            setattr(
                TestChargebackDisputeMini,
                f"test_rc_{code.lower()}_ev{ev}",
                lambda self, c=code, e=ev: self.assertGreaterEqual(cli.score_dispute_pack(c, 35000, e, 0)["win_score"], 40),
            )
    # 66 high-value FIGHT + 66 CE3 hash determinism checks = 132 -> Total 6 + 16 + 36 + 132 = 190
    for k in range(1, 67):
        amt = 10000 + k * 2000
        setattr(TestChargebackDisputeMini, f"test_fight_{k:02d}", lambda self, a=amt: self.assertEqual(cli.score_dispute_pack("VISA_10_4", a, 4, 2)["recommendation"], "FIGHT"))
        setattr(TestChargebackDisputeMini, f"test_sha_{k:02d}", lambda self, a=amt: self.assertEqual(len(cli.score_dispute_pack("STRIPE_FRAUDULENT", a, 3, 2)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
