#!/usr/bin/env python3
"""Unit tests for tripwire-ls278-db-kms-pii-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import db_kms_pii_mini as cli

VULN = {'aead_aes256_gcm_enforced': False, 'cmk_hsm_backed_enabled': False, 'kms_rotation_days': 730.0, 'zero_raw_pan_cvv_stored': False, 'db_tls_verify_full_on': False, 'envelope_dek_kek_split': False, 'zero_hardcoded_key_material': False, 'encrypted_snapshots_wal_on': False}
HARD = {'aead_aes256_gcm_enforced': True, 'cmk_hsm_backed_enabled': True, 'kms_rotation_days': 90.0, 'zero_raw_pan_cvv_stored': True, 'db_tls_verify_full_on': True, 'envelope_dek_kek_split': True, 'zero_hardcoded_key_material': True, 'encrypted_snapshots_wal_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"KMSPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'db_kms_pii_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'db_kms_pii_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-kms-pii', 'AWS_KMS_CMK_PG_ENVELOPE', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"KMSPM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('AWS_KMS_CMK_PG_ENVELOPE', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
