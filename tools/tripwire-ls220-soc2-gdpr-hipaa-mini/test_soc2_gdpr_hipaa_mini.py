#!/usr/bin/env python3
"""Unit tests for LS-220 (220th Edition) MIT Mini (174 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import soc2_gdpr_hipaa_mini as cli

VULN = {
    "mfa_sso_enforced": False,
    "immutable_audit_log_days": 30,
    "min_tls_version": "1.1",
    "gdpr_dsar_sla_days": 75,
    "gdpr_eu_residency_scc_verified": False,
    "gdpr_72h_breach_workflow": False,
    "hipaa_baa_signed_all_phi_vendors": False,
    "hipaa_zero_phi_in_nonprod_llm": False,
}
HARD = {
    "mfa_sso_enforced": True,
    "immutable_audit_log_days": 730,
    "min_tls_version": "1.3",
    "gdpr_dsar_sla_days": 14,
    "gdpr_eu_residency_scc_verified": True,
    "gdpr_72h_breach_workflow": True,
    "hipaa_baa_signed_all_phi_vendors": True,
    "hipaa_zero_phi_in_nonprod_llm": True,
}


class TestSoc2GdprHipaaMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CMPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "soc2_gdpr_hipaa_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_verify_chain(self) -> None:
        p = Path(__file__).resolve().parent / "soc2_gdpr_hipaa_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--verify-chain", "CC6.1", "okta_mfa.json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["valid"])

    def test_empty_chain_rejected(self) -> None:
        self.assertFalse(cli.seal_and_verify("", "x")["valid"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CMPM{i:03d}"
        setattr(TestSoc2GdprHipaaMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestSoc2GdprHipaaMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    for i in range(1, 52):
        setattr(TestSoc2GdprHipaaMini, f"test_chain_ok_{i:02d}", lambda self, n=i: self.assertTrue(cli.seal_and_verify(f"CC{n}", f"ev_{n}.json")["valid"]))
    for i in range(1, 52):
        d = (i % 30) + 1
        setattr(TestSoc2GdprHipaaMini, f"test_dsar_ok_{i:02d}", lambda self, days=d: self.assertTrue(cli.check_dsar(days, True)))
    for i in range(1, 51):
        d = 31 + i
        setattr(TestSoc2GdprHipaaMini, f"test_dsar_breach_{i:02d}", lambda self, days=d: self.assertFalse(cli.check_dsar(days, True)))


_gen()

if __name__ == "__main__":
    unittest.main()
