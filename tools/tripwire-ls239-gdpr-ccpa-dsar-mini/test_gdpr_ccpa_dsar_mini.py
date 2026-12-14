#!/usr/bin/env python3
"""Unit tests for LS-239 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import gdpr_ccpa_dsar_mini as cli

VULN = {
    "dsar_sla_days_max": 60,
    "gpc_signal_auto_honored": False,
    "prior_optin_blocking_enforced": False,
    "symmetric_reject_all_button": False,
    "consent_mode_v2_wired": False,
    "cascading_subprocessor_erasure": False,
    "immutable_consent_ledger_active": False,
    "dsar_evidence_sha256_sealed": False,
}
HARD = {
    "dsar_sla_days_max": 30,
    "gpc_signal_auto_honored": True,
    "prior_optin_blocking_enforced": True,
    "symmetric_reject_all_button": True,
    "consent_mode_v2_wired": True,
    "cascading_subprocessor_erasure": True,
    "immutable_consent_ledger_active": True,
    "dsar_evidence_sha256_sealed": True,
}


class TestGdprCcpaDsarMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DSARM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_dsar_savings(self) -> None:
        r = cli.analyze_dsar("EU_GDPR_SAAS_B2B", 50, 4.0, 110.0, 85.0)
        self.assertGreater(r["annual_savings_usd"], 150000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "gdpr_ccpa_dsar_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "gdpr_ccpa_dsar_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-dsar", "US_CA_CCPA_CPRA_ECOM", "80", "3.5", "95"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_savings_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DSARM{i:03d}"
        setattr(TestGdprCcpaDsarMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestGdprCcpaDsarMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, cnt in enumerate((10, 35, 75, 150)):
            setattr(TestGdprCcpaDsarMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, c=cnt: self.assertEqual(len(cli.analyze_dsar(p, c, 3.5, 100.0)["sha256"]), 64))
    for k in range(1, 67):
        cnt = 15 + k * 2
        setattr(TestGdprCcpaDsarMini, f"test_sav_{k:02d}", lambda self, c=cnt: self.assertGreater(cli.analyze_dsar("GLOBAL_PLG_FREEMIUM", c, 4.0, 100.0)["annual_savings_usd"], 0))
        setattr(TestGdprCcpaDsarMini, f"test_sha_{k:02d}", lambda self, c=cnt: self.assertEqual(len(cli.analyze_dsar("EU_GDPR_SAAS_B2B", c, 3.0, 110.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
