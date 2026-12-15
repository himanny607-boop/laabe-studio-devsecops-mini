#!/usr/bin/env python3
"""Unit tests for tripwire-ls311-security-rfp-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import security_rfp_mini as cli

VULN = {'trust_center_clickwrap_nda': False, 'caiq_sig_vault_maintained': False, 'soc2_report_fresh_12m': False, 'pentest_exec_summary_12m': False, 'zero_hallucination_citation_on': False, 'presigned_dpa_sccs_ready': False, 'ai_zdr_addendum_ready': False, 'max_questionnaire_sla_hours': 202.0}
HARD = {'trust_center_clickwrap_nda': True, 'caiq_sig_vault_maintained': True, 'soc2_report_fresh_12m': True, 'pentest_exec_summary_12m': True, 'zero_hallucination_citation_on': True, 'presigned_dpa_sccs_ready': True, 'ai_zdr_addendum_ready': True, 'max_questionnaire_sla_hours': 24.0}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SRFPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'security_rfp_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'security_rfp_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-rfp-velocity', 'TRUST_CENTER_SELF_SERVE_NDA', '2400.0', '21.0', '85.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SRFPM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('TRUST_CENTER_SELF_SERVE_NDA', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
