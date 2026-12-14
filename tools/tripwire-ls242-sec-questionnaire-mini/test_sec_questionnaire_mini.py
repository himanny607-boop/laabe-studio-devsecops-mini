#!/usr/bin/env python3
"""Unit tests for LS-242 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sec_questionnaire_mini as cli

VULN = {
    "sig_caiq_vsa_crosswalk_mapped": False,
    "evidence_age_days_max": 365,
    "sso_mfa_evidence_attached": False,
    "aes256_tls13_proof_linked": False,
    "pentest_age_days_max": 800,
    "ai_zero_training_attested": False,
    "soc2_nda_portal_ready": False,
    "questionnaire_packet_sha256_sealed": False,
}
HARD = {
    "sig_caiq_vsa_crosswalk_mapped": True,
    "evidence_age_days_max": 30,
    "sso_mfa_evidence_attached": True,
    "aes256_tls13_proof_linked": True,
    "pentest_age_days_max": 90,
    "ai_zero_training_attested": True,
    "soc2_nda_portal_ready": True,
    "questionnaire_packet_sha256_sealed": True,
}


class TestSecQuestionnaireMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SECQM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_velocity_savings(self) -> None:
        r = cli.analyze_velocity("FORTUNE500_SIG_CORE", 10, 12.0, 145.0)
        self.assertGreater(r["annual_labor_saved_usd"], 150000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "sec_questionnaire_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "sec_questionnaire_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-velocity", "CLOUD_CSA_CAIQ_V4", "12", "10", "140"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_labor_saved_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SECQM{i:03d}"
        setattr(TestSecQuestionnaireMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestSecQuestionnaireMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, cnt in enumerate((2, 6, 12, 20)):
            setattr(TestSecQuestionnaireMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, c=cnt: self.assertEqual(len(cli.analyze_velocity(p, c, 10.0, 140.0)["sha256"]), 64))
    for k in range(1, 67):
        cnt = 2 + k
        setattr(TestSecQuestionnaireMini, f"test_sav_{k:02d}", lambda self, c=cnt: self.assertGreater(cli.analyze_velocity("FORTUNE500_SIG_CORE", c, 12.0, 145.0)["annual_labor_saved_usd"], 0))
        setattr(TestSecQuestionnaireMini, f"test_sha_{k:02d}", lambda self, c=cnt: self.assertEqual(len(cli.analyze_velocity("CLOUD_CSA_CAIQ_V4", c, 10.0, 140.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
