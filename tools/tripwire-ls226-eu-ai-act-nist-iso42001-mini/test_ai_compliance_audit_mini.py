#!/usr/bin/env python3
"""Unit tests for LS-226 MIT Mini (186 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import ai_compliance_audit_mini as cli

VULN = {
    "prohibited_practices_present": True,
    "ai_inventory_classified": False,
    "training_data_pii_scrubbed": False,
    "dataset_bias_audit_completed": False,
    "annex_iv_model_card_complete": False,
    "immutable_ai_logging_enabled": False,
    "log_retention_days": 7,
    "human_oversight_killswitch_verified": False,
    "adversarial_redteam_passed": False,
    "synthetic_watermark_disclosure_enabled": False,
    "copyright_tdm_optout_enforced": False,
    "incident_reporting_sla_days": 60,
    "sha256_lineage_pinned": False,
}
HARD = {
    "prohibited_practices_present": False,
    "ai_inventory_classified": True,
    "training_data_pii_scrubbed": True,
    "dataset_bias_audit_completed": True,
    "annex_iv_model_card_complete": True,
    "immutable_ai_logging_enabled": True,
    "log_retention_days": 365,
    "human_oversight_killswitch_verified": True,
    "adversarial_redteam_passed": True,
    "synthetic_watermark_disclosure_enabled": True,
    "copyright_tdm_optout_enforced": True,
    "incident_reporting_sla_days": 10,
    "sha256_lineage_pinned": True,
}


class TestAiComplianceAuditMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AICMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_gpai_systemic_threshold(self) -> None:
        self.assertFalse(cli.classify_risk("general", "", 1e24)["gpai_systemic_risk"])
        self.assertTrue(cli.classify_risk("general", "", 1e25)["gpai_systemic_risk"])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "ai_compliance_audit_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_classify_and_lineage(self) -> None:
        p = Path(__file__).resolve().parent / "ai_compliance_audit_mini.py"
        r1 = subprocess.run([sys.executable, "-B", str(p), "--classify-risk", "employment_hr_screening", "1e22"], capture_output=True, text=True)
        self.assertEqual(json.loads(r1.stdout)["risk_tier"], "HIGH_RISK")
        r2 = subprocess.run([sys.executable, "-B", str(p), "--check-lineage", "a" * 64], capture_output=True, text=True)
        self.assertTrue(json.loads(r2.stdout)["valid_sha256"])


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"AICMM{i:03d}"
        setattr(TestAiComplianceAuditMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestAiComplianceAuditMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 8 prohibited + 8 high-risk = 16
    for pr in sorted(cli.PROHIBITED):
        setattr(TestAiComplianceAuditMini, f"test_prohib_{pr}", lambda self, p=pr: self.assertEqual(cli.classify_risk("other", p)["risk_tier"], "PROHIBITED"))
    for dm in sorted(cli.HIGH_RISK_DOMAINS):
        setattr(TestAiComplianceAuditMini, f"test_high_{dm}", lambda self, d=dm: self.assertEqual(cli.classify_risk(d)["risk_tier"], "HIGH_RISK"))
    # 74 valid sha256 + 74 invalid sha256 = 148 -> Total 6 + 16 + 16 + 148 = 186
    for k in range(1, 75):
        h_ok = f"{k:064x}"
        h_bad = f"bad-digest-{k}"
        setattr(TestAiComplianceAuditMini, f"test_sha_ok_{k:02d}", lambda self, h=h_ok: self.assertTrue(cli.verify_sha256_digest(h)["valid_sha256"]))
        setattr(TestAiComplianceAuditMini, f"test_sha_bad_{k:02d}", lambda self, h=h_bad: self.assertFalse(cli.verify_sha256_digest(h)["valid_sha256"]))


_gen()

if __name__ == "__main__":
    unittest.main()
