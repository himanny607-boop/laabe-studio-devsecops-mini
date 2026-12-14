#!/usr/bin/env python3
"""Unit tests for LS-230 (230th Milestone) MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import pci_soc2_hipaa_evidence_mini as cli

VULN = {
    "pci_643_script_integrity_enforced": False,
    "pci_1161_tamper_monitor_enabled": False,
    "tamper_check_interval_days": 30,
    "mfa_all_cde_and_admin_enforced": False,
    "pan_tokenized_aes256": False,
    "raw_cvv_or_sad_stored": True,
    "dual_pr_approval_ci_gate_enforced": False,
    "hipaa_baa_100pct_vendors_signed": False,
    "immutable_worm_audit_logs": False,
    "audit_log_retention_years": 1,
    "evidence_sha256_chain_of_custody": False,
    "automated_evidence_freshness_sla": False,
}
HARD = {
    "pci_643_script_integrity_enforced": True,
    "pci_1161_tamper_monitor_enabled": True,
    "tamper_check_interval_days": 1,
    "mfa_all_cde_and_admin_enforced": True,
    "pan_tokenized_aes256": True,
    "raw_cvv_or_sad_stored": False,
    "dual_pr_approval_ci_gate_enforced": True,
    "hipaa_baa_100pct_vendors_signed": True,
    "immutable_worm_audit_logs": True,
    "audit_log_retention_years": 7,
    "evidence_sha256_chain_of_custody": True,
    "automated_evidence_freshness_sla": True,
}


class TestPciSoc2HipaaMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PSHCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_seal_fresh_and_stale(self) -> None:
        ok = cli.seal_evidence("CTRL_PAYMENT_PAGE_SRI_CSP", 5)
        self.assertTrue(ok["fresh"])
        self.assertEqual(len(ok["sha256"]), 64)
        bad = cli.seal_evidence("CTRL_PAYMENT_PAGE_SRI_CSP", 14)
        self.assertFalse(bad["fresh"])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "pci_soc2_hipaa_evidence_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_seal_evidence(self) -> None:
        p = Path(__file__).resolve().parent / "pci_soc2_hipaa_evidence_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--seal-evidence", "CTRL_MFA_PHISHING_RESISTANT", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["status"], "VALID_FRESH")


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"PSHCM{i:03d}"
        setattr(TestPciSoc2HipaaMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestPciSoc2HipaaMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 8 crosswalk controls x 21 age sweeps (fresh/stale) = 168 -> Total 6 + 16 + 168 = 190
    for cid, (_, _, _, sla) in sorted(cli.CROSSWALK.items()):
        for step in range(1, 22):
            age = step if step <= 10 else sla + step
            expect_fresh = age <= sla
            setattr(
                TestPciSoc2HipaaMini,
                f"test_cw_{cid.lower()}_{step:02d}",
                lambda self, c=cid, a=age, ef=expect_fresh: self.assertEqual(cli.seal_evidence(c, a)["fresh"], ef),
            )


_gen()

if __name__ == "__main__":
    unittest.main()
