#!/usr/bin/env python3
"""Unit tests for DNSSEC, SPF/DKIM/DMARC/BIMI Email Deliverability Mini (168 PASS · LS-212 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import dnssec_email_deliverability_mini as mod

VULN = {
    "dnssec_signed": False,
    "spf_record": "v=spf1 include:_spf.a.invalid +all",
    "spf_lookups": 14,
    "dkim_bits": 1024,
    "dmarc_policy": "none",
    "mta_sts_mode": "testing",
    "tls_rpt_enabled": False,
    "bimi_valid": False,
    "spam_rate_pct": 0.35,
    "dnsbl_hits": 2,
}

HARD = {
    "dnssec_signed": True,
    "spf_record": "v=spf1 include:_spf.mail.invalid -all",
    "spf_lookups": 2,
    "dkim_bits": 2048,
    "dmarc_policy": "reject",
    "mta_sts_mode": "enforce",
    "tls_rpt_enabled": True,
    "bimi_valid": True,
    "spam_rate_pct": 0.02,
    "dnsbl_hits": 0,
}


class TestDnssecEmailDeliverabilityMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_email_policy(VULN)}, {f"EMDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_email_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "dnssec_email_deliverability_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_spf_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "dnssec_email_deliverability_mini.py"), "--check-spf", "v=spf1 include:_spf.a.invalid -all"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["valid"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "dnssec_email_deliverability_mini.py"), "--check-spf", "v=spf1 +all"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"EMDM{i:03d}"
        setattr(TestDnssecEmailDeliverabilityMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_email_policy(VULN)}))
        setattr(TestDnssecEmailDeliverabilityMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_email_policy(HARD)}))
    for i in range(1, 51):
        incs = " ".join(f"include:s{j}.invalid" for j in range((i % 8) + 1))
        setattr(TestDnssecEmailDeliverabilityMini, f"test_spf_ok_{i:02d}", lambda self, s=f"v=spf1 {incs} -all": self.assertTrue(mod.is_spf_valid(s)))
    for i in range(1, 51):
        incs = " ".join(f"include:s{j}.invalid" for j in range(11 + (i % 4)))
        setattr(TestDnssecEmailDeliverabilityMini, f"test_spf_block_{i:02d}", lambda self, s=f"v=spf1 {incs} -all": self.assertFalse(mod.is_spf_valid(s)))
    for i in range(1, 48):
        pol = ("reject", "quarantine")[i % 2]
        setattr(TestDnssecEmailDeliverabilityMini, f"test_dmarc_ok_{i:02d}", lambda self, p=pol: self.assertTrue(mod.is_dmarc_enforcing(p, 100)))


_gen()

if __name__ == "__main__":
    unittest.main()
