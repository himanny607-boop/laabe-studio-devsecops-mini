#!/usr/bin/env python3
"""Unit tests for LS-222 MIT Mini (184 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import us_tax_eu_vat_mini as cli

VULN = {
    "us_nexus_rolling_tracker_enabled": False,
    "nexus_alert_pct": 95,
    "marketplace_facilitator_tax_split": False,
    "eu_oss_threshold_monitor_enabled": False,
    "eu_location_evidence_count": 1,
    "eu_vat_retention_years": 3,
    "vies_b2b_validation_enabled": False,
    "integer_cent_math_enforced": False,
    "reconcile_variance_cents_max": 100,
}
HARD = {
    "us_nexus_rolling_tracker_enabled": True,
    "nexus_alert_pct": 80,
    "marketplace_facilitator_tax_split": True,
    "eu_oss_threshold_monitor_enabled": True,
    "eu_location_evidence_count": 2,
    "eu_vat_retention_years": 10,
    "vies_b2b_validation_enabled": True,
    "integer_cent_math_enforced": True,
    "reconcile_variance_cents_max": 1,
}


class TestUsTaxEuVatMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"TAXNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_ny_dual_threshold(self) -> None:
        self.assertFalse(cli.check_us_nexus("NY", 600000, 50)["nexus"])
        self.assertTrue(cli.check_us_nexus("NY", 600000, 120)["nexus"])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "us_tax_eu_vat_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_nexus_and_vat(self) -> None:
        p = Path(__file__).resolve().parent / "us_tax_eu_vat_mini.py"
        r1 = subprocess.run([sys.executable, "-B", str(p), "--check-nexus", "CA", "550000", "200"], capture_output=True, text=True)
        self.assertTrue(json.loads(r1.stdout)["nexus"])
        r2 = subprocess.run([sys.executable, "-B", str(p), "--calc-vat", "FI", "10000"], capture_output=True, text=True)
        self.assertEqual(json.loads(r2.stdout)["vat_cents"], 2550)


def _gen() -> None:
    # 16 pos/neg rule checks
    for i in range(1, 9):
        rid = f"TAXNM{i:03d}"
        setattr(TestUsTaxEuVatMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestUsTaxEuVatMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 24 US state nexus checks x 2 (above + below) = 48
    for st, (rev, tx) in sorted(cli.US_THRESHOLDS.items()):
        if rev == 0:
            setattr(TestUsTaxEuVatMini, f"test_us_notax_{st}", lambda self, s=st: self.assertEqual(cli.check_us_nexus(s, 999999, 500)["status"], "NO_STATE_SALES_TAX"))
            setattr(TestUsTaxEuVatMini, f"test_us_notax_safe_{st}", lambda self, s=st: self.assertFalse(cli.check_us_nexus(s, 50000, 10)["nexus"]))
        else:
            setattr(TestUsTaxEuVatMini, f"test_us_hit_{st}", lambda self, s=st, r=rev, t=tx: self.assertTrue(cli.check_us_nexus(s, r + 1000, (t or 100) + 10)["nexus"]))
            setattr(TestUsTaxEuVatMini, f"test_us_safe_{st}", lambda self, s=st, r=rev: self.assertFalse(cli.check_us_nexus(s, r // 2, 10)["nexus"]))
    # 27 EU B2C + 27 EU B2B Reverse Charge + 60 integer-cent multi-amount cases = 114 -> Total 6+16+48+114 = 184
    for cc, rate in sorted(cli.EU_RATES.items()):
        setattr(TestUsTaxEuVatMini, f"test_eu_b2c_{cc}", lambda self, c=cc, rt=rate: self.assertEqual(cli.calc_eu_vat_cents(c, 10000)["vat_cents"], int(round(10000 * rt / 100.0))))
        setattr(TestUsTaxEuVatMini, f"test_eu_b2b_{cc}", lambda self, c=cc: self.assertEqual(cli.calc_eu_vat_cents(c, 10000, f"{c}123456789")["vat_cents"], 0))
    for k in range(1, 61):
        amt = k * 2900
        setattr(TestUsTaxEuVatMini, f"test_de_cents_{k:02d}", lambda self, a=amt: self.assertEqual(cli.calc_eu_vat_cents("DE", a)["gross_cents"], a + int(round(a * 19.0 / 100.0))))


_gen()

if __name__ == "__main__":
    unittest.main()
