#!/usr/bin/env python3
"""Unit tests for Product92 MIT Mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import realtor_airbnb_roi_mini as cli

VULN = {
    "fair_housing_copy_verified": False,
    "prohibited_fair_housing_terms_found": True,
    "str_zoning_permit_verified": False,
    "hoa_str_allowed_or_no_hoa": False,
    "commercial_str_insurance_active": False,
    "liability_coverage_usd": 300000,
    "projected_dscr": 0.90,
    "projected_coc_pct": 2.0,
    "projected_cap_rate_pct": 3.0,
    "capex_maintenance_reserve_pct": 2.0,
    "underwritten_occupancy_pct": 85.0,
    "written_agency_disclosures_signed": False,
    "life_safety_and_smartlock_verified": False,
}
HARD = {
    "fair_housing_copy_verified": True,
    "prohibited_fair_housing_terms_found": False,
    "str_zoning_permit_verified": True,
    "hoa_str_allowed_or_no_hoa": True,
    "commercial_str_insurance_active": True,
    "liability_coverage_usd": 2000000,
    "projected_dscr": 1.48,
    "projected_coc_pct": 14.2,
    "projected_cap_rate_pct": 9.1,
    "capex_maintenance_reserve_pct": 10.0,
    "underwritten_occupancy_pct": 62.0,
    "written_agency_disclosures_signed": True,
    "life_safety_and_smartlock_verified": True,
}


class TestRealtorAirbnbRoiMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"REARM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_strong_str_roi(self) -> None:
        r = cli.estimate_str_roi(485000, 20.0, 6.75, 355.0, 65.0)
        self.assertGreater(r["dscr"], 1.35)
        self.assertGreater(r["cash_on_cash_pct"], 8.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "realtor_airbnb_roi_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate_roi(self) -> None:
        p = Path(__file__).resolve().parent / "realtor_airbnb_roi_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-roi", "485000", "20", "6.75", "355", "65"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["gross_annual_usd"], 80000)


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"REARM{i:03d}"
        setattr(TestRealtorAirbnbRoiMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestRealtorAirbnbRoiMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 79 ADR sweeps + 79 occupancy sweeps = 158 -> Total 6 + 16 + 158 = 180
    for k in range(1, 80):
        adr = 150.0 + k * 5.0
        occ = 40.0 + (k % 35)
        setattr(TestRealtorAirbnbRoiMini, f"test_adr_{k:02d}", lambda self, a=adr: self.assertGreater(cli.estimate_str_roi(450000, 20.0, 6.5, a, 65.0)["gross_annual_usd"], 30000))
        setattr(TestRealtorAirbnbRoiMini, f"test_occ_{k:02d}", lambda self, o=occ: self.assertGreater(cli.estimate_str_roi(450000, 20.0, 6.5, 290.0, o)["gross_annual_usd"], 35000))


_gen()

if __name__ == "__main__":
    unittest.main()
