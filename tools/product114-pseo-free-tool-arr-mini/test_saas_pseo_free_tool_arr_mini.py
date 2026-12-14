#!/usr/bin/env python3
"""Unit tests for product114-pseo-free-tool-arr-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_pseo_free_tool_arr_mini as cli

VULN = {
    "unique_data_ratio_pct": 18.0,
    "self_referencing_canonical_on": False,
    "xml_sitemap_sharded_50k": False,
    "lcp_seconds": 4.9,
    "free_tool_above_fold_interactive": False,
    "zero_signup_instant_preview": False,
    "work_email_full_export_gate": False,
    "jsonld_software_faq_schema_on": False,
}
HARD = {
    "unique_data_ratio_pct": 72.0,
    "self_referencing_canonical_on": True,
    "xml_sitemap_sharded_50k": True,
    "lcp_seconds": 1.3,
    "free_tool_above_fold_interactive": True,
    "zero_signup_instant_preview": True,
    "work_email_full_export_gate": True,
    "jsonld_software_faq_schema_on": True,
}


class TestProduct114Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PSEOM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_pseo_arr(24000.0, 4.1, 19.0, 12000.0)
        self.assertGreater(r["projected_new_arr_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_pseo_free_tool_arr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_pseo_free_tool_arr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-pseo-arr", "24000", "4.1", "19", "12000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["projected_new_arr_usd"], 50000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PSEOM{i:03d}"
        setattr(TestProduct114Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct114Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        visits = 8000 + k * 600
        setattr(TestProduct114Mini, f"test_arr_{k:02d}", lambda self, v=visits: self.assertGreater(cli.estimate_pseo_arr(v, 3.8, 18.0, 11000.0)["projected_new_arr_usd"], 10000.0))
        setattr(TestProduct114Mini, f"test_sha_{k:02d}", lambda self, v=visits: self.assertEqual(len(cli.estimate_pseo_arr(v, 3.8, 18.0, 11000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
