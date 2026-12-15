#!/usr/bin/env python3
"""Unit tests for product117-case-study-roi-cli-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_case_study_roi_mini as cli

VULN = {
    "quantified_before_after_delta": False,
    "max_cfo_payback_days": 240.0,
    "vertical_benchmark_segmented": False,
    "named_exec_quote_approved": False,
    "champion_1pager_forwardable": False,
    "video_90s_proof_clip_indexed": False,
    "soc2_security_trust_box_included": False,
    "implementation_timeline_proven": False,
}
HARD = {
    "quantified_before_after_delta": True,
    "max_cfo_payback_days": 60.0,
    "vertical_benchmark_segmented": True,
    "named_exec_quote_approved": True,
    "champion_1pager_forwardable": True,
    "video_90s_proof_clip_indexed": True,
    "soc2_security_trust_box_included": True,
    "implementation_timeline_proven": True,
}


class TestProduct117Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PROOFM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_proof_pipeline(90.0, 24.0, 28.0, 32000.0)
        self.assertGreater(r["incremental_annual_arr_usd"], 500000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_case_study_roi_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_case_study_roi_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-proof-pipeline", "90", "24", "28", "32000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["incremental_annual_arr_usd"], 500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PROOFM{i:03d}"
        setattr(TestProduct117Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct117Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        opps = 40 + k * 4
        setattr(TestProduct117Mini, f"test_arr_{k:02d}", lambda self, o=opps: self.assertGreater(cli.estimate_proof_pipeline(o, 24.0, 28.0, 24000.0)["incremental_annual_arr_usd"], 100000.0))
        setattr(TestProduct117Mini, f"test_sha_{k:02d}", lambda self, o=opps: self.assertEqual(len(cli.estimate_proof_pipeline(o, 24.0, 28.0, 24000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
