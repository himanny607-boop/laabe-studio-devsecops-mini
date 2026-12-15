#!/usr/bin/env python3
"""Unit tests for tripwire-ls309-platform-consolidation-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import platform_consolidation_mini as cli

VULN = {'focus_unified_billing_on': False, 'duplicate_observability_retired': False, 'central_ai_gateway_on': False, 'idle_seat_reclaim_30d_on': False, 'unified_cicd_oidc_on': False, 'min_commit_coverage_pct': 18.75, 'shadow_saas_blocked': False, 'k8s_cluster_consolidated': False}
HARD = {'focus_unified_billing_on': True, 'duplicate_observability_retired': True, 'central_ai_gateway_on': True, 'idle_seat_reclaim_30d_on': True, 'unified_cicd_oidc_on': True, 'min_commit_coverage_pct': 112.5, 'shadow_saas_blocked': True, 'k8s_cluster_consolidated': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PCMFM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'platform_consolidation_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'platform_consolidation_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-consolidation-roi', 'FOCUS_1_0_UNIFIED_BILLING_HUB', '1200.0', '34.0', '28.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PCMFM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('FOCUS_1_0_UNIFIED_BILLING_HUB', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
