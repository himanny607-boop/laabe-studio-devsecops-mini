#!/usr/bin/env python3
"""Unit tests for tripwire-ls294-obs-cardinality-cost-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import obs_cardinality_cost_mini as cli

VULN = {'high_cardinality_tag_blocked': False, 'max_series_per_service': 2010.0, 'otel_tail_sampling_enabled': False, 'noise_log_drop_filter_on': False, 'max_hot_log_retention_days': 66.0, 'prod_debug_logs_blocked': False, 'ingest_spike_breaker_on': False, 'pre_ingest_pii_redacted': False}
HARD = {'high_cardinality_tag_blocked': True, 'max_series_per_service': 250.0, 'otel_tail_sampling_enabled': True, 'noise_log_drop_filter_on': True, 'max_hot_log_retention_days': 7.0, 'prod_debug_logs_blocked': True, 'ingest_spike_breaker_on': True, 'pre_ingest_pii_redacted': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"OBSKM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'obs_cardinality_cost_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'obs_cardinality_cost_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-obs-cost', 'DD_CUSTOM_METRIC_CARDINALITY_CAP', '450.0', '280.0', '1.85'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"OBSKM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('DD_CUSTOM_METRIC_CARDINALITY_CAP', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
