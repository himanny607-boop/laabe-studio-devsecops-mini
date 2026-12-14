#!/usr/bin/env python3
"""Unit tests for tripwire-ls244-observability-cardinality-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import observability_cardinality_mini as cli

VULN = {'unbounded_id_labels_blocked': False, 'otel_tail_sampling_enabled': False, 'custom_metric_quota_enforced': False, 'prod_debug_logs_dropped': False, 'hot_log_retention_days_max': 90, 'max_series_per_metric': 250000, 'telemetry_pii_redacted': False, 'observability_sha256_sealed': False}
HARD = {'unbounded_id_labels_blocked': True, 'otel_tail_sampling_enabled': True, 'custom_metric_quota_enforced': True, 'prod_debug_logs_dropped': True, 'hot_log_retention_days_max': 14, 'max_series_per_metric': 10000, 'telemetry_pii_redacted': True, 'observability_sha256_sealed': True}


class TestObservabilityCardinalityMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"OBSVM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_observability("DATADOG_APM_CUSTOM_METRICS", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "observability_cardinality_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "observability_cardinality_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-observability", *["DATADOG_APM_CUSTOM_METRICS", "250", "180", "1200"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"OBSVM{i:03d}"
        setattr(TestObservabilityCardinalityMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestObservabilityCardinalityMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestObservabilityCardinalityMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_observability(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestObservabilityCardinalityMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_observability("DATADOG_APM_CUSTOM_METRICS", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestObservabilityCardinalityMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_observability("DATADOG_APM_CUSTOM_METRICS", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
