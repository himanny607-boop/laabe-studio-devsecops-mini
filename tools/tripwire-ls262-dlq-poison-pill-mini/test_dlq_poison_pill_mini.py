#!/usr/bin/env python3
"""Unit tests for tripwire-ls262-dlq-poison-pill-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import dlq_poison_pill_mini as cli

VULN = {'poison_pill_immediate_dlq': False, 'max_retry_attempts_bound': 50, 'idempotent_consumer_dedup_enabled': False, 'partial_batch_item_failures_enabled': False, 'visibility_to_p99_ratio_min': 2.1, 'dlq_retention_days_min': 3, 'exponential_backoff_jitter_enabled': False, 'dlq_depth_alert_sec_max': 271.0}
HARD = {'poison_pill_immediate_dlq': True, 'max_retry_attempts_bound': 4, 'idempotent_consumer_dedup_enabled': True, 'partial_batch_item_failures_enabled': True, 'visibility_to_p99_ratio_min': 7.2, 'dlq_retention_days_min': 16, 'exponential_backoff_jitter_enabled': True, 'dlq_depth_alert_sec_max': 27.0}


class TestLS262Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DLQGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "dlq_poison_pill_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "dlq_poison_pill_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-dlq", "KAFKA_DLQ_POISON_PILL", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DLQGM{i:03d}"
        setattr(TestLS262Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS262Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS262Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS262Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("KAFKA_DLQ_POISON_PILL", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
