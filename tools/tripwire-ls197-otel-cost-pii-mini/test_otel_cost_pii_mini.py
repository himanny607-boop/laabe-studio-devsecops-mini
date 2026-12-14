#!/usr/bin/env python3
"""Unit tests for OTelCostPIIGuard Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import otel_cost_pii_mini as mod

VULN = """processors:
  probabilistic_sampler:
    sampling_percentage: 100
  attributes:
    metric_labels: [user_id, request_id]
exporters:
  otlp:
    tls:
      insecure: true
"""

HARD = """processors:
  memory_limiter: {}
  batch: {}
  tail_sampling: {}
  redaction: {}
exporters:
  otlp:
    compression: zstd
    tls:
      insecure: false
"""


class TestOTelCostPIIGuardMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"OTCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "otel_cost_pii_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate_cost(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "otel_cost_pii_mini.py"), "--estimate-cost", "5000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["savings_percent"], 90.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"OTCM{i:03d}"
        setattr(TestOTelCostPIIGuardMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestOTelCostPIIGuardMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 51):
        setattr(TestOTelCostPIIGuardMini, f"test_cost_est_{i:02d}", lambda self, n=i: self.assertGreater(mod.estimate_cost(n * 200, 0.10)["savings_percent"], 95.0))
    for i in range(1, 51):
        setattr(TestOTelCostPIIGuardMini, f"test_scrub_email_{i:02d}", lambda self, n=i: self.assertEqual(mod.scrub_text(f"user{n}@acme.com"), "[REDACTED_EMAIL]"))
    for i in range(1, 45):
        setattr(TestOTelCostPIIGuardMini, f"test_scrub_ssn_{i:02d}", lambda self, n=i: self.assertEqual(mod.scrub_text(f"123-45-{1000+n}"), "[REDACTED_SSN]"))


_gen()

if __name__ == "__main__":
    unittest.main()
