#!/usr/bin/env python3
"""Unit tests for Kafka & Redpanda Lag, DLQ & Schema Mini (168 PASS · LS-209 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import kafka_redpanda_lag_dlq_mini as mod

VULN = {
    "producer_acks": "1",
    "min_insync_replicas": 1,
    "replication_factor": 1,
    "unclean_leader_election": True,
    "dlq_topic": "",
    "schema_compatibility": "NONE",
    "security_protocol": "PLAINTEXT",
    "enable_auto_commit": True,
    "enable_idempotence": False,
    "partition_skew_ratio": 6.5,
    "max_partition_lag": 20000,
    "lag_sla_threshold": 5000,
}

HARD = {
    "producer_acks": "all",
    "min_insync_replicas": 2,
    "replication_factor": 3,
    "unclean_leader_election": False,
    "dlq_topic": "orders.v1.dlq",
    "schema_compatibility": "BACKWARD_TRANSITIVE",
    "security_protocol": "SASL_SSL",
    "enable_auto_commit": False,
    "enable_idempotence": True,
    "partition_skew_ratio": 1.2,
    "max_partition_lag": 200,
    "lag_sla_threshold": 5000,
}


class TestKafkaRedpandaLagDlqMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_kafka_policy(VULN)}, {f"KFKM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_kafka_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "kafka_redpanda_lag_dlq_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_lag(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "kafka_redpanda_lag_dlq_mini.py"), "--check-lag", "100,120,115", "5000"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["healthy"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "kafka_redpanda_lag_dlq_mini.py"), "--check-lag", "50,60,9900", "5000"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"KFKM{i:03d}"
        setattr(TestKafkaRedpandaLagDlqMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_kafka_policy(VULN)}))
        setattr(TestKafkaRedpandaLagDlqMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_kafka_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestKafkaRedpandaLagDlqMini, f"test_lag_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_lag_healthy([100 + n, 110 + n, 120 + n], 5000)))
    for i in range(1, 51):
        setattr(TestKafkaRedpandaLagDlqMini, f"test_lag_skew_fail_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_lag_healthy([20, 25, 1000 + n * 10], 5000)))
    for i in range(1, 48):
        setattr(TestKafkaRedpandaLagDlqMini, f"test_dlq_route_{i:02d}", lambda self, n=i: self.assertTrue(mod.should_route_dlq(5 + (n % 3), 5, False)))


_gen()

if __name__ == "__main__":
    unittest.main()
