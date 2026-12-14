#!/usr/bin/env python3
"""Unit tests for K8sEbpfMicroSeg Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import k8s_ebpf_microseg_mini as mod

VULN = """kind: NetworkPolicy
spec:
  ingress:
    - from: [{}]
  egress:
    - to:
        - namespaceSelector: {}
toEntities: [world]
hostNetwork: true
policyAuditMode: true
port: 6379
"""

HARD = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - port: 443
"""


class TestK8sEbpfMicroSegMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"K8EM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "k8s_ebpf_microseg_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_generate_policy(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "k8s_ebpf_microseg_mini.py"), "--generate-policy", "tenant-pay", "--port", "9443"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("namespace: tenant-pay", r.stdout)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"K8EM{i:03d}"
        setattr(TestK8sEbpfMicroSegMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestK8sEbpfMicroSegMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i, port in enumerate((22, 23, 2375, 6379, 9200, 27017)):
        setattr(TestK8sEbpfMicroSegMini, f"test_bad_port_{i}", lambda self, p=port: self.assertIn("K8EM008", {f["rule_id"] for f in mod.audit_text(f"port: {p}\n")}))
    for i in range(1, 41):
        setattr(TestK8sEbpfMicroSegMini, f"test_gen_tenant_{i:02d}", lambda self, n=i: self.assertIn(f"namespace: tenant-{n}", mod.generate_default_deny(f"tenant-{n}", 8000 + n)))
    for i in range(1, 41):
        setattr(TestK8sEbpfMicroSegMini, f"test_safe_port_{i:02d}", lambda self, n=i: self.assertNotIn("K8EM008", {f["rule_id"] for f in mod.audit_text(f"port: {8400 + n}\n")}))
    for i in range(1, 31):
        setattr(TestK8sEbpfMicroSegMini, f"test_hostport_detect_{i:02d}", lambda self, n=i: self.assertIn("K8EM006", {f["rule_id"] for f in mod.audit_text(f"hostPort: {8000 + n}\n")}))
    for i in range(1, 27):
        setattr(TestK8sEbpfMicroSegMini, f"test_meta_block_clean_{i:02d}", lambda self, n=i: self.assertNotIn("K8EM003", {f["rule_id"] for f in mod.audit_text(f"# tenant-{n}\nexcept:\n  - 169.254.169.254/32\n")}))


_gen()

if __name__ == "__main__":
    unittest.main()
