#!/usr/bin/env python3
"""Unit tests for GhaOidcSlsa Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import gha_oidc_slsa_mini as mod

VULN = """on: pull_request_target
permissions: write-all
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}" && echo $AWS_SECRET_ACCESS_KEY
"""

HARD = """on: push
permissions: {}
concurrency:
  group: ci
jobs:
  release:
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332
        with:
          persist-credentials: false
      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c
"""


class TestGhaOidcSlsaMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"GHAM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "gha_oidc_slsa_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_pin(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "gha_oidc_slsa_mini.py"), "--check-pin", "actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["sha40_pinned"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"GHAM{i:03d}"
        setattr(TestGhaOidcSlsaMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestGhaOidcSlsaMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 51):
        sha = f"{i:040x}"
        setattr(TestGhaOidcSlsaMini, f"test_pin_ok_{i:02d}", lambda self, s=sha: self.assertTrue(mod.is_sha40_pinned(f"org/a@{s}")))
    for i in range(1, 51):
        setattr(TestGhaOidcSlsaMini, f"test_pin_tag_reject_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_sha40_pinned(f"org/a@v{n}")))
    for i in range(1, 45):
        setattr(TestGhaOidcSlsaMini, f"test_oidc_sub_{i:02d}", lambda self, n=i: self.assertTrue(mod.verify_oidc_sub(f"repo:org{n}/app{n}:environment:prod", f"org{n}", f"app{n}")))


_gen()

if __name__ == "__main__":
    unittest.main()
