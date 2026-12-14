#!/usr/bin/env python3
"""Unit tests for SBOM, VEX & Dependency Pinning Mini (168 PASS · LS-213 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import sbom_vex_pinning_mini as mod

VULN = {
    "sbom_format": "csv",
    "purl_and_sha256_complete": False,
    "floating_versions_found": True,
    "unscoped_internal_pkgs": True,
    "exploitable_cve_count": 2,
    "cisa_kev_count": 1,
    "install_scripts_enabled": True,
    "vex_missing_justification": True,
    "restricted_copyleft_found": True,
}

HARD = {
    "sbom_format": "cyclonedx-1.6",
    "purl_and_sha256_complete": True,
    "floating_versions_found": False,
    "unscoped_internal_pkgs": False,
    "exploitable_cve_count": 0,
    "cisa_kev_count": 0,
    "install_scripts_enabled": False,
    "vex_missing_justification": False,
    "restricted_copyleft_found": False,
}


class TestSbomVexPinningMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_sbom_policy(VULN)}, {f"SBM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_sbom_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "sbom_vex_pinning_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_pin_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "sbom_vex_pinning_mini.py"), "--check-pin", "2.14.3", "a" * 64], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["valid"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "sbom_vex_pinning_mini.py"), "--check-pin", "^2.14.0", "short"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    good_h = "f" * 64
    for i in range(1, 9):
        rid = f"SBM{i:03d}"
        setattr(TestSbomVexPinningMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_sbom_policy(VULN)}))
        setattr(TestSbomVexPinningMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_sbom_policy(HARD)}))
    for i in range(1, 51):
        ver = f"{1 + (i % 4)}.{i % 15}.{i % 30}"
        setattr(TestSbomVexPinningMini, f"test_pin_ok_{i:02d}", lambda self, v=ver: self.assertTrue(mod.is_pin_valid(v, good_h)))
    for i in range(1, 51):
        bad = ("^1.2.3", "~2.0.1", "latest", ">=3.0", "*")[i % 5]
        setattr(TestSbomVexPinningMini, f"test_pin_block_{i:02d}", lambda self, v=bad: self.assertFalse(mod.is_pin_valid(v, good_h)))
    justs = ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path", "inline_mitigations_already_exist")
    for i in range(1, 48):
        j = justs[i % len(justs)]
        setattr(TestSbomVexPinningMini, f"test_vex_ok_{i:02d}", lambda self, jj=j: self.assertTrue(mod.is_vex_suppressed("not_affected", jj)))


_gen()

if __name__ == "__main__":
    unittest.main()
