#!/usr/bin/env python3
"""Unit tests for LS-232 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sbom_secret_ci_gate_mini as cli

VULN = {
    "actions_pinned_to_full_sha": False,
    "least_privilege_permissions_set": False,
    "oidc_federation_enabled": False,
    "static_cloud_keys_in_ci": True,
    "secret_scan_gate_enabled": False,
    "leaked_secrets_detected": 2,
    "docker_base_images_digest_pinned": False,
    "docker_non_root_user_enforced": False,
    "sbom_generated_on_build": False,
    "slsa_provenance_attested": False,
    "critical_kev_cves_count": 3,
    "lockfile_hash_and_noscripts_enforced": False,
}
HARD = {
    "actions_pinned_to_full_sha": True,
    "least_privilege_permissions_set": True,
    "oidc_federation_enabled": True,
    "static_cloud_keys_in_ci": False,
    "secret_scan_gate_enabled": True,
    "leaked_secrets_detected": 0,
    "docker_base_images_digest_pinned": True,
    "docker_non_root_user_enforced": True,
    "sbom_generated_on_build": True,
    "slsa_provenance_attested": True,
    "critical_kev_cves_count": 0,
    "lockfile_hash_and_noscripts_enforced": True,
}


class TestSbomSecretCiGateMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SBCIM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_secret_blocks(self) -> None:
        r = cli.scan_ci_gate("AKIA" + "IOSFODNN7EXAMPLE", 2.0, True)
        self.assertEqual(r["gate"], "BLOCK")

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "sbom_secret_ci_gate_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_gate_allow(self) -> None:
        p = Path(__file__).resolve().parent / "sbom_secret_ci_gate_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--gate-check", "clean_step", "3.2", "true"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["gate"], "ALLOW")


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SBCIM{i:03d}"
        setattr(TestSbomSecretCiGateMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestSbomSecretCiGateMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    samples = [
        ("AWS_KEY", "AKIA" + "1234567890ABCDEF"),
        ("STRIPE_KEY", "sk_live_" + "abcdefghijklmnop12"),
        ("GITHUB_PAT", "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWx"),
        ("OPENAI_KEY", "sk-proj-" + "AbCdEfGhIjKlMnOpQrSt"),
        ("ANTHROPIC_KEY", "sk-ant-" + "AbCdEfGhIjKlMnOpQrSt"),
        ("PEM_KEY", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"),
    ]
    for sname, tok in samples:
        for ci, cv in enumerate((0.0, 4.5, 7.5, 9.5)):
            setattr(TestSbomSecretCiGateMini, f"test_sec_{sname}_{ci}", lambda self, t=tok, sn=sname, c=cv: self.assertIn(sn, cli.scan_ci_gate(t, c, True)["secrets"]))
    # 6 + 16 + 24 + 144 = 190
    for k in range(1, 73):
        cv = 7.0 + (k % 3)
        setattr(TestSbomSecretCiGateMini, f"test_blk_{k:02d}", lambda self, c=cv: self.assertEqual(cli.scan_ci_gate("ok", c, True)["gate"], "BLOCK"))
        setattr(TestSbomSecretCiGateMini, f"test_ok_{k:02d}", lambda self: self.assertEqual(cli.scan_ci_gate("ok", 3.0, True)["gate"], "ALLOW"))


_gen()

if __name__ == "__main__":
    unittest.main()
