#!/usr/bin/env python3
"""Unit tests for LS-235 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import iam_drift_blast_mini as cli

VULN = {
    "wildcard_action_resource_present": True,
    "passrole_service_condition_enforced": False,
    "cross_account_external_id_enforced": False,
    "static_iam_access_keys_count": 3,
    "k8s_workload_cluster_admin_bound": True,
    "k8s_pss_restricted_enforced": False,
    "tf_remote_state_encrypted_locked": False,
    "tf_unreconciled_drift_resources": 5,
    "iam_audit_sha256_sealed": False,
}
HARD = {
    "wildcard_action_resource_present": False,
    "passrole_service_condition_enforced": True,
    "cross_account_external_id_enforced": True,
    "static_iam_access_keys_count": 0,
    "k8s_workload_cluster_admin_bound": False,
    "k8s_pss_restricted_enforced": True,
    "tf_remote_state_encrypted_locked": True,
    "tf_unreconciled_drift_resources": 0,
    "iam_audit_sha256_sealed": True,
}


class TestIamDriftBlastMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"IAMDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_wildcard_blocks(self) -> None:
        r = cli.analyze_blast("AWS_ADMIN_WILDCARD_ROLE", 30, 2)
        self.assertEqual(r["ci_gate"], "BLOCK")

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "iam_drift_blast_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "iam_drift_blast_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-blast", "AWS_IRSA_SCOPED_ROLE", "3", "0"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["ci_gate"], "ALLOW")


def _gen() -> None:
    for i in range(1, 9):
        rid = f"IAMDM{i:03d}"
        setattr(TestIamDriftBlastMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestIamDriftBlastMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for r_i, res in enumerate((2, 10, 30, 80)):
            setattr(TestIamDriftBlastMini, f"test_prof_{idx}_{r_i}", lambda self, p=pr, r=res: self.assertEqual(len(cli.analyze_blast(p, r, 1)["sha256"]), 64))
    for k in range(1, 67):
        rc = 4 + k
        setattr(TestIamDriftBlastMini, f"test_score_{k:02d}", lambda self, r=rc: self.assertGreater(cli.analyze_blast("K8S_CLUSTER_ADMIN_BIND", r, 1)["blast_radius_score"], 50))
        setattr(TestIamDriftBlastMini, f"test_sha_{k:02d}", lambda self, r=rc: self.assertEqual(len(cli.analyze_blast("TF_STATE_UNENCRYPTED_S3", r, 2)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
