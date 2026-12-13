#!/usr/bin/env python3
"""Unit tests for K8sFinOpsEviction Mini (LS-173 MIT Companion — 132 PASS)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import k8s_finops_eviction_mini as mod

POS = {
    "KFGM001": "resources: {}",
    "KFGM002": "storageClassName: gp2",
    "KFGM003": "minReplicas: 1",
    "KFGM004": "stabilizationWindowSeconds: 0",
    "KFGM005": "updateMode: Auto",
    "KFGM006": "terminationGracePeriodSeconds: 10",
    "KFGM007": "minAvailable: 0",
    "KFGM008": "consolidationPolicy: Never",
}
NEG = {
    "KFGM001": "resources:\n  requests:\n    cpu: 500m",
    "KFGM002": "storageClassName: gp3",
    "KFGM003": "minReplicas: 3",
    "KFGM004": "stabilizationWindowSeconds: 300",
    "KFGM005": "updateMode: Off",
    "KFGM006": "terminationGracePeriodSeconds: 90",
    "KFGM007": "minAvailable: 50%",
    "KFGM008": "consolidationPolicy: WhenEmptyOrUnderutilized",
}


class TestK8sFinOpsMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"KFGM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["--list-rules", "--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.yaml"
            f.write_text("minReplicas: 1\nstorageClassName: gp2\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(mod.main(["--scan", str(f)]), 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)

    def test_rightsize_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            mod.rightsize_mini(0, 512, 2)

    def test_clean_manifest_passes(self) -> None:
        self.assertEqual(mod.scan_text("minReplicas: 3\nstorageClassName: gp3\nminAvailable: 50%\n"), [])


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestK8sFinOpsMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestK8sFinOpsMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 57):
    def _mk_rs(idx=_i):
        def _t(self):
            res = mod.rightsize_mini(200 + idx * 25, 512 + idx * 32, 1 + (idx % 12))
            self.assertGreaterEqual(res["cpu_request_m"], 200 + idx * 25)
            self.assertGreaterEqual(res["hpa_min_replicas"], 2)
        return _t
    setattr(TestK8sFinOpsMini, f"test_rightsize_case_{_i:02d}", _mk_rs())

for _j in range(1, 57):
    def _mk_combo(idx=_j):
        def _t(self):
            txt = f"# svc-{idx}\nresources: {{}}\nminAvailable: 0\n"
            self.assertEqual({f["rule_id"] for f in mod.scan_text(txt)}, {"KFGM001", "KFGM007"})
        return _t
    setattr(TestK8sFinOpsMini, f"test_combo_audit_case_{_j:02d}", _mk_combo())


if __name__ == "__main__":
    unittest.main()
