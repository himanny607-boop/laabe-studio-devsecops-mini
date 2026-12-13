#!/usr/bin/env python3
"""Unit tests for K8sHPAVPASpot Mini (>=120 tests)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k8s_hpa_vpa_spot_mini as m

POS: dict[str, list[str]] = {
    "K8FM001": ["  minReplicas: 1", "minReplicas: 1", "    minReplicas: 1"],
    "K8FM002": ["  maxUnavailable: 0", "  minAvailable: 100%", "  minAvailable: '100%'"],
    "K8FM003": ["  updateMode: Auto", "  updateMode: 'Recreate'", '  updateMode: "Auto"'],
    "K8FM004": ["    karpenter.sh/capacity-type: spot", "  capacity-type: spot", "    node.kubernetes.io/capacity-type: spot"],
    "K8FM005": ["  image: nginx:latest", "  imagePullPolicy: Always", "  image: ghcr.io/org/api:latest"],
    "K8FM006": ["  emptyDir: {}", "    emptyDir: { }", "emptyDir: {}"],
    "K8FM007": ["  hostNetwork: true", "hostNetwork: true", "    hostNetwork: true"],
    "K8FM008": ["  type: LoadBalancer", "type: LoadBalancer", "    type: LoadBalancer"],
}

NEG: dict[str, list[str]] = {
    "K8FM001": ["  minReplicas: 3", "  minReplicas: 2", "  maxReplicas: 10"],
    "K8FM002": ["  maxUnavailable: 1", "  minAvailable: 50%", "  minAvailable: 2"],
    "K8FM003": ["  updateMode: Off", "  updateMode: Initial", "  mode: advisor"],
    "K8FM004": ["    values: ['spot', 'on-demand']", "  capacity-type: on-demand", "  zone: us-east-1a"],
    "K8FM005": ["  image: ghcr.io/org/api:1.4.2", "  imagePullPolicy: IfNotPresent", "  image: alpine:3.20"],
    "K8FM006": ["  emptyDir:\n    sizeLimit: 512Mi", "  configMap: {}", "  secret: {}"],
    "K8FM007": ["  hostNetwork: false", "  dnsPolicy: ClusterFirst", "  restartPolicy: Always"],
    "K8FM008": ["  type: ClusterIP", "  type: NodePort", "  kind: Ingress"],
}


class TestK8sMiniRules(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(m.RULES), 8)
        self.assertEqual([r.rule_id for r in m.RULES], [f"K8FM{i:03d}" for i in range(1, 9)])


def _attach() -> None:
    for rid, samples in POS.items():
        for i, s in enumerate(samples, start=1):
            def mk_p(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertIn(r, [x["rule_id"] for x in m.scan_yaml(txt, "d.yaml")])
                return _t
            def mk_c(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_yaml("# " + txt, "d.yaml")])
                return _t
            def mk_line(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    hits = [x for x in m.scan_yaml("apiVersion: v1\n" + txt, "d.yaml") if x["rule_id"] == r]
                    self.assertEqual(hits[0]["line"], 2)
                return _t
            setattr(TestK8sMiniRules, f"test_{rid}_pos_{i}", mk_p())
            setattr(TestK8sMiniRules, f"test_{rid}_comment_{i}", mk_c())
            setattr(TestK8sMiniRules, f"test_{rid}_lineno_{i}", mk_line())

    for rid, samples in NEG.items():
        for i, s in enumerate(samples, start=1):
            def mk_n(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_yaml(txt, "clean.yaml")])
                return _t
            setattr(TestK8sMiniRules, f"test_{rid}_clean_{i}", mk_n())

    for idx, (rep, od, disc) in enumerate([(2, 0.5, 0.65), (4, 0.25, 0.65), (8, 0.25, 0.70), (12, 0.20, 0.65), (20, 0.30, 0.60), (6, 0.33, 0.65), (10, 0.20, 0.75), (16, 0.25, 0.55), (30, 0.25, 0.65), (50, 0.20, 0.70)], start=1):
        def mk_sp(r=rep, o=od, d=disc):
            def _t(self: unittest.TestCase) -> None:
                res = m.estimate_spot_mix(r, o, d)
                self.assertEqual(res["ondemand_baseline"] + res["spot_elastic"], r)
                self.assertTrue(res["spot_reclamation_safe"])
            return _t
        setattr(TestK8sMiniRules, f"test_spot_mix_{idx:02d}", mk_sp())

    for idx, bad in enumerate([(1, 0.25, 0.65), (0, 0.25, 0.65), (4, 0.05, 0.65), (4, 1.2, 0.65), (4, 0.25, 0.05), (4, 0.25, 0.95)], start=1):
        def mk_b(b=bad):
            def _t(self: unittest.TestCase) -> None:
                with self.assertRaises(ValueError):
                    m.estimate_spot_mix(*b)
            return _t
        setattr(TestK8sMiniRules, f"test_spot_invalid_{idx:02d}", mk_b())


_attach()


class TestCLI(unittest.TestCase):
    def test_list_rules_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--list-rules"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_spot_mix_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--spot-mix", "12"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["ondemand_baseline"], 3)

    def test_scan_file_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.yaml"
            p.write_text("minReplicas: 1\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([str(p), "--fail-on-findings"]), 1)

    def test_scan_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.yaml"
            p.write_text("minReplicas: 3\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([td, "--fail-on-findings"]), 0)

    def test_missing_returns_2(self) -> None:
        self.assertEqual(m.main(["/nonexistent_k8fm_xyz"]), 2)

    def test_help_no_args(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main([]), 0)
        self.assertIn("usage", buf.getvalue().lower())

    def test_score_math(self) -> None:
        self.assertEqual(m.compute_score([]), 100)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}]), 80)
        self.assertEqual(m.compute_score([{"severity": "HIGH"}]), 88)
        self.assertEqual(m.compute_score([{"severity": "MEDIUM"}]), 94)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}] * 9), 0)


if __name__ == "__main__":
    unittest.main()
