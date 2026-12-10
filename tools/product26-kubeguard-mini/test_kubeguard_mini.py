"""Automated unit tests for KubeGuard Mini (26 unit tests)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import kubeguard_mini as km

CLEAN_POD = """\
apiVersion: v1
kind: Pod
metadata:
  name: clean-pod
  namespace: prod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
  containers:
    - name: app
      image: ghcr.io/acme/app:1.2.3
      securityContext:
        privileged: false
      resources:
        requests:
          cpu: "100m"
          memory: "128Mi"
        limits:
          cpu: "200m"
          memory: "256Mi"
"""


class TestKubeGuardMini(unittest.TestCase):
    def test_01_parse_multi_document_yaml(self) -> None:
        text = "\n".join(
            [
                "apiVersion: v1",
                "kind: Pod",
                "metadata:",
                "  name: a",
                "---",
                "apiVersion: v1",
                "kind: Pod",
                "metadata:",
                "  name: b",
            ]
        )
        docs = km.parse_multi_yaml(text)
        self.assertEqual(len(docs), 2)

    def test_02_clean_pod_passes_with_score_100(self) -> None:
        rep = km.scan_yaml_text(CLEAN_POD, "clean.yaml")
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_findings"], 0)

    def test_03_detect_privileged_container(self) -> None:
        y = CLEAN_POD.replace("privileged: false", "privileged: true")
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM001", ids)

    def test_04_detect_host_network(self) -> None:
        y = CLEAN_POD.replace("  securityContext:", "  hostNetwork: true\n  securityContext:", 1)
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM002", ids)

    def test_05_detect_host_pid(self) -> None:
        y = CLEAN_POD.replace("  securityContext:", "  hostPID: true\n  securityContext:", 1)
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM002", ids)

    def test_06_detect_host_ipc(self) -> None:
        y = CLEAN_POD.replace("  securityContext:", "  hostIPC: true\n  securityContext:", 1)
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM002", ids)

    def test_07_detect_hostpath_volume(self) -> None:
        extra = "\n".join(["  volumes:", "    - name: v", "      hostPath:", "        path: /etc", ""])
        y = CLEAN_POD + extra
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM003", ids)

    def test_08_detect_run_as_user_zero(self) -> None:
        y = CLEAN_POD.replace("runAsUser: 10001", "runAsUser: 0")
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM004", ids)

    def test_09_detect_missing_run_as_non_root(self) -> None:
        y = CLEAN_POD.replace("runAsNonRoot: true", "fsGroup: 10001")
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM004", ids)

    def test_10_detect_latest_image(self) -> None:
        y = CLEAN_POD.replace("ghcr.io/acme/app:1.2.3", "nginx:latest")
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM005", ids)

    def test_11_detect_untagged_image(self) -> None:
        y = CLEAN_POD.replace("ghcr.io/acme/app:1.2.3", "nginx")
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM005", ids)

    def test_12_digest_pinned_image_is_allowed(self) -> None:
        y = CLEAN_POD.replace("ghcr.io/acme/app:1.2.3", "ghcr.io/acme/app@sha256:deadbeef")
        rep = km.scan_yaml_text(y)
        self.assertNotIn("KGM005", {f["rule_id"] for f in rep["findings"]})

    def test_13_detect_missing_resources(self) -> None:
        y = CLEAN_POD.split("      resources:")[0]
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM006", ids)

    def test_14_detect_rbac_wildcard_verbs(self) -> None:
        y = "\n".join(
            [
                "apiVersion: rbac.authorization.k8s.io/v1",
                "kind: ClusterRole",
                "metadata:",
                "  name: r",
                "rules:",
                '  - apiGroups: [""]',
                '    resources: ["pods"]',
                '    verbs: ["*"]',
            ]
        )
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM007", ids)

    def test_15_detect_rbac_wildcard_resources(self) -> None:
        y = "\n".join(
            [
                "apiVersion: rbac.authorization.k8s.io/v1",
                "kind: Role",
                "metadata:",
                "  name: r",
                "rules:",
                '  - apiGroups: [""]',
                '    resources: ["*"]',
                '    verbs: ["get"]',
            ]
        )
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM007", ids)

    def test_16_detect_cluster_admin_binding(self) -> None:
        y = "\n".join(
            [
                "apiVersion: rbac.authorization.k8s.io/v1",
                "kind: ClusterRoleBinding",
                "metadata:",
                "  name: b",
                "roleRef:",
                "  kind: ClusterRole",
                "  name: cluster-admin",
            ]
        )
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM008", ids)

    def test_17_bundled_sample_k8s_triggers_all_eight_rules(self) -> None:
        rep = km.scan_paths([str(ROOT / "sample_k8s.yaml")])
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(ids, {"KGM001", "KGM002", "KGM003", "KGM004", "KGM005", "KGM006", "KGM007", "KGM008"})
        self.assertEqual(rep["documents_parsed"], 3)

    def test_18_cronjob_workload_supported(self) -> None:
        y = """\
apiVersion: batch/v1
kind: CronJob
metadata:
  name: job1
  namespace: ops
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: c
              image: busybox:latest
              securityContext:
                privileged: true
"""
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM001", ids)
        self.assertIn("KGM005", ids)

    def test_19_init_containers_audited(self) -> None:
        extra = "\n".join(["  initContainers:", "    - name: init", "      image: busybox:latest", ""])
        y = CLEAN_POD + extra
        ids = {f["rule_id"] for f in km.scan_yaml_text(y)["findings"]}
        self.assertIn("KGM005", ids)

    def test_20_tab_indentation_raises_value_error(self) -> None:
        bad = "\n".join(["apiVersion: v1", "kind: Pod", "metadata:", "\tname: bad"])
        with self.assertRaises(ValueError):
            km.parse_multi_yaml(bad)

    def test_21_render_json_format(self) -> None:
        rep = km.scan_paths([str(ROOT / "sample_k8s.yaml")])
        parsed = json.loads(km.render_output(rep, "json"))
        self.assertEqual(parsed["tool"], "KubeGuard Mini")
        self.assertGreater(parsed["total_findings"], 0)

    def test_22_render_markdown_format(self) -> None:
        rep = km.scan_paths([str(ROOT / "sample_k8s.yaml")])
        md = km.render_output(rep, "markdown")
        self.assertIn("# KubeGuard Mini Audit — FAIL", md)
        self.assertIn("KGM001", md)

    def test_23_render_text_format_includes_upgrade_hint(self) -> None:
        rep = km.scan_yaml_text(CLEAN_POD)
        txt = km.render_output(rep, "text")
        self.assertIn("PASS", txt)
        self.assertIn("https://laabe-studio.pages.dev/", txt)

    def test_24_cli_strict_exit_code_1_on_sample(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main([str(ROOT / "sample_k8s.yaml"), "--strict"])
        self.assertEqual(rc, 1)

    def test_25_cli_out_file_and_clean_exit_code_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_f = Path(tmp) / "clean.yaml"
            out_f = Path(tmp) / "report.json"
            clean_f.write_text(CLEAN_POD, encoding="utf-8")
            rc = km.main([str(clean_f), "--strict", "--format", "json", "--out", str(out_f)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_f.exists())
            data = json.loads(out_f.read_text(encoding="utf-8"))
            self.assertTrue(data["passed"])

    def test_26_cli_missing_file_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = km.main(["nonexistent_k8s_manifest.yaml"])
        self.assertEqual(rc, 2)
        self.assertIn("kubeguard_mini error", err.getvalue())


if __name__ == "__main__":
    unittest.main()
