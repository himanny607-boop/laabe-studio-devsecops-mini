"""Comprehensive 48-test suite for eBPFRuntime Mini (Product45)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import ebpf_runtime_mini as mini

ROOT = Path(__file__).resolve().parent


def _scan_inline(text: str, suffix: str):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / f"case{suffix}"
        p.write_text(text, encoding="utf-8")
        return mini.scan_paths([str(p)])


def _rids(report):
    return {f["rule_id"] for f in report["findings"]}


class TestProduct45Mini(unittest.TestCase):
    def test_01_metadata(self):
        self.assertEqual(mini.__sku__, "Product45")
        self.assertEqual(mini.__product__, "eBPFRuntime Mini")
        self.assertEqual(mini.__version__, "1.0.0")

    def test_02_catalog_8_rules(self):
        self.assertEqual(len(mini.RULES_CATALOG), 8)
        for i in range(1, 9):
            self.assertIn(f"EBPM00{i}", mini.RULES_CATALOG)

    def test_03_yaml_parser_multidoc(self):
        docs = mini.parse_yaml_documents("a: 1\n---\nb: [x, y]\n")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[1]["b"], ["x", "y"])

    def test_04_yaml_parser_comments_and_bools(self):
        docs = mini.parse_yaml_documents("enabled: false # off\nflag: true\n")
        self.assertIs(docs[0]["enabled"], False)
        self.assertIs(docs[0]["flag"], True)

    def test_05_yaml_parser_nested_list_maps(self):
        docs = mini.parse_yaml_documents("- rule: R1\n  enabled: false\n- list: L1\n  items: [a, b]\n")
        self.assertEqual(docs[0][0]["rule"], "R1")
        self.assertEqual(docs[0][1]["items"], ["a", "b"])

    def test_06_ebpm001_unscoped_kprobe_triggers(self):
        y = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: p1\nspec:\n  kprobes:\n    - call: sys_chmod\n      selectors: []\n"
        self.assertIn("EBPM001", _rids(_scan_inline(y, ".yaml")))

    def test_07_ebpm001_scoped_kprobe_passes(self):
        y = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  name: p1\nspec:\n  kprobes:\n    - call: sys_chmod\n      selectors: []\n"
        self.assertNotIn("EBPM001", _rids(_scan_inline(y, ".yaml")))

    def test_08_ebpm001_podselector_passes(self):
        y = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: p1\nspec:\n  podSelector:\n    matchLabels:\n      app: api\n  kprobes:\n    - call: sys_chmod\n      selectors: []\n"
        self.assertNotIn("EBPM001", _rids(_scan_inline(y, ".yaml")))

    def test_09_ebpm002_reckless_sigkill_triggers(self):
        y = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: p2\nspec:\n  kprobes:\n    - call: sys_execve\n      selectors:\n        - matchActions:\n            - action: Sigkill\n"
        self.assertIn("EBPM002", _rids(_scan_inline(y, ".yaml")))

    def test_10_ebpm002_wildcard_binary_sigkill_triggers(self):
        y = 'apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  name: p2\nspec:\n  kprobes:\n    - call: sys_execve\n      selectors:\n        - matchBinaries:\n            - operator: In\n              values: ["*"]\n          matchActions:\n            - action: Sigkill\n'
        self.assertIn("EBPM002", _rids(_scan_inline(y, ".yaml")))

    def test_11_ebpm002_lsm_override_zero_triggers(self):
        y = 'apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  name: p2\nspec:\n  lsmhooks:\n    - hook: security_bprm_check\n      selectors:\n        - matchBinaries:\n            - operator: In\n              values: ["/tmp/x"]\n          matchActions:\n            - action: Override\n              argError: 0\n'
        self.assertIn("EBPM002", _rids(_scan_inline(y, ".yaml")))

    def test_12_ebpm002_narrow_sigkill_passes(self):
        y = 'apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  name: p2\nspec:\n  kprobes:\n    - call: sys_execve\n      selectors:\n        - matchBinaries:\n            - operator: In\n              values: ["/usr/bin/curl"]\n          matchActions:\n            - action: Sigkill\n'
        self.assertNotIn("EBPM002", _rids(_scan_inline(y, ".yaml")))

    def test_13_ebpm003_disabled_shell_rule_triggers(self):
        y = "- rule: Terminal shell in container\n  enabled: false\n"
        self.assertIn("EBPM003", _rids(_scan_inline(y, ".yaml")))

    def test_14_ebpm003_disabled_ptrace_rule_triggers(self):
        y = "- rule: Detect ptrace injection\n  enabled: false\n"
        self.assertIn("EBPM003", _rids(_scan_inline(y, ".yaml")))

    def test_15_ebpm003_enabled_rule_passes(self):
        y = "- rule: Terminal shell in container\n  enabled: true\n  condition: spawned_process and container\n"
        self.assertNotIn("EBPM003", _rids(_scan_inline(y, ".yaml")))

    def test_16_ebpm003_disabled_benign_rule_passes(self):
        y = "- rule: Custom info heartbeat\n  enabled: false\n"
        self.assertNotIn("EBPM003", _rids(_scan_inline(y, ".yaml")))

    def test_17_ebpm004_always_condition_triggers(self):
        y = "- rule: Broad alert\n  condition: always\n"
        self.assertIn("EBPM004", _rids(_scan_inline(y, ".yaml")))

    def test_18_ebpm004_or_true_triggers(self):
        y = "- rule: Bypass alert\n  condition: container or true\n"
        self.assertIn("EBPM004", _rids(_scan_inline(y, ".yaml")))

    def test_19_ebpm004_unbounded_evttype_triggers(self):
        y = "- rule: Any event\n  condition: evt.type exists\n"
        self.assertIn("EBPM004", _rids(_scan_inline(y, ".yaml")))

    def test_20_ebpm004_scoped_condition_passes(self):
        y = "- rule: Good rule\n  condition: spawned_process and container and proc.name = sh\n"
        self.assertNotIn("EBPM004", _rids(_scan_inline(y, ".yaml")))

    def test_21_ebpm005_wildcard_list_triggers(self):
        y = '- list: trusted_bins\n  items: ["*"]\n'
        self.assertIn("EBPM005", _rids(_scan_inline(y, ".yaml")))

    def test_22_ebpm005_curl_bash_list_triggers(self):
        y = '- list: allowed_tools\n  items: ["curl", "/bin/bash"]\n'
        self.assertIn("EBPM005", _rids(_scan_inline(y, ".yaml")))

    def test_23_ebpm005_trusted_macro_always_triggers(self):
        y = "- macro: trusted_containers\n  condition: always\n"
        self.assertIn("EBPM005", _rids(_scan_inline(y, ".yaml")))

    def test_24_ebpm005_clean_list_passes(self):
        y = '- list: allowed_tools\n  items: ["/usr/local/bin/worker"]\n'
        self.assertNotIn("EBPM005", _rids(_scan_inline(y, ".yaml")))

    def test_25_ebpm006_seccomp_default_allow_triggers(self):
        j = json.dumps({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []})
        self.assertIn("EBPM006", _rids(_scan_inline(j, ".json")))

    def test_26_ebpm006_seccomp_default_errno_passes(self):
        j = json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []})
        self.assertNotIn("EBPM006", _rids(_scan_inline(j, ".json")))

    def test_27_ebpm007_seccomp_bpf_triggers(self):
        j = json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["bpf"], "action": "SCMP_ACT_ALLOW"}]})
        self.assertIn("EBPM007", _rids(_scan_inline(j, ".json")))

    def test_28_ebpm007_seccomp_ptrace_mount_triggers(self):
        j = json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["ptrace", "mount"], "action": "SCMP_ACT_ALLOW"}]})
        self.assertIn("EBPM007", _rids(_scan_inline(j, ".json")))

    def test_29_ebpm007_seccomp_safe_syscalls_pass(self):
        j = json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"}]})
        self.assertNotIn("EBPM007", _rids(_scan_inline(j, ".json")))

    def test_30_ebpm008_k8s_unconfined_seccomp_triggers(self):
        y = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p1\nspec:\n  securityContext:\n    seccompProfile:\n      type: Unconfined\n  containers:\n    - name: c1\n      image: img\n"
        self.assertIn("EBPM008", _rids(_scan_inline(y, ".yaml")))

    def test_31_ebpm008_k8s_missing_seccomp_triggers(self):
        y = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p2\nspec:\n  containers:\n    - name: c1\n      image: img\n"
        self.assertIn("EBPM008", _rids(_scan_inline(y, ".yaml")))

    def test_32_ebpm008_k8s_privileged_triggers(self):
        y = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p3\nspec:\n  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n    - name: c1\n      image: img\n      securityContext:\n        privileged: true\n"
        self.assertIn("EBPM008", _rids(_scan_inline(y, ".yaml")))

    def test_33_ebpm008_k8s_hardened_passes(self):
        y = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p4\nspec:\n  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n    - name: c1\n      image: img\n      securityContext:\n        privileged: false\n"
        self.assertNotIn("EBPM008", _rids(_scan_inline(y, ".yaml")))

    def test_34_sample_vulnerable_triggers_all_8_rules(self):
        rep = mini.scan_paths([
            str(ROOT / "sample_vulnerable_tetragon.yaml"),
            str(ROOT / "sample_vulnerable_falco.yaml"),
            str(ROOT / "sample_vulnerable_seccomp.json"),
        ])
        self.assertEqual(_rids(rep), {f"EBPM00{i}" for i in range(1, 9)})
        self.assertEqual(rep["score"], 0)
        self.assertEqual(rep["grade"], "F")

    def test_35_sample_hardened_zero_findings(self):
        rep = mini.scan_paths([
            str(ROOT / "sample_hardened_tetragon.yaml"),
            str(ROOT / "sample_hardened_falco.yaml"),
            str(ROOT / "sample_hardened_seccomp.json"),
        ])
        self.assertEqual(rep["total_findings"], 0)
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")

    def test_36_falco_dict_wrapper_supported(self):
        y = "rules:\n  - rule: Kernel module loaded\n    enabled: false\n"
        self.assertIn("EBPM003", _rids(_scan_inline(y, ".yaml")))

    def test_37_invalid_json_ignored(self):
        rep = _scan_inline("{not json", ".json")
        self.assertEqual(rep["total_findings"], 0)

    def test_38_render_text_contains_upgrade_cta(self):
        rep = mini.scan_paths([str(ROOT / "sample_hardened_seccomp.json")])
        txt = mini.render_report(rep, "text")
        self.assertIn("LS-88", txt)
        self.assertIn("LS-87", txt)
        self.assertIn("PASS", txt)

    def test_39_render_markdown_contains_table_and_cta(self):
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_seccomp.json")])
        md = mini.render_report(rep, "markdown")
        self.assertIn("| # | Severity |", md)
        self.assertIn("LS-88", md)
        self.assertIn("LS-87", md)

    def test_40_render_json_valid(self):
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_seccomp.json")])
        parsed = json.loads(mini.render_report(rep, "json"))
        self.assertEqual(parsed["sku"], "Product45")
        self.assertEqual(parsed["total_findings"], 2)

    def test_41_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("EBPM001", buf.getvalue())
        self.assertIn("EBPM008", buf.getvalue())

    def test_42_cli_exit_2_on_vulnerable(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_seccomp.json"), "--format", "json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(buf.getvalue())["sku"], "Product45")

    def test_43_cli_exit_0_on_hardened(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_seccomp.json")])
        self.assertEqual(rc, 0)

    def test_44_cli_fail_on_none_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_seccomp.json"), "--fail-on", "none"])
        self.assertEqual(rc, 0)

    def test_45_cli_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.md"
            rc = mini.main([str(ROOT / "sample_vulnerable_falco.yaml"), "--format", "md", "--output", str(out), "--fail-on", "none"])
            self.assertEqual(rc, 0)
            self.assertIn("EBPM003", out.read_text(encoding="utf-8"))

    def test_46_cli_no_targets_returns_1(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = mini.main([])
        self.assertEqual(rc, 1)

    def test_47_directory_scan_finds_multiple_files(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.json").write_text((ROOT / "sample_vulnerable_seccomp.json").read_text(encoding="utf-8"), encoding="utf-8")
            (Path(td) / "b.yaml").write_text((ROOT / "sample_vulnerable_falco.yaml").read_text(encoding="utf-8"), encoding="utf-8")
            rep = mini.scan_paths([td])
            self.assertEqual(len(rep["scanned_files"]), 2)
            self.assertGreaterEqual(rep["total_findings"], 5)

    def test_48_score_and_grade_boundaries(self):
        # 1 HIGH finding => score 90, grade A
        y = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: p1\nspec:\n  kprobes:\n    - call: sys_chmod\n      selectors: []\n"
        rep = _scan_inline(y, ".yaml")
        self.assertEqual(rep["score"], 90)
        self.assertEqual(rep["grade"], "A")


if __name__ == "__main__":
    unittest.main()
