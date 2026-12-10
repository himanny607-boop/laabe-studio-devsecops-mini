"""Product 57 — CiliumEBPF Mini 自动化单元测试套件（62 条全离线单测 >= 56 条要求）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import cilium_ebpf_mini as mini

ROOT = Path(__file__).resolve().parent


def _scan_inline(content: str, filename: str = "sample.yaml"):
    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / filename
        fp.write_text(content, encoding="utf-8")
        return mini.scan_targets([str(fp)])


def _rids(res):
    return {f["rule_id"] for f in res["findings"]}


class TestMetadataAndRules(unittest.TestCase):
    def test_001_sku_and_version(self):
        self.assertEqual(mini.SKU, "Product57")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(mini.PRODUCT_NAME, "CiliumEBPF Mini")

    def test_002_exact_8_rules(self):
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"EBPM{i:03d}" for i in range(1, 9)])

    def test_003_rule_map_matches(self):
        self.assertEqual(len(mini.RULE_MAP), 8)
        for r in mini.RULES:
            self.assertIn(r.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
            self.assertGreater(r.risk_weight, 0)

    def test_004_upsell_constants_target_ls125_and_ls115(self):
        self.assertIn("LS-125", mini.UPSELL_LS125)
        self.assertIn("$129", mini.UPSELL_LS125)
        self.assertIn("125th", mini.UPSELL_LS125)
        self.assertIn("LS-115", mini.UPSELL_LS115)
        self.assertIn("$799", mini.UPSELL_LS115)
        self.assertIn("300", mini.UPSELL_LS115)

    def test_005_discover_files_excludes_pycache(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.yaml").write_text("kind: CiliumNetworkPolicy\n", encoding="utf-8")
            (Path(td) / "skip.txt").write_text("x", encoding="utf-8")
            (Path(td) / "__pycache__").mkdir()
            (Path(td) / "__pycache__" / "b.yaml").write_text("kind: CiliumNetworkPolicy\n", encoding="utf-8")
            files = mini.discover_files([td])
            self.assertEqual([f.name for f in files], ["a.yaml"])

    def test_006_split_yaml_docs_line_numbers(self):
        docs = mini.split_yaml_docs("kind: CiliumNetworkPolicy\n---\nkind: TracingPolicy\n")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0][0], 1)
        self.assertEqual(docs[1][0], 3)


class TestRuleDetections(unittest.TestCase):
    # EBPM001
    def test_007_ebpm001_detects_world_egress(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toEntities: [world]\n")
        self.assertIn("EBPM001", _rids(res))

    def test_008_ebpm001_detects_all_egress(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toEntities: [all]\n")
        self.assertIn("EBPM001", _rids(res))

    def test_009_ebpm001_clean_on_fqdn(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toFQDNs:\n        - matchName: api.example.com\n")
        self.assertNotIn("EBPM001", _rids(res))

    # EBPM002
    def test_010_ebpm002_detects_zero_cidr_no_except(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toCIDR: [0.0.0.0/0]\n")
        self.assertIn("EBPM002", _rids(res))

    def test_011_ebpm002_detects_ipv6_zero_cidr(self):
        res = _scan_inline('kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toCIDR: ["::/0"]\n')
        self.assertIn("EBPM002", _rids(res))

    def test_012_ebpm002_clean_with_except(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toCIDRSet:\n        - cidr: 0.0.0.0/0\n          except: [169.254.169.254/32]\n")
        self.assertNotIn("EBPM002", _rids(res))

    # EBPM003
    def test_013_ebpm003_detects_missing_imds_block(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toCIDR: [0.0.0.0/0]\n")
        self.assertIn("EBPM003", _rids(res))

    def test_014_ebpm003_clean_with_imds_except(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toCIDRSet:\n        - cidr: 0.0.0.0/0\n          except: [169.254.169.254/32]\n")
        self.assertNotIn("EBPM003", _rids(res))

    def test_015_ebpm003_clean_with_egress_deny_imds(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egressDeny:\n    - toCIDR: [169.254.169.254/32]\n  egress:\n    - toEntities: [world]\n")
        self.assertNotIn("EBPM003", _rids(res))

    # EBPM004
    def test_016_ebpm004_detects_port_53_without_dns_l7(self):
        res = _scan_inline('kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toPorts:\n        - ports:\n            - port: "53"\n              protocol: UDP\n')
        self.assertIn("EBPM004", _rids(res))

    def test_017_ebpm004_detects_port_443_without_http_l7(self):
        res = _scan_inline('kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toPorts:\n        - ports:\n            - port: "443"\n              protocol: TCP\n')
        self.assertIn("EBPM004", _rids(res))

    def test_018_ebpm004_clean_with_rules_dns(self):
        res = _scan_inline('kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toPorts:\n        - ports:\n            - port: "53"\n              protocol: UDP\n          rules:\n            dns:\n              - matchPattern: "*.example.com"\n')
        self.assertNotIn("EBPM004", _rids(res))

    def test_019_ebpm004_clean_with_rules_http(self):
        res = _scan_inline('kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: a\n  egress:\n    - toPorts:\n        - ports:\n            - port: "443"\n              protocol: TCP\n          rules:\n            http:\n              - method: GET\n')
        self.assertNotIn("EBPM004", _rids(res))

    # EBPM005
    def test_020_ebpm005_detects_disabled_falco_rule(self):
        res = _scan_inline("- rule: X\n  condition: container.privileged=true and evt.type=init_module\n  enabled: false\n")
        self.assertIn("EBPM005", _rids(res))

    def test_021_ebpm005_detects_silenced_falco_config(self):
        res = _scan_inline("stdout_output:\n  enabled: false\nsyslog_output:\n  enabled: false\n")
        self.assertIn("EBPM005", _rids(res))

    def test_022_ebpm005_clean_when_grpc_sink_enabled(self):
        res = _scan_inline("stdout_output:\n  enabled: false\ngrpc_output:\n  enabled: true\n")
        self.assertNotIn("EBPM005", _rids(res))

    def test_023_ebpm005_clean_when_stdout_enabled(self):
        res = _scan_inline("stdout_output:\n  enabled: true\n")
        self.assertNotIn("EBPM005", _rids(res))

    # EBPM006
    def test_024_ebpm006_detects_missing_escape_rule(self):
        res = _scan_inline("- rule: LKM\n  condition: evt.type = init_module\n  priority: CRITICAL\n")
        self.assertIn("EBPM006", _rids(res))

    def test_025_ebpm006_detects_missing_lkm_rule(self):
        res = _scan_inline("- rule: Esc\n  condition: container.privileged=true\n  priority: CRITICAL\n")
        self.assertIn("EBPM006", _rids(res))

    def test_026_ebpm006_clean_with_both_rules(self):
        res = _scan_inline("- rule: Esc\n  condition: container.privileged=true\n- rule: LKM\n  condition: evt.type = init_module\n")
        self.assertNotIn("EBPM006", _rids(res))

    # EBPM007
    def test_027_ebpm007_detects_log_only_sys_mount(self):
        res = _scan_inline("kind: TracingPolicy\nspec:\n  kprobes:\n    - call: sys_mount\n      selectors:\n        - matchActions:\n            - action: Post\n")
        self.assertIn("EBPM007", _rids(res))

    def test_028_ebpm007_detects_log_only_commit_creds(self):
        res = _scan_inline("kind: TracingPolicy\nspec:\n  kprobes:\n    - call: commit_creds\n      selectors:\n        - matchActions:\n            - action: Post\n")
        self.assertIn("EBPM007", _rids(res))

    def test_029_ebpm007_clean_with_sigkill(self):
        res = _scan_inline("kind: TracingPolicy\nspec:\n  kprobes:\n    - call: commit_creds\n      selectors:\n        - matchActions:\n            - action: Sigkill\n")
        self.assertNotIn("EBPM007", _rids(res))

    def test_030_ebpm007_clean_with_override(self):
        res = _scan_inline("kind: TracingPolicyNamespaced\nspec:\n  kprobes:\n    - call: sys_mount\n      selectors:\n        - matchActions:\n            - action: Override\n")
        self.assertNotIn("EBPM007", _rids(res))

    # EBPM008
    def test_031_ebpm008_detects_empty_selector_world_ingress(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector: {}\n  ingress:\n    - fromEntities: [world]\n")
        self.assertIn("EBPM008", _rids(res))

    def test_032_ebpm008_detects_empty_selector_zero_cidr_ingress(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector: {}\n  ingress:\n    - fromCIDR: [0.0.0.0/0]\n")
        self.assertIn("EBPM008", _rids(res))

    def test_033_ebpm008_clean_with_scoped_selector(self):
        res = _scan_inline("kind: CiliumNetworkPolicy\nspec:\n  endpointSelector:\n    matchLabels:\n      app: ingress\n  ingress:\n    - fromEntities: [world]\n")
        self.assertNotIn("EBPM008", _rids(res))


class TestSamplesOutputsAndUpsell(unittest.TestCase):
    def test_034_sample_hardened_all_pass(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cilium.yaml"), str(ROOT / "sample_hardened_falco_tetragon.yaml")])
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["egress_blast_radius_preview"], 0)
        self.assertEqual(len(res["findings"]), 0)

    def test_035_sample_vulnerable_triggers_all_8_rules(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml"), str(ROOT / "sample_vulnerable_falco_tetragon.yaml")])
        self.assertEqual(res["status"], "FAIL")
        rids = _rids(res)
        for i in range(1, 9):
            self.assertIn(f"EBPM{i:03d}", rids, f"Missing EBPM{i:03d}")

    def test_036_sample_vulnerable_blast_radius_preview_capped_100(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml"), str(ROOT / "sample_vulnerable_falco_tetragon.yaml")])
        self.assertGreater(res["egress_blast_radius_preview"], 50)
        self.assertLessEqual(res["egress_blast_radius_preview"], 100)

    def test_037_render_text_contains_dual_upsell(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml")])
        out = mini.render_text(res)
        self.assertIn("LS-125", out)
        self.assertIn("$129", out)
        self.assertIn("LS-115", out)
        self.assertIn("$799", out)
        self.assertIn("https://laabe-studio.pages.dev/", out)

    def test_038_render_text_pass_still_contains_upsell(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cilium.yaml")])
        out = mini.render_text(res)
        self.assertIn("PASS — Zero core Cilium eBPF", out)
        self.assertIn("LS-125", out)
        self.assertIn("LS-115", out)

    def test_039_render_markdown_contains_dual_upsell(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml")])
        md = mini.render_markdown(res)
        self.assertIn("| # | Rule | Severity |", md)
        self.assertIn("LS-125", md)
        self.assertIn("LS-115", md)
        self.assertIn("--net-graph", md)

    def test_040_render_markdown_pass_banner(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cilium.yaml")])
        md = mini.render_markdown(res)
        self.assertIn("**PASS**", md)

    def test_041_render_json_includes_upgrade_paths(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml")])
        data = json.loads(mini.render_json(res))
        self.assertEqual(data["upgrade_paths"]["flagship_pro"]["sku"], "LS-125")
        self.assertEqual(data["upgrade_paths"]["flagship_pro"]["price_usd"], 129)
        self.assertEqual(data["upgrade_paths"]["enterprise_suite"]["sku"], "LS-115")
        self.assertEqual(data["upgrade_paths"]["enterprise_suite"]["price_usd"], 799)

    def test_042_should_fail_critical(self):
        self.assertTrue(mini.should_fail([{"severity": "CRITICAL"}], "CRITICAL"))
        self.assertFalse(mini.should_fail([{"severity": "HIGH"}], "CRITICAL"))

    def test_043_should_fail_high(self):
        self.assertTrue(mini.should_fail([{"severity": "HIGH"}], "HIGH"))
        self.assertFalse(mini.should_fail([{"severity": "MEDIUM"}], "HIGH"))

    def test_044_should_fail_none(self):
        self.assertFalse(mini.should_fail([{"severity": "CRITICAL"}], "NONE"))

    def test_045_should_fail_empty(self):
        self.assertFalse(mini.should_fail([], "LOW"))

    def test_046_cli_list_rules_8_lines(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 8)
        self.assertTrue(lines[0].startswith("EBPM001"))
        self.assertTrue(lines[-1].startswith("EBPM008"))

    def test_047_cli_vulnerable_exit_one(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cilium.yaml")])
        self.assertEqual(rc, 1)

    def test_048_cli_hardened_exit_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_cilium.yaml"), str(ROOT / "sample_hardened_falco_tetragon.yaml")])
        self.assertEqual(rc, 0)

    def test_049_cli_fail_on_none_exit_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cilium.yaml"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_050_cli_json_format_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cilium.yaml"), "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["sku"], "Product57")

    def test_051_cli_markdown_format_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cilium.yaml"), "--format", "markdown", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        self.assertIn("# CiliumEBPF Mini", buf.getvalue())

    def test_052_cli_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "mini_report.json"
            rc = mini.main([str(ROOT / "sample_vulnerable_cilium.yaml"), "--format", "json", "--fail-on", "NONE", "-o", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.exists())
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["sku"], "Product57")

    def test_053_empty_directory_scan(self):
        with tempfile.TemporaryDirectory() as td:
            res = mini.scan_targets([td])
            self.assertEqual(res["files_scanned"], 0)
            self.assertEqual(res["score"], 100)
            self.assertEqual(res["status"], "PASS")

    def test_054_deterministic_findings_order(self):
        targets = [str(ROOT / "sample_vulnerable_cilium.yaml"), str(ROOT / "sample_vulnerable_falco_tetragon.yaml")]
        r1 = mini.scan_targets(targets)
        r2 = mini.scan_targets(targets)
        self.assertEqual(r1["findings"], r2["findings"])

    def test_055_clusterwide_cilium_policy_scanned(self):
        res = _scan_inline("kind: CiliumClusterwideNetworkPolicy\nspec:\n  endpointSelector: {}\n  egress:\n    - toEntities: [world]\n")
        self.assertIn("EBPM001", _rids(res))

    def test_056_finding_line_numbers_positive(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml"), str(ROOT / "sample_vulnerable_falco_tetragon.yaml")])
        for f in res["findings"]:
            self.assertGreaterEqual(f["line"], 1)

    def test_057_score_floors_at_zero(self):
        # 触发多条 CRITICAL 使扣分超过 100
        big = "\n---\n".join(
            "kind: CiliumNetworkPolicy\nspec:\n  endpointSelector: {}\n  egress:\n    - toEntities: [world]\n    - toCIDR: [0.0.0.0/0]\n"
            for _ in range(5)
        )
        res = _scan_inline(big)
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["grade"], "F")

    def test_058_grade_a_single_high(self):
        res = _scan_inline("kind: TracingPolicy\nspec:\n  kprobes:\n    - call: sys_mount\n      selectors:\n        - matchActions:\n            - action: Post\n")
        self.assertEqual(res["score"], 92)
        self.assertEqual(res["grade"], "A")

    def test_059_docs_exist_and_reference_ls125_ls115(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("LS-125", readme)
        self.assertIn("LS-115", readme)

    def test_060_license_is_mit(self):
        lic = (ROOT / "LICENSE.txt").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)

    def test_061_duplicate_target_deduplicated(self):
        fp = str(ROOT / "sample_hardened_cilium.yaml")
        res = mini.scan_targets([fp, fp])
        self.assertEqual(res["files_scanned"], 1)

    def test_062_finding_dict_keys_complete(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cilium.yaml")])
        for f in res["findings"]:
            for k in ("rule_id", "severity", "domain", "title", "file_path", "line", "evidence", "remediation", "risk_weight"):
                self.assertIn(k, f)


if __name__ == "__main__":
    unittest.main()
