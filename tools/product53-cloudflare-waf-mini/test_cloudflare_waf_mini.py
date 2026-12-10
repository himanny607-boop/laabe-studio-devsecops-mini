"""Product 53 CloudflareWAF Mini — 62 条洁净室自动化单测。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import cloudflare_waf_mini as mini

ROOT = Path(__file__).resolve().parent


class TestCloudflareWAFMini(unittest.TestCase):
    def _scan_file(self, name: str, content: str):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / name
            p.write_text(content, encoding="utf-8")
            res = mini.scan_targets([str(p)])
            return {f["rule_id"] for f in res["findings"]}, res

    def _scan_json(self, payload: dict):
        return self._scan_file("cf.json", json.dumps(payload))

    # --- Catalog & Metadata (6 tests) ---
    def test_01_rule_count_is_8(self):
        self.assertEqual(len(mini.RULES), 8)

    def test_02_rule_ids_contiguous(self):
        self.assertEqual([r.rule_id for r in mini.RULES], [f"CFZM{i:03d}" for i in range(1, 9)])

    def test_03_rule_map_size(self):
        self.assertEqual(len(mini.RULE_MAP), 8)

    def test_04_rules_have_remediation(self):
        for r in mini.RULES:
            self.assertTrue(r.title and r.description and r.remediation)

    def test_05_sku_and_version(self):
        self.assertEqual(mini.SKU, "Product53")
        self.assertEqual(mini.__version__, "1.0.0")

    def test_06_upgrade_funnel_constants(self):
        self.assertIn("LS-112", mini.UPGRADE_PRO_TEXT)
        self.assertIn("$99", mini.UPGRADE_PRO_TEXT)
        self.assertIn("LS-100", mini.UPGRADE_ENT_TEXT)
        self.assertIn("$699", mini.UPGRADE_ENT_TEXT)

    # --- Sample Fixtures (4 tests) ---
    def test_07_hardened_samples_zero_findings(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cloudflare.tf"), str(ROOT / "sample_hardened_tunnel.yml")])
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["score"], 100.0)

    def test_08_vulnerable_samples_trigger_all_8_rules(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cloudflare.tf"), str(ROOT / "sample_vulnerable_tunnel.yml")])
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(rids, {f"CFZM{i:03d}" for i in range(1, 9)})
        self.assertEqual(res["status"], "FAIL")

    def test_09_vulnerable_tunnel_only(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_tunnel.yml")])
        self.assertEqual({f["rule_id"] for f in res["findings"]}, {"CFZM004"})

    def test_10_hardened_tunnel_only(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_tunnel.yml")])
        self.assertEqual(res["findings"], [])

    # --- Per-rule Positive & Negative Tests CFZM001..CFZM008 (32 tests) ---
    def test_11_cfzm001_tf_skip_true(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_ruleset" "r" {\n  rules {\n    action = "skip"\n    expression = "true"\n  }\n}\n')
        self.assertIn("CFZM001", rids)

    def test_12_cfzm001_tf_skip_current_no_ip(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_ruleset" "r" {\n  rules {\n    action = "skip"\n    expression = "http.host eq \\"a.com\\""\n    action_parameters {\n      ruleset = "current"\n    }\n  }\n}\n')
        self.assertIn("CFZM001", rids)

    def test_13_cfzm001_tf_scoped_skip_clean(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_ruleset" "r" {\n  rules {\n    action = "skip"\n    expression = "ip.src eq 203.0.113.1"\n  }\n}\n')
        self.assertNotIn("CFZM001", rids)

    def test_14_cfzm001_json_skip_true(self):
        rids, _ = self._scan_json({"waf_rules": [{"action": "skip", "expression": "true"}]})
        self.assertIn("CFZM001", rids)

    def test_15_cfzm002_tf_allow_true(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_ruleset" "r" {\n  rules {\n    action = "allow"\n    expression = "true"\n  }\n}\n')
        self.assertIn("CFZM002", rids)

    def test_16_cfzm002_tf_allow_root_wildcard(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_ruleset" "r" {\n  rules {\n    action = "allow"\n    expression = "starts_with(http.request.uri.path, \\"/\\")"\n  }\n}\n')
        self.assertIn("CFZM002", rids)

    def test_17_cfzm002_json_allow_scoped_clean(self):
        rids, _ = self._scan_json({"waf_rules": [{"action": "allow", "expression": "ip.src in {203.0.113.0/24}"}]})
        self.assertNotIn("CFZM002", rids)

    def test_18_cfzm002_api_envelope_json(self):
        rids, _ = self._scan_json({"result": {"rules": [{"action": "allow", "expression": "true"}]}})
        self.assertIn("CFZM002", rids)

    def test_19_cfzm003_tf_access_everyone(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_access_policy" "p" {\n  decision = "allow"\n  include {\n    everyone = true\n  }\n}\n')
        self.assertIn("CFZM003", rids)

    def test_20_cfzm003_tf_access_everyone_block(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zero_trust_access_policy" "p" {\n  decision = "bypass"\n  include {\n    everyone {}\n  }\n}\n')
        self.assertIn("CFZM003", rids)

    def test_21_cfzm003_json_access_everyone(self):
        rids, _ = self._scan_json({"decision": "allow", "include": [{"everyone": {}}]})
        self.assertIn("CFZM003", rids)

    def test_22_cfzm003_json_access_corp_clean(self):
        rids, _ = self._scan_json({"decision": "allow", "include": [{"email_domain": "corp.example.com"}]})
        self.assertNotIn("CFZM003", rids)

    def test_23_cfzm004_yaml_no_tls_verify_true(self):
        rids, _ = self._scan_file("config.yml", "originRequest:\n  noTLSVerify: true\n")
        self.assertIn("CFZM004", rids)

    def test_24_cfzm004_yaml_comment_ignored(self):
        rids, _ = self._scan_file("config.yml", "# noTLSVerify: true\noriginRequest:\n  noTLSVerify: false\n")
        self.assertNotIn("CFZM004", rids)

    def test_25_cfzm004_tf_tunnel_no_tls_verify(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_tunnel_config" "t" {\n  config {\n    origin_request {\n      no_tls_verify = true\n    }\n  }\n}\n')
        self.assertIn("CFZM004", rids)

    def test_26_cfzm004_json_tunnel_no_tls_verify(self):
        rids, _ = self._scan_json({"tunnels": [{"name": "t1", "originRequest": {"noTLSVerify": True}}]})
        self.assertIn("CFZM004", rids)

    def test_27_cfzm005_tf_ssl_flexible(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zone_settings_override" "z" {\n  settings {\n    ssl = "flexible"\n  }\n}\n')
        self.assertIn("CFZM005", rids)

    def test_28_cfzm005_tf_ssl_off(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zone_settings_override" "z" {\n  settings {\n    ssl = "off"\n  }\n}\n')
        self.assertIn("CFZM005", rids)

    def test_29_cfzm005_json_ssl_strict_clean(self):
        rids, _ = self._scan_json({"zone_settings": {"ssl": "strict"}})
        self.assertNotIn("CFZM005", rids)

    def test_30_cfzm005_json_ssl_flexible(self):
        rids, _ = self._scan_json({"zone_settings": {"ssl": "flexible"}})
        self.assertIn("CFZM005", rids)

    def test_31_cfzm006_tf_tls10(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zone_settings_override" "z" {\n  settings {\n    min_tls_version = "1.0"\n  }\n}\n')
        self.assertIn("CFZM006", rids)

    def test_32_cfzm006_tf_always_https_off(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zone_settings_override" "z" {\n  settings {\n    always_use_https = "off"\n  }\n}\n')
        self.assertIn("CFZM006", rids)

    def test_33_cfzm006_json_tls11(self):
        rids, _ = self._scan_json({"zone_settings": {"min_tls_version": "1.1"}})
        self.assertIn("CFZM006", rids)

    def test_34_cfzm006_json_tls12_https_on_clean(self):
        rids, _ = self._scan_json({"zone_settings": {"min_tls_version": "1.2", "always_use_https": "on"}})
        self.assertNotIn("CFZM006", rids)

    def test_35_cfzm007_tf_dnssec_disabled(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_zone_dnssec" "d" {\n  status = "disabled"\n}\n')
        self.assertIn("CFZM007", rids)

    def test_36_cfzm007_tf_unproxied_api(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_record" "r" {\n  name = "api.example.com"\n  type = "A"\n  proxied = false\n}\n')
        self.assertIn("CFZM007", rids)

    def test_37_cfzm007_json_proxied_api_clean(self):
        rids, _ = self._scan_json({"dnssec": {"status": "active"}, "dns_records": [{"name": "api.example.com", "type": "A", "proxied": True}]})
        self.assertNotIn("CFZM007", rids)

    def test_38_cfzm007_json_dnssec_disabled(self):
        rids, _ = self._scan_json({"dnssec": {"status": "disabled"}})
        self.assertIn("CFZM007", rids)

    def test_39_cfzm008_tf_worker_plaintext_secret(self):
        rids, _ = self._scan_file("a.tf", 'resource "cloudflare_worker_script" "w" {\n  plain_text_binding {\n    name = "JWT_SECRET"\n    text = "dummy"\n  }\n}\n')
        self.assertIn("CFZM008", rids)

    def test_40_cfzm008_wrangler_toml_secret(self):
        rids, _ = self._scan_file("wrangler.toml", 'name = "gw"\n[vars]\nSTRIPE_API_KEY = "sk_live_example12345"\n')
        self.assertIn("CFZM008", rids)

    def test_41_cfzm008_wrangler_toml_safe_var_clean(self):
        rids, _ = self._scan_file("wrangler.toml", 'name = "gw"\n[vars]\nENV = "prod"\n')
        self.assertNotIn("CFZM008", rids)

    def test_42_cfzm008_json_worker_secret(self):
        rids, _ = self._scan_json({"workers": [{"name": "w", "plain_text_bindings": [{"name": "AUTH_TOKEN", "text": "tok123"}]}]})
        self.assertIn("CFZM008", rids)

    # --- Reporters, Dual-Track Funnel & CLI Tests (20 tests) ---
    def test_43_text_report_contains_dual_track_funnel(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cloudflare.tf")])
        txt = mini.render_text(res)
        self.assertIn("LS-112", txt)
        self.assertIn("$99", txt)
        self.assertIn("LS-100", txt)
        self.assertIn("$699", txt)
        self.assertIn("https://laabe-studio.pages.dev/", txt)

    def test_44_markdown_report_contains_dual_track_funnel(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cloudflare.tf")])
        md = mini.render_markdown(res)
        self.assertIn("LS-112", md)
        self.assertIn("LS-100", md)
        self.assertIn("| # | Severity | Rule |", md)

    def test_45_json_report_contains_upgrade_paths(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cloudflare.tf")])
        self.assertEqual(res["upgrade_paths"]["pro_solo"]["sku"], "LS-112")
        self.assertEqual(res["upgrade_paths"]["pro_solo"]["price_usd"], 99)
        self.assertEqual(res["upgrade_paths"]["enterprise_200_seat"]["sku"], "LS-100")
        self.assertEqual(res["upgrade_paths"]["enterprise_200_seat"]["price_usd"], 699)

    def test_46_text_report_pass_message(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cloudflare.tf")])
        self.assertIn("PASS — Zero critical Cloudflare", mini.render_text(res))

    def test_47_markdown_report_pass_message(self):
        res = mini.scan_targets([str(ROOT / "sample_hardened_cloudflare.tf")])
        self.assertIn("All 8 core Cloudflare WAF", mini.render_markdown(res))

    def test_48_cli_list_rules_outputs_8_lines(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 8)

    def test_49_cli_hardened_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_cloudflare.tf")])
        self.assertEqual(rc, 0)

    def test_50_cli_vulnerable_exits_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cloudflare.tf")])
        self.assertEqual(rc, 1)

    def test_51_cli_fail_on_none_exits_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cloudflare.tf"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_52_cli_json_format(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cloudflare.tf"), "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["sku"], "Product53")

    def test_53_cli_markdown_format(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_cloudflare.tf"), "--format", "markdown", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        self.assertIn("CFZM001", buf.getvalue())

    def test_54_cli_output_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            rc = mini.main([str(ROOT / "sample_hardened_cloudflare.tf"), "--format", "json", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["status"], "PASS")

    def test_55_should_fail_high_vs_critical(self):
        findings = [{"severity": "HIGH"}]
        self.assertFalse(mini.should_fail(findings, "CRITICAL"))
        self.assertTrue(mini.should_fail(findings, "HIGH"))

    def test_56_score_floors_at_zero(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cloudflare.tf"), str(ROOT / "sample_vulnerable_tunnel.yml")])
        self.assertEqual(res["score"], 0.0)

    def test_57_directory_discovery_scans_samples(self):
        res = mini.scan_targets([str(ROOT)])
        self.assertGreaterEqual(res["files_scanned"], 4)

    def test_58_findings_sorted_severity_desc(self):
        res = mini.scan_targets([str(ROOT / "sample_vulnerable_cloudflare.tf")])
        sevs = [mini.SEVERITY_ORDER[f["severity"]] for f in res["findings"]]
        self.assertEqual(sevs, sorted(sevs, reverse=True))

    def test_59_non_sensitive_dns_unproxied_not_flagged(self):
        rids, _ = self._scan_json({"dns_records": [{"name": "mail-relay.example.com", "type": "A", "proxied": False}]})
        self.assertNotIn("CFZM007", rids)

    def test_60_json_waf_rulesets_nested_rules(self):
        rids, _ = self._scan_json({"waf_rulesets": [{"name": "rs", "rules": [{"action": "skip", "expression": "true"}]}]})
        self.assertIn("CFZM001", rids)

    def test_61_yaml_snake_case_no_tls_verify(self):
        rids, _ = self._scan_file("tunnel.yaml", "no_tls_verify: true\n")
        self.assertIn("CFZM004", rids)

    def test_62_worker_value_regex_ghp_token(self):
        rids, _ = self._scan_file("wrangler.toml", 'name = "w"\n[vars]\nGENERIC_VAR = "ghp_ExampleFakeToken9999999"\n')
        self.assertIn("CFZM008", rids)


if __name__ == "__main__":
    unittest.main()
