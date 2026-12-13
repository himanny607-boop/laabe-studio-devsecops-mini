"""Product 63 — EdgeWAFGuard Mini 自动化单元测试套件（68 条零依赖离线单测）。"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import edge_waf_mini as mini

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _scan(content: str, filename: str, fail_on: str = "HIGH"):
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, filename)
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(content)
        return mini.scan_paths([fp], fail_on=fail_on)


def _rids(rep):
    return {f["rule_id"] for f in rep["findings"]}


class TestEdgeWafMiniMetadata(unittest.TestCase):
    def test_001_metadata_constants(self):
        self.assertEqual(mini.SKU, "Product63")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertIn("EdgeWAFGuard Mini", mini.PRODUCT_NAME)

    def test_002_eight_core_rules(self):
        self.assertEqual(len(mini.RULES), 8)
        ids = [r.rule_id for r in mini.RULES]
        self.assertEqual(ids, [f"EDGEM{i:03d}" for i in range(1, 9)])

    def test_003_rule_map_and_to_dict(self):
        for r in mini.RULES:
            self.assertIn(r.rule_id, mini.RULE_MAP)
            d = r.to_dict()
            self.assertEqual(d["rule_id"], r.rule_id)
            self.assertTrue(d["cwe"].startswith("CWE-"))


class TestEdgeWafMiniRules(unittest.TestCase):
    def test_004_edgem001_wrangler_vars_secret_positive(self):
        toml = '[vars]\nAPI_SECRET = "demo-plaintext-token-val"\n'
        self.assertIn("EDGEM001", _rids(_scan(toml, "wrangler.toml")))

    def test_005_edgem001_wrangler_vars_prefix_runtime_concat_positive(self):
        tok = "sk" + "_live_" + "SyntheticUnitTest001"
        toml = f'[vars]\nCUSTOM_VAR = "{tok}"\n'
        self.assertIn("EDGEM001", _rids(_scan(toml, "wrangler.toml")))

    def test_006_edgem001_wrangler_vars_placeholder_negative(self):
        toml = '[vars]\nAPI_SECRET = "${SECRET_REF}"\nENV = "prod"\n'
        self.assertNotIn("EDGEM001", _rids(_scan(toml, "wrangler.toml")))

    def test_007_edgem001_worker_ts_hardcoded_secret_positive(self):
        ts = 'const JWT_SECRET = "super-hardcoded-jwt-secret-123";\n'
        self.assertIn("EDGEM001", _rids(_scan(ts, "worker.ts")))

    def test_008_edgem001_worker_ts_prefix_runtime_concat_positive(self):
        tok = "gh" + "p_" + "SyntheticWorkerToken999"
        ts = f'const hdr = "{tok}";\n'
        self.assertIn("EDGEM001", _rids(_scan(ts, "worker.ts")))

    def test_009_edgem001_worker_ts_comment_ignored_negative(self):
        ts = '// const API_KEY = "not-active-comment-value";\nexport default { fetch() { return new Response("ok"); } };\n'
        self.assertNotIn("EDGEM001", _rids(_scan(ts, "worker.ts")))

    def test_010_edgem001_json_vars_secret_positive(self):
        j = json.dumps({"vars": {"CLOUDFLARE_API_TOKEN": "demo-hardcoded-cf-token"}})
        self.assertIn("EDGEM001", _rids(_scan(j, "config.json")))

    def test_011_edgem001_json_vars_safe_negative(self):
        j = json.dumps({"vars": {"ENVIRONMENT": "prod", "API_TOKEN": "${CF_TOKEN}"}})
        self.assertNotIn("EDGEM001", _rids(_scan(j, "config.json")))

    def test_012_edgem002_toml_r2_public_access_positive(self):
        toml = '[[r2_buckets]]\nbucket_name = "assets"\npublic_access = true\n'
        self.assertIn("EDGEM002", _rids(_scan(toml, "wrangler.toml")))

    def test_013_edgem002_toml_r2_dev_url_positive(self):
        toml = '[[r2_buckets]]\nbucket_name = "assets"\npublic_url = "https://pub-123.r2.dev"\n'
        self.assertIn("EDGEM002", _rids(_scan(toml, "wrangler.toml")))

    def test_014_edgem002_toml_r2_private_negative(self):
        toml = '[[r2_buckets]]\nbucket_name = "assets"\npublic_access = false\n'
        self.assertNotIn("EDGEM002", _rids(_scan(toml, "wrangler.toml")))

    def test_015_edgem002_json_r2_dev_enabled_positive(self):
        j = json.dumps({"r2_buckets": [{"name": "b1", "r2_dev_enabled": True}]})
        self.assertIn("EDGEM002", _rids(_scan(j, "edge.json")))

    def test_016_edgem002_json_r2_private_negative(self):
        j = json.dumps({"r2_buckets": [{"name": "b1", "public_access": False}]})
        self.assertNotIn("EDGEM002", _rids(_scan(j, "edge.json")))

    def test_017_edgem003_d1_template_sqli_positive(self):
        ts = "const res = await env.DB.prepare(`SELECT * FROM users WHERE id = ${id}`).all();\n"
        self.assertIn("EDGEM003", _rids(_scan(ts, "worker.ts")))

    def test_018_edgem003_d1_concat_sqli_positive(self):
        ts = 'const res = await env.DB.prepare("SELECT * FROM users WHERE email = " + email).first();\n'
        self.assertIn("EDGEM003", _rids(_scan(ts, "worker.js")))

    def test_019_edgem003_d1_parameterized_bind_negative(self):
        ts = 'const res = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();\n'
        self.assertNotIn("EDGEM003", _rids(_scan(ts, "worker.ts")))

    def test_020_edgem004_access_everyone_dict_positive(self):
        j = json.dumps({"access_policies": [{"name": "p1", "include": [{"everyone": {}}]}]})
        self.assertIn("EDGEM004", _rids(_scan(j, "access.json")))

    def test_021_edgem004_access_everyone_str_positive(self):
        j = json.dumps({"zero_trust_policies": [{"name": "p2", "include": ["everyone"]}]})
        self.assertIn("EDGEM004", _rids(_scan(j, "access.json")))

    def test_022_edgem004_access_idp_group_negative(self):
        j = json.dumps({"access_policies": [{"name": "p3", "include": [{"group": {"id": "eng-sec"}}]}]})
        self.assertNotIn("EDGEM004", _rids(_scan(j, "access.json")))

    def test_023_edgem004_terraform_everyone_positive(self):
        tf = 'resource "cloudflare_access_policy" "p" {\n  include { everyone = true }\n}\n'
        self.assertIn("EDGEM004", _rids(_scan(tf, "cf.tf")))

    def test_024_edgem005_ssl_flexible_positive(self):
        j = json.dumps({"zone_settings": {"ssl": "flexible"}})
        self.assertIn("EDGEM005", _rids(_scan(j, "zone.json")))

    def test_025_edgem005_ssl_off_positive(self):
        j = json.dumps({"ssl_mode": "off"})
        self.assertIn("EDGEM005", _rids(_scan(j, "zone.json")))

    def test_026_edgem005_ssl_strict_negative(self):
        j = json.dumps({"zone_settings": {"ssl": "strict"}})
        self.assertNotIn("EDGEM005", _rids(_scan(j, "zone.json")))

    def test_027_edgem005_terraform_ssl_flexible_positive(self):
        tf = 'resource "cloudflare_zone_settings_override" "z" {\n  settings { ssl = "flexible" }\n}\n'
        self.assertIn("EDGEM005", _rids(_scan(tf, "cf.tf")))

    def test_028_edgem006_waf_skip_api_positive(self):
        j = json.dumps({"waf": {"custom_rules": [{"description": "skip api", "expression": "/api/*", "action": "skip"}]}})
        self.assertIn("EDGEM006", _rids(_scan(j, "waf.json")))

    def test_029_edgem006_waf_managed_log_only_positive(self):
        j = json.dumps({"waf": {"managed_rulesets": [{"name": "OWASP", "enabled": True, "action": "log"}]}})
        self.assertIn("EDGEM006", _rids(_scan(j, "waf.json")))

    def test_030_edgem006_waf_managed_empty_positive(self):
        j = json.dumps({"waf": {"managed_rulesets": []}})
        self.assertIn("EDGEM006", _rids(_scan(j, "waf.json")))

    def test_031_edgem006_waf_managed_block_negative(self):
        j = json.dumps({"waf": {"custom_rules": [], "managed_rulesets": [{"name": "OWASP", "enabled": True, "action": "block"}]}})
        self.assertNotIn("EDGEM006", _rids(_scan(j, "waf.json")))

    def test_032_edgem006_terraform_waf_skip_positive(self):
        tf = 'resource "cloudflare_ruleset" "r" {\n  rules { action = "skip" }\n}\n'
        self.assertIn("EDGEM006", _rids(_scan(tf, "cf.tf")))

    def test_033_edgem007_worker_ssrf_fetch_positive(self):
        ts = "const targetUrl = new URL(req.url).searchParams.get('u');\nreturn fetch(targetUrl);\n"
        self.assertIn("EDGEM007", _rids(_scan(ts, "worker.ts")))

    def test_034_edgem007_worker_fetch_with_allowlist_negative(self):
        ts = "const ALLOWED_HOSTS = ['api.corp.example'];\nif (!ALLOWED_HOSTS.includes(u.hostname)) return new Response('403');\nreturn fetch(targetUrl);\n"
        self.assertNotIn("EDGEM007", _rids(_scan(ts, "worker.ts")))

    def test_035_edgem007_worker_wildcard_cors_credentials_positive(self):
        ts = 'const headers = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true" };\n'
        self.assertIn("EDGEM007", _rids(_scan(ts, "worker.ts")))

    def test_036_edgem007_json_wildcard_cors_write_positive(self):
        j = json.dumps({"cors": {"allowed_origins": ["*"], "allowed_methods": ["PUT"]}})
        self.assertIn("EDGEM007", _rids(_scan(j, "cors.json")))

    def test_037_edgem007_json_scoped_cors_negative(self):
        j = json.dumps({"cors": {"allowed_origins": ["https://app.example.com"], "allowed_methods": ["GET", "POST"]}})
        self.assertNotIn("EDGEM007", _rids(_scan(j, "cors.json")))

    def test_038_edgem008_missing_auth_rate_limit_positive(self):
        j = json.dumps({"waf": {"rate_limiting": []}})
        self.assertIn("EDGEM008", _rids(_scan(j, "waf.json")))

    def test_039_edgem008_log_only_auth_rate_limit_positive(self):
        j = json.dumps({"waf": {"rate_limiting": [{"expression": 'http.request.uri.path contains "/login"', "action": "log"}]}})
        self.assertIn("EDGEM008", _rids(_scan(j, "waf.json")))

    def test_040_edgem008_ddos_essentially_off_positive(self):
        j = json.dumps({"ddos_protection": {"sensitivity": "essentially_off", "action": "block"}})
        self.assertIn("EDGEM008", _rids(_scan(j, "waf.json")))

    def test_041_edgem008_ddos_log_mode_positive(self):
        j = json.dumps({"ddos_protection": {"sensitivity": "high", "action": "log"}})
        self.assertIn("EDGEM008", _rids(_scan(j, "waf.json")))

    def test_042_edgem008_auth_rl_and_high_ddos_negative(self):
        j = json.dumps({
            "waf": {
                "rate_limiting": [{"expression": 'http.request.uri.path contains "/auth"', "action": "block"}],
                "ddos_protection": {"sensitivity": "high", "action": "block"},
            }
        })
        self.assertNotIn("EDGEM008", _rids(_scan(j, "waf.json")))


class TestEdgeWafMiniSamplesReportersAndCli(unittest.TestCase):
    def test_043_sample_vulnerable_wrangler_hits_edgem001_002(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_wrangler.toml")])
        ids = _rids(rep)
        self.assertIn("EDGEM001", ids)
        self.assertIn("EDGEM002", ids)
        self.assertEqual(rep["release_gate"], "FAIL")

    def test_044_sample_hardened_wrangler_clean(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_hardened_wrangler.toml")])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")

    def test_045_sample_vulnerable_edge_json_hits_core_rules(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_edge.json")])
        ids = _rids(rep)
        for rid in ("EDGEM002", "EDGEM004", "EDGEM005", "EDGEM006", "EDGEM007", "EDGEM008"):
            self.assertIn(rid, ids)

    def test_046_sample_hardened_edge_json_clean(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_hardened_edge.json")])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["release_gate"], "PASS")

    def test_047_render_text_vulnerable(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_edge.json")])
        txt = mini.render_text(rep)
        self.assertIn("Product63", txt)
        self.assertIn("EDGEM005", txt)

    def test_048_render_text_hardened(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_hardened_edge.json")])
        self.assertIn("PASS — Zero critical", mini.render_text(rep))

    def test_049_render_markdown_vulnerable(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_edge.json")])
        md = mini.render_markdown(rep)
        self.assertIn("| Rule |", md)
        self.assertIn("EDGEM004", md)

    def test_050_render_markdown_hardened(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_hardened_edge.json")])
        self.assertIn("PASS — Zero critical", mini.render_markdown(rep))

    def test_051_render_sarif_210_schema(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_edge.json")])
        sarif = json.loads(mini.render_sarif(rep))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 8)
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_052_cli_list_rules_text(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("EDGEM001", buf.getvalue())
        self.assertIn("EDGEM008", buf.getvalue())

    def test_053_cli_list_rules_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_054_cli_no_paths_exit_1(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            rc = mini.main([])
        self.assertEqual(rc, 1)

    def test_055_cli_fail_on_high_exit_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([os.path.join(BASE_DIR, "sample_vulnerable_wrangler.toml"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 2)

    def test_056_cli_fail_on_none_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([os.path.join(BASE_DIR, "sample_vulnerable_wrangler.toml"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_057_cli_output_file_sarif(self):
        with tempfile.TemporaryDirectory() as td:
            out_fp = os.path.join(td, "mini.sarif")
            rc = mini.main([os.path.join(BASE_DIR, "sample_hardened_edge.json"), "--format", "sarif", "-o", out_fp])
            self.assertEqual(rc, 0)
            with open(out_fp, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["version"], "2.1.0")

    def test_058_cli_json_format(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([os.path.join(BASE_DIR, "sample_hardened_wrangler.toml"), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["score"], 100)

    def test_059_cli_markdown_format(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([os.path.join(BASE_DIR, "sample_hardened_wrangler.toml"), "--format", "markdown"])
        self.assertEqual(rc, 0)
        self.assertIn("EdgeWAFGuard Mini", buf.getvalue())

    def test_060_parse_simple_toml_types(self):
        parsed = mini.parse_simple_toml('a = "str"\nb = true\nc = false\nd = 42\n[sub.inner]\nx = 1\n')
        self.assertEqual(parsed["a"], "str")
        self.assertIs(parsed["b"], True)
        self.assertIs(parsed["c"], False)
        self.assertEqual(parsed["d"], 42)
        self.assertEqual(parsed["sub"]["inner"]["x"], 1)

    def test_061_invalid_json_ignored_gracefully(self):
        rep = _scan("{broken json", "bad.json")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100)

    def test_062_collect_target_files_directory(self):
        files = mini.collect_target_files([BASE_DIR])
        self.assertGreaterEqual(len(files), 4)

    def test_063_find_line_helper(self):
        self.assertEqual(mini.find_line(["a", "b", "c"], "B"), 2)
        self.assertEqual(mini.find_line(["a"], "z", default=5), 5)

    def test_064_all_secret_prefixes_runtime_concat(self):
        prefs = ["sk" + "_live_", "gh" + "p_", "AK" + "IA", "xox" + "b-", "cf" + "at_"]
        for i, p in enumerate(prefs):
            val = p + f"SyntheticMiniTok{i}XYZ"
            self.assertIn("EDGEM001", _rids(_scan(f'const t = "{val}";\n', "w.js")))

    def test_065_mjs_extension_supported(self):
        ts = "const q = env.DB.prepare(`SELECT * FROM a WHERE k = ${k}`);\n"
        self.assertIn("EDGEM003", _rids(_scan(ts, "index.mjs")))

    def test_066_waf_managed_disabled_false_positive_check(self):
        j = json.dumps({"waf": {"managed_rulesets": [{"name": "CF Managed", "enabled": False, "action": "block"}]}})
        self.assertIn("EDGEM006", _rids(_scan(j, "waf.json")))

    def test_067_deduplication_and_sorting(self):
        rep = mini.scan_paths([os.path.join(BASE_DIR, "sample_vulnerable_edge.json")])
        keys = [(f["rule_id"], f["file_path"], f["line"]) for f in rep["findings"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_068_non_dict_json_root_safe(self):
        rep = _scan("[1, 2, 3]", "arr.json")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100)


if __name__ == "__main__":
    unittest.main()
